package zap

import (
	"errors"
	"fmt"
	"os"
	"slices"
	"strconv"
	"strings"
	"unicode"
)

// A small reader for the parts of Java that scan rules use to state their
// ID, name and CWE: constants, methods that return one expression, and
// string concatenation. Everything else is an error, never a guess.

type tokenKind int

const (
	word tokenKind = iota
	text
	number
	symbol
)

type token struct {
	kind tokenKind
	s    string
	line int
}

// lex drops comments. The text of a string is its unquoted value.
func lex(src string) ([]token, error) {
	var out []token
	line := 1
	isWord := func(c byte) bool {
		return c == '_' || c == '$' || c >= 0x80 || unicode.IsLetter(rune(c)) || unicode.IsDigit(rune(c))
	}
	for i := 0; i < len(src); {
		c, rest := src[i], src[i:]
		switch {
		case c == '\n':
			line++
			i++
		case c == ' ' || c == '\t' || c == '\r':
			i++
		case strings.HasPrefix(rest, "//"):
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case strings.HasPrefix(rest, "/*"), strings.HasPrefix(rest, `"""`):
			open, end := 2, "*/"
			if c == '"' {
				open, end = 3, `"""`
			}
			n := strings.Index(rest[open:], end)
			if n < 0 {
				return nil, fmt.Errorf("line %d: %s does not end", line, rest[:open])
			}
			if c == '"' {
				out = append(out, token{text, rest[open : open+n], line})
			}
			n += open + len(end)
			line += strings.Count(rest[:n], "\n")
			i += n
		case c == '"' || c == '\'':
			n := 1
			for n < len(rest) && rest[n] != c && rest[n] != '\n' {
				if rest[n] == '\\' {
					n++
				}
				n++
			}
			if n >= len(rest) || rest[n] != c {
				return nil, fmt.Errorf("line %d: literal does not end", line)
			}
			n++
			value := rest[1 : n-1]
			if c == '"' {
				// Octal escapes and \s exist only in Java; no name has them.
				if u, err := strconv.Unquote(rest[:n]); err == nil {
					value = u
				}
			}
			out = append(out, token{text, value, line})
			i += n
		case isWord(c):
			n := 1
			for n < len(rest) && (isWord(rest[n]) || (unicode.IsDigit(rune(c)) && rest[n] == '.')) {
				n++
			}
			k := word
			if unicode.IsDigit(rune(c)) {
				k = number
			}
			out = append(out, token{k, rest[:n], line})
			i += n
		default:
			out = append(out, token{symbol, string(c), line})
			i++
		}
	}
	return out, nil
}

type method struct {
	params []string
	body   []token
	line   int
	public bool
}

type class struct {
	name, super  string
	path         string // in the repository
	line         int
	abstract     bool
	ambiguous    bool               // another class has the same simple name
	fields       map[string][]token // initializers
	methods      map[string][]method
	constructors []method
	tokens       []token
}

// parseClass reads the first top-level class of a file; nil if there is none.
func parseClass(file, path string) (*class, error) {
	data, err := os.ReadFile(file) //nolint:gosec // G304: file of the pinned checkout
	if err != nil {
		return nil, err
	}
	tokens, err := lex(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	start := -1
	depth := 0
	for i, t := range tokens {
		switch {
		case t.kind == symbol && (t.s == "{" || t.s == "("):
			depth++
		case t.kind == symbol && (t.s == "}" || t.s == ")"):
			depth--
		case depth == 0 && t.kind == word && (t.s == "interface" || t.s == "enum" || t.s == "record"):
			return nil, nil
		case depth == 0 && t.kind == word && t.s == "class":
			start = i
		}
		if start >= 0 {
			break
		}
	}
	if start < 0 || start+1 >= len(tokens) {
		return nil, nil
	}
	c := &class{
		name: tokens[start+1].s, path: path, line: tokens[start].line, tokens: tokens,
		fields: map[string][]token{}, methods: map[string][]method{},
	}
	for i := start - 1; i >= 0 && tokens[i].kind == word; i-- {
		c.abstract = c.abstract || tokens[i].s == "abstract"
	}
	i := start + 2
	for ; i < len(tokens) && tokens[i].s != "{"; i++ {
		if tokens[i].kind == word && tokens[i].s == "extends" && c.super == "" {
			// The last part of a qualified name.
			i++
			for i+2 < len(tokens) && tokens[i+1].s == "." {
				i += 2
			}
			c.super = tokens[i].s
		}
	}
	return c, c.members(tokens, i+1)
}

// members reads the class body that starts at i.
func (c *class) members(tokens []token, i int) error {
	for i < len(tokens) && !isSymbol(tokens[i], "}") {
		var head []token
		for i < len(tokens) && !isSymbol(tokens[i], ";", "{", "=") {
			if isSymbol(tokens[i], "(") {
				end := matching(tokens, i)
				head = append(head, tokens[i:end+1]...)
				i = end + 1
				continue
			}
			head = append(head, tokens[i])
			i++
		}
		if i >= len(tokens) {
			return fmt.Errorf("%s: class body does not end", c.path)
		}
		head = withoutAnnotations(head)
		switch tokens[i].s {
		case ";":
			i++
		case "=":
			from := i + 1
			for i < len(tokens) && !isSymbol(tokens[i], ";") {
				if isSymbol(tokens[i], "(", "{", "[") {
					i = matching(tokens, i)
				}
				i++
			}
			if i >= len(tokens) || len(head) == 0 {
				return fmt.Errorf("%s: field does not end", c.path)
			}
			c.fields[head[len(head)-1].s] = tokens[from:i]
			i++
		case "{":
			end := matching(tokens, i)
			c.member(head, tokens[i+1:end])
			i = end + 1
		}
	}
	return nil
}

func (c *class) member(head, body []token) {
	open := slices.IndexFunc(head, func(t token) bool { return isSymbol(t, "(") })
	if open < 1 {
		return // static block or nested type
	}
	m := method{body: body, line: head[open-1].line}
	args := head[open+1 : matching(head, open)]
	for _, p := range splitArgs(args) {
		m.params = append(m.params, p[len(p)-1].s)
	}
	m.public = slices.ContainsFunc(head[:open], func(t token) bool { return t.s == "public" })
	name := head[open-1].s
	if name == c.name {
		c.constructors = append(c.constructors, m)
	} else {
		c.methods[name] = append(c.methods[name], m)
	}
}

func isSymbol(t token, of ...string) bool { return t.kind == symbol && slices.Contains(of, t.s) }

// matching returns the index of the bracket that closes the one at i, or the
// last index.
func matching(tokens []token, i int) int {
	depth := 0
	for ; i < len(tokens); i++ {
		if isSymbol(tokens[i], "(", "{", "[") {
			depth++
		} else if isSymbol(tokens[i], ")", "}", "]") {
			if depth--; depth == 0 {
				return i
			}
		}
	}
	return len(tokens) - 1
}

func withoutAnnotations(head []token) []token {
	var out []token
	for i := 0; i < len(head); i++ {
		if !isSymbol(head[i], "@") {
			out = append(out, head[i])
			continue
		}
		i++
		for i+2 < len(head) && isSymbol(head[i+1], ".") {
			i += 2
		}
		if i+1 < len(head) && isSymbol(head[i+1], "(") {
			i = matching(head, i+1)
		}
	}
	return out
}

func splitArgs(tokens []token) [][]token { return splitAt(tokens, ",") }

func splitAt(tokens []token, sep string) [][]token {
	var out [][]token
	from := 0
	for i := 0; i < len(tokens); i++ {
		if isSymbol(tokens[i], "(", "{", "[") {
			i = matching(tokens, i)
		} else if isSymbol(tokens[i], sep) {
			out = append(out, tokens[from:i])
			from = i + 1
		}
	}
	if from < len(tokens) {
		out = append(out, tokens[from:])
	}
	return out
}

// addOnSource is what is needed to evaluate the rules of an add-on.
type addOnSource struct {
	classes  map[string]*class
	shared   map[string]*class // of the core and the library
	messages map[string]string
}

func (a *addOnSource) class(name string) *class {
	if c := a.classes[name]; c != nil {
		return c
	}
	return a.shared[name]
}

// extends reports whether a class has an ancestor.
func (a *addOnSource) extends(c *class, ancestor string) bool {
	for range 20 {
		if c.super == ancestor {
			return true
		}
		if c = a.class(c.super); c == nil {
			return false
		}
	}
	return false
}

// find returns the class that has the implementation of a method for self.
func (a *addOnSource) find(self *class, name string, params int) (*class, *method) {
	for c := self; c != nil; c = a.class(c.super) {
		for i, m := range c.methods[name] {
			if len(m.params) == params {
				return c, &c.methods[name][i]
			}
		}
	}
	return nil, nil
}

var errNotConstant = errors.New("not a constant")

// scope is where an expression stands: in a method of class in, called on
// an object of class self, with the values of the parameters.
type scope struct {
	self, in *class
	args     map[string]any
	depth    int
}

// call evaluates a method that consists of one return statement.
func (a *addOnSource) call(s scope, name string, args []any) (any, error) {
	if s.depth > 20 {
		return nil, errNotConstant
	}
	in, m := a.find(s.self, name, len(args))
	if m == nil {
		return nil, fmt.Errorf("%s has no method %s: %w", s.self.name, name, errNotConstant)
	}
	last := len(m.body) - 1
	if last < 1 || m.body[0].s != "return" || !isSymbol(m.body[last], ";") {
		return nil, fmt.Errorf("%s.%s is not one return statement: %w", in.name, name, errNotConstant)
	}
	next := scope{self: s.self, in: in, args: map[string]any{}, depth: s.depth + 1}
	for i, p := range m.params {
		next.args[p] = args[i]
	}
	return a.eval(next, m.body[1:last])
}

// eval returns an int or a string.
func (a *addOnSource) eval(s scope, expr []token) (any, error) {
	terms := splitAt(expr, "+")
	if len(terms) == 0 {
		return nil, errNotConstant
	}
	if len(terms) == 1 {
		return a.term(s, terms[0])
	}
	joined := ""
	for _, t := range terms {
		v, err := a.term(s, t)
		if err != nil {
			return nil, err
		}
		part, ok := v.(string)
		if !ok {
			return nil, errNotConstant
		}
		joined += part
	}
	return joined, nil
}

func (a *addOnSource) term(s scope, t []token) (any, error) {
	fail := func() (any, error) {
		var b strings.Builder
		for _, x := range t {
			b.WriteString(x.s)
		}
		return nil, fmt.Errorf("%s: %w", b.String(), errNotConstant)
	}
	if len(t) == 0 {
		return fail()
	}
	switch {
	case len(t) == 1 && t[0].kind == text:
		return t[0].s, nil
	case len(t) == 1 && t[0].kind == number:
		// As in Java, a leading 0 means octal.
		n, err := strconv.ParseInt(t[0].s, 0, 32)
		if err != nil {
			return fail()
		}
		return int(n), nil
	case len(t) == 1 && t[0].kind == word:
		if v, ok := s.args[t[0].s]; ok {
			return v, nil
		}
		return a.variable(s, t[0].s)
	case len(t) == 3 && isSymbol(t[1], "."):
		if c := a.class(t[0].s); c != nil {
			return a.variable(scope{self: c, in: c, depth: s.depth + 1}, t[2].s)
		}
		return fail()
	}
	open := slices.IndexFunc(t, func(x token) bool { return isSymbol(x, "(") })
	if open < 1 || matching(t, open) != len(t)-1 {
		return fail()
	}
	var args []any
	for _, e := range splitArgs(t[open+1 : len(t)-1]) {
		v, err := a.eval(s, e)
		if err != nil {
			return nil, err
		}
		args = append(args, v)
	}
	var name strings.Builder
	for _, x := range t[:open] {
		name.WriteString(x.s)
	}
	if name.String() == "Constant.messages.getString" && len(args) == 1 {
		key, _ := args[0].(string)
		if v, ok := a.messages[key]; ok {
			return v, nil
		}
		return nil, fmt.Errorf("no message %q", key)
	}
	if open == 1 {
		return a.call(s, t[0].s, args)
	}
	return fail()
}

// variable evaluates a constant of the class or an ancestor, or a field that
// a constructor sets from an argument of the subclass's super call.
func (a *addOnSource) variable(s scope, name string) (any, error) {
	if s.depth > 20 {
		return nil, errNotConstant
	}
	for c := s.in; c != nil; c = a.class(c.super) {
		if init, ok := c.fields[name]; ok {
			return a.eval(scope{self: s.self, in: c, depth: s.depth + 1}, init)
		}
	}
	// this.<name> = <parameter>;
	at := -1
	for _, m := range s.in.constructors {
		for i := 0; i+5 < len(m.body); i++ {
			if m.body[i].s == "this" && m.body[i+2].s == name && isSymbol(m.body[i+3], "=") && isSymbol(m.body[i+5], ";") {
				at = slices.Index(m.params, m.body[i+4].s)
			}
		}
	}
	child := s.self
	for child != nil && child.super != s.in.name {
		child = a.class(child.super)
	}
	if at >= 0 && child != nil && len(child.constructors) == 1 {
		body := child.constructors[0].body
		if len(body) > 2 && body[0].s == "super" && isSymbol(body[1], "(") {
			if args := splitArgs(body[2:matching(body, 1)]); at < len(args) {
				return a.eval(scope{self: child, in: child, depth: s.depth + 1}, args[at])
			}
		}
	}
	return nil, fmt.Errorf("%s.%s: %w", s.in.name, name, errNotConstant)
}
