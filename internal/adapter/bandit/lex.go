package bandit

import (
	"fmt"
	"os"
	"strings"
	"unicode"
)

type kind int

const (
	ident kind = iota
	str
	other
)

// token of a Python file. The text of a string is its content, escapes
// unresolved. Comments and line breaks are dropped.
type token struct {
	kind   kind
	text   string
	line   int
	column int
	first  bool // first token of its line
}

func lexFile(path string) ([]token, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: file of the pinned checkout
	if err != nil {
		return nil, err
	}
	out, err := lex(string(data))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}

func lex(src string) ([]token, error) {
	var out []token
	line, lineStart, first := 1, 0, true
	add := func(k kind, text string, at int) {
		out = append(out, token{k, text, line, at - lineStart, first})
		first = false
	}
	word := func(c rune) bool { return c == '_' || unicode.IsLetter(c) || unicode.IsDigit(c) }
	for i := 0; i < len(src); {
		c := src[i]
		switch {
		case c == '\n':
			i++
			line, lineStart, first = line+1, i, true
		case c == ' ' || c == '\t' || c == '\r' || c == '\\' || c == '\f':
			i++
		case c == '#':
			for i < len(src) && src[i] != '\n' {
				i++
			}
		case word(rune(c)) || c == '"' || c == '\'' || c >= 0x80:
			start := i
			for i < len(src) && (word(rune(src[i])) || src[i] >= 0x80) {
				i++
			}
			prefix := strings.ToLower(src[start:i])
			if i == len(src) || (src[i] != '"' && src[i] != '\'') || (prefix != "" && strings.Trim(prefix, "rbfu") != "") {
				add(ident, src[start:i], start)
				continue
			}
			quote := src[i : i+1]
			if strings.HasPrefix(src[i:], strings.Repeat(quote, 3)) {
				quote = strings.Repeat(quote, 3)
			}
			i += len(quote)
			from := i
			for i < len(src) && !strings.HasPrefix(src[i:], quote) {
				if src[i] == '\\' {
					i++
				}
				i++
			}
			if i >= len(src) {
				return nil, fmt.Errorf("line %d: string does not end", line)
			}
			text := src[from:i]
			add(str, text, start)
			i += len(quote)
			if n := strings.Count(text, "\n"); n > 0 {
				line += n
				lineStart = from + strings.LastIndex(text, "\n") + 1
			}
		default:
			add(other, string(c), i)
			i++
		}
	}
	return out, nil
}
