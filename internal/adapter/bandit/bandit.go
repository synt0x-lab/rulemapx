// Package bandit extracts the tests of Bandit from their Python source. It
// reads tokens and never runs the code.
package bandit

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/synt0x-lab/rulemapx/internal/adapter"
	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
)

// Version is the adapter version recorded with every extraction.
const Version = "1"

// DefaultConfiguration is Bandit without a profile, -t and -s.
const DefaultConfiguration = "default"

// reviewed lists the versions whose bandit/core/test_set.py was read:
// without a profile, _get_filter selects every registered plugin and every
// blacklist entry.
var reviewed = map[string]bool{"1.9.4": true}

// Unreviewed returns the review a release still needs, or nil.
func Unreviewed(rel source.Release) *adapter.Review {
	if reviewed[rel.Version] {
		return nil
	}
	return &adapter.Review{
		What:   "Bandit " + rel.Version,
		Reason: "The default test selection of this Bandit version was not reviewed.",
		Check:  "that _get_filter in bandit/core/test_set.py still selects every test without a profile",
		Then:   "add the version to reviewed in internal/adapter/bandit/bandit.go",
	}
}

type rule struct {
	id, name, path string
	line           int
	cwes           []int
}

// Extract returns one record per test: the registered plugins and the
// entries of the blacklists.
func Extract(rel source.Release, dirs map[string]string) (*adapter.Result, error) {
	pin, err := rel.Pin("bandit")
	if err != nil {
		return nil, err
	}
	rules, err := read(dirs[pin.Name])
	if err != nil {
		return nil, fmt.Errorf("bandit: %w", err)
	}
	out := &adapter.Result{Configurations: adapter.NoGaps(DefaultConfiguration), NoMaturity: "Bandit has no such field"}
	todo := Unreviewed(rel)
	if todo != nil {
		out.Warnings = append(out.Warnings, fmt.Sprintf("bandit %s: not reviewed; default configuration left null", rel.Version))
	}
	for _, u := range rules {
		r := adapter.NewRecord(rel, pin, Version, u.id, u.name, u.path, u.line)
		r.Languages = []string{"python"}
		adapter.SetCWE(&r, "field", u.cwes)
		if len(u.cwes) == 0 {
			out.Warnings = append(out.Warnings, u.id+": no CWE in "+u.path)
		}
		c := dataset.Configuration{Name: DefaultConfiguration}
		if todo == nil {
			included := true
			c.Included = &included
		} else {
			c.Reason = todo.Reason
		}
		r.Configurations = []dataset.Configuration{c}
		out.Records = append(out.Records, r)
	}
	adapter.Sort(out.Records)
	return out, nil
}

func read(dir string) ([]rule, error) {
	enum, err := cweEnum(dir)
	if err != nil {
		return nil, err
	}
	plugins, err := entryPoints(dir, "bandit.plugins")
	if err != nil {
		return nil, err
	}
	var rules []rule
	files, err := filepath.Glob(filepath.Join(dir, "bandit", "plugins", "*.py"))
	if err != nil {
		return nil, err
	}
	for _, f := range files {
		path := "bandit/plugins/" + filepath.Base(f)
		module := "bandit.plugins." + strings.TrimSuffix(filepath.Base(f), ".py")
		tokens, err := lexFile(f)
		if err != nil {
			return nil, err
		}
		functions := split(tokens)
		for name, fn := range functions {
			if fn.testID == "" {
				continue
			}
			target := module + ":" + name
			registered, ok := plugins[target]
			if !ok {
				return nil, fmt.Errorf("%s: test %s is not registered in setup.cfg", path, fn.testID)
			}
			delete(plugins, target)
			cwes, err := cwesOf(name, functions, enum, map[string]bool{})
			if err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			rules = append(rules, rule{fn.testID, registered, path, fn.line, cwes})
		}
	}
	if len(plugins) > 0 {
		return nil, fmt.Errorf("setup.cfg: registered tests were not found: %v", plugins)
	}
	lists, err := entryPoints(dir, "bandit.blacklists")
	if err != nil {
		return nil, err
	}
	for target := range lists {
		module, _, _ := strings.Cut(target, ":")
		path := strings.ReplaceAll(module, ".", "/") + ".py"
		found, err := blacklist(dir, path, enum)
		if err != nil {
			return nil, err
		}
		rules = append(rules, found...)
	}
	seen := map[string]bool{}
	for _, r := range rules {
		if seen[r.id] {
			return nil, fmt.Errorf("test %s is defined twice", r.id)
		}
		seen[r.id] = true
	}
	return rules, nil
}

// entryPoints returns module:function -> name of a group in setup.cfg.
func entryPoints(dir, group string) (map[string]string, error) {
	data, err := os.ReadFile(filepath.Join(dir, "setup.cfg")) //nolint:gosec // G304: file of the pinned checkout
	if err != nil {
		return nil, err
	}
	out := map[string]string{}
	in := false
	for _, l := range strings.Split(string(data), "\n") {
		text := strings.TrimSpace(l)
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		if !strings.HasPrefix(l, " ") && !strings.HasPrefix(l, "\t") {
			in = text == group+" ="
			continue
		}
		if in {
			name, target, ok := strings.Cut(text, " = ")
			if !ok || !strings.Contains(target, ":") {
				return nil, fmt.Errorf("setup.cfg: unexpected line %q", text)
			}
			out[target] = name
		}
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("setup.cfg: no entry points in %s", group)
	}
	return out, nil
}

var enumLine = regexp.MustCompile(`(?m)^    ([A-Z][A-Z0-9_]*) = (\d+)$`)

func cweEnum(dir string) (map[string]int, error) {
	data, err := os.ReadFile(filepath.Join(dir, "bandit", "core", "issue.py")) //nolint:gosec // G304: file of the pinned checkout
	if err != nil {
		return nil, err
	}
	_, body, ok := strings.Cut(string(data), "\nclass Cwe:\n")
	if !ok {
		return nil, fmt.Errorf("issue.py: no class Cwe")
	}
	body, _, _ = strings.Cut(body, "\n    def ")
	out := map[string]int{}
	for _, m := range enumLine.FindAllStringSubmatch(body, -1) {
		if out[m[1]], err = strconv.Atoi(m[2]); err != nil {
			return nil, err
		}
	}
	if v, ok := out["NOTSET"]; !ok || v != 0 || len(out) < 2 {
		return nil, fmt.Errorf("issue.py: unexpected shape of class Cwe")
	}
	return out, nil
}

// function is a top-level function with its decorators.
type function struct {
	testID string
	line   int
	body   []token
}

// split cuts a module into its top-level functions.
func split(tokens []token) map[string]*function {
	out := map[string]*function{}
	id := ""
	var current *function
	for i, t := range tokens {
		if t.first && t.column == 0 {
			current = nil
			if t.text == "@" {
				if m := texts(tokens, i, 6); slices.Equal(m[:5], []string{"@", "test", ".", "test_id", "("}) {
					id = m[5]
				}
			} else {
				if t.text == "def" && i+1 < len(tokens) {
					current = &function{testID: id, line: t.line}
					out[tokens[i+1].text] = current
				}
				id = ""
			}
		}
		if current != nil {
			current.body = append(current.body, t)
		}
	}
	return out
}

func texts(tokens []token, from, n int) []string {
	out := make([]string, n)
	for i := range out {
		if from+i < len(tokens) {
			out[i] = tokens[from+i].text
		}
	}
	return out
}

// cwesOf collects the Cwe constants of a function and of the functions of
// the same file it refers to.
func cwesOf(name string, functions map[string]*function, enum map[string]int, done map[string]bool) ([]int, error) {
	if done[name] {
		return nil, nil
	}
	done[name] = true
	var out []int
	body := functions[name].body
	for i, t := range body {
		if t.kind != ident {
			continue
		}
		if m := texts(body, i, 3); m[0] == "Cwe" && m[1] == "." {
			id, ok := enum[m[2]]
			if !ok {
				return nil, fmt.Errorf("line %d: unknown Cwe.%s", t.line, m[2])
			}
			if id > 0 {
				out = append(out, id)
			}
			continue
		}
		if t.text == "cwe" && i+1 < len(body) && body[i+1].text == "=" {
			// Anything but a constant could not be read.
			if m := texts(body, i+2, 3); m[0] != "issue" || m[1] != "." || m[2] != "Cwe" {
				return nil, fmt.Errorf("line %d: cwe is not a constant", t.line)
			}
		}
		if _, ok := functions[t.text]; ok && (i == 0 || body[i-1].text != ".") {
			more, err := cwesOf(t.text, functions, enum, done)
			if err != nil {
				return nil, err
			}
			out = append(out, more...)
		}
	}
	return out, nil
}

// blacklist reads the build_conf_dict(name, id, cwe, ...) calls of a file.
func blacklist(dir, path string, enum map[string]int) ([]rule, error) {
	tokens, err := lexFile(filepath.Join(dir, filepath.FromSlash(path)))
	if err != nil {
		return nil, err
	}
	var out []rule
	for i, t := range tokens {
		if t.kind != ident || t.text != "build_conf_dict" {
			continue
		}
		m := texts(tokens, i, 12)
		id, ok := enum[m[10]]
		if !ok || !slices.Equal([]string{m[1], m[3], m[5], m[6], m[7], m[8], m[9], m[11]}, []string{"(", ",", ",", "issue", ".", "Cwe", ".", ","}) {
			return nil, fmt.Errorf("%s:%d: unexpected shape of build_conf_dict", path, t.line)
		}
		r := rule{id: m[4], name: m[2], path: path, line: tokens[i+4].line}
		if id > 0 {
			r.cwes = []int{id}
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("%s: no blacklist entries", path)
	}
	return out, nil
}
