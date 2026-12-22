// Package gosec extracts the rule list and the CWE table of gosec from its
// source. It parses the source and never runs it.
package gosec

import (
	"fmt"
	"go/ast"
	"go/parser"
	"go/token"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
)

// Version is the adapter version recorded with every extraction.
const Version = "1"

const (
	ruleListFile     = "rules/rulelist.go"
	analyzerListFile = "analyzers/analyzerslist.go"
	cweTableFile     = "issue/issue.go"
	weaknessFile     = "cwe/data.go"
)

// reviewed lists the versions checked by hand for two things the extraction
// relies on: cmd/gosec/main.go loads every registered rule when none is
// selected, and a finding gets its CWE only through the weakness list.
var reviewed = map[string]bool{"2.30.0": true, "2.31.0": true}

// Rule is one gosec rule as its source declares it.
type Rule struct {
	ID   string
	Name string
	Path string
	Line int
	// CWE is 0 if the CWE table has no entry for the rule.
	CWE     int
	CWELine int
	// NotEmitted is set if gosec's weakness list lacks the CWE. gosec then
	// reports findings of the rule without a CWE.
	NotEmitted bool
	// Default is nil when the version was not reviewed.
	Default *bool
}

// Source is what the gosec source says about its rules.
type Source struct {
	Rules            []Rule // sorted by ID
	WeaknessListLine int
	Warnings         []string
}

// Read reads all rules of the gosec checkout in dir.
func Read(dir, version string) (*Source, error) {
	var rules []Rule
	var warnings []string
	fset := token.NewFileSet()
	files := map[string]*ast.File{}
	for _, name := range []string{ruleListFile, analyzerListFile, cweTableFile, weaknessFile} {
		f, err := parser.ParseFile(fset, filepath.Join(dir, filepath.FromSlash(name)), nil, parser.SkipObjectResolution)
		if err != nil {
			return nil, err
		}
		files[name] = f
	}
	table, err := stringMap(fset, files[cweTableFile], "ruleToCWE")
	if err != nil {
		return nil, err
	}
	listed, listLine, err := mapKeys(fset, files[weaknessFile], "idWeaknesses")
	if err != nil {
		return nil, err
	}
	taint, err := taintCWEs(fset, files[analyzerListFile])
	if err != nil {
		return nil, err
	}
	for _, list := range []struct{ file, variable string }{
		{ruleListFile, "rules"},
		{analyzerListFile, "defaultAnalyzers"},
	} {
		found, err := definitions(fset, files[list.file], list.variable)
		if err != nil {
			return nil, err
		}
		for i := range found {
			found[i].Path = list.file
		}
		rules = append(rules, found...)
	}
	sort.Slice(rules, func(i, j int) bool { return rules[i].ID < rules[j].ID })

	warnf := func(format string, args ...any) { warnings = append(warnings, fmt.Sprintf(format, args...)) }
	checked := reviewed[version]
	if !checked {
		warnf("gosec %s: not reviewed; default configuration left null, check that findings still take their CWE from %s", version, weaknessFile)
	}
	known := map[string]bool{}
	for i := range rules {
		r := &rules[i]
		if known[r.ID] {
			return nil, fmt.Errorf("gosec: rule %s is registered twice", r.ID)
		}
		known[r.ID] = true
		if checked {
			included := true
			r.Default = &included
		}
		row, ok := table[r.ID]
		value := row.value
		if !ok || value == "" {
			warnf("%s: no CWE in %s", r.ID, cweTableFile)
			continue
		}
		id, err := strconv.Atoi(value)
		if err != nil || id <= 0 {
			return nil, fmt.Errorf("gosec: %s: invalid CWE %q", r.ID, value)
		}
		r.CWE, r.CWELine = id, row.line
		if !listed[value] {
			r.NotEmitted = true
			warnf("%s: CWE-%d is not in %s, findings are reported without a CWE", r.ID, id, weaknessFile)
		}
		if t, ok := taint[r.ID]; ok && t != "CWE-"+value {
			warnf("%s: %s says CWE-%s, the taint rule says %s", r.ID, cweTableFile, value, t)
		}
	}
	for _, id := range sortedKeys(table) {
		if !known[id] {
			warnf("%s: in %s but not a registered rule", id, cweTableFile)
		}
	}
	return &Source{Rules: rules, WeaknessListLine: listLine, Warnings: warnings}, nil
}

// composite finds the only composite literal assigned to a variable name.
func composite(fset *token.FileSet, f *ast.File, name string) (*ast.CompositeLit, error) {
	var found []*ast.CompositeLit
	add := func(id *ast.Ident, value ast.Expr) {
		if lit, ok := value.(*ast.CompositeLit); ok && id.Name == name {
			found = append(found, lit)
		}
	}
	ast.Inspect(f, func(n ast.Node) bool {
		switch n := n.(type) {
		case *ast.ValueSpec:
			for i, id := range n.Names {
				if i < len(n.Values) {
					add(id, n.Values[i])
				}
			}
		case *ast.AssignStmt:
			for i, lhs := range n.Lhs {
				if id, ok := lhs.(*ast.Ident); ok && i < len(n.Rhs) {
					add(id, n.Rhs[i])
				}
			}
		}
		return true
	})
	if len(found) != 1 {
		return nil, fmt.Errorf("%s: %d literals of %q, want 1", fset.Position(f.Pos()).Filename, len(found), name)
	}
	return found[0], nil
}

// definitions reads a list of {ID, Description, constructor} literals.
func definitions(fset *token.FileSet, f *ast.File, name string) ([]Rule, error) {
	lit, err := composite(fset, f, name)
	if err != nil {
		return nil, err
	}
	var rules []Rule
	for _, e := range lit.Elts {
		def, ok := e.(*ast.CompositeLit)
		if !ok || len(def.Elts) != 3 {
			return nil, unexpected(fset, e, name)
		}
		id, okID := stringLit(def.Elts[0])
		desc, okDesc := stringLit(def.Elts[1])
		if !okID || !okDesc || id == "" || desc == "" {
			return nil, unexpected(fset, e, name)
		}
		rules = append(rules, Rule{ID: id, Name: desc, Line: fset.Position(e.Pos()).Line})
	}
	if len(rules) == 0 {
		return nil, unexpected(fset, lit, name)
	}
	return rules, nil
}

type tableRow struct {
	value string
	line  int
}

func stringMap(fset *token.FileSet, f *ast.File, name string) (map[string]tableRow, error) {
	out := map[string]tableRow{}
	_, err := eachEntry(fset, f, name, func(key string, value ast.Expr) bool {
		s, ok := stringLit(value)
		out[key] = tableRow{s, fset.Position(value.Pos()).Line}
		return ok
	})
	return out, err
}

func mapKeys(fset *token.FileSet, f *ast.File, name string) (map[string]bool, int, error) {
	out := map[string]bool{}
	line, err := eachEntry(fset, f, name, func(key string, _ ast.Expr) bool {
		out[key] = true
		return true
	})
	return out, line, err
}

// eachEntry calls use for every entry of a map literal and returns its line.
func eachEntry(fset *token.FileSet, f *ast.File, name string, use func(string, ast.Expr) bool) (int, error) {
	lit, err := composite(fset, f, name)
	if err != nil {
		return 0, err
	}
	for _, e := range lit.Elts {
		kv, ok := e.(*ast.KeyValueExpr)
		if !ok {
			return 0, unexpected(fset, e, name)
		}
		key, ok := stringLit(kv.Key)
		if !ok || !use(key, kv.Value) {
			return 0, unexpected(fset, e, name)
		}
	}
	return fset.Position(lit.Pos()).Line, nil
}

// taintCWEs reads the CWE field of every taint.RuleInfo literal.
func taintCWEs(fset *token.FileSet, f *ast.File) (map[string]string, error) {
	out := map[string]string{}
	var err error
	ast.Inspect(f, func(n ast.Node) bool {
		lit, ok := n.(*ast.CompositeLit)
		if !ok {
			return true
		}
		if sel, ok := lit.Type.(*ast.SelectorExpr); !ok || sel.Sel.Name != "RuleInfo" {
			return true
		}
		fields := map[string]string{}
		for _, e := range lit.Elts {
			if kv, ok := e.(*ast.KeyValueExpr); ok {
				if key, ok := kv.Key.(*ast.Ident); ok {
					fields[key.Name], _ = stringLit(kv.Value)
				}
			}
		}
		if fields["ID"] == "" || !strings.HasPrefix(fields["CWE"], "CWE-") {
			err = unexpected(fset, lit, "taint.RuleInfo")
			return false
		}
		out[fields["ID"]] = fields["CWE"]
		return true
	})
	return out, err
}

func stringLit(e ast.Expr) (string, bool) {
	lit, ok := e.(*ast.BasicLit)
	if !ok || lit.Kind != token.STRING {
		return "", false
	}
	s, err := strconv.Unquote(lit.Value)
	return s, err == nil
}

func unexpected(fset *token.FileSet, n ast.Node, name string) error {
	return fmt.Errorf("%s: unexpected shape in %s", fset.Position(n.Pos()), name)
}

func sortedKeys(m map[string]tableRow) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}
