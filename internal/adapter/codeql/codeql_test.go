package codeql

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestParse(t *testing.T) {
	q := parse("/**\n * @name A long\n *       name\n * @kind problem\n * @id x/a\n * @tags security\n *       external/cwe/cwe-079\n *       external/cwe/cwe-1004\n *       externa/cwe/CWE-1\n */\nimport x\n/** @id x/b */")
	ids, odd := q.cwes()
	if q.ID != "x/a" || q.Name != "A long name" || q.Line != 5 || !slices.Equal(ids, []int{79, 1004}) || !slices.Equal(odd, []string{"externa/cwe/CWE-1"}) {
		t.Errorf("got %+v, %v, %v", q, ids, odd)
	}
	if q := parse("import x\n/** @id x/b */"); q.ID != "" {
		t.Error("read a comment that is not the header")
	}
}

func TestSuite(t *testing.T) {
	write := func(t *testing.T, qls string) string {
		t.Helper()
		dir := t.TempDir()
		for name, body := range map[string]string{
			"p/s.qls":                     qls,
			helpersDir + "/selectors.yml": "- description: x\n- include:\n    kind: [problem, path-problem]\n    precision: high\n- apply: more.yml\n",
			helpersDir + "/more.yml":      "- exclude:\n    query path: /^old\\/.*/\n- exclude:\n    deprecated: //\n",
		} {
			path := filepath.Join(dir, name)
			if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		return dir
	}
	const good = "- description: d\n- queries: .\n- apply: selectors.yml\n  from: codeql/suite-helpers\n- include:\n    id: x/again\n- exclude:\n    tags contain: [slow, other]\n"
	steps, err := suite(write(t, good), "p", "s.qls")
	if err != nil {
		t.Fatal(err)
	}
	query := func(path, extra string) *Query {
		q := parse("/**\n * @kind problem\n * @precision high\n" + extra + " */")
		q.packPath = path
		return q
	}
	for name, c := range map[string]struct {
		q    *Query
		want bool
	}{
		"selected":           {query("a.ql", ""), true},
		"one value differs":  {query("a.ql", " * @precision low\n"), false},
		"excluded path":      {query("old/a.ql", ""), false},
		"deprecated":         {query("a.ql", " * @deprecated\n"), false},
		"included again":     {query("old/a.ql", " * @id x/again\n"), true},
		"last match decides": {query("a.ql", " * @id x/again\n * @tags a\n *       slow\n"), false},
	} {
		if name == "one value differs" {
			c.q.meta["precision"] = "low"
		}
		if got, err := selects(steps, c.q); err != nil || got != c.want {
			t.Errorf("%s: %t, %v", name, got, err)
		}
	}
	for name, bad := range map[string]string{
		"unknown constraint":  good + "- include:\n    tags contain all: [a]\n",
		"unknown instruction": good + "- import: x\n",
		"unknown pack":        good + "- apply: selectors.yml\n  from: other/pack\n",
		"other start":         strings.Replace(good, "queries: .", "queries: a", 1),
		"no filters":          "- queries: .\n",
		"broken pattern":      good + "- include:\n    id: /(/\n",
	} {
		if _, err := suite(write(t, bad), "p", "s.qls"); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}
