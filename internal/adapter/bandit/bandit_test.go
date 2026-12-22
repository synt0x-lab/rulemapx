package bandit

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestReadIrregularSource(t *testing.T) {
	files := map[string]string{
		"setup.cfg":            "[entry_points]\nbandit.plugins =\n    # one\n    demo = bandit.plugins.demo:check\n\nbandit.blacklists =\n    calls = bandit.blacklists.calls:gen\n",
		"bandit/core/issue.py": "\nclass Cwe:\n    NOTSET = 0\n    XSS = 79\n    CODE = 94\n\n    def link(self):\n        pass\n",
		"bandit/plugins/demo.py": `"""Docs: @test.test_id("B000") cwe=issue.Cwe.CODE"""
import x

def _report(value):  # issue.Cwe.CODE
    return bandit.Issue(cwe=issue.Cwe.XSS, text='it''s')

@test.checks("Call")
@test.test_id("B001")
def check(context):
    return _report(context)
`,
		"bandit/blacklists/calls.py": "sets.append(\n    utils.build_conf_dict(\n        \"name\", \"B002\", issue.Cwe.CODE, [\"a\"], \"text\"\n    )\n)\n",
	}
	for name, tc := range map[string]struct{ file, old, repl, failure string }{
		"regular":           {},
		"unknown constant":  {"bandit/plugins/demo.py", "Cwe.XSS", "Cwe.OTHER", "unknown Cwe.OTHER"},
		"computed CWE":      {"bandit/plugins/demo.py", "cwe=issue.Cwe.XSS", "cwe=pick()", "not a constant"},
		"not registered":    {"setup.cfg", "demo:check", "demo:other", "not registered"},
		"test is gone":      {"bandit/plugins/demo.py", "@test.test_id(\"B001\")", "@test.other", "were not found"},
		"blacklist shape":   {"bandit/blacklists/calls.py", `"B002"`, "next_id()", "unexpected shape"},
		"duplicate":         {"bandit/blacklists/calls.py", "B002", "B001", "defined twice"},
		"unfinished string": {"bandit/plugins/demo.py", `CODE"""`, "CODE", "does not end"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			for f, body := range files {
				if f == tc.file {
					body = strings.Replace(body, tc.old, tc.repl, 1)
				}
				path := filepath.Join(dir, f)
				if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
					t.Fatal(err)
				}
				if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			rules, err := read(dir)
			if tc.failure != "" {
				if err == nil || !strings.Contains(err.Error(), tc.failure) {
					t.Fatalf("got error %v, want %q", err, tc.failure)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(rules) != 2 || rules[0].id != "B001" || rules[0].name != "demo" || rules[0].line != 9 || !slices.Equal(rules[0].cwes, []int{79}) ||
				rules[1].id != "B002" || rules[1].name != "name" || rules[1].line != 3 || !slices.Equal(rules[1].cwes, []int{94}) {
				t.Errorf("got %+v", rules)
			}
		})
	}
}
