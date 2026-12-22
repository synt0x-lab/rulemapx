package gosec

import (
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"

	"github.com/synt0x-lab/rulemapx/internal/source"
)

// pinned returns the checkout of a gosec version. Without network and cache the
// test fails: a skipped source test would look like a passed one.
func pinned(t *testing.T, version string) string {
	t.Helper()
	rel, err := source.Lookup("gosec", version)
	if err != nil {
		t.Fatal(err)
	}
	cache, err := source.CacheDir()
	if err != nil {
		t.Fatal(err)
	}
	dirs, err := source.FetchAll(t.Context(), rel, cache)
	if err != nil {
		t.Fatal(err)
	}
	return dirs["gosec"]
}

// TestMatchesSourceTable compares the extraction with a second, textual
// reading of the source files.
func TestMatchesSourceTable(t *testing.T) {
	for version, want := range map[string]int{"2.30.0": 62, "2.31.0": 63} {
		t.Run(version, func(t *testing.T) { matchesSourceTable(t, version, want) })
	}
}

func matchesSourceTable(t *testing.T, version string, want int) {
	dir := pinned(t, version)
	src, err := Read(dir, version)
	if err != nil {
		t.Fatal(err)
	}
	rules, warnings := src.Rules, src.Warnings
	read := func(name string) string {
		data, err := os.ReadFile(filepath.Join(dir, name)) //nolint:gosec // G304: file of the pinned checkout
		if err != nil {
			t.Fatal(err)
		}
		return string(data)
	}
	table := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^\t"(G\d+)": "(\d+)",$`).FindAllStringSubmatch(read(cweTableFile), -1) {
		table[m[1]] = m[2]
	}
	registered := map[string]string{}
	for _, m := range regexp.MustCompile(`(?m)^\t+\{"(G\d+)", "(.*)", \w+\},$`).
		FindAllStringSubmatch(read(ruleListFile)+read(analyzerListFile), -1) {
		registered[m[1]] = m[2]
	}
	if len(rules) != want || len(registered) != want || len(table) != want {
		t.Fatalf("extracted %d, registered %d, table %d; want %d each", len(rules), len(registered), len(table), want)
	}
	for _, r := range rules {
		if r.Name != registered[r.ID] {
			t.Errorf("%s: name %q, source %q", r.ID, r.Name, registered[r.ID])
		}
		if strconv.Itoa(r.CWE) != table[r.ID] {
			t.Errorf("%s: CWE %d, source table %q", r.ID, r.CWE, table[r.ID])
		}
		if r.Default == nil || !*r.Default {
			t.Errorf("%s: not in the default selection", r.ID)
		}
		line := strings.Split(read(r.Path), "\n")[r.Line-1]
		if !strings.Contains(line, `"`+r.ID+`"`) {
			t.Errorf("%s: %s:%d does not define it", r.ID, r.Path, r.Line)
		}
	}
	// The only irregularity of both versions: three CWEs its weakness list lacks.
	if len(warnings) != 3 {
		t.Errorf("warnings: %q", warnings)
	}
	for _, id := range []string{"G116", "G121", "G710"} {
		if !strings.Contains(strings.Join(warnings, "\n"), id+": CWE-") {
			t.Errorf("no warning for %s", id)
		}
	}
}

// fixture writes a minimal tree in the shape of gosec's source.
func fixture(t *testing.T, edit func(files map[string]string)) string {
	t.Helper()
	files := map[string]string{
		ruleListFile:     "package rules\nfunc Generate() { rules := []RuleDefinition{{\"G1\", \"One\", newOne}}; _ = rules }\n",
		analyzerListFile: "package analyzers\nvar t = taint.RuleInfo{ID: \"G2\", CWE: \"CWE-2\"}\nvar defaultAnalyzers = []AnalyzerDefinition{{\"G2\", \"Two\", newTwo}}\n",
		cweTableFile:     "package issue\nvar ruleToCWE = map[string]string{\"G1\": \"1\", \"G2\": \"2\"}\n",
		weaknessFile:     "package cwe\nvar idWeaknesses = map[string]*Weakness{\"1\": {}, \"2\": {}}\n",
	}
	edit(files)
	dir := t.TempDir()
	for name, body := range files {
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

func TestReadIrregularSource(t *testing.T) {
	replace := func(file, old, repl string) func(map[string]string) {
		return func(files map[string]string) { files[file] = strings.Replace(files[file], old, repl, 1) }
	}
	for name, tc := range map[string]struct {
		edit             func(map[string]string)
		version          string
		warning, failure string
	}{
		"regular":            {edit: func(map[string]string) {}, version: "2.30.0"},
		"unchecked version":  {edit: func(map[string]string) {}, version: "9.9.9", warning: "left null"},
		"rule without CWE":   {edit: replace(cweTableFile, `"G1": "1", `, ""), version: "2.30.0", warning: "G1: no CWE"},
		"orphan table entry": {edit: replace(cweTableFile, `"G1": "1"`, `"G1": "1", "G9": "1"`), version: "2.30.0", warning: "G9: in"},
		"unlisted CWE":       {edit: replace(weaknessFile, `"2": {}`, ""), version: "2.30.0", warning: "G2: CWE-2 is not in"},
		"taint mismatch":     {edit: replace(analyzerListFile, "CWE-2", "CWE-1"), version: "2.30.0", warning: "taint rule says CWE-1"},
		"computed ID":        {edit: replace(ruleListFile, `"G1"`, `id`), version: "2.30.0", failure: "unexpected shape"},
		"computed CWE":       {edit: replace(cweTableFile, `"1"`, `one`), version: "2.30.0", failure: "unexpected shape"},
		"renamed table":      {edit: replace(cweTableFile, "ruleToCWE", "cweByRule"), version: "2.30.0", failure: "want 1"},
		"duplicate rule":     {edit: replace(analyzerListFile, `{{"G2"`, `{{"G1"`), version: "2.30.0", failure: "registered twice"},
	} {
		t.Run(name, func(t *testing.T) {
			src, err := Read(fixture(t, tc.edit), tc.version)
			if tc.failure != "" {
				if err == nil || !strings.Contains(err.Error(), tc.failure) {
					t.Fatalf("got error %v, want %q", err, tc.failure)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			rules, warnings := src.Rules, src.Warnings
			if len(rules) != 2 {
				t.Fatalf("got %d rules", len(rules))
			}
			joined := strings.Join(warnings, "\n")
			if (tc.warning == "") != (joined == "") || !strings.Contains(joined, tc.warning) {
				t.Errorf("warnings %q, want %q", joined, tc.warning)
			}
			if tc.version != "2.30.0" && rules[0].Default != nil {
				t.Error("default selection guessed for an unchecked version")
			}
		})
	}
}
