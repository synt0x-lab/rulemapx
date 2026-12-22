package build

import (
	"bytes"
	"crypto/sha256"
	"encoding/csv"
	"encoding/json"
	"fmt"
	"maps"
	"os"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
)

var all struct {
	sync.Once
	data *dataset.Dataset
	err  error
}

// everything builds all tool versions once. Tests must not change it.
func everything(t *testing.T) *dataset.Dataset {
	t.Helper()
	all.Do(func() {
		cache, err := source.CacheDir()
		if err != nil {
			all.err = err
			return
		}
		all.data, _, all.err = Run(t.Context(), Options{
			DatasetVersion: "0.0.0-golden", Time: time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC), Cache: cache,
		})
	})
	if all.err != nil {
		t.Fatal(all.err)
	}
	return all.data
}

func tool(t *testing.T, name, version string) *dataset.Dataset {
	t.Helper()
	for _, one := range Split(everything(t)) {
		if one.Tools[0].Tool == name && one.Tools[0].ToolVersion == version {
			return one
		}
	}
	t.Fatalf("no %s %s", name, version)
	return nil
}

func running(r dataset.Record) string {
	var out []string
	for _, c := range r.Configurations {
		if c.Included == nil {
			out = append(out, c.Name+"?")
		} else if *c.Included {
			out = append(out, c.Name)
		}
	}
	return strings.Join(out, ",")
}

// listing is a short text of a tool version for the golden files. Of a large
// tool it has every 20th record; the hash covers all of them.
func listing(d *dataset.Dataset) string {
	perConfiguration := map[string]int{}
	var lines []string
	withCWE := 0
	for _, r := range d.Records {
		if len(r.CWE) > 0 {
			withCWE++
		}
		for _, c := range r.Configurations {
			if c.Included != nil && *c.Included {
				perConfiguration[c.Name]++
			}
		}
		_, line, _ := strings.Cut(r.Source.URL, "#")
		lines = append(lines, fmt.Sprintf("%s | %s | %v %s | %s | %s | %s | %s#%s",
			r.RuleID, r.RuleName, r.CWE, deref(r.CWEOrigin), strings.Join(r.Languages, ","), running(r), deref(r.Maturity), r.Source.Path, line))
	}
	var b strings.Builder
	t := d.Tools[0]
	fmt.Fprintf(&b, "%s %s\nrecords %d, with a CWE %d\n", t.Tool, t.ToolVersion, len(lines), withCWE)
	for _, c := range t.Configurations {
		fmt.Fprintf(&b, "configuration %s: %d\n", c.Name, perConfiguration[c.Name])
		for _, g := range c.Gaps {
			fmt.Fprintf(&b, "  gap %s %s: %s %s\n", g.Code, g.Component, g.Detail, strings.Join(g.Evidence, " "))
		}
	}
	for _, s := range t.Sources {
		fmt.Fprintf(&b, "source %s %s %s %s %s %s\n", s.Kind, s.Name, s.Version, s.License, s.Ref, s.Commit)
	}
	step := 1
	if len(lines) > 500 {
		step = 20
	}
	fmt.Fprintf(&b, "sha256 of all lines %x\n\n", sha256.Sum256([]byte(strings.Join(lines, "\n"))))
	for i := 0; i < len(lines); i += step {
		b.WriteString(lines[i] + "\n")
	}
	return b.String()
}

func TestListings(t *testing.T) {
	for _, d := range Split(everything(t)) {
		name := "testdata/" + d.Tools[0].Tool + "-" + d.Tools[0].ToolVersion + ".golden.txt"
		got := listing(d)
		_, missing := os.Stat(name)
		if *update || (*updateNew && missing != nil) {
			if err := os.WriteFile(name, []byte(got), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(name) //nolint:gosec // G304: golden file
		if err != nil {
			t.Fatal(err)
		}
		if got != string(want) {
			t.Errorf("%s differs; review the change and run go test ./internal/build -update", name)
		}
	}
}

// TestSenderRecords has the two script records in full.
func TestSenderRecords(t *testing.T) {
	const name = "testdata/zap-2.17.1-httpsender.golden.json"
	var records []dataset.Record
	for _, r := range tool(t, "zap", "2.17.1").Records {
		if strings.Contains(r.Source.Path, "/httpsender/") {
			records = append(records, r)
		}
	}
	got, err := encode(records, "  ")
	if err != nil {
		t.Fatal(err)
	}
	if *update {
		if err := os.WriteFile(name, got, 0o600); err != nil {
			t.Fatal(err)
		}
	}
	want, err := os.ReadFile(name)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Errorf("%s differs; review the change and run go test ./internal/build -update", name)
	}
}

// TestUnreviewedVersion keeps the promise that nothing is guessed: with an
// unknown Bandit or Nuclei engine version, every membership is null, and a
// warning asks for the review.
func TestUnreviewedVersion(t *testing.T) {
	cache, err := source.CacheDir()
	if err != nil {
		t.Fatal(err)
	}
	for name, version := range map[string]string{"bandit": "1.9.4", "nuclei": "10.5.4"} {
		rel, err := source.Lookup(name, version)
		if err != nil {
			t.Fatal(err)
		}
		if err := CheckReviewed([]source.Release{rel}); err != nil {
			t.Error(err)
		}
		dirs, err := source.FetchAll(t.Context(), rel, cache)
		if err != nil {
			t.Fatal(err)
		}
		rel.Pins = slices.Clone(rel.Pins)
		if name == "bandit" {
			rel.Version = "9.9.9"
		} else {
			rel.Pins[1].Version = "9.9.9"
		}
		err = CheckReviewed([]source.Release{rel})
		if err == nil {
			t.Fatalf("%s: an unreviewed version passes the check", name)
		}
		for _, want := range []string{"9.9.9", "Check ", "internal/adapter/" + name + "/" + name + ".go", "internal/source/releases.json"} {
			if !strings.Contains(err.Error(), want) {
				t.Errorf("%s: no %q in %q", name, want, err)
			}
		}
		res, err := adapters[name](rel, dirs)
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(strings.Join(res.Warnings, "\n"), "9.9.9: ") || !strings.Contains(strings.Join(res.Warnings, "\n"), "not reviewed") {
			t.Errorf("%s: no warning", name)
		}
		for _, r := range res.Records {
			for _, c := range r.Configurations {
				if c.Included != nil || c.Reason == "" {
					t.Fatalf("%s: membership guessed for %s", name, r.ID)
				}
			}
		}
	}
}

// TestCheckReviewed: the versions of today pass. They are listed, so that this
// test stays green while the job for the review of a new one is red.
func TestCheckReviewed(t *testing.T) {
	var today []source.Release
	for _, v := range []string{
		"codeql 2.27.6", "codeql 2.27.7", "gosec 2.30.0", "gosec 2.31.0", "bandit 1.9.4", "zap 2.17.1", "nuclei 10.5.3", "nuclei 10.5.4",
	} {
		name, version, _ := strings.Cut(v, " ")
		r, err := source.Lookup(name, version)
		if err != nil {
			t.Fatal(err)
		}
		today = append(today, r)
		// No null of the data is one that waits for a review.
		for _, rec := range tool(t, name, version).Records {
			for _, c := range rec.Configurations {
				if c.Included == nil {
					t.Errorf("%s: %s is null", rec.ID, c.Name)
				}
			}
		}
	}
	if err := CheckReviewed(today); err != nil {
		t.Error(err)
	}
	// A tool whose adapter never waits for a review: a null there has another
	// reason and must not stop anything.
	if err := CheckReviewed([]source.Release{{Tool: "codeql", Version: "99.0.0"}}); err != nil {
		t.Error(err)
	}
	// Every version that waits is named, not only the first.
	err := CheckReviewed([]source.Release{{Tool: "gosec", Version: "98.0.0"}, today[0], {Tool: "bandit", Version: "99.0.0"}})
	if err == nil || !strings.Contains(err.Error(), "gosec 98.0.0") || !strings.Contains(err.Error(), "Bandit 99.0.0") {
		t.Errorf("got %v", err)
	}
}

// TestPublishedFiles: the combined files have exactly one version of every
// tool, the newest, and every version has a file of its own. Files validates
// the JSON.
func TestPublishedFiles(t *testing.T) {
	files, err := Files(everything(t))
	if err != nil {
		t.Fatal(err)
	}
	read := func(name string) *dataset.Dataset {
		t.Helper()
		d := &dataset.Dataset{}
		if err := json.Unmarshal(files[name], d); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		return d
	}
	newest := map[string]string{}
	for _, tool := range source.Tools {
		newest[tool] = source.Newest(tool).Version
	}

	combined := read("rulemapx.json")
	got := map[string]string{}
	for _, d := range combined.Tools {
		if got[d.Tool] != "" {
			t.Errorf("rulemapx.json has %s twice", d.Tool)
		}
		got[d.Tool] = d.ToolVersion
	}
	if !maps.Equal(got, newest) {
		t.Errorf("rulemapx.json has %v, want %v", got, newest)
	}
	records := map[string]int{}
	for _, r := range combined.Records {
		records[r.Tool+" "+r.ToolVersion]++
	}
	rows, err := csv.NewReader(bytes.NewReader(files["rulemapx.csv"])).ReadAll()
	if err != nil {
		t.Fatal(err)
	}
	inCSV := map[string]string{}
	for _, row := range rows[1:] {
		if v := inCSV[row[1]]; v != "" && v != row[2] {
			t.Fatalf("rulemapx.csv has %s %s and %s", row[1], v, row[2])
		}
		inCSV[row[1]] = row[2]
	}
	if !maps.Equal(inCSV, newest) {
		t.Errorf("rulemapx.csv has %v, want %v", inCSV, newest)
	}

	for _, r := range source.Releases {
		name := "tools/" + r.Tool + "/" + r.Version + ".json"
		if files[name] == nil {
			t.Errorf("no file %s", name)
			continue
		}
		one := read(name)
		if len(one.Tools) != 1 || one.Tools[0].Tool != r.Tool || one.Tools[0].ToolVersion != r.Version || len(one.Records) == 0 {
			t.Errorf("%s has other content", name)
		}
		want := 0
		if newest[r.Tool] == r.Version {
			want = len(one.Records)
		}
		if n := records[r.Tool+" "+r.Version]; n != want {
			t.Errorf("rulemapx.json has %d records of %s %s, want %d", n, r.Tool, r.Version, want)
		}
	}
	if len(files) != len(source.Releases)+2 {
		t.Errorf("%d files for %d versions", len(files), len(source.Releases))
	}
}

// TestNewest does not depend on the order, and 10 is more than 9.
func TestNewest(t *testing.T) {
	d := &dataset.Dataset{Tools: []dataset.Tool{
		{Tool: "a", ToolVersion: "1.10.0"}, {Tool: "a", ToolVersion: "1.9.0"}, {Tool: "b", ToolVersion: "1.0.0"},
	}}
	got := Newest(d).Tools
	if len(got) != 2 || got[0].ToolVersion != "1.10.0" || got[1].Tool != "b" {
		t.Errorf("got %+v", got)
	}
}

// TestMeasuredCounts compares with counts from outside this project, written
// by hand.
//
// Nuclei: "Templates loaded for current scan" of the engine 3.11.1 with the
// pinned templates in its own template directory. It counts the three
// global-matchers templates, which are loaded but do not run without their
// flag. With the flag it is the reverse: they are applied to all responses,
// but no longer counted. The code flag was not comparable: the official image lacks some
// interpreters. The headless flag needs a browser.
//
// CodeQL: rules without line-count summaries in the SARIF files of the 2.27.6
// bundle, run with the default suite.
func TestMeasuredCounts(t *testing.T) {
	const loadedOnly = 3 // the global-matchers templates
	for _, c := range []struct {
		tool, version, configuration, prefix string
		want                                 int
	}{
		{"nuclei", "10.5.3", "default", "", 11586 - loadedOnly},
		{"nuclei", "10.5.3", "file", "", 12034 - loadedOnly},
		{"nuclei", "10.5.3", "self-contained", "", 12531 - loadedOnly},
		{"nuclei", "10.5.3", "dast", "", 54},
		{"nuclei", "10.5.3", "global-matchers", "", 11583 + loadedOnly},
		{"nuclei", "10.5.4", "default", "", 11734 - loadedOnly},
		{"nuclei", "10.5.4", "file", "", 12182 - loadedOnly},
		{"nuclei", "10.5.4", "self-contained", "", 12679 - loadedOnly},
		{"nuclei", "10.5.4", "dast", "", 54},
		{"nuclei", "10.5.4", "global-matchers", "", 11731 + loadedOnly},
		{"codeql", "2.27.6", "code-scanning", "go/", 33},
		{"codeql", "2.27.6", "code-scanning", "js/", 85},
	} {
		got := 0
		for _, r := range tool(t, c.tool, c.version).Records {
			if strings.HasPrefix(r.RuleID, c.prefix) && slices.Contains(strings.Split(running(r), ","), c.configuration) {
				got++
			}
		}
		if got != c.want {
			t.Errorf("%s %s %s %s: %d rules, want %d", c.tool, c.version, c.configuration, c.prefix, got, c.want)
		}
	}
}

// TestSelectedRecords is written by hand from the sources, one line per
// irregular case.
func TestSelectedRecords(t *testing.T) {
	for _, c := range []struct {
		tool, version, id, cwes, running, why string
	}{
		{"gosec", "2.31.0", "G409", "[208]", "default", "new in 2.31.0"},
		{"bandit", "1.9.4", "B102", "[78]", "default", "CWE in a helper function"},
		{"bandit", "1.9.4", "B202", "[22]", "default", "CWE in a helper function"},
		{"bandit", "1.9.4", "B301", "[502]", "default", "blacklist entry"},
		{"zap", "2.17.1", "90037", "[78]", "default,full-scan", "CWE inherited from another rule"},
		{"zap", "2.17.1", "40034", "[215]", "default,full-scan", "CWE inherited from commonlib"},
		{"zap", "2.17.1", "10104", "[]", "default,full-scan", "getCweId returns 0"},
		{"zap", "2.17.1", "3", "[598]", "default,baseline,api-scan,full-scan", "octal literal 00003"},
		{"zap", "2.17.1", "10105", "[287 326]", "default,baseline,api-scan,full-scan", "two CWEs in one rule"},
		{"zap", "2.17.1", "50001", "[]", "default,baseline,api-scan,full-scan", "CWE comes from the user's script"},
		{"zap", "2.17.1", "100043", "[522]", "default,full-scan", "rule shipped as a script"},
		{"zap", "2.17.1", "100000", "[388]", "api-scan", "script of the scan script"},
		{"zap", "2.17.1", "100001", "[]", "api-scan", "script of the scan script, no CWE"},
		{"codeql", "2.27.6", "py/cors-bypass", "[]", "", "misspelled CWE tag, experimental"},
		{"nuclei", "10.5.4", "shiro-deserialization-detection", "*", "", "field the engine refuses"},
		{"nuclei", "10.5.4", "sse-smk-disabled", "*", "", "invalid signature"},
	} {
		d := tool(t, c.tool, c.version)
		i := slices.IndexFunc(d.Records, func(r dataset.Record) bool { return r.RuleID == c.id })
		if i < 0 {
			t.Errorf("%s:%s is missing (%s)", c.tool, c.id, c.why)
			continue
		}
		r := d.Records[i]
		if got := fmt.Sprint(r.CWE); (c.cwes != "*" && got != c.cwes) || running(r) != c.running {
			t.Errorf("%s:%s (%s): %s in %q, want %s in %q", c.tool, c.id, c.why, got, running(r), c.cwes, c.running)
		}
	}
}

// TestZAPGaps checks what gobreakx relies on: comparable versions, an update
// gap per rule add-on in the scan scripts only, and the add-ons that are not
// extracted in every configuration.
func TestZAPGaps(t *testing.T) {
	z := tool(t, "zap", "2.17.1").Tools[0]
	addOns := map[string]string{}
	for _, s := range z.Sources {
		if s.Kind == dataset.KindAddOn {
			addOns[s.Name] = s.Version
		}
	}
	if len(addOns) != 9 || addOns["ascanrules"] != "84.0.0" || addOns["authhelper"] != "0.44.0" {
		t.Errorf("add-ons: %v", addOns)
	}
	for _, c := range z.Configurations {
		updated, unpinned := 0, 0
		var skipped []string
		for _, g := range c.Gaps {
			switch g.Code {
			case dataset.UpdatedAtRuntime:
				updated++
				if addOns[g.Component] == "" {
					t.Errorf("%s: %s is no add-on", c.Name, g.Component)
				}
			case dataset.VersionNotPinned:
				unpinned++
			case dataset.NotExtracted:
				skipped = append(skipped, g.Component+" "+strings.Join(g.AlertIDs, " "))
			}
		}
		want := map[string][2]int{"default": {0, 0}, "baseline": {9, 1}, "api-scan": {9, 1}, "full-scan": {9, 2}}[c.Name]
		if got := [2]int{updated, unpinned}; got != want {
			t.Errorf("%s: gaps %v, want %v", c.Name, got, want)
		}
		if want := []string{
			"client 120000 120001 120002", "graphql 50007",
			"websocket 110000 110001 110002 110003 110004 110005 110006 110007 110008",
		}; !slices.Equal(skipped, want) {
			t.Errorf("%s: not extracted %q, want %q", c.Name, skipped, want)
		}
	}
}

// TestDiff compares the two gosec versions.
func TestDiff(t *testing.T) {
	got, err := dataset.Diff(tool(t, "gosec", "2.30.0"), tool(t, "gosec", "2.31.0"))
	if err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{"gosec 2.30.0 -> 2.31.0: 62 -> 63 records\n", "\nAdded (1)\n  G409 ", "CWE-208\n"} {
		if !strings.Contains(got, want) {
			t.Errorf("no %q in\n%s", want, got)
		}
	}
	if strings.Contains(got, "Removed") || strings.Contains(got, "changed") {
		t.Errorf("unexpected changes:\n%s", got)
	}
}
