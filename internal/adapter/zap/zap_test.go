package zap

import (
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/synt0x-lab/rulemapx/internal/adapter"
	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
)

func extracted(t *testing.T) *adapter.Result {
	t.Helper()
	rel, err := source.Lookup("zap", "2.17.1")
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
	res, err := Extract(rel, dirs)
	if err != nil {
		t.Fatal(err)
	}
	return res
}

// TestMatchesRunningZAP compares the records with what the API of a running
// ZAP 2.17.1 lists: testdata/api-2.17.1.json, taken offline from the official
// image. The API gives no CWE for passive rules.
func TestMatchesRunningZAP(t *testing.T) {
	data, err := os.ReadFile("testdata/api-2.17.1.json")
	if err != nil {
		t.Fatal(err)
	}
	var api []struct {
		ID         string `json:"id"`
		Name       string `json:"name"`
		Active     bool   `json:"active"`
		Status     string `json:"status"`
		CWE        int    `json:"cwe"`
		Default    bool   `json:"default"`
		APIMinimal bool   `json:"apiMinimal"`
	}
	if err := json.Unmarshal(data, &api); err != nil {
		t.Fatal(err)
	}
	records := map[string]dataset.Record{}
	for _, r := range extracted(t).Records {
		// The scan scripts load these; the API lists them as scripts.
		if !strings.Contains(r.Source.Path, "/httpsender/") {
			records[r.RuleID] = r
		}
	}
	if len(records) != len(api) || len(api) != 115 {
		t.Errorf("%d records, %d rules in the API", len(records), len(api))
	}
	for _, a := range api {
		r, ok := records[a.ID]
		if !ok {
			t.Errorf("%s %s is missing", a.ID, a.Name)
			continue
		}
		if r.RuleName != a.Name || *r.Maturity != a.Status {
			t.Errorf("%s: %q %s, API %q %s", a.ID, r.RuleName, *r.Maturity, a.Name, a.Status)
		}
		cwe := []int{}
		if a.CWE > 0 {
			cwe = append(cwe, a.CWE)
		}
		if a.Active && !slices.Equal(r.CWE, cwe) {
			t.Errorf("%s: CWE %v, API %v", a.ID, r.CWE, cwe)
		}
		in := map[string]bool{}
		for _, c := range r.Configurations {
			in[c.Name] = *c.Included
		}
		if in["default"] != a.Default || in["baseline"] == a.Active || in["api-scan"] != (a.APIMinimal || !a.Active) || !in["full-scan"] {
			t.Errorf("%s: configurations %v, API %+v", a.ID, in, a)
		}
	}
}

func TestNormalize(t *testing.T) {
	for in, want := range map[string]string{"84": "84.0.0", "0.44.0": "0.44.0", "1.45.0": "1.45.0"} {
		if got := normalize(in); got != want {
			t.Errorf("%s: got %s, want %s", in, got, want)
		}
	}
}

func write(t *testing.T, dir string, files map[string]string) {
	t.Helper()
	for name, body := range files {
		path := filepath.Join(dir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

const ruleSource = `package x;
import a.b.Base;
/** class Comment { */
@Deprecated(since = "1")
public class DemoRule extends Base<String> implements Plugin {
    private static final String PREFIX = "demo.";
    private static final int ID = 00012;
    static { int unused = 1; }
    @Override
    public int getId() { return ID; }
    public String getName() { return Constant.messages.getString(PREFIX + "name"); }
    public int getCweId() { return 79; } // return 80;
}
`

func TestReadIrregularSource(t *testing.T) {
	for name, tc := range map[string]struct {
		old, repl, failure string
	}{
		"regular":          {},
		"computed ID":      {"return ID", "return ID + offset()", "not a constant"},
		"computed CWE":     {"return 79", "return risk > 1 ? 79 : 80", "not a constant"},
		"longer method":    {"return 79;", "log(); return 79;", "not one return statement"},
		"missing message":  {`"name"`, `"title"`, "no message"},
		"unknown constant": {"return ID", "return Ids.DEMO", "not a constant"},
		"later alert CWE":  {"static {", "void f() { alert().setCweId(cwe); } static {", "not a constant"},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, map[string]string{
				"addOns/demo/src/main/java/DemoRule.java":              strings.Replace(ruleSource, tc.old, tc.repl, 1),
				"addOns/demo/src/main/java/Helper.java":                "interface Helper { int getId(); }",
				"addOns/demo/src/main/resources/x/Messages.properties": "# c\ndemo.name = Demo \\\n   rule\n",
			})
			shared := map[string]*class{"Base": {name: "Base", super: activeBase}}
			rules, err := readAddOn(dir, "demo", shared, review{})
			if tc.failure != "" {
				if err == nil || !strings.Contains(err.Error(), tc.failure) {
					t.Fatalf("got error %v, want %q", err, tc.failure)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			r := rules[0]
			// 00012 is octal.
			if len(rules) != 1 || r.id != 10 || r.name != "Demo rule" || !slices.Equal(r.cwes, []int{79}) || r.line != 10 || !r.active {
				t.Errorf("got %+v", rules)
			}
		})
	}
}

func TestReviewStopsAtChanges(t *testing.T) {
	rel := source.Release{Version: "x", Pins: []source.Pin{{Name: "a", Kind: dataset.KindAddOn, Version: "1.0.0"}}}
	known := review{noRules: []string{"b"}}
	ok := map[string]shippedAddOn{"a": {version: "1.0.0", status: "release"}, "b": {version: "2.0.0", status: "beta"}}
	if err := checkShipped(rel, known, ok); err != nil {
		t.Error(err)
	}
	for name, shipped := range map[string]map[string]shippedAddOn{
		"other version": {"a": {version: "2.0.0", status: "release"}},
		"not shipped":   {},
		"new add-on":    {"a": {version: "1.0.0", status: "release"}, "c": {version: "1.0.0", status: "alpha"}},
	} {
		if err := checkShipped(rel, known, shipped); err == nil {
			t.Errorf("%s accepted", name)
		}
	}
}

func TestPolicy(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.policy")
	xml := `<configuration><scanner><level>OFF</level></scanner><plugins>
<p1><enabled>true</enabled><level>MEDIUM</level></p1><p2><enabled>false</enabled><level>LOW</level></p2>
<p3><enabled>true</enabled><level>OFF</level></p3></plugins></configuration>`
	if err := os.WriteFile(path, []byte(xml), 0o600); err != nil {
		t.Fatal(err)
	}
	p, err := readPolicy(path)
	if err != nil {
		t.Fatal(err)
	}
	for id, want := range map[int]bool{1: true, 2: false, 3: false, 4: false} {
		if p.enables(id) != want {
			t.Errorf("rule %d: %t", id, !want)
		}
	}
	if err := os.WriteFile(path, []byte(strings.Replace(xml, "MEDIUM", "INSANE", 1)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := readPolicy(path); err == nil {
		t.Error("unknown level accepted")
	}
}

func TestSenders(t *testing.T) {
	const load = "zap.script.load('A.js', 'httpsender', engine, '/x/A.js')\nzap.script.enable('A.js')\n"
	const script = "// c\nvar pluginid = 7 // x\nalert.setCweId(388)\n"
	for name, tc := range map[string]struct {
		load, script, failure string
		cwes                  []int
	}{
		"regular":      {load, script, "", []int{388}},
		"no CWE":       {load, "pluginid = 7\n", "", nil},
		"computed CWE": {load, script + "alert.setCweId(cwe)\n", "not a constant", nil},
		"no ID":        {load, "var id = 7\n", "one pluginid", nil},
		"two IDs":      {load, script + "pluginid = 8\n", "one pluginid", nil},
		"not enabled":  {"zap.script.load('A.js', 'httpsender', engine, 'A.js')\n", script, "not enabled", nil},
		"not loaded":   {"", script, "no scan script loads", nil},
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			write(t, dir, map[string]string{
				"docker/zap-baseline.py": "", "docker/zap-full-scan.py": "", "docker/zap-api-scan.py": tc.load,
				senderDir + "/A.js": tc.script,
			})
			got, err := readSenders(dir)
			if tc.failure != "" {
				if err == nil || !strings.Contains(err.Error(), tc.failure) {
					t.Fatalf("got error %v, want %q", err, tc.failure)
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if len(got) != 1 || got[0].id != 7 || got[0].name != "A.js" || !slices.Equal(got[0].cwes, tc.cwes) || !slices.Equal(got[0].loadedBy, []string{"zap-api-scan.py"}) {
				t.Errorf("got %+v", got)
			}
		})
	}
}
