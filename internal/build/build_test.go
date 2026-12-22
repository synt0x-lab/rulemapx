package build

import (
	"bytes"
	"encoding/json"
	"flag"
	"maps"
	"os"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
	"github.com/synt0x-lab/rulemapx/schema"
)

var (
	update = flag.Bool("update", false, "rewrite the golden files")
	// The monthly update must not touch the files of published versions.
	updateNew = flag.Bool("update-new", false, "write the golden files of new tool versions only")
)

// built has only gosec 2.30.0, a small tool with anomalies.
func built(t *testing.T) *dataset.Dataset {
	t.Helper()
	return builtAt(t, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
}

func builtAt(t *testing.T, at time.Time) *dataset.Dataset {
	t.Helper()
	cache, err := source.CacheDir()
	if err != nil {
		t.Fatal(err)
	}
	r, err := source.Lookup("gosec", "2.30.0")
	if err != nil {
		t.Fatal(err)
	}
	d, _, err := Run(t.Context(), Options{
		DatasetVersion: "0.0.0-golden",
		Time:           at,
		Cache:          cache,
		Releases:       []source.Release{r},
	})
	if err != nil {
		t.Fatal(err)
	}
	return d
}

func TestGolden(t *testing.T) {
	d := built(t)
	for name, encode := range map[string]func(*dataset.Dataset) ([]byte, error){
		"testdata/gosec-2.30.0.golden.json": JSON,
		"testdata/gosec-2.30.0.golden.csv":  CSV,
	} {
		got, err := encode(d)
		if err != nil {
			t.Fatal(err)
		}
		if *update {
			if err := os.WriteFile(name, got, 0o600); err != nil {
				t.Fatal(err)
			}
		}
		want, err := os.ReadFile(name) //nolint:gosec // G304: golden file
		if err != nil {
			t.Fatal(err)
		}
		if !bytes.Equal(got, want) {
			t.Errorf("%s differs; review the change and run go test ./internal/build -update", name)
		}
	}
}

// TestOnlyGeneratedAtChanges keeps the diff of a monthly update free of noise.
func TestOnlyGeneratedAtChanges(t *testing.T) {
	a := builtAt(t, time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC))
	b := builtAt(t, time.Date(2027, 2, 2, 0, 0, 0, 0, time.UTC))
	if a.GeneratedAt == b.GeneratedAt {
		t.Fatal("generatedAt does not follow the build time")
	}
	b.GeneratedAt = a.GeneratedAt
	x, err := JSON(a)
	if err != nil {
		t.Fatal(err)
	}
	y, err := JSON(b)
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(x, y) {
		t.Error("the build time changes more than generatedAt")
	}
}

// TestSchemaVersion keeps the schema's own version in step with the code.
func TestSchemaVersion(t *testing.T) {
	var s struct {
		ID         string `json:"$id"`
		Properties struct {
			SchemaVersion struct {
				Const string `json:"const"`
			} `json:"schemaVersion"`
		} `json:"properties"`
	}
	if err := json.Unmarshal(schema.JSON, &s); err != nil {
		t.Fatal(err)
	}
	if s.Properties.SchemaVersion.Const != dataset.SchemaVersion || !strings.HasSuffix(s.ID, "-"+dataset.SchemaVersion+".json") {
		t.Errorf("schema is %q, %s; code says %s", s.Properties.SchemaVersion.Const, s.ID, dataset.SchemaVersion)
	}
}

// TestAnomalies is written by hand, so -update cannot change what it expects.
// The three rules were confirmed by running gosec 2.30.0.
func TestAnomalies(t *testing.T) {
	got := map[string]int{}
	for _, r := range built(t).Records {
		for _, a := range r.Anomalies {
			got[r.RuleID+" "+a.Code] = a.CWE
			for _, url := range a.Evidence {
				if !strings.Contains(url, r.Source.Commit) {
					t.Errorf("%s: evidence %s is not a permalink", r.ID, url)
				}
			}
		}
	}
	want := map[string]int{"G116 cwe-not-emitted": 838, "G121 cwe-not-emitted": 346, "G710 cwe-not-emitted": 601}
	if !maps.Equal(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}

// TestCatalog is written by hand too. It lists every CWE of gosec 2.30.0 that
// is deprecated, no weakness, or not simply Allowed in CWE 5.0.
func TestCatalog(t *testing.T) {
	c := built(t).CWECatalog
	got := map[int]string{}
	for _, e := range c.Entries {
		if *e.Kind != "weakness" || *e.Status == "Deprecated" || *e.MappingUsage != "Allowed" {
			got[e.ID] = *e.Kind + " " + *e.MappingUsage
			if *e.Status == "Deprecated" {
				got[e.ID] += " Deprecated"
			}
		}
	}
	want := map[int]string{
		377: "weakness Prohibited Deprecated",
		310: "category Prohibited",
		118: "weakness Discouraged",
		200: "weakness Discouraged",
		287: "weakness Discouraged",
		400: "weakness Discouraged",
		703: "weakness Discouraged",
		22:  "weakness Allowed-with-Review",
		94:  "weakness Allowed-with-Review",
		327: "weakness Allowed-with-Review",
		346: "weakness Allowed-with-Review",
		798: "weakness Allowed-with-Review",
	}
	if c.CWEVersion != "5.0" || !maps.Equal(got, want) {
		t.Errorf("CWE %s:\n got %v\nwant %v", c.CWEVersion, got, want)
	}
}

func TestValidateRefuses(t *testing.T) {
	d := built(t)
	i := slices.IndexFunc(d.Records, func(r dataset.Record) bool { return r.RuleID == "G710" })
	for name, change := range map[string]func(*dataset.Record){
		"unknown anomaly code":     func(r *dataset.Record) { r.Anomalies[0].Code = "cwe-odd" },
		"anomaly without evidence": func(r *dataset.Record) { r.Anomalies[0].Evidence = []string{} },
		"anomaly on another CWE":   func(r *dataset.Record) { r.Anomalies[0].CWE = 1 },
		"id of another rule":       func(r *dataset.Record) { r.ID = "gosec:G1" },
		"duplicate":                func(r *dataset.Record) { *r = d.Records[0] },
		"link without commit":      func(r *dataset.Record) { r.Source.URL = "https://example.invalid/main" },
		"null without reason":      func(r *dataset.Record) { r.Configurations[0].Included = nil },
		"reason without null":      func(r *dataset.Record) { r.Configurations[0].Reason = "x" },
		"optIn on the default":     func(r *dataset.Record) { r.Configurations[0].OptIn = "-x" },
		"no default configuration": func(r *dataset.Record) { r.Configurations[0].Name = "other" },
		"other extraction time":    func(r *dataset.Record) { r.ExtractedAt = "2030-01-01T00:00:00Z" },
		"unlisted source":          func(r *dataset.Record) { r.Source.Ref = "v0" },
		"CWE not in the catalog":   func(r *dataset.Record) { r.CWE = append(r.CWE, 1) },
		"CWE without origin":       func(r *dataset.Record) { r.CWEOrigin = nil },
	} {
		t.Run(name, func(t *testing.T) {
			// A deep copy, so that the cases stay independent.
			data, err := json.Marshal(d)
			if err != nil {
				t.Fatal(err)
			}
			var c dataset.Dataset
			if err := json.Unmarshal(data, &c); err != nil {
				t.Fatal(err)
			}
			change(&c.Records[i])
			if _, err := JSON(&c); err == nil {
				t.Error("accepted")
			}
		})
	}
}

// TestSeveralConfigurations covers what gosec has no case for: opt-in
// configurations, an unknown one, and rules and engine from two sources.
func TestSeveralConfigurations(t *testing.T) {
	d := built(t)
	d.Records = d.Records[:2]
	d.CWECatalog.Entries = slices.DeleteFunc(d.CWECatalog.Entries, func(e dataset.CWEEntry) bool {
		return e.ID != d.Records[0].CWE[0] && e.ID != d.Records[1].CWE[0]
	})
	d.Tools[0].RecordCount = 2
	engine := d.Tools[0].Sources[0]
	engine.Name, engine.Ref, engine.Kind, engine.Version = "engine", "v9", dataset.KindAddOn, "9.0.0"
	d.Tools[0].Sources = append(d.Tools[0].Sources, engine)
	yes, no := true, false
	for i := range d.Records {
		d.Records[i].Configurations = []dataset.Configuration{
			{Name: "default", Included: &no},
			{Name: "dast", Included: &yes, OptIn: "-dast"},
			{Name: "file", OptIn: "-file", Reason: "Not established."},
		}
	}
	gap := dataset.Gap{
		Component: "extra", Code: dataset.VersionNotPinned, Detail: "Installed at run time.",
		Evidence: []string{"https://example.invalid/commit/script"},
	}
	d.Tools[0].Configurations = []dataset.ToolConfiguration{
		{Name: "default", Gaps: []dataset.Gap{}}, {Name: "dast", Gaps: []dataset.Gap{gap}}, {Name: "file", Gaps: []dataset.Gap{}},
	}
	updated := gap
	updated.Component, updated.Code = "engine", dataset.UpdatedAtRuntime
	d.Tools[0].Configurations[1].Gaps = []dataset.Gap{gap, updated}
	if _, err := JSON(d); err != nil {
		t.Fatal(err)
	}
	d.Tools[0].Sources[1].Version = "9"
	if _, err := JSON(d); err == nil {
		t.Error("add-on version accepted that is not in the form of the tool")
	}
	d.Tools[0].Sources[1].Version = "9.0.0"
	skipped := gap
	skipped.Code, skipped.AlertIDs = dataset.NotExtracted, []string{"1"}
	d.Tools[0].Configurations[1].Gaps = []dataset.Gap{skipped}
	if _, err := JSON(d); err != nil {
		t.Error(err)
	}
	notSource := updated
	notSource.Component = "extra"
	for name, bad := range map[string][]dataset.Gap{
		"unknown code":                        {{Component: "extra", Code: "odd", Detail: "x", Evidence: gap.Evidence}},
		"no evidence":                         {{Component: "extra", Code: gap.Code, Detail: "x", Evidence: []string{}}},
		"listed twice":                        {gap, gap},
		"also a source":                       {{Component: "engine", Code: gap.Code, Detail: "x", Evidence: gap.Evidence}},
		"not extracted, no alert IDs":         {{Component: "extra", Code: dataset.NotExtracted, Detail: "x", Evidence: gap.Evidence}},
		"alert IDs on another code":           {{Component: "extra", Code: gap.Code, AlertIDs: []string{"1"}, Detail: "x", Evidence: gap.Evidence}},
		"not extracted but a source":          {{Component: "engine", Code: dataset.NotExtracted, AlertIDs: []string{"1"}, Detail: "x", Evidence: gap.Evidence}},
		"missing list":                        nil,
		"update of something without records": {notSource},
	} {
		d.Tools[0].Configurations[1].Gaps = bad
		if _, err := JSON(d); err == nil {
			t.Errorf("gap accepted: %s", name)
		}
	}
	d.Tools[0].Configurations[1].Gaps = []dataset.Gap{gap}
	table, err := CSV(d)
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(table), ",map,dast,file,") {
		t.Errorf("configurations missing from the CSV:\n%s", table)
	}
	d.Records[1].Configurations = d.Records[1].Configurations[:2]
	if _, err := JSON(d); err == nil {
		t.Error("records with different configurations accepted")
	}
}
