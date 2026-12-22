package dataset

import (
	"strings"
	"testing"
)

func TestDiff(t *testing.T) {
	yes, no, beta := true, false, "beta"
	side := func(version string, records ...Record) *Dataset {
		return &Dataset{Records: records, Tools: []Tool{{
			Tool: "demo", ToolVersion: version, RecordCount: len(records),
			Configurations: []ToolConfiguration{{Name: "default"}},
			Sources:        []ToolSource{{Name: "demo", Version: version, Commit: version}},
		}}}
	}
	rule := func(id, name string, in *bool, cwe ...int) Record {
		return Record{RuleID: id, RuleName: name, CWE: cwe, Configurations: []Configuration{{Name: "default", Included: in}}}
	}
	matured := rule("R5", "five", &yes, 5)
	matured.Maturity = &beta
	matured.Anomalies = []Anomaly{{Code: CWENotEmitted, CWE: 5}}
	before := side("1", rule("R1", "one", &yes, 1), rule("R2", "two", &yes), rule("R3", "three", &yes, 3), rule("R4", "four", &yes, 4), rule("R5", "five", &yes, 5))
	after := side("2", rule("R2", "TWO", &yes, 2, 20), rule("R3", "three", &no, 3), rule("R4", "four", nil, 4), matured, rule("R6", "six", &yes, 6))
	after.Tools[0].Configurations[0].Gaps = []Gap{{Component: "x", Code: VersionNotPinned}, {Component: "y", Code: NotExtracted, AlertIDs: []string{"7", "8"}}}
	got, err := Diff(before, after)
	if err != nil {
		t.Fatal(err)
	}
	want := `demo 1 -> 2: 5 -> 5 records

Sources (1)
  demo 1 (1) -> 2 (2)

Gaps (2)
  + default version-not-pinned x
  + default not-extracted y 7,8

Added (1)
  R6 "six" CWE-6

Removed (1)
  R1 "one" CWE-1

CWE changed (1)
  R2: no CWE -> CWE-2,CWE-20

Configurations changed (2)
  R3: default -> none
  R4: default -> default?

Name changed (1)
  R2: two -> TWO

Maturity changed (1)
  R5: none -> beta

Anomalies changed (1)
  R5: none -> cwe-not-emitted(CWE-5)
`
	if got != want {
		t.Errorf("got\n%s\nwant\n%s", got, want)
	}
	if same, err := Diff(before, before); err != nil || !strings.HasSuffix(same, "No differences.\n") {
		t.Errorf("same file: %q, %v", same, err)
	}
	other := side("1")
	other.Tools[0].Tool = "other"
	if _, err := Diff(before, other); err == nil {
		t.Error("different tools accepted")
	}
	if _, err := Diff(before, &Dataset{}); err == nil {
		t.Error("file without a tool accepted")
	}
}
