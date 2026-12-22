package cwe

import (
	"testing"

	"github.com/synt0x-lab/rulemapx/internal/dataset"
)

func TestCatalog(t *testing.T) {
	c, warnings, err := Catalog([]dataset.Record{{CWE: []int{1000, 89}}, {CWE: []int{999999, 89}}, {}})
	if err != nil {
		t.Fatal(err)
	}
	if len(c.Entries) != 3 || c.Entries[0].ID != 89 || c.Entries[1].ID != 1000 || c.Entries[2].ID != 999999 {
		t.Fatalf("entries %+v, want 89, 1000, 999999 once each", c.Entries)
	}
	if *c.Entries[0].Kind != "weakness" || *c.Entries[0].MappingUsage != "Allowed" || *c.Entries[1].Kind != "view" {
		t.Error("wrong facts for CWE-89 or CWE-1000")
	}
	if e := c.Entries[2]; e.Kind != nil || e.Status != nil || e.MappingUsage != nil || len(warnings) != 1 {
		t.Errorf("an ID outside the list must be null with a warning: %+v %q", e, warnings)
	}
}
