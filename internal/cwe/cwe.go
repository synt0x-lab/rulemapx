// Package cwe holds the kind, status and mapping usage that the MITRE CWE list
// gives each ID. Names and descriptions are MITRE's content and are left out.
package cwe

import (
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/synt0x-lab/rulemapx/internal/dataset"
)

//go:generate go run ./gen

//go:embed cwe.json
var raw []byte

type list struct {
	Version string `json:"version"`
	URL     string `json:"url"`
	SHA256  string `json:"sha256"`
	Entries map[int]struct {
		Kind   string `json:"kind"`
		Status string `json:"status"`
		Usage  string `json:"usage"`
	} `json:"entries"`
}

// Catalog returns one entry for every CWE the records refer to, sorted by ID,
// and a warning for every one the list does not have.
func Catalog(records []dataset.Record) (dataset.CWECatalog, []string, error) {
	var l list
	if err := json.Unmarshal(raw, &l); err != nil {
		return dataset.CWECatalog{}, nil, fmt.Errorf("cwe.json: %w", err)
	}
	var ids []int
	for _, r := range records {
		ids = append(ids, r.CWE...)
	}
	slices.Sort(ids)
	c := dataset.CWECatalog{CWEVersion: l.Version, URL: l.URL, SHA256: l.SHA256, Entries: []dataset.CWEEntry{}}
	var warnings []string
	for _, id := range slices.Compact(ids) {
		entry := dataset.CWEEntry{ID: id}
		if e, ok := l.Entries[id]; ok {
			entry.Kind, entry.Status, entry.MappingUsage = &e.Kind, &e.Status, &e.Usage
		} else {
			warnings = append(warnings, fmt.Sprintf("CWE-%d is not in CWE %s", id, l.Version))
		}
		c.Entries = append(c.Entries, entry)
	}
	return c, warnings, nil
}
