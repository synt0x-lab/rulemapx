// Package adapter has what the adapters of all tools share.
package adapter

import (
	"slices"
	"strings"

	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
)

// Result is what an adapter extracts from one tool version.
type Result struct {
	// Configurations of the tool version; the first one is the default.
	Configurations []dataset.ToolConfiguration
	Records        []dataset.Record
	// NoMaturity says why the maturity of a record can be null.
	NoMaturity string
	// Warnings name everything that was left out, left null or looked odd.
	Warnings []string
}

// Review is what a person has to do before the membership of a tool version
// is known. Until then every included is null, with Reason.
type Review struct {
	What   string // the tool or engine and its version
	Reason string // of the null in the records
	Check  string // what to check, after "Check "
	Then   string // where to record the review
}

// Extract reads a tool version from the checkouts in dirs, by source name.
type Extract func(rel source.Release, dirs map[string]string) (*Result, error)

// NewRecord returns a record without CWE and configurations.
func NewRecord(rel source.Release, pin source.Pin, version, id, name, path string, line int) dataset.Record {
	return dataset.Record{
		ID:             rel.Tool + ":" + id,
		Tool:           rel.Tool,
		ToolVersion:    rel.Version,
		RuleID:         id,
		RuleName:       name,
		Languages:      []string{},
		CWE:            []int{},
		Anomalies:      []dataset.Anomaly{},
		Source:         dataset.Source{Repo: pin.Repo, Ref: pin.Tag, Commit: pin.Commit, Path: path, URL: pin.Permalink(path, line)},
		ExtractedAt:    rel.ExtractedAt,
		AdapterVersion: version,
	}
}

// SetCWE sets the CWEs in the order of the source, each once.
func SetCWE(r *dataset.Record, origin string, ids []int) {
	for _, id := range ids {
		if !slices.Contains(r.CWE, id) {
			r.CWE = append(r.CWE, id)
		}
	}
	if len(r.CWE) > 0 {
		r.CWEOrigin = &origin
	}
}

// Sort orders records by rule ID.
func Sort(records []dataset.Record) {
	slices.SortFunc(records, func(a, b dataset.Record) int { return strings.Compare(a.RuleID, b.RuleID) })
}

// NoGaps lists configurations without known gaps.
func NoGaps(names ...string) []dataset.ToolConfiguration {
	out := make([]dataset.ToolConfiguration, len(names))
	for i, n := range names {
		out[i] = dataset.ToolConfiguration{Name: n, Gaps: []dataset.Gap{}}
	}
	return out
}
