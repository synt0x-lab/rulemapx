// Package build assembles the published files.
package build

import (
	"bytes"
	"context"
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/synt0x-lab/rulemapx/internal/adapter"
	"github.com/synt0x-lab/rulemapx/internal/adapter/bandit"
	"github.com/synt0x-lab/rulemapx/internal/adapter/codeql"
	"github.com/synt0x-lab/rulemapx/internal/adapter/gosec"
	"github.com/synt0x-lab/rulemapx/internal/adapter/nuclei"
	"github.com/synt0x-lab/rulemapx/internal/adapter/zap"
	"github.com/synt0x-lab/rulemapx/internal/cwe"
	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
)

// Options of a build. The same options give the same bytes.
type Options struct {
	DatasetVersion string
	Time           time.Time // generatedAt; nothing else depends on it
	Cache          string
	// Releases to build; nil means all pinned ones.
	Releases []source.Release
}

var adapters = map[string]adapter.Extract{
	"bandit": bandit.Extract,
	"codeql": codeql.Extract,
	"gosec":  gosec.Extract,
	"nuclei": nuclei.Extract,
	"zap":    zap.Extract,
}

// The adapters that leave included null until a person has reviewed a version.
// The one of ZAP refuses such a version, and CodeQL needs no review.
var reviews = map[string]func(source.Release) *adapter.Review{
	"bandit": bandit.Unreviewed,
	"gosec":  gosec.Unreviewed,
	"nuclei": nuclei.Unreviewed,
}

// Unreviewed returns the review a release still needs, or nil. A null that
// has another reason is no matter of it.
func Unreviewed(r source.Release) *adapter.Review {
	if f := reviews[r.Tool]; f != nil {
		return f(r)
	}
	return nil
}

// CheckReviewed fails if a release still needs a review. The adapters use the
// same functions to decide about null, so no extraction is needed.
func CheckReviewed(releases []source.Release) error {
	var errs []error
	for _, r := range releases {
		if v := Unreviewed(r); v != nil {
			errs = append(errs, fmt.Errorf(
				"%s was not reviewed, so included is null in the records of %s %s. Check %s; then %s. Or take the version out: "+
					"delete its entry in internal/source/releases.json, its golden file in internal/build/testdata and its line in CHANGELOG.md, and restore the row in README.md",
				v.What, r.Tool, r.Version, v.Check, v.Then))
		}
	}
	return errors.Join(errs...)
}

// Run fetches the pinned sources and extracts the dataset.
func Run(ctx context.Context, o Options) (*dataset.Dataset, []string, error) {
	releases := o.Releases
	if releases == nil {
		releases = source.Releases
	}
	results := make([]*adapter.Result, len(releases))
	errs := make([]error, len(releases))
	var wg sync.WaitGroup
	for i, r := range releases {
		wg.Go(func() { results[i], errs[i] = extract(ctx, r, o.Cache) })
	}
	wg.Wait()
	if err := errors.Join(errs...); err != nil {
		return nil, nil, err
	}
	d := &dataset.Dataset{
		SchemaVersion:  dataset.SchemaVersion,
		DatasetVersion: o.DatasetVersion,
		GeneratedAt:    o.Time.UTC().Format(time.RFC3339),
	}
	var warnings []string
	for i, r := range releases {
		res := results[i]
		t := dataset.Tool{
			Tool: r.Tool, ToolVersion: r.Version, DefaultConfiguration: res.Configurations[0].Name,
			Configurations: res.Configurations, RecordCount: len(res.Records),
		}
		for _, p := range r.Pins {
			t.Sources = append(t.Sources, dataset.ToolSource{
				Name: p.Name, Kind: p.Kind, Version: p.Version, License: p.License,
				Repo: p.Repo, Ref: p.Tag, Commit: p.Commit,
			})
		}
		d.Tools = append(d.Tools, t)
		d.Records = append(d.Records, res.Records...)
		res.Warnings = append(res.Warnings, nulls(res)...)
		for _, w := range res.Warnings {
			warnings = append(warnings, r.Tool+" "+r.Version+": "+w)
		}
	}
	catalog, unknown, err := cwe.Catalog(d.Records)
	if err != nil {
		return nil, nil, err
	}
	d.CWECatalog = catalog
	return d, append(warnings, unknown...), nil
}

// nulls counts the fields that are null or empty, with the reason.
func nulls(res *adapter.Result) []string {
	noCWE, noMaturity, unknown := 0, 0, 0
	for _, r := range res.Records {
		if len(r.CWE) == 0 {
			noCWE++
		}
		if r.Maturity == nil {
			noMaturity++
		}
		for _, c := range r.Configurations {
			if c.Included == nil {
				unknown++
			}
		}
	}
	var out []string
	add := func(n int, field, reason string) {
		if n > 0 {
			out = append(out, fmt.Sprintf("%s in %d of %d records: %s", field, n, len(res.Records), reason))
		}
	}
	add(noCWE, "no CWE and cweOrigin null", "the source states no usable CWE")
	add(noMaturity, "maturity null", res.NoMaturity)
	add(unknown, "configuration null", "see reason in the record")
	return out
}

func extract(ctx context.Context, r source.Release, cache string) (*adapter.Result, error) {
	run, ok := adapters[r.Tool]
	if !ok {
		return nil, fmt.Errorf("no adapter for %s", r.Tool)
	}
	if err := r.Check(); err != nil {
		return nil, err
	}
	dirs, err := source.FetchAll(ctx, r, cache)
	if err != nil {
		return nil, err
	}
	res, err := run(r, dirs)
	if err != nil {
		return nil, fmt.Errorf("%s %s: %w", r.Tool, r.Version, err)
	}
	if len(res.Records) == 0 {
		return nil, fmt.Errorf("%s %s: no records", r.Tool, r.Version)
	}
	return res, nil
}

// Files returns the published data files by path. The combined files have only
// the newest version of every tool, so that they do not grow with every
// update; every version, the newest too, has a file of its own.
func Files(d *dataset.Dataset) (map[string][]byte, error) {
	files := map[string][]byte{}
	newest := Newest(d)
	var err error
	if files["rulemapx.json"], err = JSON(newest); err != nil {
		return nil, err
	}
	if files["rulemapx.csv"], err = CSV(newest); err != nil {
		return nil, err
	}
	for _, one := range Split(d) {
		t := one.Tools[0]
		name := "tools/" + t.Tool + "/" + t.ToolVersion + ".json"
		if files[name], err = JSON(one); err != nil {
			return nil, fmt.Errorf("%s: %w", name, err)
		}
	}
	return files, nil
}

// Newest returns the dataset with only the newest version of every tool.
func Newest(d *dataset.Dataset) *dataset.Dataset {
	last := map[string]string{}
	for _, t := range d.Tools {
		if v, ok := last[t.Tool]; !ok || source.Compare(t.ToolVersion, v) > 0 {
			last[t.Tool] = t.ToolVersion
		}
	}
	return only(d, func(tool, version string) bool { return last[tool] == version })
}

// Split returns one dataset per tool version, each valid on its own.
func Split(d *dataset.Dataset) []*dataset.Dataset {
	var out []*dataset.Dataset
	for _, t := range d.Tools {
		out = append(out, only(d, func(tool, version string) bool { return tool == t.Tool && version == t.ToolVersion }))
	}
	return out
}

// only returns the part of the dataset with the wanted tool versions, their
// records and the CWEs these refer to.
func only(d *dataset.Dataset, wanted func(tool, version string) bool) *dataset.Dataset {
	one := *d
	one.Tools, one.Records = nil, nil
	for _, t := range d.Tools {
		if wanted(t.Tool, t.ToolVersion) {
			one.Tools = append(one.Tools, t)
		}
	}
	used := map[int]bool{}
	for _, r := range d.Records {
		if wanted(r.Tool, r.ToolVersion) {
			one.Records = append(one.Records, r)
			for _, id := range r.CWE {
				used[id] = true
			}
		}
	}
	one.CWECatalog.Entries = []dataset.CWEEntry{}
	for _, e := range d.CWECatalog.Entries {
		if used[e.ID] {
			one.CWECatalog.Entries = append(one.CWECatalog.Entries, e)
		}
	}
	return &one
}

// JSON encodes the dataset and validates the result. Everything is indented
// but the records, which have one line each: a diff stays readable and the
// file is a third smaller.
func JSON(d *dataset.Dataset) ([]byte, error) {
	head := *d
	head.Records = []dataset.Record{}
	b, err := encode(head, "  ")
	if err != nil {
		return nil, err
	}
	const empty = "\"records\": []\n}\n"
	if !bytes.HasSuffix(b, []byte(empty)) {
		return nil, errors.New("records are not the last field")
	}
	if len(d.Records) > 0 {
		b = append(b[:len(b)-len("]\n}\n")], '\n')
		for i, r := range d.Records {
			line, err := encode(r, "")
			if err != nil {
				return nil, err
			}
			b = append(append(b, "    "...), bytes.TrimSuffix(line, []byte("\n"))...)
			if i < len(d.Records)-1 {
				b = append(b, ',')
			}
			b = append(b, '\n')
		}
		b = append(b, "  ]\n}\n"...)
	}
	if err := dataset.Validate(b); err != nil {
		return nil, fmt.Errorf("built dataset is invalid: %w", err)
	}
	return b, nil
}

func encode(v any, indent string) ([]byte, error) {
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", indent)
	err := enc.Encode(v)
	return b.Bytes(), err
}

// CSV has one row per record and CWE; a record without a CWE has one row with
// an empty cwe. configurations names those that run the rule, and
// configurations_unknown those for which this could not be established. Lists
// inside a cell are separated by semicolons.
func CSV(d *dataset.Dataset) ([]byte, error) {
	rows := [][]string{{
		"id", "tool", "tool_version", "rule_id", "rule_name", "languages", "cwe", "cwe_origin",
		"configurations", "configurations_unknown", "maturity", "anomalies", "source_url",
	}}
	for _, r := range d.Records {
		var included, unknown []string
		for _, c := range r.Configurations {
			switch {
			case c.Included == nil:
				unknown = append(unknown, c.Name)
			case *c.Included:
				included = append(included, c.Name)
			}
		}
		row := func(id string, codes []string) {
			rows = append(rows, []string{
				r.ID, r.Tool, r.ToolVersion, r.RuleID, r.RuleName, strings.Join(r.Languages, ";"), id, deref(r.CWEOrigin),
				strings.Join(included, ";"), strings.Join(unknown, ";"), deref(r.Maturity), strings.Join(codes, ";"), r.Source.URL,
			})
		}
		if len(r.CWE) == 0 {
			row("", nil)
		}
		for _, id := range r.CWE {
			var codes []string
			for _, a := range r.Anomalies {
				if a.CWE == id {
					codes = append(codes, a.Code)
				}
			}
			row(strconv.Itoa(id), codes)
		}
	}
	var b bytes.Buffer
	if err := csv.NewWriter(&b).WriteAll(rows); err != nil {
		return nil, err
	}
	return b.Bytes(), nil
}

func deref(s *string) string {
	if s == nil {
		return ""
	}
	return *s
}
