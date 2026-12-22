package dataset

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"net/url"
	"regexp"
	"slices"
	"strings"
	"sync"

	"github.com/santhosh-tekuri/jsonschema/v6"

	"github.com/synt0x-lab/rulemapx/schema"
)

var compiled = sync.OnceValues(func() (*jsonschema.Schema, error) {
	doc, err := jsonschema.UnmarshalJSON(bytes.NewReader(schema.JSON))
	if err != nil {
		return nil, err
	}
	c := jsonschema.NewCompiler()
	c.AssertFormat()
	if err := c.AddResource("rulemapx.schema.json", doc); err != nil {
		return nil, err
	}
	return c.Compile("rulemapx.schema.json")
})

// Validate checks a rulemapx.json against the schema and against the rules a
// JSON Schema cannot express.
func Validate(data []byte) error {
	s, err := compiled()
	if err != nil {
		return err
	}
	inst, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
	if err != nil {
		return err
	}
	if err := s.Validate(inst); err != nil {
		return err
	}
	var d Dataset
	if err := json.Unmarshal(data, &d); err != nil {
		return err
	}
	return d.check()
}

// semver is the form in which ZAP reports the version of an add-on.
var semver = regexp.MustCompile(`^\d+\.\d+\.\d+$`)

func (d *Dataset) check() error {
	var errs []error
	failf := func(format string, args ...any) { errs = append(errs, fmt.Errorf(format, args...)) }

	tools, counts := map[string]Tool{}, map[string]int{}
	for _, t := range d.Tools {
		key := t.Tool + " " + t.ToolVersion
		if _, dup := tools[key]; dup {
			failf("tool %s is listed twice", key)
		}
		tools[key] = t
		names := map[string]bool{}
		for _, s := range t.Sources {
			if names[s.Name] {
				failf("tool %s: source %s is listed twice", key, s.Name)
			}
			names[s.Name] = true
			if s.Kind != KindTool && !semver.MatchString(s.Version) {
				failf("tool %s: source %s: version %s is not in the form x.y.z", key, s.Name, s.Version)
			}
		}
	}
	extractedAt := map[string]string{}
	configurations := map[string][]Configuration{}
	seen := map[string]bool{}
	for _, r := range d.Records {
		key := r.Tool + " " + r.ToolVersion
		name := r.ID + " " + r.ToolVersion
		if seen[name] {
			failf("%s: duplicate record", name)
		}
		seen[name] = true
		counts[key]++
		if r.ID != r.Tool+":"+r.RuleID {
			failf("%s: id is not <tool>:<ruleId>", name)
		}
		t, ok := tools[key]
		if !ok {
			failf("%s: tool version is not listed", name)
		} else if !slices.ContainsFunc(t.Sources, func(s ToolSource) bool {
			return r.Source.Repo == s.Repo && r.Source.Ref == s.Ref && r.Source.Commit == s.Commit
		}) {
			failf("%s: source is not one of the tool's", name)
		}
		if first, ok := configurations[key]; !ok {
			configurations[key] = r.Configurations
			extractedAt[key] = r.ExtractedAt
			checkConfigurations(key, t, r.Configurations, failf)
		} else if !slices.EqualFunc(first, r.Configurations, func(a, b Configuration) bool {
			return a.Name == b.Name && a.OptIn == b.OptIn
		}) {
			failf("%s: configurations differ from the other records of the tool version", name)
		}
		if r.ExtractedAt != extractedAt[key] {
			failf("%s: extractedAt differs from the other records of the tool version", name)
		}
		if !strings.Contains(r.Source.URL, "/"+r.Source.Commit+"/"+(&url.URL{Path: r.Source.Path}).EscapedPath()+"#") {
			failf("%s: source.url is not a permalink to source.path", name)
		}
		if (len(r.CWE) == 0) != (r.CWEOrigin == nil) {
			failf("%s: cweOrigin must be null exactly when cwe is empty", name)
		}
		for _, a := range r.Anomalies {
			if !slices.Contains(r.CWE, a.CWE) {
				failf("%s: anomaly %s is about CWE-%d, which the record does not have", name, a.Code, a.CWE)
			}
		}
	}
	d.checkCatalog(failf)
	for key, t := range tools {
		if counts[key] != t.RecordCount {
			failf("tool %s: recordCount %d, found %d", key, t.RecordCount, counts[key])
		}
	}
	return errors.Join(errs...)
}

// checkConfigurations checks the list that all records of a tool version share.
func checkConfigurations(tool string, t Tool, list []Configuration, failf func(string, ...any)) {
	def := t.DefaultConfiguration
	if !slices.EqualFunc(t.Configurations, list, func(a ToolConfiguration, b Configuration) bool { return a.Name == b.Name }) {
		failf("tool %s: configurations of the tool and of its records differ", tool)
	}
	for _, c := range t.Configurations {
		missing := map[string]bool{}
		for _, g := range c.Gaps {
			if missing[g.Component] {
				failf("tool %s: configuration %s: gap %s is listed twice", tool, c.Name, g.Component)
			}
			missing[g.Component] = true
			// The code says whether the component has a pinned source.
			isSource := slices.ContainsFunc(t.Sources, func(s ToolSource) bool { return s.Name == g.Component })
			if want := g.Code == UpdatedAtRuntime; isSource != want {
				failf("tool %s: configuration %s: gap %s of %s: component in sources is %t, want %t", tool, c.Name, g.Code, g.Component, isSource, want)
			}
		}
	}
	names := map[string]bool{}
	for _, c := range list {
		if names[c.Name] {
			failf("tool %s: configuration %s is listed twice", tool, c.Name)
		}
		names[c.Name] = true
		if (c.Name == def) != (c.OptIn == "") {
			failf("tool %s: configuration %s: every configuration but the default needs optIn", tool, c.Name)
		}
	}
	if !names[def] {
		failf("tool %s: default configuration %s is not in the records", tool, def)
	}
}

// checkCatalog checks that the catalog has exactly the CWEs of the records.
func (d *Dataset) checkCatalog(failf func(string, ...any)) {
	used, listed := map[int]bool{}, map[int]bool{}
	for _, r := range d.Records {
		for _, id := range r.CWE {
			used[id] = true
		}
	}
	for _, e := range d.CWECatalog.Entries {
		if listed[e.ID] {
			failf("cweCatalog: CWE-%d is listed twice", e.ID)
		}
		listed[e.ID] = true
		if !used[e.ID] {
			failf("cweCatalog: no record refers to CWE-%d", e.ID)
		}
	}
	for id := range used {
		if !listed[id] {
			failf("cweCatalog: CWE-%d is missing", id)
		}
	}
}
