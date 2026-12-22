// Package nuclei extracts the Nuclei templates and works out which of them
// the pinned engine runs with each opt-in flag. It never runs a template.
package nuclei

import (
	"crypto/ecdsa"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"

	"go.yaml.in/yaml/v3"

	"github.com/synt0x-lab/rulemapx/internal/adapter"
	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
)

// Version is the adapter version recorded with every extraction.
const Version = "1"

const (
	capabilityFile  = "pkg/templates/capability.go"
	certificateFile = "pkg/keys/nuclei.crt"
	ignoreFile      = ".nuclei-ignore"
)

// reviewed lists the engine versions whose template selection was read and
// compared with the number of templates the engine loads.
var reviewed = map[string]bool{"3.11.1": true}

// Unreviewed returns the review the engine of a release still needs, or nil.
func Unreviewed(rel source.Release) *adapter.Review {
	engine, err := rel.Pin("nuclei")
	if err == nil && reviewed[engine.Version] {
		return nil
	}
	return &adapter.Review{
		What:   "Nuclei engine " + engine.Version + " (templates " + rel.Version + ")",
		Reason: "The template selection of this engine version was not reviewed.",
		Check: "how the engine selects templates (pkg/templates/capability.go, pkg/catalog/loader, cmd/nuclei/main.go), " +
			"and compare the number of selected templates with the number it loads",
		Then: "add the engine version to reviewed in internal/adapter/nuclei/nuclei.go",
	}
}

// Capabilities a template can need, by the names of the engine.
const (
	headless       = "headless"
	code           = "code"
	dast           = "dast"
	selfContained  = "self-contained"
	globalMatchers = "global-matchers"
	file           = "file"
)

// configurations are scans with one flag. enables lists what the flag turns
// on: -code turns on self-contained templates too.
var configurations = []struct {
	name, flag string
	enables    []string
}{
	{"default", "", nil},
	{headless, "-headless", []string{headless}},
	{code, "-code", []string{code, selfContained}},
	{dast, "-dast", []string{dast}},
	{selfContained, "-enable-self-contained", []string{selfContained}},
	{globalMatchers, "-enable-global-matchers", []string{globalMatchers}},
	{file, "-file", []string{file}},
}

type request struct {
	Fuzzing        []yaml.Node `yaml:"fuzzing"`
	SelfContained  bool        `yaml:"self-contained"`
	GlobalMatchers bool        `yaml:"global-matchers"`
}

type template struct {
	ID   string `yaml:"id"`
	Info struct {
		Name           string `yaml:"name"`
		Tags           list   `yaml:"tags"`
		Classification struct {
			CWE list `yaml:"cwe-id"`
		} `yaml:"classification"`
	} `yaml:"info"`
	SelfContained bool        `yaml:"self-contained"`
	Signature     string      `yaml:"signature"`
	HTTP          []request   `yaml:"http"`
	Requests      []request   `yaml:"requests"`
	TCP           []request   `yaml:"tcp"`
	Network       []request   `yaml:"network"`
	Headless      []request   `yaml:"headless"`
	Code          []yaml.Node `yaml:"code"`
	JavaScript    []yaml.Node `yaml:"javascript"`
	File          []yaml.Node `yaml:"file"`
	Workflows     []yaml.Node `yaml:"workflows"`

	path     string
	line     int
	verified bool
	unknown  string // a field the engine does not know
}

// list is a YAML list or a string separated by commas.
type list []string

func (l *list) UnmarshalYAML(n *yaml.Node) error {
	var items []string
	if n.Kind == yaml.ScalarNode {
		if n.Tag != "!!null" {
			items = strings.Split(n.Value, ",")
		}
	} else if err := n.Decode(&items); err != nil {
		return err
	}
	for _, s := range items {
		if s = strings.TrimSpace(s); s != "" {
			*l = append(*l, s)
		}
	}
	return nil
}

// Extract returns one record per template. Workflows only chain templates
// and are no rules.
func Extract(rel source.Release, dirs map[string]string) (*adapter.Result, error) {
	pin, err := rel.Pin("nuclei-templates")
	if err != nil {
		return nil, err
	}
	engine, err := rel.Pin("nuclei")
	if err != nil {
		return nil, err
	}
	if err := checkCapabilities(dirs[engine.Name]); err != nil {
		return nil, err
	}
	key, err := publicKey(filepath.Join(dirs[engine.Name], certificateFile))
	if err != nil {
		return nil, err
	}
	fields, err := readSchema(filepath.Join(dirs[engine.Name], schemaFile))
	if err != nil {
		return nil, err
	}
	dir := dirs[pin.Name]
	ignored, err := readIgnore(dir)
	if err != nil {
		return nil, err
	}
	templates, workflows, err := read(dir, key, fields)
	if err != nil {
		return nil, err
	}

	out := &adapter.Result{NoMaturity: "templates have no such field"}
	warnf := func(format string, args ...any) { out.Warnings = append(out.Warnings, fmt.Sprintf(format, args...)) }
	names := make([]string, len(configurations))
	for i, c := range configurations {
		names[i] = c.name
	}
	out.Configurations = adapter.NoGaps(names...)
	todo := Unreviewed(rel)
	if todo != nil {
		warnf("nuclei %s: engine not reviewed; all configurations left null", engine.Version)
	}
	warnf("%d workflows left out: they chain templates and detect nothing themselves", workflows)
	seen := map[string]string{}
	for _, t := range templates {
		if other, dup := seen[t.ID]; dup {
			return nil, fmt.Errorf("nuclei: template %s is defined in %s and %s", t.ID, other, t.path)
		}
		seen[t.ID] = t.path
		r := adapter.NewRecord(rel, pin, Version, t.ID, t.Info.Name, t.path, t.line)
		ids, odd := cwes(t.Info.Classification.CWE)
		for _, v := range odd {
			warnf("%s: cwe-id %q names no CWE; left out", t.ID, v)
		}
		adapter.SetCWE(&r, "field", ids)
		excluded := ignored.matches(t)
		if t.unknown != "" {
			excluded = true
			warnf("%s: the engine does not know the field %s and refuses the template", t.ID, t.unknown)
		}
		if t.untrusted() {
			warnf("%s: the signature does not match the file; the engine refuses the template", t.ID)
		}
		for _, c := range configurations {
			e := dataset.Configuration{Name: c.name, OptIn: c.flag}
			if todo == nil {
				in := !excluded && t.runs(c.enables)
				e.Included = &in
			} else {
				e.Reason = todo.Reason
			}
			r.Configurations = append(r.Configurations, e)
		}
		out.Records = append(out.Records, r)
	}
	adapter.Sort(out.Records)
	return out, nil
}

// needs lists the capabilities a template requires, like the engine's
// capability definitions.
func (t *template) needs() []string {
	var out []string
	web := slices.Concat(t.HTTP, t.Requests, t.Headless)
	all := slices.Concat(web, t.TCP, t.Network)
	add := func(name string, needed bool) {
		if needed {
			out = append(out, name)
		}
	}
	add(headless, len(t.Headless) > 0)
	add(code, len(t.Code) > 0)
	add(dast, slices.ContainsFunc(web, func(r request) bool { return len(r.Fuzzing) > 0 }))
	add(selfContained, t.SelfContained || slices.ContainsFunc(all, func(r request) bool { return r.SelfContained }))
	add(globalMatchers, slices.ContainsFunc(slices.Concat(t.HTTP, t.Requests), func(r request) bool { return r.GlobalMatchers }))
	add(file, len(t.File) > 0)
	return out
}

// untrusted templates can execute code but carry no valid signature.
func (t *template) untrusted() bool {
	return !t.verified && (len(t.Code) > 0 || len(t.JavaScript) > 0 || t.Signature != "")
}

// runs says whether a scan with these capabilities runs the template. With
// dast, the engine runs only templates that need it.
func (t *template) runs(enabled []string) bool {
	needs := t.needs()
	if t.untrusted() || (slices.Contains(enabled, dast) && !slices.Contains(needs, dast)) {
		return false
	}
	return !slices.ContainsFunc(needs, func(n string) bool { return !slices.Contains(enabled, n) })
}

var cweID = regexp.MustCompile(`^(?i:cwe)-(\d+)$`)

func cwes(values []string) (ids []int, odd []string) {
	for _, v := range values {
		if m := cweID.FindStringSubmatch(v); m != nil {
			if id, err := strconv.Atoi(m[1]); err == nil && id > 0 {
				ids = append(ids, id)
				continue
			}
		}
		odd = append(odd, v)
	}
	return ids, odd
}

type ignore struct {
	Tags  []string `yaml:"tags"`
	Files []string `yaml:"files"`
}

func readIgnore(dir string) (*ignore, error) {
	data, err := os.ReadFile(filepath.Join(dir, ignoreFile)) //nolint:gosec // G304: file of the pinned checkout
	if err != nil {
		return nil, err
	}
	var out ignore
	if err := yaml.Unmarshal(data, &out); err != nil {
		return nil, fmt.Errorf("%s: %w", ignoreFile, err)
	}
	if len(out.Tags) == 0 || len(out.Files) == 0 {
		return nil, fmt.Errorf("%s: no tags or no files", ignoreFile)
	}
	return &out, nil
}

func (i *ignore) matches(t *template) bool {
	return slices.Contains(i.Files, t.path) || slices.ContainsFunc(t.Info.Tags, func(tag string) bool {
		return slices.Contains(i.Tags, strings.ToLower(tag))
	})
}

var capabilityDefinition = regexp.MustCompile(`(?s)capability:\s+Capability(\w+),.*?flag:\s+"([^"]+)"`)

// checkCapabilities stops if the engine has other opt-in flags than the
// configurations.
func checkCapabilities(dir string) error {
	data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(capabilityFile))) //nolint:gosec // G304: file of the pinned checkout
	if err != nil {
		return err
	}
	var found, want []string
	for _, m := range capabilityDefinition.FindAllStringSubmatch(string(data), -1) {
		found = append(found, m[2])
	}
	for _, c := range configurations[1:] {
		want = append(want, c.flag)
	}
	if !slices.Equal(found, want) {
		return fmt.Errorf("nuclei: %s has the flags %v, want %v", capabilityFile, found, want)
	}
	return nil
}

var idLine = regexp.MustCompile(`(?m)^id:`)

// read parses every template and counts the workflows.
func read(dir string, key *ecdsa.PublicKey, fields *node) ([]*template, int, error) {
	var paths []string
	err := filepath.WalkDir(dir, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() && strings.HasPrefix(d.Name(), ".") && path != dir {
			return filepath.SkipDir
		}
		if !d.IsDir() && filepath.Ext(path) == ".yaml" {
			paths = append(paths, path)
		}
		return nil
	})
	if err != nil {
		return nil, 0, err
	}
	all := make([]*template, len(paths))
	errs := make([]error, runtime.GOMAXPROCS(0))
	var wg sync.WaitGroup
	for w := range errs {
		wg.Go(func() {
			for i := w; i < len(paths) && errs[w] == nil; i += len(errs) {
				all[i], errs[w] = parse(dir, paths[i], key, fields)
			}
		})
	}
	wg.Wait()
	for _, err := range errs {
		if err != nil {
			return nil, 0, err
		}
	}
	workflows := 0
	templates := all[:0]
	for _, t := range all {
		if len(t.Workflows) > 0 {
			workflows++
		} else {
			templates = append(templates, t)
		}
	}
	return templates, workflows, nil
}

func parse(dir, path string, key *ecdsa.PublicKey, fields *node) (*template, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: file of the pinned checkout
	if err != nil {
		return nil, err
	}
	rel, err := filepath.Rel(dir, path)
	if err != nil {
		return nil, err
	}
	t := &template{path: filepath.ToSlash(rel)}
	var doc yaml.Node
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", t.path, err)
	}
	if err := doc.Decode(t); err != nil {
		return nil, fmt.Errorf("%s: %w", t.path, err)
	}
	t.unknown = fields.unknownField(&doc)
	at := idLine.FindIndex(data)
	if t.ID == "" || t.Info.Name == "" || at == nil {
		return nil, fmt.Errorf("%s: no id or no name", t.path)
	}
	t.line = 1 + strings.Count(string(data[:at[0]]), "\n")
	if len(t.Code) > 0 || len(t.JavaScript) > 0 || t.Signature != "" {
		t.verified = verify(data, key)
	}
	return t, nil
}
