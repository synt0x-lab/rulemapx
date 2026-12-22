package zap

import (
	"context"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
)

// Preparation is what a person needs to review a new ZAP release. It only
// points to places; what they mean is for the review to decide.
type Preparation struct {
	Previous string // the reviewed version it is compared with
	Added    []AddOnChange
	Changed  []AddOnChange
	Removed  []string // ID and version
}

// AddOnChange is a shipped add-on whose version nobody has reviewed.
type AddOnChange struct {
	ID, From, To string // From is empty for a new add-on
	Tag, Commit  string // of the new version
	// Role is what the add-on is in the previous release.
	Role string
	// Signs are places that can define a rule or raise an alert.
	Signs []Sign
}

// Sign is a rule class, a rule script, or a file that sets the CWE or the
// plugin ID of an alert.
type Sign struct {
	What, Path string
	// New is set if the previous version of the add-on does not have it.
	New bool
}

// Prepare compares the add-ons of a ZAP release with those of the newest
// reviewed one, and looks for signs of rules in every version that changed.
func Prepare(ctx context.Context, version, commit, cache string) (*Preparation, error) {
	var last source.Release
	for _, r := range source.Releases {
		if r.Tool == "zap" {
			last = r
		}
	}
	oldCore, err := last.Pin("zaproxy")
	if err != nil {
		return nil, err
	}
	newCore := source.ZAPCore(version, commit)
	dirs, err := source.FetchAll(ctx, source.Release{Pins: []source.Pin{newCore}}, cache)
	if err != nil {
		return nil, err
	}
	oldDirs, err := source.FetchAll(ctx, source.Release{Pins: []source.Pin{oldCore}}, cache)
	if err != nil {
		return nil, err
	}
	list := filepath.FromSlash(mainAddOnsFile)
	was, err := readShipped(filepath.Join(oldDirs["zaproxy"], list))
	if err != nil {
		return nil, err
	}
	is, err := readShipped(filepath.Join(dirs["zaproxy"], list))
	if err != nil {
		return nil, err
	}

	out := &Preparation{Previous: last.Version}
	for _, id := range slices.Sorted(maps.Keys(was)) {
		if _, still := is[id]; !still {
			out.Removed = append(out.Removed, id+" "+was[id].version)
		}
	}
	before, after := source.Release{}, source.Release{}
	var unreviewed []source.Pin
	tags, roots := map[string]map[string]string{}, map[string]string{}
	pin := func(id string, a shippedAddOn) (source.Pin, error) {
		if tags[a.repo] == nil {
			found, err := source.Tags(ctx, a.repo)
			if err != nil {
				return source.Pin{}, err
			}
			tags[a.repo] = found
		}
		commit := tags[a.repo][a.tag]
		if commit == "" {
			return source.Pin{}, fmt.Errorf("zap: %s %s: %s has no tag %s", id, a.version, a.repo, a.tag)
		}
		p, root := source.ZAPAddOn(a.repo, id, a.version, a.tag, commit)
		roots[id] = root
		return p, nil
	}
	for _, id := range slices.Sorted(maps.Keys(is)) {
		differs := was[id].version != is[id].version
		// Some rules inherit from commonlib, so it is always needed.
		if !differs && id != "commonlib" {
			continue
		}
		p, err := pin(id, is[id])
		if err != nil {
			return nil, err
		}
		after.Pins = append(after.Pins, p)
		if differs {
			unreviewed = append(unreviewed, p)
		}
		if old, ok := was[id]; ok {
			if p, err = pin(id, old); err != nil {
				return nil, err
			}
			before.Pins = append(before.Pins, p)
		}
	}
	newAddOns, err := source.FetchAll(ctx, after, cache)
	if err != nil {
		return nil, err
	}
	oldAddOns, err := source.FetchAll(ctx, before, cache)
	if err != nil {
		return nil, err
	}
	for _, p := range unreviewed {
		id := p.Name
		c := AddOnChange{ID: id, From: was[id].version, To: p.Version, Tag: p.Tag, Commit: p.Commit, Role: role(last, id)}
		known := map[Sign]bool{}
		if c.From != "" {
			old, err := signs(oldAddOns[id], roots[id], oldDirs["zaproxy"], oldAddOns["commonlib"])
			if err != nil {
				return nil, err
			}
			for _, s := range old {
				known[s] = true
			}
		}
		if c.Signs, err = signs(newAddOns[id], roots[id], dirs["zaproxy"], newAddOns["commonlib"]); err != nil {
			return nil, err
		}
		for i, s := range c.Signs {
			c.Signs[i].New = !known[s]
		}
		if c.From == "" {
			out.Added = append(out.Added, c)
		} else {
			out.Changed = append(out.Changed, c)
		}
	}
	return out, nil
}

func role(r source.Release, id string) string {
	has := func(pins []source.Pin) *source.Pin {
		if i := slices.IndexFunc(pins, func(p source.Pin) bool { return p.Name == id }); i >= 0 {
			return &pins[i]
		}
		return nil
	}
	switch p := has(r.Pins); {
	case p != nil && p.Kind == dataset.KindLibrary:
		return "library"
	case p != nil:
		return "has records"
	case has(r.NotExtracted) != nil:
		return "not extracted"
	case slices.Contains(reviews[r.Version].noRules, id):
		return "no rules"
	}
	return "new"
}

var ruleBase = regexp.MustCompile(`\bextends\s+(?:Abstract\w*Plugin|PluginPassiveScanner)\b`)

// signs looks into the Java files and scripts of an add-on. A file that the
// reader cannot parse is a sign too: it may hide a rule.
func signs(dir, sources, core, commonlib string) ([]Sign, error) {
	shared := map[string]*class{}
	if err := addClasses(shared, core, "zap/src/main/java"); err != nil {
		return nil, err
	}
	if commonlib != "" && commonlib != dir {
		if err := addClasses(shared, commonlib, "addOns/commonlib/src/main/java"); err != nil {
			return nil, err
		}
	}
	root := filepath.Join(dir, filepath.FromSlash(sources))
	if _, err := os.Stat(root); err != nil {
		// Add-ons with nothing but resources have no selected file.
		return nil, nil //nolint:nilerr // nothing to look at
	}
	a := &addOnSource{classes: map[string]*class{}, shared: shared}
	var out []Sign
	var classes []*class
	// The reader sees only the first class of a file; this sees nested ones.
	bases := map[string]bool{}
	err := filepath.WalkDir(root, func(file string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		rel, err := filepath.Rel(dir, file)
		if err != nil {
			return err
		}
		path := filepath.ToSlash(rel)
		data, err := os.ReadFile(file) //nolint:gosec // G304: file of the pinned checkout
		if err != nil {
			return err
		}
		for _, call := range []string{"setCweId", "setPluginId"} {
			if strings.Contains(string(data), call+"(") {
				out = append(out, Sign{What: call, Path: path})
			}
		}
		if strings.Contains(path, "/scripts/scripts/active/") || strings.Contains(path, "/scripts/scripts/passive/") {
			out = append(out, Sign{What: "rule script", Path: path})
		}
		if filepath.Ext(file) != ".java" {
			return nil
		}
		if ruleBase.Match(data) {
			bases[path] = true
		}
		c, err := parseClass(file, path)
		if err != nil {
			out = append(out, Sign{What: "cannot be parsed", Path: path})
			return nil
		}
		if c != nil {
			classes = append(classes, c)
			a.classes[c.name] = c
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	for _, c := range classes {
		if !c.abstract && (a.extends(c, activeBase) || a.extends(c, passiveBase)) {
			out = append(out, Sign{What: "rule class", Path: c.path})
			delete(bases, c.path)
		}
	}
	for path := range bases {
		out = append(out, Sign{What: "extends a rule base class", Path: path})
	}
	slices.SortFunc(out, func(x, y Sign) int { return strings.Compare(x.Path+x.What, y.Path+y.What) })
	return out, nil
}
