// Package zap extracts the scan rules of the add-ons that ship with a ZAP
// release from their Java source. It never compiles or runs the code.
package zap

import (
	"encoding/xml"
	"errors"
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"go.yaml.in/yaml/v3"

	"github.com/synt0x-lab/rulemapx/internal/adapter"
	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
)

// Version is the adapter version recorded with every extraction.
const Version = "1"

const (
	mainAddOnsFile = "zap/src/main/main-add-ons.yml"
	policyDir      = "docker/policies"
	defaultPolicy  = "Default Policy"
	activeBase     = "AbstractPlugin"
	passiveBase    = "PluginPassiveScanner"
	defaultConfig  = "default"
)

// scan is a packaged scan script.
type scan struct {
	name, script string
	policy       string // of the active scan; "" if there is none
	// installs are the add-ons it installs without a version.
	installs []string
}

var scans = []scan{
	{"baseline", "zap-baseline.py", "", []string{"pscanrulesBeta"}},
	{"api-scan", "zap-api-scan.py", "API-Minimal", []string{"pscanrulesBeta"}},
	{"full-scan", "zap-full-scan.py", defaultPolicy, []string{"pscanrulesBeta", "ascanrulesBeta"}},
}

// review is what was read by hand for a ZAP version. Extraction stops at a
// version without one, and at anything that differs from it.
type review struct {
	// noRules are the shipped add-ons that define no scan rule.
	noRules []string
	// notRegistered are classes that look like rules, by add-on. The add-on
	// never registers them as rules of their own.
	notRegistered map[string][]string
	// userCWE are rules whose CWE comes from the user's own script.
	userCWE []string
	// alertIDs finds the alert IDs of an add-on without records.
	alertIDs map[string]*regexp.Regexp
}

var reviews = map[string]review{"2.17.1": {
	noRules: []string{
		"alertFilters", "automation", "bruteforce", "callhome", "commonlib", "database", "diff",
		"directorylistv1", "encoder", "exim", "formhandler", "fuzz", "gettingStarted", "graaljs",
		"help", "hud", "insights", "invoke", "network", "oast", "onlineMenu", "postman", "quickstart",
		"replacer", "reports", "requester", "retest", "reveal", "scanpolicies", "selenium", "sequence",
		"spider", "spiderAjax", "tips", "webdriverlinux", "webdrivermacos", "webdriverwindows", "zest",
	},
	notRegistered: map[string][]string{
		"pscan":   {"RegexAutoTagScanner"},
		"scripts": {"ActiveScriptScanRule", "PassiveScriptScanRule"},
	},
	userCWE: []string{"50001"},
	alertIDs: map[string]*regexp.Regexp{
		"client":  regexp.MustCompile(`public int getId\(\) \{\s+return (\d+);`),
		"graphql": regexp.MustCompile(`int TOOL_ALERT_ID = (\d+);`),
		// Its scripts state their own IDs; other scripts get PLUGIN_ID.
		"websocket": regexp.MustCompile(`(?:function getId\(\) \{\s+return|public static final int PLUGIN_ID =) (\d+);`),
	},
}}

// rule is one scan rule.
type rule struct {
	id     int
	name   string
	active bool
	status string
	cwes   []int
	path   string // in the add-on's repository
	line   int
}

// Extract returns one record per scan rule of the shipped add-ons.
func Extract(rel source.Release, dirs map[string]string) (*adapter.Result, error) {
	core, err := rel.Pin("zaproxy")
	if err != nil {
		return nil, err
	}
	known, ok := reviews[rel.Version]
	if !ok {
		return nil, fmt.Errorf("zap %s: not reviewed", rel.Version)
	}
	dir := dirs[core.Name]
	shipped, err := readShipped(filepath.Join(dir, filepath.FromSlash(mainAddOnsFile)))
	if err != nil {
		return nil, err
	}
	if err := checkShipped(rel, known, shipped); err != nil {
		return nil, err
	}
	shared := map[string]*class{}
	if err := addClasses(shared, dir, "zap/src/main/java"); err != nil {
		return nil, err
	}
	for _, p := range rel.Pins {
		if p.Kind == dataset.KindLibrary {
			if err := addClasses(shared, dirs[p.Name], "addOns/"+p.Name+"/src/main/java"); err != nil {
				return nil, err
			}
		}
	}

	policies := map[string]*policy{}
	for _, s := range scans {
		if s.policy != "" {
			if policies[s.policy], err = readPolicy(filepath.Join(dir, filepath.FromSlash(policyDir), s.policy+".policy")); err != nil {
				return nil, err
			}
		}
	}
	out := &adapter.Result{NoMaturity: "the scripts of a scan script have no status"}
	if out.Configurations, err = configurations(rel, core, dir); err != nil {
		return nil, err
	}
	skipped, err := notExtracted(rel, known, core, dirs)
	if err != nil {
		return nil, err
	}
	for i := range out.Configurations {
		c := &out.Configurations[i]
		c.Gaps = append(c.Gaps, skipped...)
	}
	seen := map[int]string{}
	for _, p := range rel.Pins {
		if p.Kind != dataset.KindAddOn {
			continue
		}
		rules, err := readAddOn(dirs[p.Name], p.Name, shared, known)
		if err != nil {
			return nil, fmt.Errorf("zap: %s: %w", p.Name, err)
		}
		for _, u := range rules {
			if other, dup := seen[u.id]; dup {
				return nil, fmt.Errorf("zap: rule %d is defined in %s and %s", u.id, other, u.path)
			}
			seen[u.id] = u.path
			if u.status == "" {
				u.status = shipped[p.Name].status
			}
			id := strconv.Itoa(u.id)
			r := adapter.NewRecord(rel, p, Version, id, u.name, u.path, u.line)
			r.Maturity = &u.status
			adapter.SetCWE(&r, "field", u.cwes)
			if len(u.cwes) == 0 {
				out.Warnings = append(out.Warnings, fmt.Sprintf("%s: %s states no CWE", id, u.name))
			}
			r.Configurations = append(r.Configurations, member(defaultConfig, "", true))
			for _, s := range scans {
				in := !u.active || (s.policy != "" && policies[s.policy].enables(u.id))
				r.Configurations = append(r.Configurations, member(s.name, s.script, in))
			}
			out.Records = append(out.Records, r)
		}
	}
	senders, err := readSenders(dir)
	if err != nil {
		return nil, err
	}
	for _, u := range senders {
		if other, dup := seen[u.id]; dup {
			return nil, fmt.Errorf("zap: rule %d is defined in %s and %s", u.id, other, u.path)
		}
		seen[u.id] = u.path
		id := strconv.Itoa(u.id)
		r := adapter.NewRecord(rel, core, Version, id, u.name, u.path, u.line)
		adapter.SetCWE(&r, "field", u.cwes)
		if len(u.cwes) == 0 {
			out.Warnings = append(out.Warnings, fmt.Sprintf("%s: %s states no CWE", id, u.name))
		}
		r.Configurations = append(r.Configurations, member(defaultConfig, "", false))
		for _, s := range scans {
			r.Configurations = append(r.Configurations, member(s.name, s.script, slices.Contains(u.loadedBy, s.script)))
		}
		out.Records = append(out.Records, r)
	}
	adapter.Sort(out.Records)
	return out, nil
}

func member(name, optIn string, in bool) dataset.Configuration {
	return dataset.Configuration{Name: name, Included: &in, OptIn: optIn}
}

type shippedAddOn struct{ version, status, repo, tag string }

var (
	addOnFile = regexp.MustCompile(`^(https://github\.com/zaproxy/[a-z-]+)/releases/download/([^/]+)/([A-Za-z0-9]+)-(alpha|beta|release)-([0-9.]+)\.zap$`)
	integer   = regexp.MustCompile(`^\d+$`)
)

// readShipped returns the add-ons of a release by ID.
func readShipped(path string) (map[string]shippedAddOn, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: file of the pinned checkout
	if err != nil {
		return nil, err
	}
	var doc struct {
		AddOns []struct {
			ID  string `yaml:"id"`
			URL string `yaml:"url"`
		} `yaml:"addOns"`
	}
	if err := yaml.Unmarshal(data, &doc); err != nil {
		return nil, err
	}
	out := map[string]shippedAddOn{}
	for _, a := range doc.AddOns {
		m := addOnFile.FindStringSubmatch(a.URL)
		if m == nil || m[3] != a.ID {
			return nil, fmt.Errorf("%s: unexpected file of %s: %s", mainAddOnsFile, a.ID, a.URL)
		}
		out[a.ID] = shippedAddOn{version: normalize(m[5]), status: m[4], repo: m[1], tag: m[2]}
	}
	return out, nil
}

// normalize gives a version the form ZAP itself uses: a single number N is
// N.0.0 (BaseZapAddOnXmlData.createVersion).
func normalize(version string) string {
	if integer.MatchString(version) {
		return version + ".0.0"
	}
	return version
}

// checkShipped compares the pins with the release and stops at an add-on
// nobody has looked at.
func checkShipped(rel source.Release, known review, shipped map[string]shippedAddOn) error {
	var errs []error
	pinned := map[string]bool{}
	for _, p := range slices.Concat(rel.Pins, rel.NotExtracted) {
		if p.Kind == dataset.KindTool {
			continue
		}
		pinned[p.Name] = true
		if got := shipped[p.Name].version; got != p.Version {
			errs = append(errs, fmt.Errorf("zap %s ships %s %q, pinned is %s", rel.Version, p.Name, got, p.Version))
		}
	}
	for _, id := range slices.Sorted(maps.Keys(shipped)) {
		if !pinned[id] && !slices.Contains(known.noRules, id) {
			errs = append(errs, fmt.Errorf("zap %s ships %s, which was not reviewed", rel.Version, id))
		}
	}
	return errors.Join(errs...)
}

// configurations lists the scans with their gaps.
func configurations(rel source.Release, core source.Pin, dir string) ([]dataset.ToolConfiguration, error) {
	out := adapter.NoGaps(defaultConfig)
	for _, s := range scans {
		path := "docker/" + s.script
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(path))) //nolint:gosec // G304: file of the pinned checkout
		if err != nil {
			return nil, err
		}
		// Without Docker the script starts another container and does the
		// same there; the first half is enough as evidence.
		inDocker, _, found := strings.Cut(string(data), "# Not running in docker")
		if !found {
			return nil, fmt.Errorf("zap: %s: the part that runs in Docker was not found", path)
		}
		evidence := func(text string) ([]string, error) {
			var urls []string
			for i, l := range strings.Split(inDocker, "\n") {
				if strings.Contains(l, text) {
					urls = append(urls, core.Permalink(path, i+1))
				}
			}
			if len(urls) == 0 {
				return nil, fmt.Errorf("zap: %s: no %s", path, text)
			}
			return urls, nil
		}
		if s.policy != "" && !strings.Contains(string(data), "scan_policy = '"+s.policy+"'") {
			return nil, fmt.Errorf("zap: %s: does not use the policy %s", path, s.policy)
		}
		c := dataset.ToolConfiguration{Name: s.name, Gaps: []dataset.Gap{}}
		for _, id := range s.installs {
			urls, err := evidence("'" + id + "'")
			if err != nil {
				return nil, err
			}
			c.Gaps = append(c.Gaps, dataset.Gap{
				Component: id, Code: dataset.VersionNotPinned, Evidence: urls,
				Detail: fmt.Sprintf("%s installs %s at run time without a version.", s.script, id),
			})
		}
		urls, err := evidence("'-addonupdate'")
		if err != nil {
			return nil, err
		}
		for _, p := range rel.Pins {
			if p.Kind == dataset.KindAddOn {
				c.Gaps = append(c.Gaps, dataset.Gap{
					Component: p.Name, Code: dataset.UpdatedAtRuntime, Evidence: urls,
					Detail: fmt.Sprintf("%s updates the add-ons before the scan. The records describe %s %s, which ships with ZAP %s.",
						s.script, p.Name, p.Version, rel.Version),
				})
			}
		}
		out = append(out, c)
	}
	return out, nil
}

// policy says which active rules a scan policy turns on.
type policy struct {
	level string
	rules map[int]bool
}

func (p *policy) enables(id int) bool {
	if on, listed := p.rules[id]; listed {
		return on
	}
	return p.level != "OFF"
}

func readPolicy(path string) (*policy, error) {
	data, err := os.ReadFile(path) //nolint:gosec // G304: file of the pinned checkout
	if err != nil {
		return nil, err
	}
	var doc struct {
		Level   string `xml:"scanner>level"`
		Plugins struct {
			Items []struct {
				XMLName xml.Name
				Enabled bool   `xml:"enabled"`
				Level   string `xml:"level"`
			} `xml:",any"`
		} `xml:"plugins"`
	}
	if err := xml.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("%s: %w", filepath.Base(path), err)
	}
	if !validLevel(doc.Level) {
		return nil, fmt.Errorf("%s: level %q", filepath.Base(path), doc.Level)
	}
	out := &policy{level: doc.Level, rules: map[int]bool{}}
	for _, p := range doc.Plugins.Items {
		id, err := strconv.Atoi(strings.TrimPrefix(p.XMLName.Local, "p"))
		if err != nil || !validLevel(p.Level) {
			return nil, fmt.Errorf("%s: unexpected plugin %s with level %q", filepath.Base(path), p.XMLName.Local, p.Level)
		}
		out.rules[id] = p.Enabled && p.Level != "OFF"
	}
	return out, nil
}

func validLevel(l string) bool { return slices.Contains([]string{"OFF", "LOW", "MEDIUM", "HIGH"}, l) }

// addClasses reads every class below root into a map by simple name.
func addClasses(into map[string]*class, dir, root string) error {
	start := filepath.Join(dir, filepath.FromSlash(root))
	return filepath.WalkDir(start, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".java" {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		c, err := parseClass(path, filepath.ToSlash(rel))
		if err != nil || c == nil {
			return err
		}
		if other := into[c.name]; other != nil {
			// Harmless unless a rule depends on it; then its chain shows it.
			c.ambiguous = true
		}
		into[c.name] = c
		return nil
	})
}

func readAddOn(dir, id string, shared map[string]*class, known review) ([]rule, error) {
	root := "addOns/" + id + "/src/main"
	a := &addOnSource{classes: map[string]*class{}, shared: shared}
	if err := addClasses(a.classes, dir, root+"/java"); err != nil {
		return nil, err
	}
	var err error
	if a.messages, err = readMessages(filepath.Join(dir, filepath.FromSlash(root), "resources")); err != nil {
		return nil, err
	}
	skip := slices.Clone(known.notRegistered[id])
	var out []rule
	for _, name := range slices.Sorted(maps.Keys(a.classes)) {
		c := a.classes[name]
		active := a.extends(c, activeBase)
		if c.abstract || (!active && !a.extends(c, passiveBase)) {
			continue
		}
		if i := slices.Index(skip, name); i >= 0 {
			skip = slices.Delete(skip, i, i+1)
			continue
		}
		r, err := a.rule(c, active, known)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", c.path, err)
		}
		out = append(out, *r)
	}
	if len(skip) > 0 {
		return nil, fmt.Errorf("reviewed classes are gone: %v", skip)
	}
	scripts, err := readScripts(dir, root)
	if err != nil {
		return nil, err
	}
	if out = append(out, scripts...); len(out) == 0 {
		return nil, errors.New("no scan rules")
	}
	return out, nil
}

func (a *addOnSource) rule(c *class, active bool, known review) (*rule, error) {
	for p := c; p != nil; p = a.class(p.super) {
		if p.ambiguous {
			return nil, fmt.Errorf("there are several classes %s", p.name)
		}
	}
	at := scope{self: c, in: c}
	idMethod := "getPluginId"
	if active {
		idMethod = "getId"
	}
	r := &rule{active: active, path: c.path, line: c.line}
	v, err := a.call(at, idMethod, nil)
	if err != nil {
		return nil, err
	}
	var ok bool
	if r.id, ok = v.(int); !ok || r.id < 0 {
		return nil, fmt.Errorf("%s returns %v", idMethod, v)
	}
	if in, m := a.find(c, idMethod, 0); in == c {
		r.line = m.line
	}
	if v, err = a.call(at, "getName", nil); err != nil {
		return nil, err
	}
	if r.name, ok = v.(string); !ok || r.name == "" {
		return nil, fmt.Errorf("getName returns %v", v)
	}
	if r.cwes, err = a.cwes(at, active); err != nil && !slices.Contains(known.userCWE, strconv.Itoa(r.id)) {
		return nil, err
	}
	r.status = a.ownStatus(c)
	return r, nil
}

// cwes collects the value of getCweId and of every setCweId call in the
// class and its ancestors below the core.
func (a *addOnSource) cwes(at scope, active bool) ([]int, error) {
	var out []int
	add := func(v any, err error) error {
		id, ok := v.(int)
		if err != nil || !ok {
			return fmt.Errorf("CWE: %v: %w", v, errors.Join(err, errNotConstant))
		}
		if id > 0 && !slices.Contains(out, id) {
			out = append(out, id)
		}
		return nil
	}
	if in, _ := a.find(at.self, "getCweId", 0); in != nil || active {
		if err := add(a.call(at, "getCweId", nil)); err != nil {
			return nil, err
		}
	}
	for c := at.self; c != nil && c.name != activeBase && c.name != passiveBase; c = a.class(c.super) {
		if strings.HasPrefix(c.path, "zap/") {
			break
		}
		for i := 0; i+2 < len(c.tokens); i++ {
			if c.tokens[i].s != "." || c.tokens[i+1].s != "setCweId" || !isSymbol(c.tokens[i+2], "(") {
				continue
			}
			arg := c.tokens[i+3 : matching(c.tokens, i+2)]
			if err := add(a.eval(scope{self: at.self, in: c}, arg)); err != nil {
				return nil, fmt.Errorf("%s:%d: %w", c.path, c.tokens[i].line, err)
			}
		}
	}
	return out, nil
}

// ownStatus returns the status a rule sets in its constructor, or "".
func (a *addOnSource) ownStatus(c *class) string {
	for _, m := range c.constructors {
		b := m.body
		for i := 0; i+6 < len(b); i++ {
			if b[i].s == "setStatus" && b[i+2].s == "AddOn" && b[i+4].s == "Status" {
				return b[i+6].s
			}
		}
	}
	return ""
}

// readMessages reads the English texts of an add-on.
func readMessages(root string) (map[string]string, error) {
	out := map[string]string{}
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.Name() != "Messages.properties" {
			return err
		}
		data, err := os.ReadFile(path) //nolint:gosec // G304: file of the pinned checkout
		if err != nil {
			return err
		}
		for k, v := range properties(string(data)) {
			out[k] = v
		}
		return nil
	})
	return out, err
}

// properties reads "key = value" lines with backslash continuations.
func properties(data string) map[string]string {
	out := map[string]string{}
	lines := strings.Split(strings.ReplaceAll(data, "\r\n", "\n"), "\n")
	for i := 0; i < len(lines); i++ {
		l := strings.TrimLeft(lines[i], " \t")
		if l == "" || l[0] == '#' || l[0] == '!' {
			continue
		}
		for strings.HasSuffix(l, `\`) && i+1 < len(lines) {
			i++
			l = strings.TrimSuffix(l, `\`) + strings.TrimLeft(lines[i], " \t")
		}
		key, value, ok := strings.Cut(l, "=")
		if !ok {
			continue
		}
		value = strings.TrimLeft(value, " \t")
		if strings.Contains(value, `\`) {
			if u, err := strconv.Unquote(`"` + strings.ReplaceAll(value, `"`, `\"`) + `"`); err == nil {
				value = u
			}
		}
		out[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}
	return out
}

var (
	scriptID       = regexp.MustCompile(`(?m)^const SCAN_RULE_ID = "(\d+)";$`)
	scriptMetadata = regexp.MustCompile("(?s)ScanRuleMetadata\\.fromYaml\\(`\n(.*?)`\\)")
	scriptIDLine   = regexp.MustCompile(`(?m)^id:`)
	// placeholder is a JavaScript expression inside the metadata.
	placeholder = regexp.MustCompile(`\$\{[^}]*\}`)
)

// readScripts reads the rules an add-on ships as scripts that ZAP loads on
// its own, not as templates.
func readScripts(dir, root string) ([]rule, error) {
	var out []rule
	for _, kind := range []string{"active", "passive"} {
		files, err := filepath.Glob(filepath.Join(dir, filepath.FromSlash(root), "zapHomeFiles", "scripts", "scripts", kind, "*"))
		if err != nil {
			return nil, err
		}
		for _, f := range files {
			rel, err := filepath.Rel(dir, f)
			if err != nil {
				return nil, err
			}
			path := filepath.ToSlash(rel)
			data, err := os.ReadFile(f) //nolint:gosec // G304: file of the pinned checkout
			if err != nil {
				return nil, err
			}
			id, block := scriptID.FindSubmatch(data), scriptMetadata.FindSubmatchIndex(data)
			if id == nil || block == nil {
				return nil, fmt.Errorf("%s: no rule metadata", path)
			}
			text := strings.ReplaceAll(string(data[block[2]:block[3]]), "${SCAN_RULE_ID}", string(id[1]))
			var meta struct {
				ID     int    `yaml:"id"`
				Name   string `yaml:"name"`
				CWE    int    `yaml:"cweId"`
				Status string `yaml:"status"`
			}
			if err := yaml.Unmarshal([]byte(distinct(text)), &meta); err != nil {
				return nil, fmt.Errorf("%s: %w", path, err)
			}
			at := scriptIDLine.FindStringIndex(text)
			if strconv.Itoa(meta.ID) != string(id[1]) || meta.Name == "" || meta.Status == "" || at == nil {
				return nil, fmt.Errorf("%s: incomplete rule metadata", path)
			}
			r := rule{id: meta.ID, name: meta.Name, active: kind == "active", status: meta.Status, path: path}
			r.line = 1 + strings.Count(string(data[:block[2]]), "\n") + strings.Count(text[:at[0]], "\n")
			if meta.CWE > 0 {
				r.cwes = []int{meta.CWE}
			}
			out = append(out, r)
		}
	}
	return out, nil
}

// distinct replaces every placeholder by a word of its own, so that they
// stay valid and different YAML keys.
func distinct(text string) string {
	n := 0
	return placeholder.ReplaceAllStringFunc(text, func(string) string {
		n++
		return "expression" + strconv.Itoa(n)
	})
}
