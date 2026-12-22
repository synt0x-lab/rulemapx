package zap

import (
	"fmt"
	"io/fs"
	"maps"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"

	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
)

// Alerts that no scan rule raises: the scripts a scan script loads, which
// have records, and the add-ons that are only listed as a gap.

const senderDir = "docker/scripts/scripts/httpsender"

// sender is a script that sees every HTTP message of a scan.
type sender struct {
	rule
	loadedBy []string // scan scripts
}

var (
	senderLoad = regexp.MustCompile(`zap\.script\.load\('([^']+)', 'httpsender'`)
	senderID   = regexp.MustCompile(`(?m)^(?:var |const |let )?pluginid = (\d+)`)
	senderCWE  = regexp.MustCompile(`setCweId\(([^)]*)\)`)
)

// readSenders reads the scripts that the scan scripts load. Their name is
// the one under which they are loaded: an alert has no single title.
func readSenders(dir string) ([]sender, error) {
	loadedBy := map[string][]string{}
	for _, s := range scans {
		data, err := os.ReadFile(filepath.Join(dir, "docker", s.script)) //nolint:gosec // G304: file of the pinned checkout
		if err != nil {
			return nil, err
		}
		for _, m := range senderLoad.FindAllStringSubmatch(string(data), -1) {
			if !strings.Contains(string(data), "zap.script.enable('"+m[1]+"')") {
				return nil, fmt.Errorf("zap: %s: %s is not enabled", s.script, m[1])
			}
			loadedBy[m[1]] = append(loadedBy[m[1]], s.script)
		}
	}
	files, err := filepath.Glob(filepath.Join(dir, filepath.FromSlash(senderDir), "*.js"))
	if err != nil {
		return nil, err
	}
	var out []sender
	for _, f := range files {
		name := filepath.Base(f)
		path := senderDir + "/" + name
		if loadedBy[name] == nil {
			return nil, fmt.Errorf("zap: %s: no scan script loads it", path)
		}
		data, err := os.ReadFile(f) //nolint:gosec // G304: file of the pinned checkout
		if err != nil {
			return nil, err
		}
		at := senderID.FindAllSubmatchIndex(data, -1)
		if len(at) != 1 {
			return nil, fmt.Errorf("zap: %s: want one pluginid, found %d", path, len(at))
		}
		s := sender{loadedBy: loadedBy[name]}
		if s.id, err = strconv.Atoi(string(data[at[0][2]:at[0][3]])); err != nil {
			return nil, err
		}
		s.name, s.path, s.line = name, path, lineAt(data, at[0][2])
		for _, m := range senderCWE.FindAllSubmatch(data, -1) {
			id, err := strconv.Atoi(string(m[1]))
			if err != nil {
				return nil, fmt.Errorf("zap: %s: CWE %s: %w", path, m[1], errNotConstant)
			}
			s.cwes = append(s.cwes, id)
		}
		out = append(out, s)
		delete(loadedBy, name)
	}
	if len(loadedBy) > 0 {
		return nil, fmt.Errorf("zap: scripts are loaded but missing: %v", loadedBy)
	}
	return out, nil
}

func lineAt(data []byte, i int) int { return 1 + strings.Count(string(data[:i]), "\n") }

// notExtracted returns the gaps of the shipped add-ons without records. They
// are installed in every configuration.
func notExtracted(rel source.Release, known review, core source.Pin, dirs map[string]string) ([]dataset.Gap, error) {
	list, err := os.ReadFile(filepath.Join(dirs[core.Name], filepath.FromSlash(mainAddOnsFile))) //nolint:gosec // G304: file of the pinned checkout
	if err != nil {
		return nil, err
	}
	var out []dataset.Gap
	for _, p := range rel.NotExtracted {
		shippedAt := strings.Index(string(list), "/"+p.Tag+"/")
		pattern := known.alertIDs[p.Name]
		if shippedAt < 0 || pattern == nil {
			return nil, fmt.Errorf("zap: %s is not reviewed as an add-on without records", p.Name)
		}
		links, err := findIDs(dirs[p.Name], p, pattern)
		if err != nil {
			return nil, err
		}
		g := dataset.Gap{
			Component: p.Name, Code: dataset.NotExtracted,
			Evidence: []string{core.Permalink(mainAddOnsFile, lineAt(list, shippedAt))},
		}
		for _, id := range slices.Sorted(maps.Keys(links)) {
			g.AlertIDs = append(g.AlertIDs, strconv.Itoa(id))
			g.Evidence = append(g.Evidence, links[id])
		}
		g.Detail = fmt.Sprintf("%s %s ships with ZAP %s, but its alerts are not extracted. Known alert IDs: %s.",
			p.Name, p.Version, rel.Version, strings.Join(g.AlertIDs, ", "))
		out = append(out, g)
	}
	return out, nil
}

// findIDs returns a link to the definition of every alert ID.
func findIDs(dir string, p source.Pin, pattern *regexp.Regexp) (map[int]string, error) {
	out := map[int]string{}
	err := filepath.WalkDir(filepath.Join(dir, "addOns", p.Name, "src", "main"), func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || (filepath.Ext(path) != ".java" && filepath.Ext(path) != ".js") {
			return err
		}
		data, err := os.ReadFile(path) //nolint:gosec // G304: file of the pinned checkout
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(dir, path)
		if err != nil {
			return err
		}
		for _, m := range pattern.FindAllSubmatchIndex(data, -1) {
			id, err := strconv.Atoi(string(data[m[2]:m[3]]))
			if err != nil {
				return err
			}
			if other := out[id]; other != "" {
				return fmt.Errorf("zap: %s: alert ID %d is also in %s", rel, id, other)
			}
			out[id] = p.Permalink(filepath.ToSlash(rel), lineAt(data, m[2]))
		}
		return nil
	})
	if err == nil && len(out) == 0 {
		err = fmt.Errorf("zap: %s: no alert IDs", p.Name)
	}
	return out, err
}
