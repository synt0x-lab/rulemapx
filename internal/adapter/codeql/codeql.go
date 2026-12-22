// Package codeql extracts the queries of the CodeQL bundle from their source
// and resolves the query suites. It does not use the CodeQL CLI.
package codeql

import (
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"

	"github.com/synt0x-lab/rulemapx/internal/adapter"
	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
)

// Version is the adapter version recorded with every extraction.
const Version = "1"

// packs are the query packs of the bundle, by their directory, with the
// languages they analyze. The repository also has ql and unified, which the
// bundle does not ship.
var packs = []struct {
	dir       string
	languages []string
}{
	{"actions", []string{"github-actions"}},
	{"cpp", []string{"c", "cpp"}},
	{"csharp", []string{"csharp"}},
	{"go", []string{"go"}},
	{"java", []string{"java", "kotlin"}},
	{"javascript", []string{"javascript", "typescript"}},
	{"python", []string{"python"}},
	{"ruby", []string{"ruby"}},
	{"rust", []string{"rust"}},
	{"swift", []string{"swift"}},
}

var notShipped = map[string]bool{"ql": true, "unified": true}

// suites are the configurations; the first one is the default suite of
// every pack.
var suites = []string{"code-scanning", "security-extended", "security-and-quality"}

// Query is the metadata of one .ql file.
type Query struct {
	ID       string
	Name     string
	Line     int // of @id
	packPath string
	meta     map[string]string
	tags     []string
}

// Extract returns one record for every query that reports alerts. Metrics,
// diagnostics and IDE helpers are no rules.
func Extract(rel source.Release, dirs map[string]string) (*adapter.Result, error) {
	pin, err := rel.Pin("codeql")
	if err != nil {
		return nil, err
	}
	dir := dirs[pin.Name]
	if err := checkPacks(dir); err != nil {
		return nil, err
	}
	out := &adapter.Result{Configurations: adapter.NoGaps(suites...), NoMaturity: "the query has no @precision"}
	seen := map[string]string{}
	for _, p := range packs {
		pack := p.dir + "/ql/src"
		def, err := os.ReadFile(filepath.Join(dir, pack, "qlpack.yml")) //nolint:gosec // G304: file of the pinned checkout
		if err != nil {
			return nil, err
		}
		if !strings.Contains(string(def), "\ndefaultSuiteFile: codeql-suites/"+p.dir+"-"+suites[0]+".qls\n") {
			return nil, fmt.Errorf("codeql: %s: %s is not the default suite", pack, suites[0])
		}
		resolved := make([][]step, len(suites))
		for i, s := range suites {
			if resolved[i], err = suite(dir, pack, "codeql-suites/"+p.dir+"-"+s+".qls"); err != nil {
				return nil, fmt.Errorf("codeql: %w", err)
			}
		}
		queries, warnings, err := read(dir, pack)
		if err != nil {
			return nil, err
		}
		out.Warnings = append(out.Warnings, warnings...)
		for _, q := range queries {
			path := pack + "/" + q.packPath
			if other, dup := seen[q.ID]; dup {
				return nil, fmt.Errorf("codeql: %s is defined in %s and %s", q.ID, other, path)
			}
			seen[q.ID] = path
			r := adapter.NewRecord(rel, pin, Version, q.ID, q.Name, path, q.Line)
			r.Languages = p.languages
			cwes, odd := q.cwes()
			for _, t := range odd {
				out.Warnings = append(out.Warnings, fmt.Sprintf("%s: tag %s looks like a CWE but is not in the form external/cwe/cwe-NNN; left out", q.ID, t))
			}
			adapter.SetCWE(&r, "tag", cwes)
			if v, ok := q.meta["precision"]; ok {
				r.Maturity = &v
			}
			for i, s := range suites {
				in, err := selects(resolved[i], q)
				if err != nil {
					return nil, fmt.Errorf("codeql: %s: %w", s, err)
				}
				c := dataset.Configuration{Name: s, Included: &in}
				if i > 0 {
					c.OptIn = s
				}
				r.Configurations = append(r.Configurations, c)
			}
			out.Records = append(out.Records, r)
		}
	}
	adapter.Sort(out.Records)
	return out, nil
}

// checkPacks stops at a pack that is in neither list.
func checkPacks(dir string) error {
	found, err := filepath.Glob(filepath.Join(dir, "*", "ql", "src", "qlpack.yml"))
	if err != nil {
		return err
	}
	known := map[string]bool{}
	for _, p := range packs {
		known[p.dir] = true
	}
	for _, f := range found {
		name := filepath.Base(filepath.Dir(filepath.Dir(filepath.Dir(f))))
		if !known[name] && !notShipped[name] {
			return fmt.Errorf("codeql: query pack %s is not known", name)
		}
	}
	return nil
}

func read(dir, pack string) ([]*Query, []string, error) {
	var out []*Query
	var warnings []string
	root := filepath.Join(dir, filepath.FromSlash(pack))
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() || filepath.Ext(path) != ".ql" {
			return err
		}
		data, err := os.ReadFile(path) //nolint:gosec // G304: file of the pinned checkout
		if err != nil {
			return err
		}
		rel, err := filepath.Rel(root, path)
		if err != nil {
			return err
		}
		q := parse(string(data))
		q.packPath = filepath.ToSlash(rel)
		if !isAlert(q.meta["kind"]) {
			return nil
		}
		if q.ID == "" || q.Name == "" {
			warnings = append(warnings, fmt.Sprintf("%s/%s: alert query without @id or @name; left out", pack, q.packPath))
			return nil
		}
		out = append(out, q)
		return nil
	})
	return out, warnings, err
}

var property = regexp.MustCompile(`^@(\S+)(?:\s+(.*))?$`)

// parse reads the properties of the QLDoc comment a query starts with.
func parse(text string) *Query {
	q := &Query{meta: map[string]string{}}
	start := strings.Index(text, "/**")
	if start < 0 || strings.TrimSpace(strings.TrimPrefix(text[:start], "\ufeff")) != "" {
		return q
	}
	end := strings.Index(text[start:], "*/")
	if end < 0 {
		return q
	}
	key := ""
	line := strings.Count(text[:start], "\n")
	for _, l := range strings.Split(text[start+3:start+end], "\n") {
		line++
		l = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(l), "*"))
		if m := property.FindStringSubmatch(l); m != nil {
			key = m[1]
			if key == "id" {
				q.Line = line
			}
			l = m[2]
		} else if key == "" {
			continue
		}
		if l = strings.TrimSpace(l); l != "" {
			q.meta[key] = strings.TrimSpace(q.meta[key] + " " + l)
		} else if _, ok := q.meta[key]; !ok {
			q.meta[key] = ""
		}
	}
	q.ID, q.Name, q.tags = q.meta["id"], q.meta["name"], strings.Fields(q.meta["tags"])
	return q
}

var cweTag = regexp.MustCompile(`^external/cwe/cwe-(\d+)$`)

func (q *Query) cwes() (ids []int, odd []string) {
	for _, t := range q.tags {
		if m := cweTag.FindStringSubmatch(t); m != nil {
			if id, err := strconv.Atoi(m[1]); err == nil && id > 0 {
				ids = append(ids, id)
				continue
			}
		}
		if strings.Contains(strings.ToLower(t), "cwe") {
			odd = append(odd, t)
		}
	}
	return ids, odd
}
