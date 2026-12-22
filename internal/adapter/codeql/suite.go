package codeql

import (
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"

	"go.yaml.in/yaml/v3"
)

const helpersDir = "misc/suite-helpers"

// step is one include or exclude of a suite. A query matches if it matches
// every constraint; a constraint matches if one of its values does.
type step struct {
	include     bool
	constraints map[string][]string
}

// suite resolves a .qls file of a pack to its steps. The file must start from
// all queries of the pack. An instruction it does not know is an error.
func suite(dir, pack, file string) ([]step, error) {
	raw, err := instructions(filepath.Join(dir, pack, file))
	if err != nil {
		return nil, err
	}
	var steps []step
	started := false
	for _, in := range raw {
		if in.Queries != "" {
			if in.Queries != "." || started {
				return nil, fmt.Errorf("%s: %s: unexpected queries instruction", pack, file)
			}
			started = true
			continue
		}
		more, err := in.steps(dir, pack, 0)
		if err != nil {
			return nil, fmt.Errorf("%s: %s: %w", pack, file, err)
		}
		if len(more) > 0 && !started {
			return nil, fmt.Errorf("%s: %s: filter before queries", pack, file)
		}
		steps = append(steps, more...)
	}
	if len(steps) == 0 {
		return nil, fmt.Errorf("%s: %s: no filters", pack, file)
	}
	return steps, nil
}

type instruction struct {
	Description string            `yaml:"description"`
	Queries     string            `yaml:"queries"`
	Apply       string            `yaml:"apply"`
	From        string            `yaml:"from"`
	Include     map[string]values `yaml:"include"`
	Exclude     map[string]values `yaml:"exclude"`
}

// values is a scalar or a list of scalars.
type values []string

func (v *values) UnmarshalYAML(n *yaml.Node) error {
	if n.Kind == yaml.ScalarNode {
		*v = values{n.Value}
		return nil
	}
	return n.Decode((*[]string)(v))
}

func instructions(path string) ([]instruction, error) {
	f, err := os.Open(path) //nolint:gosec // G304: file of the pinned checkout
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	dec := yaml.NewDecoder(f)
	dec.KnownFields(true)
	var out []instruction
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return out, nil
}

func (in instruction) steps(dir, pack string, depth int) ([]step, error) {
	set := 0
	for _, present := range []bool{in.Description != "", in.Apply != "", in.Include != nil, in.Exclude != nil} {
		if present {
			set++
		}
	}
	if set != 1 || in.Queries != "" || (in.From != "" && in.Apply == "") || depth > 5 {
		return nil, fmt.Errorf("unexpected instruction %+v", in)
	}
	switch {
	case in.Include != nil:
		return checked(step{true, plain(in.Include)})
	case in.Exclude != nil:
		return checked(step{false, plain(in.Exclude)})
	case in.Apply == "":
		return nil, nil
	}
	// Without from, the path is relative to the pack. Inside a helper file
	// it is relative to the helpers.
	base := pack
	switch in.From {
	case "codeql/suite-helpers":
		base = helpersDir
	case "":
	default:
		return nil, fmt.Errorf("apply from unknown pack %s", in.From)
	}
	raw, err := instructions(filepath.Join(dir, base, in.Apply))
	if err != nil {
		return nil, err
	}
	var out []step
	for _, next := range raw {
		more, err := next.steps(dir, base, depth+1)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", in.Apply, err)
		}
		out = append(out, more...)
	}
	return out, nil
}

func plain(m map[string]values) map[string][]string {
	out := map[string][]string{}
	for k, v := range m {
		out[k] = v
	}
	return out
}

// checked refuses constraints whose meaning is not implemented.
func checked(s step) ([]step, error) {
	for key, want := range s.constraints {
		switch key {
		case "kind", "precision", "problem.severity", "id", "deprecated", "query path", "tags contain":
		default:
			return nil, fmt.Errorf("unknown constraint %q", key)
		}
		for _, v := range want {
			if _, err := matchValue(v, ""); err != nil {
				return nil, err
			}
		}
	}
	return []step{s}, nil
}

// selects reports whether a suite runs a query. The last step that matches
// decides; without one, a suite whose first filter is an include has nothing.
func selects(steps []step, q *Query) (bool, error) {
	in := !steps[0].include
	for _, s := range steps {
		ok, err := s.matches(q)
		if err != nil {
			return false, err
		}
		if ok {
			in = s.include
		}
	}
	return in, nil
}

func (s step) matches(q *Query) (bool, error) {
	for key, want := range s.constraints {
		var have []string
		switch key {
		case "query path":
			have = []string{q.packPath}
		case "tags contain":
			have = q.tags
		default:
			if v, ok := q.meta[key]; ok {
				have = []string{v}
			}
		}
		hit := false
		for _, w := range want {
			for _, h := range have {
				ok, err := matchValue(w, h)
				if err != nil {
					return false, err
				}
				hit = hit || ok
			}
		}
		if !hit {
			return false, nil
		}
	}
	return true, nil
}

// matchValue compares literally, or as a regular expression that may match
// anywhere if the value is enclosed in slashes.
func matchValue(want, have string) (bool, error) {
	if len(want) < 2 || !strings.HasPrefix(want, "/") || !strings.HasSuffix(want, "/") {
		return want == have, nil
	}
	expr := strings.ReplaceAll(want[1:len(want)-1], `\/`, "/")
	re, err := regexp.Compile(expr)
	if err != nil {
		return false, fmt.Errorf("pattern %s: %w", want, err)
	}
	return re.MatchString(have), nil
}

var alertKinds = []string{"problem", "path-problem", "alert", "path-alert"}

func isAlert(kind string) bool { return slices.Contains(alertKinds, kind) }
