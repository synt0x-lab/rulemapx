package dataset

import (
	"errors"
	"fmt"
	"slices"
	"strings"
)

// Diff describes what changed between two versions of one tool. Both
// datasets must hold one tool version, like the files under tools/.
func Diff(before, after *Dataset) (string, error) {
	if len(before.Tools) != 1 || len(after.Tools) != 1 {
		return "", errors.New("diff needs two files with one tool version each, as under tools/")
	}
	a, b := before.Tools[0], after.Tools[0]
	if a.Tool != b.Tool {
		return "", fmt.Errorf("diff of different tools: %s and %s", a.Tool, b.Tool)
	}
	var out strings.Builder
	section := func(title string, lines []string) {
		if len(lines) > 0 {
			fmt.Fprintf(&out, "\n%s (%d)\n  %s\n", title, len(lines), strings.Join(lines, "\n  "))
		}
	}
	fmt.Fprintf(&out, "%s %s -> %s: %d -> %d records\n", a.Tool, a.ToolVersion, b.ToolVersion, a.RecordCount, b.RecordCount)
	section("Sources", diffSources(a.Sources, b.Sources))
	section("Gaps", diffGaps(a.Configurations, b.Configurations))

	old := map[string]Record{}
	for _, r := range before.Records {
		old[r.RuleID] = r
	}
	var added, removed, names, cwes, configurations, maturity, languages, anomalies []string
	for _, r := range after.Records {
		o, ok := old[r.RuleID]
		if !ok {
			added = append(added, describe(r))
			continue
		}
		delete(old, r.RuleID)
		change := func(list *[]string, was, is string) {
			if was != is {
				*list = append(*list, fmt.Sprintf("%s: %s -> %s", r.RuleID, was, is))
			}
		}
		change(&names, o.RuleName, r.RuleName)
		change(&cwes, cweList(o.CWE), cweList(r.CWE))
		change(&configurations, membership(o), membership(r))
		change(&maturity, orNone(o.Maturity), orNone(r.Maturity))
		change(&languages, strings.Join(o.Languages, ","), strings.Join(r.Languages, ","))
		change(&anomalies, codes(o), codes(r))
	}
	for _, r := range before.Records {
		if _, gone := old[r.RuleID]; gone {
			removed = append(removed, describe(r))
		}
	}
	section("Added", added)
	section("Removed", removed)
	section("CWE changed", cwes)
	section("Configurations changed", configurations)
	section("Name changed", names)
	section("Maturity changed", maturity)
	section("Languages changed", languages)
	section("Anomalies changed", anomalies)
	if strings.Count(out.String(), "\n") == 1 {
		out.WriteString("\nNo differences.\n")
	}
	return out.String(), nil
}

func diffSources(a, b []ToolSource) []string {
	var out []string
	find := func(list []ToolSource, name string) *ToolSource {
		if i := slices.IndexFunc(list, func(s ToolSource) bool { return s.Name == name }); i >= 0 {
			return &list[i]
		}
		return nil
	}
	for _, s := range a {
		switch n := find(b, s.Name); {
		case n == nil:
			out = append(out, "- "+s.Name+" "+s.Version)
		case n.Version != s.Version || n.Commit != s.Commit:
			out = append(out, fmt.Sprintf("%s %s (%.12s) -> %s (%.12s)", s.Name, s.Version, s.Commit, n.Version, n.Commit))
		}
	}
	for _, s := range b {
		if find(a, s.Name) == nil {
			out = append(out, "+ "+s.Name+" "+s.Version)
		}
	}
	return out
}

func diffGaps(a, b []ToolConfiguration) []string {
	list := func(cs []ToolConfiguration) []string {
		var out []string
		for _, c := range cs {
			for _, g := range c.Gaps {
				line := c.Name + " " + g.Code + " " + g.Component
				if len(g.AlertIDs) > 0 {
					line += " " + strings.Join(g.AlertIDs, ",")
				}
				out = append(out, line)
			}
		}
		return out
	}
	was, is := list(a), list(b)
	var out []string
	for _, g := range was {
		if !slices.Contains(is, g) {
			out = append(out, "- "+g)
		}
	}
	for _, g := range is {
		if !slices.Contains(was, g) {
			out = append(out, "+ "+g)
		}
	}
	return out
}

func describe(r Record) string {
	return fmt.Sprintf("%s %q %s", r.RuleID, r.RuleName, cweList(r.CWE))
}

func cweList(ids []int) string {
	if len(ids) == 0 {
		return "no CWE"
	}
	out := make([]string, len(ids))
	for i, id := range ids {
		out[i] = fmt.Sprintf("CWE-%d", id)
	}
	return strings.Join(out, ",")
}

// membership names the configurations that run the rule; "?" marks unknown.
func membership(r Record) string {
	var out []string
	for _, c := range r.Configurations {
		switch {
		case c.Included == nil:
			out = append(out, c.Name+"?")
		case *c.Included:
			out = append(out, c.Name)
		}
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ",")
}

func codes(r Record) string {
	var out []string
	for _, a := range r.Anomalies {
		out = append(out, fmt.Sprintf("%s(CWE-%d)", a.Code, a.CWE))
	}
	if len(out) == 0 {
		return "none"
	}
	return strings.Join(out, ",")
}

func orNone(s *string) string {
	if s == nil {
		return "none"
	}
	return *s
}
