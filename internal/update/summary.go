package update

import (
	"fmt"
	"regexp"
	"strings"

	"github.com/synt0x-lab/rulemapx/internal/adapter/zap"
	"github.com/synt0x-lab/rulemapx/internal/source"
)

// GitHub refuses a pull request text of more than 65536 characters.
const (
	maxDiff         = 9000
	maxWarnings     = 2000
	maxZAP          = 14000
	maxReason       = 1500
	linesPerSection = 25
)

type addition struct {
	source.Entry
	records int
}

// summary is the text of the pull request.
type summary struct {
	notices []string
	rows    []string
	details []string
	zap     string
	added   []addition
	diffs   map[string]string // full diffs by file name
}

func title(tool string) string {
	return map[string]string{
		"codeql": "CodeQL", "gosec": "gosec", "bandit": "Bandit", "zap": "ZAP", "nuclei": "Nuclei templates",
	}[tool]
}

func (s *summary) unchanged(tool, version string) { s.row(tool, version, version, "no new version") }

func (s *summary) row(tool, last, latest, result string) {
	s.rows = append(s.rows, fmt.Sprintf("| %s | %s | %s | %s |", title(tool), last, latest, result))
}

// notice is something a person has to act on. The reason can quote upstream
// text, so it stands in a code block.
func (s *summary) notice(text, reason string) {
	if reason != "" {
		text += "\n\n" + fence(clip(reason, maxReason))
	}
	s.notices = append(s.notices, text)
}

func (s *summary) diff(tool, last, version, diff string, warnings []string) {
	if s.diffs == nil {
		s.diffs = map[string]string{}
	}
	name := tool + "-" + version + ".diff.txt"
	s.diffs[name] = diff
	text := fmt.Sprintf("## %s %s → %s\n\n<details><summary>Changes</summary>\n\n%s\n\n</details>\n",
		title(tool), last, version, fence(clip(shorten(diff), maxDiff)))
	if len(warnings) > 0 {
		all := strings.Join(warnings, "\n")
		s.diffs[tool+"-"+version+".warnings.txt"] = all + "\n"
		text += fmt.Sprintf("\n<details><summary>Warnings of the extraction (%d)</summary>\n\n%s\n\n</details>\n",
			len(warnings), fence(clip(all, maxWarnings)))
	}
	s.details = append(s.details, text)
}

func (s *summary) String() string {
	var b strings.Builder
	for _, n := range s.notices {
		b.WriteString("> [!IMPORTANT]\n")
		for line := range strings.Lines(n) {
			b.WriteString(strings.TrimRight("> "+line, " \n") + "\n")
		}
		b.WriteString("\n")
	}
	b.WriteString("| Tool | Newest in the dataset | Newest release | Result |\n|---|---|---|---|\n")
	b.WriteString(strings.Join(s.rows, "\n") + "\n\n")
	b.WriteString("For versions that wait for a review, `task reviewed` says what to check and how to take one out. The full diffs are in the artifact `update` of the workflow run.\n")
	for _, d := range s.details {
		b.WriteString("\n" + d)
	}
	if s.zap != "" {
		b.WriteString("\n" + s.zap)
	}
	return b.String()
}

// shorten keeps the first lines of every section of a diff, so that a long
// list of new rules does not hide the changed ones after it.
func shorten(diff string) string {
	var out []string
	n, hidden := 0, 0
	flush := func() {
		if hidden > 0 {
			out = append(out, fmt.Sprintf("  ... and %d more", hidden))
		}
		n, hidden = 0, 0
	}
	for _, line := range strings.Split(strings.TrimRight(diff, "\n"), "\n") {
		if !strings.HasPrefix(line, "  ") {
			flush()
			out = append(out, line)
			continue
		}
		if n++; n > linesPerSection {
			hidden++
			continue
		}
		if r := []rune(line); len(r) > 200 {
			line = string(r[:200]) + "..."
		}
		out = append(out, line)
	}
	flush()
	return strings.Join(out, "\n")
}

// clip cuts at the end of a line.
func clip(text string, limit int) string {
	if len(text) <= limit {
		return text
	}
	cut := strings.LastIndexByte(text[:limit], '\n')
	if cut < 0 {
		return strings.ToValidUTF8(text[:limit], "") + " ..."
	}
	return text[:cut] + "\n... cut, see the artifact of the workflow run"
}

var backticks = regexp.MustCompile("`{3,}")

// fence puts upstream text into a code block that it cannot close.
func fence(text string) string {
	mark := "```"
	for _, run := range backticks.FindAllString(text, -1) {
		if len(run) >= len(mark) {
			mark = run + "`"
		}
	}
	return mark + "text\n" + strings.TrimRight(text, "\n") + "\n" + mark
}

// zapText is the material for a review. It proposes no review entry.
func zapText(version, commit string, p *zap.Preparation) string {
	var b strings.Builder
	fmt.Fprintf(&b, "ZAP %s, commit %s, compared with %s\n", version, commit, p.Previous)
	list := func(heading string, changes []zap.AddOnChange) {
		fmt.Fprintf(&b, "\n%s (%d)\n", heading, len(changes))
		for _, c := range changes {
			versions := c.To
			if c.From != "" {
				versions = c.From + " -> " + c.To
			}
			fmt.Fprintf(&b, "  %s %s (%s)", c.ID, versions, c.Role)
			if c.Role != "no rules" {
				// These need a pin.
				fmt.Fprintf(&b, " %s %s", c.Tag, c.Commit)
			}
			b.WriteString("\n")
		}
	}
	list("New add-ons", p.Added)
	fmt.Fprintf(&b, "\nRemoved add-ons (%d)\n", len(p.Removed))
	for _, r := range p.Removed {
		fmt.Fprintf(&b, "  %s\n", r)
	}
	list("Add-ons with another version", p.Changed)

	// Of an add-on with records the adapter reads the rules itself; only
	// what is new there matters. Of the others everything does.
	fmt.Fprint(&b, "\nSigns of rules and alerts in versions nobody has reviewed\n+ is new since the previous version of the add-on\n")
	for _, c := range append(append([]zap.AddOnChange{}, p.Added...), p.Changed...) {
		var lines []string
		same := 0
		for _, s := range c.Signs {
			mark := " "
			if s.New {
				mark = "+"
			} else if c.Role == "has records" {
				same++
				continue
			}
			lines = append(lines, fmt.Sprintf("  %s %s: %s", mark, s.What, s.Path))
		}
		if len(c.Signs) == 0 {
			continue
		}
		fmt.Fprintf(&b, "\n%s %s (%s)\n", c.ID, c.To, c.Role)
		if same > 0 {
			fmt.Fprintf(&b, "    %d known ones\n", same)
		}
		for _, l := range lines {
			b.WriteString(l + "\n")
		}
	}
	return "## ZAP " + version + ": material for the review\n\n" + fence(clip(b.String(), maxZAP)) + "\n"
}
