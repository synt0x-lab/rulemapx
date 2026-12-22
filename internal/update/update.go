// Package update looks for new tool versions once a month, adds them to the
// pin table and writes the text of the pull request.
//
// It adds nothing it cannot extract. What needs a person is said at the top
// of the text: a new ZAP version, a version whose configurations nobody has
// reviewed, and one that the adapter refuses.
package update

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/synt0x-lab/rulemapx/internal/adapter/zap"
	"github.com/synt0x-lab/rulemapx/internal/build"
	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
)

// The repository whose newest stable release is the version of a tool.
var releasedIn = map[string]string{
	"codeql": "github/codeql-cli-binaries",
	"gosec":  "securego/gosec",
	"bandit": "PyCQA/bandit",
	"nuclei": "projectdiscovery/nuclei-templates",
	"zap":    "zaproxy/zaproxy",
}

const engineReleasedIn = "projectdiscovery/nuclei"

// Options of an update.
type Options struct {
	Root  string // of the repository; its files are changed
	Out   string // directory for summary.md and the full diffs
	Cache string
	Now   time.Time
	// Latest returns the tag of the newest stable release of a repository.
	Latest func(ctx context.Context, repo string) (string, error)
	// Tags returns the commit of every tag of a repository URL.
	Tags func(ctx context.Context, repo string) (map[string]string, error)
	// Build extracts one release.
	Build func(ctx context.Context, r source.Release) (*dataset.Dataset, []string, error)
	// PrepareZAP collects what the review of a new ZAP version needs.
	PrepareZAP func(ctx context.Context, version, commit string) (*zap.Preparation, error)
}

// Defaults sets the functions that use the network.
func (o *Options) Defaults() {
	o.Latest, o.Tags = latestRelease, source.Tags
	o.Build = func(ctx context.Context, r source.Release) (*dataset.Dataset, []string, error) {
		return build.Run(ctx, build.Options{
			DatasetVersion: "0.0.0-update", Time: o.Now, Cache: o.Cache, Releases: []source.Release{r},
		})
	}
	o.PrepareZAP = func(ctx context.Context, version, commit string) (*zap.Preparation, error) {
		return zap.Prepare(ctx, version, commit, o.Cache)
	}
}

// Run reports whether there is anything for a pull request.
func Run(ctx context.Context, o Options) (bool, error) {
	entries, err := source.Entries()
	if err != nil {
		return false, err
	}
	var s summary
	for _, tool := range source.Tools {
		last := source.Newest(tool)
		tag, err := o.Latest(ctx, releasedIn[tool])
		if err != nil {
			return false, fmt.Errorf("%s: %w", tool, err)
		}
		version := strings.TrimPrefix(tag, "v")
		if !stable.MatchString(version) {
			return false, fmt.Errorf("%s: the newest release has the tag %q, which is no version", tool, tag)
		}
		if source.Compare(version, last.Version) <= 0 {
			s.unchanged(tool, last.Version)
			continue
		}
		if tool == "zap" {
			if err := o.newZAP(ctx, &s, version); err != nil {
				return false, err
			}
			continue
		}
		e := source.Entry{Tool: tool, Version: version, ExtractedAt: o.Now.UTC().Truncate(time.Second).Format(time.RFC3339)}
		if tool == "nuclei" {
			engine, err := o.Latest(ctx, engineReleasedIn)
			if err != nil {
				return false, fmt.Errorf("nuclei engine: %w", err)
			}
			e.Engine = &source.Engine{Version: strings.TrimPrefix(engine, "v")}
			if !stable.MatchString(e.Engine.Version) {
				return false, fmt.Errorf("nuclei engine: the newest release has the tag %q, which is no version", engine)
			}
		}
		added, err := o.newVersion(ctx, &s, last, e)
		if err != nil {
			return false, err
		}
		if added != nil {
			entries = append(entries, *added)
		}
	}
	if err := os.MkdirAll(o.Out, 0o750); err != nil {
		return false, err
	}
	for name, text := range s.diffs {
		if err := write(filepath.Join(o.Out, name), []byte(text)); err != nil {
			return false, err
		}
	}
	if err := write(filepath.Join(o.Out, "summary.md"), []byte(s.String())); err != nil {
		return false, err
	}
	if len(s.added) > 0 {
		return true, o.writeRepository(entries, s.added)
	}
	return len(s.notices) > 0, nil
}

// newVersion extracts a version and compares it with the last one. It
// returns nil if the version is left out.
func (o Options) newVersion(ctx context.Context, s *summary, last source.Release, e source.Entry) (*source.Entry, error) {
	r, err := e.Release()
	if err != nil {
		return nil, err
	}
	leftOut := func(reason string) {
		s.notice(fmt.Sprintf("**%s %s released, left out.** No data of it is in this pull request; the versions already in the dataset stay unchanged.", title(e.Tool), e.Version), reason)
		s.row(e.Tool, last.Version, e.Version, "left out")
	}
	for i := range r.Pins {
		p := &r.Pins[i]
		tags, err := o.Tags(ctx, p.Repo)
		if err != nil {
			return nil, err
		}
		if p.Commit = tags[p.Tag]; p.Commit == "" {
			leftOut(fmt.Sprintf("%s has no tag %s.", p.Repo, p.Tag))
			return nil, nil
		}
	}
	e.Commit = r.Pins[0].Commit
	if e.Engine != nil {
		e.Engine.Commit = r.Pins[1].Commit
	}
	before, _, err := o.Build(ctx, last)
	if err != nil {
		// The last version was fine before, so this is no matter of the new one.
		return nil, err
	}
	after, warnings, err := o.Build(ctx, r)
	if err != nil {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		leftOut(err.Error())
		return nil, nil
	}
	diff, err := dataset.Diff(before, after)
	if err != nil {
		return nil, err
	}
	if v := build.Unreviewed(r); v != nil {
		s.notice(fmt.Sprintf("**Manual check needed: %s.** Until then `included` is null in its records, and the check *Every version reviewed* is red. "+
			"That is on purpose: do not merge before the review. If it takes longer, take this version out of the pull request, so that the other tools can be updated.",
			v.What), "Check "+v.Check+".\nThen "+v.Then+".")
	}
	s.row(e.Tool, last.Version, e.Version, fmt.Sprintf("added, %d records", len(after.Records)))
	s.diff(e.Tool, last.Version, e.Version, diff, warnings)
	s.added = append(s.added, addition{e, len(after.Records)})
	return &e, nil
}

func (o Options) newZAP(ctx context.Context, s *summary, version string) error {
	last := source.Newest("zap")
	s.row("zap", last.Version, version, "waiting for review")
	core := last.Pins[0]
	tags, err := o.Tags(ctx, core.Repo)
	if err != nil {
		return err
	}
	const text = "**ZAP %s released, waiting for review.** No data of it is in this pull request; ZAP %s stays unchanged. "
	commit := tags["v"+version]
	if commit == "" {
		s.notice(fmt.Sprintf(text+"The review could not be prepared.", version, last.Version), core.Repo+" has no tag v"+version+".")
		return nil
	}
	p, err := o.PrepareZAP(ctx, version, commit)
	if err != nil {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		s.notice(fmt.Sprintf(text+"The review could not be prepared.", version, last.Version), err.Error())
		return nil
	}
	s.notice(fmt.Sprintf(text+"The material for the review is below.", version, last.Version), "")
	s.zap = zapText(version, commit, p)
	return nil
}

// writeRepository changes the pin table, the README and the changelog.
func (o Options) writeRepository(entries []source.Entry, added []addition) error {
	table, err := source.EncodeEntries(entries)
	if err != nil {
		return err
	}
	readme, err := os.ReadFile(filepath.Join(o.Root, "README.md")) //nolint:gosec // G304: file of this repository
	if err != nil {
		return err
	}
	changelog, err := os.ReadFile(filepath.Join(o.Root, "CHANGELOG.md")) //nolint:gosec // G304: file of this repository
	if err != nil {
		return err
	}
	var lines []string
	for _, a := range added {
		var versions []string
		for _, e := range entries {
			if e.Tool == a.Tool {
				versions = append(versions, e.Version)
			}
		}
		engine := ""
		if a.Engine != nil {
			engine = a.Engine.Version
		}
		if readme, err = setRow(readme, Row(a.Tool, engine, versions, a.records)); err != nil {
			return err
		}
		line := fmt.Sprintf("- Added %s %s: %d rules.", title(a.Tool), a.Version, a.records)
		if a.Engine != nil {
			line = fmt.Sprintf("- Added Nuclei templates %s with engine %s: %d rules.", a.Version, engine, a.records)
		}
		lines = append(lines, line)
	}
	const heading = "## [Unreleased]\n"
	if bytes.Count(changelog, []byte(heading)) != 1 {
		return errors.New("CHANGELOG.md has no '## [Unreleased]'")
	}
	head, rest, _ := strings.Cut(string(changelog), heading)
	rest = strings.TrimLeft(rest, "\n")
	if !strings.HasPrefix(rest, "- ") {
		rest = "\n" + rest
	}
	changelog = []byte(head + heading + "\n" + strings.Join(lines, "\n") + "\n" + rest)
	for name, data := range map[string][]byte{
		"internal/source/releases.json": table, "README.md": readme, "CHANGELOG.md": changelog,
	} {
		if err := write(filepath.Join(o.Root, filepath.FromSlash(name)), data); err != nil {
			return err
		}
	}
	return nil
}

// Row is the line of a tool in the table of the README.
func Row(tool, engine string, versions []string, records int) string {
	label := map[string]string{
		"codeql": "CodeQL (bundled query packs)",
		"gosec":  "gosec",
		"bandit": "Bandit",
		"zap":    "ZAP (scan rules of the shipped add-ons, scripts of the API scan)",
		"nuclei": "Nuclei templates (engine " + engine + ")",
	}[tool]
	return fmt.Sprintf("| %s | %s | %d |", label, strings.Join(versions, ", "), records)
}

// setRow replaces the line with the same tool, whatever its version is.
func setRow(readme []byte, row string) ([]byte, error) {
	start, _, _ := strings.Cut(row, " (")
	if first, _, ok := strings.Cut(row[2:], " |"); ok && !strings.Contains(first, "(") {
		start = "| " + first + " |"
	}
	lines := strings.Split(string(readme), "\n")
	for i, l := range lines {
		// The table of the versions is the first one with these labels.
		if strings.HasPrefix(l, start) {
			lines[i] = row
			return []byte(strings.Join(lines, "\n")), nil
		}
	}
	return nil, fmt.Errorf("README.md has no row %q", start)
}

func write(path string, data []byte) error {
	return os.WriteFile(path, data, 0o644) //nolint:gosec // G306: published file
}

var stable = regexp.MustCompile(`^\d{1,9}\.\d{1,9}\.\d{1,9}$`)

// latestRelease asks GitHub for the release marked as latest, which is never
// a draft or a pre-release.
func latestRelease(ctx context.Context, repo string) (string, error) {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://api.github.com/repos/"+repo+"/releases/latest", nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/vnd.github+json")
	if token := os.Getenv("GITHUB_TOKEN"); token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		return "", err
	}
	defer func() { _ = resp.Body.Close() }()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("latest release of %s: %s", repo, resp.Status)
	}
	var release struct {
		TagName string `json:"tag_name"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&release); err != nil {
		return "", err
	}
	return release.TagName, nil
}
