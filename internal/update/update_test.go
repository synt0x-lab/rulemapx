package update

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/synt0x-lab/rulemapx/internal/adapter/zap"
	"github.com/synt0x-lab/rulemapx/internal/build"
	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
)

const commit = "0123456789012345678901234567890123456789"

// fake has no news; a test changes what it needs.
func fake(t *testing.T) (*Options, map[string]string) {
	t.Helper()
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "internal/source"), 0o750); err != nil {
		t.Fatal(err)
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{
		"README.md": string(readme), "CHANGELOG.md": "# Changelog\n\n## [Unreleased]\n\n- Before.\n\n## [0.1.0] - 2026-01-01\n",
	} {
		if err := os.WriteFile(filepath.Join(root, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	latest := map[string]string{engineReleasedIn: "v" + source.Newest("nuclei").Pins[1].Version}
	for tool, repo := range releasedIn {
		latest[repo] = "v" + source.Newest(tool).Version
	}
	return &Options{
		Root: root, Out: filepath.Join(root, "out"), Now: time.Date(2027, 1, 3, 0, 0, 0, 0, time.UTC),
		Latest: func(_ context.Context, repo string) (string, error) { return latest[repo], nil },
		Tags: func(_ context.Context, _ string) (map[string]string, error) {
			return map[string]string{"v99.0.0": commit, "99.0.0": commit, "codeql-cli/v99.0.0": commit, "v98.0.0": commit}, nil
		},
		Build: func(_ context.Context, r source.Release) (*dataset.Dataset, []string, error) {
			yes := true
			c := dataset.Configuration{Name: "default", Included: &yes}
			if r.Version == "99.0.0" {
				c.Included, c.Reason = nil, "Not ```` reviewed."
			}
			return &dataset.Dataset{
				Tools:   []dataset.Tool{{Tool: r.Tool, ToolVersion: r.Version, RecordCount: 1}},
				Records: []dataset.Record{{RuleID: "R1", Configurations: []dataset.Configuration{c}}},
			}, nil, nil
		},
		PrepareZAP: func(_ context.Context, _, _ string) (*zap.Preparation, error) {
			return &zap.Preparation{Previous: "2.17.1", Added: []zap.AddOnChange{{
				ID: "newrules", To: "1.0.0", Role: "new", Tag: "newrules-v1", Commit: commit,
				Signs: []zap.Sign{{What: "rule class", Path: "A.java", New: true}},
			}}}, nil
		},
	}, latest
}

func run(t *testing.T, o *Options) (bool, string) {
	t.Helper()
	news, err := Run(t.Context(), *o)
	if err != nil {
		t.Fatal(err)
	}
	text, err := os.ReadFile(filepath.Join(o.Out, "summary.md"))
	if err != nil {
		t.Fatal(err)
	}
	return news, string(text)
}

func has(t *testing.T, text string, parts ...string) {
	t.Helper()
	for _, p := range parts {
		if !strings.Contains(text, p) {
			t.Errorf("no %q in\n%s", p, text)
		}
	}
}

// published has the versions of a tool in the form of the README table. The
// tests read the real README and pin table, so they must not name a version:
// the next update would break them.
func published(tool string) string {
	var out []string
	for _, r := range source.Releases {
		if r.Tool == tool {
			out = append(out, r.Version)
		}
	}
	return strings.Join(out, ", ")
}

func file(t *testing.T, o *Options, name string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(o.Root, name)) //nolint:gosec // G304: temporary directory
	if errors.Is(err, os.ErrNotExist) {
		return ""
	}
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}

func TestNoNews(t *testing.T) {
	o, latest := fake(t)
	latest["securego/gosec"] = "v1.0.0" // an older one is no news either
	if news, text := run(t, o); news || strings.Contains(text, "[!IMPORTANT]") {
		t.Errorf("news without a new version:\n%s", text)
	}
	if file(t, o, "internal/source/releases.json") != "" {
		t.Error("the pin table was written")
	}
}

// TestNewZAP is the decision of the maintainer: only the new ZAP version is
// left out, it is said at the top, and the other tools are updated.
func TestNewZAP(t *testing.T) {
	o, latest := fake(t)
	latest["zaproxy/zaproxy"] = "v99.0.0"
	latest["github/codeql-cli-binaries"] = "v98.0.0"
	o.Tags = func(context.Context, string) (map[string]string, error) {
		return map[string]string{"v99.0.0": commit, "codeql-cli/v98.0.0": commit}, nil
	}
	news, text := run(t, o)
	if !news || !strings.HasPrefix(text, "> [!IMPORTANT]\n> **ZAP 99.0.0 released, waiting for review.**") {
		t.Errorf("news %t, text\n%s", news, text)
	}
	has(t, text, "| CodeQL | "+source.Newest("codeql").Version+" | 98.0.0 | added, 1 records |", "newrules 1.0.0 (new) newrules-v1 "+commit, "+ rule class: A.java")
	table := file(t, o, "internal/source/releases.json")
	has(t, table, `"version": "98.0.0"`)
	if strings.Contains(table, "zap") || strings.Contains(table, "99.0.0") {
		t.Errorf("ZAP is in the pin table:\n%s", table)
	}
}

func TestZAPPreparationFails(t *testing.T) {
	o, latest := fake(t)
	latest["zaproxy/zaproxy"] = "v99.0.0"
	o.PrepareZAP = func(context.Context, string, string) (*zap.Preparation, error) { return nil, errors.New("odd list") }
	news, text := run(t, o)
	if !news {
		t.Error("no news")
	}
	has(t, text, "ZAP 99.0.0 released, waiting for review", "could not be prepared", "odd list")
}

func TestUnreviewedVersion(t *testing.T) {
	o, latest := fake(t)
	latest["PyCQA/bandit"] = "99.0.0"
	latest["projectdiscovery/nuclei-templates"] = "v99.0.0"
	latest[engineReleasedIn] = "v98.0.0"
	_, text := run(t, o)
	has(t, text, "**Manual check needed: Bandit 99.0.0.** Until then `included` is null",
		"*Every version reviewed* is red. That is on purpose: do not merge", "Check that _get_filter",
		"**Manual check needed: Nuclei engine 98.0.0 (templates 99.0.0).**",
		"> Then add the engine version to reviewed")
	has(t, file(t, o, "README.md"), "| Bandit | "+published("bandit")+", 99.0.0 | 1 |",
		"| Nuclei templates (engine 98.0.0) | "+published("nuclei")+", 99.0.0 | 1 |")
	has(t, file(t, o, "CHANGELOG.md"), "## [Unreleased]\n\n- Added Bandit 99.0.0: 1 rules.\n- Added Nuclei templates 99.0.0 with engine 98.0.0: 1 rules.\n- Before.\n\n## [0.1.0]")
}

// TestRefusedVersion: one tool the adapter cannot read does not stop the
// others, and none of its data gets in.
func TestRefusedVersion(t *testing.T) {
	o, latest := fake(t)
	latest["securego/gosec"] = "v99.0.0"
	latest["PyCQA/bandit"] = "99.0.0"
	fine := o.Build
	o.Build = func(ctx context.Context, r source.Release) (*dataset.Dataset, []string, error) {
		if r.Tool == "gosec" && r.Version == "99.0.0" {
			return nil, nil, errors.New("rule list has another form")
		}
		return fine(ctx, r)
	}
	_, text := run(t, o)
	has(t, text, "**gosec 99.0.0 released, left out.**", "rule list has another form", "| Bandit | "+source.Newest("bandit").Version+" | 99.0.0 | added")
	if table := file(t, o, "internal/source/releases.json"); strings.Count(table, "99.0.0") != 1 {
		t.Errorf("pin table:\n%s", table)
	}
}

// TestOtherNull: a null that no review can fill asks for none.
func TestOtherNull(t *testing.T) {
	o, latest := fake(t)
	latest["github/codeql-cli-binaries"] = "v99.0.0"
	if _, text := run(t, o); strings.Contains(text, "Manual check") || !strings.Contains(text, "| 99.0.0 | added") {
		t.Errorf("got\n%s", text)
	}
}

// TestFence: upstream text cannot close its code block.
func TestFence(t *testing.T) {
	if got, want := fence("a ```` b"), "`````text\na ```` b\n`````"; got != want {
		t.Errorf("got %q, want %q", got, want)
	}
}

func TestOddTag(t *testing.T) {
	o, latest := fake(t)
	latest["securego/gosec"] = "v3.0.0-rc.1"
	if _, err := Run(t.Context(), *o); err == nil {
		t.Error("a pre-release was accepted")
	}
}

// TestLongSummary: GitHub refuses a text above 65536 characters.
func TestLongSummary(t *testing.T) {
	long := "x 1 -> 2: 1 -> 2 records\n\nAdded (9999)\n" + strings.Repeat("  "+strings.Repeat("y", 400)+"\n", 9999) + "\nRemoved (1)\n  gone\n"
	short := shorten(long)
	has(t, short, "... and 9974 more", "Removed (1)\n  gone")
	var s summary
	for _, tool := range source.Tools {
		s.notice("**x**", strings.Repeat("reason\n", 9999))
		s.diff(tool, "1", "2", long, []string{strings.Repeat("w\n", 99999)})
	}
	s.zap = zapText("1", commit, &zap.Preparation{Removed: strings.Split(strings.Repeat("gone,", 9999), ",")})
	if n := len([]rune(s.String())); n > 65536 {
		t.Errorf("%d characters", n)
	}
	if s.diffs["zap-2.diff.txt"] != long {
		t.Error("the full diff was cut")
	}
}

// TestREADMETable compares the table with the dataset, and the pin table with
// the form in which the update writes it.
func TestREADMETable(t *testing.T) {
	cache, err := source.CacheDir()
	if err != nil {
		t.Fatal(err)
	}
	readme, err := os.ReadFile("../../README.md")
	if err != nil {
		t.Fatal(err)
	}
	var last []source.Release
	for _, tool := range source.Tools {
		last = append(last, source.Newest(tool))
	}
	d, _, err := build.Run(t.Context(), build.Options{DatasetVersion: "0.0.0-test", Time: time.Unix(0, 0), Cache: cache, Releases: last})
	if err != nil {
		t.Fatal(err)
	}
	for i, tool := range source.Tools {
		var versions []string
		for _, r := range source.Releases {
			if r.Tool == tool {
				versions = append(versions, r.Version)
			}
		}
		engine := ""
		if tool == "nuclei" {
			engine = last[i].Pins[1].Version
		}
		if row := Row(tool, engine, versions, d.Tools[i].RecordCount); !strings.Contains(string(readme), "\n"+row+"\n") {
			t.Errorf("README.md has no line\n%s", row)
		}
	}
	entries, err := source.Entries()
	if err != nil {
		t.Fatal(err)
	}
	got, err := source.EncodeEntries(entries)
	if err != nil {
		t.Fatal(err)
	}
	want, err := os.ReadFile("../source/releases.json")
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != string(want) {
		t.Error("releases.json is not in the form in which the update writes it")
	}
}
