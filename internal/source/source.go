// Package source fetches tool sources at pinned commits.
package source

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Release is one tool version with every source its records depend on.
type Release struct {
	Tool    string
	Version string
	// ExtractedAt is when this version was first extracted, in RFC 3339 UTC.
	// It changes only together with a commit of Pins.
	ExtractedAt string
	Pins        []Pin
	// NotExtracted are components of the release without records. They are
	// no sources of the dataset; the adapter reads them to describe the gap.
	NotExtracted []Pin
}

// Pin identifies the exact source of one component of a tool version.
type Pin struct {
	Name    string
	Kind    string // a dataset.Kind constant
	Version string
	License string // SPDX identifier
	Repo    string // https URL without a trailing slash or .git
	Tag     string
	Commit  string // full SHA the tag must resolve to
	// Paths limits the checkout to these gitignore-style patterns. Empty
	// means the whole tree.
	Paths []string
}

// Lookup returns the release of a tool version.
func Lookup(tool, version string) (Release, error) {
	for _, r := range Releases {
		if r.Tool == tool && r.Version == version {
			return r, r.Check()
		}
	}
	return Release{}, fmt.Errorf("no pinned source for %s %s", tool, version)
}

// Newest returns the release of a tool with the highest version.
func Newest(tool string) Release {
	var last Release
	for _, r := range Releases {
		if r.Tool == tool && (last.Version == "" || Compare(r.Version, last.Version) > 0) {
			last = r
		}
	}
	return last
}

// Compare orders two versions of the form X.Y.Z.
func Compare(a, b string) int {
	return slices.CompareFunc(strings.Split(a, "."), strings.Split(b, "."), func(p, q string) int {
		m, _ := strconv.Atoi(p)
		n, _ := strconv.Atoi(q)
		return m - n
	})
}

// Check makes sure the release has a valid time of extraction.
func (r Release) Check() error {
	if _, err := time.Parse(time.RFC3339, r.ExtractedAt); err != nil {
		return fmt.Errorf("%s %s: ExtractedAt: %w", r.Tool, r.Version, err)
	}
	return nil
}

// Pin returns the pin of a component; a missing one is an error of the table.
func (r Release) Pin(name string) (Pin, error) {
	for _, p := range r.Pins {
		if p.Name == name {
			return p, nil
		}
	}
	return Pin{}, fmt.Errorf("%s %s has no source %s", r.Tool, r.Version, name)
}

// FetchAll returns the checkouts of all components of a release by name.
func FetchAll(ctx context.Context, r Release, cache string) (map[string]string, error) {
	pins := slices.Concat(r.Pins, r.NotExtracted)
	dirs := make([]string, len(pins))
	errs := make([]error, len(pins))
	var wg sync.WaitGroup
	slots := make(chan struct{}, 4)
	for i, p := range pins {
		wg.Go(func() {
			slots <- struct{}{}
			defer func() { <-slots }()
			dirs[i], errs[i] = Fetch(ctx, p, cache)
		})
	}
	wg.Wait()
	out := map[string]string{}
	for i, p := range pins {
		out[p.Name] = dirs[i]
	}
	return out, errors.Join(errs...)
}

// Permalink returns the URL of a line of a file at the pinned commit.
func (p Pin) Permalink(path string, line int) string {
	return fmt.Sprintf("%s/blob/%s/%s#L%d", p.Repo, p.Commit, (&url.URL{Path: path}).EscapedPath(), line)
}

// CacheDir is where checkouts are kept: $RULEMAPX_CACHE or the user cache.
func CacheDir() (string, error) {
	if dir := os.Getenv("RULEMAPX_CACHE"); dir != "" {
		return filepath.Abs(dir)
	}
	dir, err := os.UserCacheDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(dir, "rulemapx"), nil
}

// Fetch returns a checkout of the pinned commit, from the cache if it is
// there. It fails if the tag no longer resolves to the pinned commit.
func Fetch(ctx context.Context, p Pin, cache string) (string, error) {
	// Two tags can point to one commit; each gets its own checkout, so that
	// each tag is checked.
	dir := filepath.Join(cache, "src", p.Name, strings.ReplaceAll(p.Tag, "/", "-")+"-"+p.Commit)
	if len(p.Paths) > 0 {
		// Another selection of files is another checkout.
		sum := sha256.Sum256([]byte(strings.Join(p.Paths, "\n")))
		dir += "-" + hex.EncodeToString(sum[:4])
	}
	if _, err := os.Stat(dir); err == nil {
		return dir, verifyCheckout(ctx, dir, p.Commit)
	} else if !errors.Is(err, fs.ErrNotExist) {
		return "", err
	}
	parent := filepath.Dir(dir)
	if err := os.MkdirAll(parent, 0o750); err != nil {
		return "", err
	}
	tmp, err := os.MkdirTemp(parent, ".fetch-")
	if err != nil {
		return "", err
	}
	defer func() { _ = os.RemoveAll(tmp) }()

	if _, err := git(ctx, tmp, "init", "--quiet"); err != nil {
		return "", err
	}
	fetch := []string{"fetch", "--quiet", "--depth=1", "--no-tags"}
	remote := p.Repo
	if len(p.Paths) > 0 {
		// Blobs outside the selection are never downloaded. That needs a
		// configured remote, from which the checkout gets the others.
		remote = "origin"
		fetch = append(fetch, "--filter=blob:none")
		for _, args := range [][]string{
			{"remote", "add", remote, p.Repo},
			append([]string{"sparse-checkout", "set", "--no-cone"}, p.Paths...),
		} {
			if _, err := git(ctx, tmp, args...); err != nil {
				return "", err
			}
		}
	}
	if _, err := git(ctx, tmp, append(fetch, remote, "refs/tags/"+p.Tag)...); err != nil {
		return "", err
	}
	got, err := git(ctx, tmp, "rev-parse", "FETCH_HEAD^{commit}")
	if err != nil {
		return "", err
	}
	if got != p.Commit {
		return "", fmt.Errorf("%s: tag %s is commit %s, pinned %s", p.Repo, p.Tag, got, p.Commit)
	}
	if _, err := git(ctx, tmp, "checkout", "--quiet", "--detach", p.Commit); err != nil {
		return "", err
	}
	if err := os.Rename(tmp, dir); err != nil {
		if _, statErr := os.Stat(dir); statErr == nil {
			// Another fetch of the same commit was faster.
			return dir, verifyCheckout(ctx, dir, p.Commit)
		}
		return "", err
	}
	return dir, nil
}

// verifyCheckout makes sure a cached checkout is the commit, unmodified.
func verifyCheckout(ctx context.Context, dir, commit string) error {
	head, err := git(ctx, dir, "rev-parse", "HEAD")
	if err != nil {
		return err
	}
	status, err := git(ctx, dir, "status", "--porcelain", "--ignored")
	if err != nil {
		return err
	}
	if head != commit || status != "" {
		return fmt.Errorf("cached checkout %s is not a clean copy of %s; delete it and retry", dir, commit)
	}
	return nil
}

// Tags returns the commit of every tag of a repository.
func Tags(ctx context.Context, repo string) (map[string]string, error) {
	out, err := git(ctx, os.TempDir(), "ls-remote", "--tags", repo)
	if err != nil {
		return nil, err
	}
	tags := map[string]string{}
	for line := range strings.Lines(out) {
		commit, ref, _ := strings.Cut(strings.TrimSpace(line), "\t")
		name := strings.TrimPrefix(ref, "refs/tags/")
		// An annotated tag has a second line with the commit it points to.
		if tag, peeled := strings.CutSuffix(name, "^{}"); peeled || tags[name] == "" {
			tags[tag] = commit
		}
	}
	return tags, nil
}

func git(ctx context.Context, dir string, args ...string) (string, error) {
	args = append([]string{"-c", "core.hooksPath=/dev/null", "-c", "core.autocrlf=false"}, args...)
	cmd := exec.CommandContext(ctx, "git", args...) //nolint:gosec // G204: arguments come from the pin table
	cmd.Dir = dir
	// The --git-dir discovery must not leave the checkout.
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0", "GIT_CEILING_DIRECTORIES="+filepath.Dir(dir))
	var stderr strings.Builder
	cmd.Stderr = &stderr
	out, err := cmd.Output()
	if err != nil {
		return "", fmt.Errorf("git %s: %w: %s", args[4], err, strings.TrimSpace(stderr.String()))
	}
	return strings.TrimSpace(string(out)), nil
}
