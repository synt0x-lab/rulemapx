package source

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// localRepo makes a repository with an annotated tag v1 and returns its pin.
func localRepo(t *testing.T) Pin {
	t.Helper()
	repo := t.TempDir()
	run := func(args ...string) string {
		t.Helper()
		out, err := git(t.Context(), repo, args...)
		if err != nil {
			t.Fatal(err)
		}
		return out
	}
	run("init", "--quiet")
	if err := os.WriteFile(filepath.Join(repo, "a.txt"), []byte("a\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(repo, "b.md"), []byte("b\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	run("config", "uploadpack.allowFilter", "true")
	run("add", ".")
	run("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "commit.gpgsign=false", "commit", "--quiet", "-m", "a")
	run("-c", "user.name=t", "-c", "user.email=t@example.invalid", "-c", "tag.gpgsign=false", "tag", "-a", "v1", "-m", "v1")
	return Pin{Name: "demo", Version: "1", Repo: repo, Tag: "v1", Commit: run("rev-parse", "HEAD")}
}

func TestFetch(t *testing.T) {
	pin, cache := localRepo(t), t.TempDir()
	dir, err := Fetch(t.Context(), pin, cache)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := Fetch(t.Context(), pin, cache); err != nil {
		t.Fatalf("clean cache refused: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "a.txt"), []byte("changed\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Fetch(t.Context(), pin, cache); err == nil {
		t.Fatal("modified cache accepted")
	}
}

// TestFetchSelectedPaths covers what the large repositories need: only the
// selected files are there, and the checkout still counts as clean.
func TestFetchSelectedPaths(t *testing.T) {
	pin, cache := localRepo(t), t.TempDir()
	pin.Paths = []string{"/*.txt"}
	dir, err := Fetch(t.Context(), pin, cache)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "a.txt")); err != nil {
		t.Error(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "b.md")); err == nil {
		t.Error("file outside the selection was checked out")
	}
	if _, err := Fetch(t.Context(), pin, cache); err != nil {
		t.Errorf("clean cache refused: %v", err)
	}
}

func TestPermalink(t *testing.T) {
	p := Pin{Repo: "https://example.invalid/r", Commit: "abc"}
	if got, want := p.Permalink("a b/c+d.js", 3), "https://example.invalid/r/blob/abc/a%20b/c+d.js#L3"; got != want {
		t.Errorf("got %s, want %s", got, want)
	}
}

// TestPins checks the table itself.
func TestPins(t *testing.T) {
	seen := map[string]bool{}
	for _, r := range Releases {
		key := r.Tool + " " + r.Version
		if seen[key] {
			t.Errorf("%s is listed twice", key)
		}
		seen[key] = true
		if _, err := Lookup(r.Tool, r.Version); err != nil {
			t.Error(err)
		}
		for _, p := range r.Pins {
			if len(p.Commit) != 40 || p.License == "" || p.Kind == "" || p.Tag == "" {
				t.Errorf("%s: incomplete pin %+v", key, p)
			}
		}
	}
}

func TestFetchRefusesMovedTag(t *testing.T) {
	pin := localRepo(t)
	pin.Commit = strings.Repeat("0", 40)
	_, err := Fetch(t.Context(), pin, t.TempDir())
	if err == nil || !strings.Contains(err.Error(), "pinned") {
		t.Fatalf("got %v, want a pin mismatch", err)
	}
}

func TestCompare(t *testing.T) {
	if Compare("2.9.0", "2.10.0") >= 0 || Compare("3.0.0", "2.99.99") <= 0 || Compare("1.2.3", "1.2.3") != 0 {
		t.Error("versions are not compared as numbers")
	}
}
