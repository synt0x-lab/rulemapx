// Command rulemapx builds, validates and compares RuleMapX datasets.
package main

import (
	"context"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strconv"
	"time"

	"github.com/synt0x-lab/rulemapx/internal/build"
	"github.com/synt0x-lab/rulemapx/internal/dataset"
	"github.com/synt0x-lab/rulemapx/internal/source"
	"github.com/synt0x-lab/rulemapx/internal/update"
)

const usage = `usage:
  rulemapx build [-out dir] [-dataset-version x.y.z]
  rulemapx validate file.json...
  rulemapx diff old.json new.json
  rulemapx reviewed
  rulemapx update [-root dir] [-out dir]`

var errUsage = errors.New("wrong arguments")

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	if err := run(ctx, os.Args[1:]); err != nil && !errors.Is(err, flag.ErrHelp) {
		fmt.Fprintln(os.Stderr, "rulemapx:", err)
		if errors.Is(err, errUsage) {
			fmt.Fprintln(os.Stderr, usage)
		}
		os.Exit(1)
	}
}

func run(ctx context.Context, args []string) error {
	if len(args) == 0 {
		return errUsage
	}
	switch args[0] {
	case "build":
		return runBuild(ctx, args[1:])
	case "validate":
		return runValidate(args[1:])
	case "diff":
		return runDiff(args[1:])
	case "reviewed":
		if len(args) != 1 {
			return errUsage
		}
		if err := build.CheckReviewed(source.Releases); err != nil {
			return err
		}
		fmt.Printf("%d tool versions, all reviewed\n", len(source.Releases))
		return nil
	case "update":
		return runUpdate(ctx, args[1:])
	default:
		return errUsage
	}
}

func runBuild(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("build", flag.ContinueOnError)
	out := fs.String("out", "dist", "output directory")
	version := fs.String("dataset-version", "0.0.0-dev", "version of the dataset")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errUsage
	}
	when, err := buildTime(time.Now())
	if err != nil {
		return err
	}
	cache, err := source.CacheDir()
	if err != nil {
		return err
	}
	d, warnings, err := build.Run(ctx, build.Options{DatasetVersion: *version, Time: when, Cache: cache})
	if err != nil {
		return err
	}
	for _, w := range warnings {
		fmt.Fprintln(os.Stderr, "warning:", w)
	}
	files, err := build.Files(d)
	if err != nil {
		return err
	}
	for name, data := range files {
		path := filepath.Join(*out, filepath.FromSlash(name))
		if err := os.MkdirAll(filepath.Dir(path), 0o750); err != nil {
			return err
		}
		if err := os.WriteFile(path, data, 0o644); err != nil { //nolint:gosec // G306: published file
			return err
		}
	}
	fmt.Printf("%s: %d tool versions, %d records\n", *out, len(d.Tools), len(d.Records))
	return nil
}

// buildTime is generatedAt: the clock, or for a reproducible build the commit
// time in SOURCE_DATE_EPOCH. There is no flag for it on purpose, and a time in
// the future is refused, because it cannot be either of the two.
func buildTime(now time.Time) (time.Time, error) {
	epoch := os.Getenv("SOURCE_DATE_EPOCH")
	if epoch == "" {
		return now, nil
	}
	sec, err := strconv.ParseInt(epoch, 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("SOURCE_DATE_EPOCH: %w", err)
	}
	at := time.Unix(sec, 0)
	if at.After(now) {
		return time.Time{}, fmt.Errorf("SOURCE_DATE_EPOCH: %s is in the future", at.UTC().Format(time.RFC3339))
	}
	return at, nil
}

// runUpdate changes the working tree of this repository. The last line of the
// output says whether there is anything for a pull request.
func runUpdate(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("update", flag.ContinueOnError)
	root := fs.String("root", ".", "root of this repository")
	out := fs.String("out", "bin/update", "directory for the summary and the full diffs")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return errUsage
	}
	cache, err := source.CacheDir()
	if err != nil {
		return err
	}
	o := update.Options{Root: *root, Out: *out, Cache: cache, Now: time.Now()}
	o.Defaults()
	news, err := update.Run(ctx, o)
	if err != nil {
		return err
	}
	fmt.Printf("news=%t\n", news)
	return nil
}

func runValidate(files []string) error {
	if len(files) == 0 {
		return errUsage
	}
	for _, name := range files {
		data, err := os.ReadFile(name) //nolint:gosec // G304: command-line path
		if err != nil {
			return err
		}
		if err := dataset.Validate(data); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		fmt.Printf("%s: valid\n", name)
	}
	return nil
}

func runDiff(files []string) error {
	if len(files) != 2 {
		return errUsage
	}
	var sides [2]*dataset.Dataset
	for i, name := range files {
		data, err := os.ReadFile(name) //nolint:gosec // G304: command-line path
		if err != nil {
			return err
		}
		if err := dataset.Validate(data); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
		sides[i] = &dataset.Dataset{}
		if err := json.Unmarshal(data, sides[i]); err != nil {
			return fmt.Errorf("%s: %w", name, err)
		}
	}
	text, err := dataset.Diff(sides[0], sides[1])
	if err != nil {
		return err
	}
	fmt.Print(text)
	return nil
}
