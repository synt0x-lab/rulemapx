package source

import (
	"bytes"
	_ "embed"
	"encoding/json"
	"fmt"
	"slices"

	"github.com/synt0x-lab/rulemapx/internal/dataset"
)

const (
	apache2 = "Apache-2.0"
	mit     = "MIT"

	zapRepo           = "https://github.com/zaproxy/zaproxy"
	zapExtensionsRepo = "https://github.com/zaproxy/zap-extensions"
)

// Tools are the tools of the dataset, in the order of the output.
var Tools = []string{"codeql", "gosec", "bandit", "zap", "nuclei"}

// Entry is a tool version in releases.json, the part of the pin table that
// the monthly update extends. ZAP is not in it: a person adds its versions
// to zapReleases, together with the review of the add-ons.
type Entry struct {
	Tool    string `json:"tool"`
	Version string `json:"version"`
	Commit  string `json:"commit"`
	// Engine decides which Nuclei templates run; only nuclei has it.
	Engine      *Engine `json:"engine,omitempty"`
	ExtractedAt string  `json:"extractedAt"`
}

// Engine is a pinned version of the Nuclei engine.
type Engine struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
}

//go:embed releases.json
var releasesJSON []byte

// Releases are the tool versions of the dataset, in the order of the output.
var Releases = mustReleases()

func mustReleases() []Release {
	entries, err := Entries()
	if err != nil {
		panic(err) // the file is part of the program and tested
	}
	var out []Release
	for _, tool := range Tools {
		if tool == "zap" {
			out = append(out, zapReleases...)
			continue
		}
		for _, e := range entries {
			if e.Tool == tool {
				r, err := e.Release()
				if err != nil {
					panic(err)
				}
				out = append(out, r)
			}
		}
	}
	return out
}

// Entries returns the content of releases.json.
func Entries() ([]Entry, error) {
	dec := json.NewDecoder(bytes.NewReader(releasesJSON))
	dec.DisallowUnknownFields()
	var out []Entry
	if err := dec.Decode(&out); err != nil {
		return nil, fmt.Errorf("releases.json: %w", err)
	}
	for _, e := range out {
		if !slices.Contains(Tools, e.Tool) || (e.Tool == "nuclei") != (e.Engine != nil) {
			return nil, fmt.Errorf("releases.json: unexpected entry %s %s", e.Tool, e.Version)
		}
	}
	return out, nil
}

// EncodeEntries returns entries in the form of releases.json, grouped by tool.
func EncodeEntries(entries []Entry) ([]byte, error) {
	sorted := slices.Clone(entries)
	slices.SortStableFunc(sorted, func(a, b Entry) int {
		return slices.Index(Tools, a.Tool) - slices.Index(Tools, b.Tool)
	})
	b, err := json.MarshalIndent(sorted, "", "  ")
	return append(b, '\n'), err
}

// Release adds what all versions of a tool have in common.
func (e Entry) Release() (Release, error) {
	pin := Pin{Name: e.Tool, Kind: dataset.KindTool, Version: e.Version, Commit: e.Commit}
	r := Release{Tool: e.Tool, Version: e.Version, ExtractedAt: e.ExtractedAt}
	switch e.Tool {
	case "codeql":
		pin.License, pin.Repo, pin.Tag = mit, "https://github.com/github/codeql", "codeql-cli/v"+e.Version
		pin.Paths = []string{
			"/*/ql/src/**/*.ql", "/*/ql/src/codeql-suites/", "/*/ql/src/qlpack.yml", "/misc/suite-helpers/",
		}
	case "gosec":
		pin.License, pin.Repo, pin.Tag = apache2, "https://github.com/securego/gosec", "v"+e.Version
	case "bandit":
		pin.License, pin.Repo, pin.Tag = apache2, "https://github.com/PyCQA/bandit", e.Version
		pin.Paths = []string{"/bandit/", "/setup.cfg"}
	case "nuclei":
		if e.Engine == nil {
			return Release{}, fmt.Errorf("nuclei %s: no engine", e.Version)
		}
		// The version of the templates is the tool version.
		pin.Name = "nuclei-templates"
		pin.License, pin.Repo, pin.Tag = mit, "https://github.com/projectdiscovery/nuclei-templates", "v"+e.Version
		r.Pins = []Pin{pin, {
			Name: "nuclei", Kind: dataset.KindTool, Version: e.Engine.Version, License: mit,
			Repo: "https://github.com/projectdiscovery/nuclei", Tag: "v" + e.Engine.Version, Commit: e.Engine.Commit,
			Paths: []string{"/pkg/templates/capability.go", "/pkg/keys/nuclei.crt", "/nuclei-jsonschema.json"},
		}}
		return r, nil
	default:
		return Release{}, fmt.Errorf("no pins for %s", e.Tool)
	}
	r.Pins = []Pin{pin}
	return r, nil
}

var zapReleases = []Release{
	{
		Tool: "zap", Version: "2.17.1", ExtractedAt: "2026-12-22T05:42:00Z",
		Pins: []Pin{
			{
				Name: "zaproxy", Kind: dataset.KindTool, Version: "2.17.1", License: apache2,
				Repo: zapRepo, Tag: "v2.17.1", Commit: "4e3ddc14f423d433dccc6ebd81c474beb3f8078c",
				Paths: []string{
					"/docker/*.py", "/docker/policies/", "/docker/scripts/scripts/httpsender/", "/zap/src/main/main-add-ons.yml",
					"/zap/src/main/java/org/parosproxy/paros/core/scanner/Abstract*Plugin.java",
					"/zap/src/main/java/org/zaproxy/zap/extension/pscan/PluginPassiveScanner.java",
				},
			},
			// The versions are those of main-add-ons.yml, in the form ZAP
			// reports them; the adapter checks that.
			addOn("ascanrules", "84.0.0", "ascanrules-v84", "06c3ade40fcc51a85d1227734c64451b95794ba2"),
			addOn("pscanrules", "79.0.0", "pscanrules-v79", "a53d011037bff9059a18dc851d2974a57cdfcbd7"),
			addOn("domxss", "24.0.0", "domxss-v24", "a09a409c3fc13f06063f5ebb0d70940e79d0401e"),
			addOn("retire", "0.69.0", "retire-v0.69.0", "0bed26716c630507b900e46e53c07d1e486a9ca5"),
			addOn("soap", "32.0.0", "soap-v32", "ff6b60bb3b96521bbace0fda49e43f4e0f85a89e"),
			addOn("authhelper", "0.44.0", "authhelper-v0.44.0", "a0e8474f32a87cf971951c8c838953c459c7117a"),
			addOn("openapi", "58.0.0", "openapi-v58", "ff6b60bb3b96521bbace0fda49e43f4e0f85a89e"),
			addOn("pscan", "0.6.0", "pscan-v0.6.0", "edad2323431a8dec407d46129fedc74fd30d3ba6"),
			addOn("scripts", "45.20.0", "scripts-v45.20.0", "5e7e93d2c600a8a1341f287fa3db5b277bad61ad"),
			library("commonlib", "1.44.0", "commonlib-v1.44.0", "03a03eb34db2c4ccec61c2a434d6fab298311a25"),
		},
		NotExtracted: []Pin{
			addOn("client", "0.35.0", "client-v0.35.0", "44fce0f1ce646733dfbfe1a58f347a37283e5595"),
			addOn("graphql", "0.35.0", "graphql-v0.35.0", "06c3ade40fcc51a85d1227734c64451b95794ba2"),
			addOn("websocket", "38.0.0", "websocket-v38", "53e5ef907655a9a79171a37db6dac96745bf409c"),
		},
	},
}

func addOn(id, version, tag, commit string) Pin {
	return Pin{
		Name: id, Kind: dataset.KindAddOn, Version: version, License: apache2,
		Repo: zapExtensionsRepo, Tag: tag, Commit: commit,
		Paths: []string{"/addOns/" + id + "/*.gradle.kts", "/addOns/" + id + "/src/main/**/*.java", "/addOns/" + id + "/src/main/**/Messages.properties", "/addOns/" + id + "/src/main/zapHomeFiles/scripts/"},
	}
}

func library(id, version, tag, commit string) Pin {
	p := addOn(id, version, tag, commit)
	p.Kind = dataset.KindLibrary
	return p
}

// ZAPCore pins a ZAP release without its add-ons, to prepare a review.
func ZAPCore(version, commit string) Pin {
	p := zapReleases[len(zapReleases)-1].Pins[0]
	p.Version, p.Tag, p.Commit = version, "v"+version, commit
	return p
}

// ZAPAddOn pins an add-on that no release of the table has, and returns the
// directory of its sources. A few add-ons have a repository of their own.
func ZAPAddOn(repo, id, version, tag, commit string) (Pin, string) {
	p := addOn(id, version, tag, commit)
	if repo == zapExtensionsRepo {
		return p, "addOns/" + id + "/src/main"
	}
	p.Repo = repo
	p.Paths = []string{"/src/main/**/*.java", "/src/main/zapHomeFiles/scripts/"}
	return p, "src/main"
}
