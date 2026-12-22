# RuleMapX

An open dataset of which rule of which version of a security tool claims to
detect which CWE. Every record is extracted from the tool's own source at a
pinned commit and links to it.

The data is on the [releases page](https://github.com/synt0x-lab/rulemapx/releases),
signed, and in the public domain (CC0). The newest dataset, with the newest
version of every tool, always has the same address:

```sh
curl -LO https://github.com/synt0x-lab/rulemapx/releases/latest/download/rulemapx.json
```

| Tool | Versions | Rules (latest) |
|---|---|---|
| CodeQL (bundled query packs) | 2.27.6, 2.27.7 | 2054 |
| gosec | 2.30.0, 2.31.0 | 63 |
| Bandit | 1.9.4 | 75 |
| ZAP (scan rules of the shipped add-ons, scripts of the API scan) | 2.17.1 | 117 |
| Nuclei templates (engine 3.11.1) | 10.5.3, 10.5.4 | 14426 |

RuleMapX records claims. It does not measure whether a rule finds anything,
and it does not rank tools. It holds facts only (IDs, short names, CWEs,
configuration, links), no rule code or descriptions.

## Files

- `rulemapx.json`: all tools, **each only in its newest version** in the table
  above, one record per rule. The contract is [`schema/rulemapx.schema.json`](schema/rulemapx.schema.json).
- `rulemapx.csv`: the same records as a flat table, one row per record and CWE.
- `<tool>-<version>.json`, for example `gosec-2.31.0.json`: one tool version, in
  the same format as `rulemapx.json` and valid on its own. Every release has this
  file for every version in the table, the newest too. A local build writes it to
  `tools/<tool>/<version>.json`.
- `rulemapx.schema.json`: the schema of this release.
- `SHA256SUMS` and `SHA256SUMS.sigstore.json`: checksums and their signature.
  [Verifying a release](#verifying-a-release) says how to check them.
- `CHANGELOG.md` and `DATA-LICENSE`.

**Looking for a certain version?** Use the file of that version. An older version
is not in `rulemapx.json` and `rulemapx.csv`, and the newest one there is replaced
when a newer one is added. So if you match the findings of a tool, take the file
of the version that ran.

A file must be validated with the schema of its own release: the schema refuses
unknown fields and other schema versions, so a newer file fails against an
older schema even if only a field was added. `schemaVersion` in the file says
which one it needs. The schema of a release is also in this repository under
`schema/` at its tag (`v<datasetVersion>`).

`extractedAt` of a record is when that tool version was first extracted and
stays the same as long as its pinned source does. `generatedAt` is when the
file was built, in a release the time of the tagged commit.

`cwe` always holds what the tool's source states, even if that looks wrong.
A `null` means that a value could not be established or that the tool does not
have it: `maturity` is the precision of a CodeQL query and the status of a ZAP
scan rule; the other tools and ZAP's own scripts state nothing comparable. An empty `cwe` means that the
source states none. An empty `languages` means that the tool tests running
applications.

## Examples

Which rules of the newest tool versions claim to detect CWE-918 in Python?

```sh
jq -r '.records[]
  | select((.cwe | index(918)) and (.languages | index("python")))
  | "\(.tool) \(.toolVersion) \(.ruleId)"' rulemapx.json
```

Does gosec 2.30.0, an older version, run a rule for CWE-89 by default? That needs
the file of the version:

```sh
jq -r '.records[] | select(.cwe | index(89))
  | select(any(.configurations[]; .name == "default" and .included))
  | "\(.ruleId) \(.ruleName)"' gosec-2.30.0.json
```

Which rules of gosec 2.31.0 use a CWE that MITRE advises against?

```sh
jq -r '[.cweCatalog.entries[] | select(.mappingUsage == "Prohibited" or .mappingUsage == "Discouraged") | .id] as $bad
  | .records[] | select(any(.cwe[]; . as $c | $bad | index($c)))
  | "\(.id) \(.cwe)"' gosec-2.31.0.json
```

## Configurations

A tool does not run every rule in every setup. `configurations` lists the named
configurations of the tool version, the same ones in each of its records:

- `included`: whether the rule runs in it. `null` means that this could not be
  established; `reason` then says why.
- `optIn`: the flag, suite or script that selects it. The tool's default has
  none; it is named in `defaultConfiguration` of the tool.

The default is not a recommendation. It is what the tool runs on its own.

Look up the configuration you actually run. One configuration is not always the
default plus something: a flag can also replace the default set.

| Tool | Configurations (default first) |
|---|---|
| CodeQL | `code-scanning`, `security-extended`, `security-and-quality`: the query suites |
| gosec, Bandit | `default` |
| ZAP | `default`: the Default Policy with the shipped add-ons; `baseline`, `api-scan`, `full-scan`: the packaged scan scripts |
| Nuclei | `default`; `headless`, `code`, `dast`, `self-contained`, `global-matchers`, `file`: a scan with that one flag |

### Gaps

The tool entry lists the same `configurations` with their `gaps`: components
for which the records may not describe what runs. Each gap names the
`component` and has a `code`, a `detail` sentence and `evidence` links. What a
gap means depends on its code:

| Code | Meaning |
|---|---|
| `version-not-pinned` | The tool version does not say which version of the component runs, so there is no reproducible source for its rules. The component has no records and is not in `sources`. |
| `updated-at-runtime` | The configuration updates the component before it runs. It has records, but they describe the version in `sources`; a run may use a newer one. |
| `not-extracted` | The tool version pins the version of the component, but RuleMapX does not extract its alerts. The component has no records and is not in `sources`. `alertIds` lists its known alert IDs. |

**A gap is not "no claim".** If a finding comes from a `version-not-pinned` or a
`not-extracted` component, RuleMapX has no claim data for it. Do not count it as
a rule without a CWE. The same holds for every alert ID that has no record,
whether a gap lists it or not: `alertIds` may be incomplete. For an alert ID
with a number added, such as `100000-1`, look up the ID before the dash.

An empty `gaps` list means that no gap is known. Gap codes are as stable as the
anomaly codes below. The text of `detail` may change, so do not parse it: use
`code`, `component` and `alertIds`. The CSV does not contain the gaps.

### Sources and add-on versions

`sources` of a tool lists every repository the records depend on, with its
version and commit. There are several when parts of a tool are released
separately. `kind` says what an entry is:

| Kind | Meaning |
|---|---|
| `tool` | The tool, its engine or its rule set. |
| `add-on` | A separately versioned add-on whose rules have records. |
| `library` | An add-on without rules of its own, from whose code some rules inherit a CWE. |

For a ZAP add-on, `name` is the add-on ID and `version` has the form in which a
running ZAP reports it (`autoupdate/view/installedAddons`), so both can be
compared as plain strings. `ref` is the release tag. ZAP writes a version in
two ways, and this rule turns the one of `main-add-ons.yml`, the tags and the
file names into the one of the API:

- a single number `N` becomes `N.0.0`: `ascanrules-v84` is `84.0.0`;
- a version with three parts stays as it is: `authhelper-v0.44.0` is `0.44.0`.

**Do the records describe my ZAP run?** Take the ID and version of the
installed add-ons from the API of the ZAP that ran the scan:

1. If the version of every `add-on` entry in `sources` is the one of the run,
   the records describe it, and the `updated-at-runtime` gaps do not apply. For
   example, `-silent` turns the updates of the scan scripts off.
2. For an add-on with another version, the records of its rules (those whose
   `source.ref` is the tag of that entry) do not describe the run.
3. A `version-not-pinned` gap does not apply either if its component is not
   installed.
4. A `not-extracted` gap always applies.

Leave `library` entries out of the comparison. The official Docker image of
ZAP 2.17.1 has commonlib 1.45.0 instead of the 1.44.0 that the release lists;
the code from which the rules inherit their CWE is the same in both.

In the CSV, `configurations` names those that run the rule and
`configurations_unknown` those that are `null`.

## Anomalies

`anomalies` lists the places where a tool's own source contradicts itself about
a CWE of the rule. It is not our rating of the tool or the rule. Each entry has
a `code`, the `cwe` it is about, a `detail` sentence and `evidence` links. An
anomaly never changes `cwe`.

| Code | Meaning |
|---|---|
| `cwe-not-emitted` | The source assigns this CWE to the rule, but the tool leaves it out of its findings. |

For example, gosec 2.30.0 maps G710 to CWE-601 in one table, but its internal
list of CWEs has no entry for 601, so G710 findings carry no CWE. If you match
findings by CWE, you can take the missing one from the record.

Codes are stable: within a major schema version a code keeps its meaning and is
not removed or renamed. New ones may be added in a minor version. The text of
`detail` may change, so do not parse it.

An empty list means that no anomaly was found by the checks that exist for the
tool. `cwe-not-emitted` is checked for: gosec.

## New ZAP versions

A new ZAP version can appear here later than new versions of the other tools.
Its rules are spread over add-ons, and a person has to check first which of
them define rules or raise alerts. Until then the dataset has no data for that
version, not even partial data. The versions already reviewed stay unchanged.

## Matching ZAP alerts

A ZAP rule that raises several alerts can add a number to its ID, for example
`100000-1` in `alertRef`. The record is that of the ID before the dash.

100000 and 100001 are no scan rules but scripts that only `zap-api-scan.py`
loads. Their `ruleName` is the name of the script, because 100000 raises two
alerts with different titles. In reports of the official Docker image they are
`100000-1` (client error, 4xx) and `100000-2` (server error, 5xx); both belong
to the record 100000. The script at the release tag, to which the record links,
adds no number, so there both are `100000`.

## What is not covered

- **CodeQL:** only queries that report alerts, not metrics and diagnostics.
  `languages` are those of the query pack, not of the single query. The
  versions 2.27.6 and 2.27.7 were released from the same commit and have the
  same queries.
- **ZAP:** the alerts of the `client`, `graphql` and `websocket` add-ons; they are
  `not-extracted` gaps. The rules 50000 and 50001 run the user's own scripts,
  so they have no CWE of their own.
- **Nuclei:** workflows are left out, they only chain templates. `included` is
  what the engine selects from an intact, official template directory. Tags,
  severities or a missing browser or interpreter can reduce it further.
  Templates that the engine refuses (invalid signature, unknown field) are in
  no configuration.
  The number of selected templates was compared with the number the engine
  loads, for 10.5.3 and 10.5.4. **`code` and `headless` were not compared with a run
  of the engine;** they rest on its source code alone.
- Combinations of flags, and rules written by users.

## CWE catalog

Some tools use CWEs that MITRE has deprecated or advises against. `cweCatalog`
says how MITRE classifies every CWE the records refer to. This is MITRE's
classification, not our rating of the tool or the rule.

- `kind`: `weakness`, `category` or `view`.
- `status`: as MITRE gives it, for example `Deprecated`.
- `mappingUsage`: MITRE's advice on mapping to the CWE: `Allowed`,
  `Allowed-with-Review`, `Discouraged` or `Prohibited`.

All three are `null` if the list does not have the ID. `cweVersion`, `url` and
`sha256` identify the list. The catalog holds no CWE names or descriptions,
because they are MITRE's content; look them up at
[cwe.mitre.org](https://cwe.mitre.org/). The CSV does not contain the catalog.

## Verifying a release

The examples use the version `v0.1.0`. In every command, write the version of the
release that you downloaded instead.

Download the files of the release into one directory, then:

```sh
sha256sum --check SHA256SUMS
cosign verify-blob --bundle SHA256SUMS.sigstore.json \
  --certificate-identity="https://github.com/synt0x-lab/rulemapx/.github/workflows/release.yml@refs/tags/v0.1.0" \
  --certificate-oidc-issuer=https://token.actions.githubusercontent.com SHA256SUMS
```

With only some of the files, use `sha256sum --check --ignore-missing SHA256SUMS`.

The files can also be built again from the tag, byte for byte, with Go 1.27.5:

```sh
git switch --detach v0.1.0
tools/release-assets.sh v0.1.0 /tmp/rulemapx-0.1.0
```

## Building

Needs Go 1.27 and Git. The first build downloads the pinned sources.

```sh
go run ./cmd/rulemapx build -out dist
go run ./cmd/rulemapx validate dist/rulemapx.json
go run ./cmd/rulemapx diff dist/tools/gosec/2.30.0.json dist/tools/gosec/2.31.0.json
go test ./...
```

`build` writes a warning for everything it left out or left null. `diff` lists
the rules that were added or removed and those whose CWE, configurations or
other facts changed between two versions of a tool.

`generatedAt` is the time of the build. If `SOURCE_DATE_EPOCH` is set, it is that
time, and the output is reproducible byte for byte. Releases use the time of
the tagged commit:

```sh
git switch --detach v<datasetVersion>
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct) go run ./cmd/rulemapx build -dataset-version <datasetVersion>
```

## Maintenance

- **Monthly:** the newest stable release of every tool is added. If nothing
  changed, there is no release. A version that a person has to review first can come
  later; for ZAP see above.
- **Published records do not change silently.** The file of a tool
  version stays in every later release, with the same records. `rulemapx.json` and
  `rulemapx.csv` move on to the newest version of each tool. A correction comes with a new dataset version and an entry
  in the [changelog](CHANGELOG.md) that names the rules.
- **Schema:** only the current major version of the schema is maintained. A
  change that can break a reader comes only in a new major version and is
  announced in the changelog of an earlier release.
- **A wrong record?** [Open an issue](https://github.com/synt0x-lab/rulemapx/issues)
  with the `id`, the `toolVersion` and a link to the line in the tool's source.
  If the tool's source itself is wrong, please report it to the tool; `cwe` holds
  what the source states.

## Citing

[CITATION.cff](CITATION.cff) has the citation. Name the dataset version: records
of new tool versions are added every month.

## Licenses

The data is dedicated to the public domain under CC0-1.0
([DATA-LICENSE](DATA-LICENSE)). The code, including the schema, is licensed under
Apache-2.0 ([LICENSE](LICENSE)). CWE is a trademark of The MITRE Corporation.

The facts come from these projects. None of their rule code, queries, templates
or descriptions is in the dataset, and none of them endorses it.

| Project | License |
|---|---|
| [CodeQL queries](https://github.com/github/codeql) | MIT |
| [gosec](https://github.com/securego/gosec) | Apache-2.0 |
| [Bandit](https://github.com/PyCQA/bandit) | Apache-2.0 |
| [ZAP](https://github.com/zaproxy/zaproxy) and its [add-ons](https://github.com/zaproxy/zap-extensions) | Apache-2.0 |
| [Nuclei](https://github.com/projectdiscovery/nuclei) and its [templates](https://github.com/projectdiscovery/nuclei-templates) | MIT |
