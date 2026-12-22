#!/usr/bin/env bash
# Turns the "## [Unreleased]" section of CHANGELOG.md into the section of a
# release, dated today, puts an empty "## [Unreleased]" above it, and sets the
# version and date in CITATION.cff.
#
#   tools/release-prepare.sh v1.0.0
#
# Only for releases (vX.Y.Z): a pre-release takes its notes from
# "## [Unreleased]" as it is. The changelog stays untouched if the version
# already has a section or "## [Unreleased]" is missing or empty. Nothing is
# committed.
set -euo pipefail

tag=${1:?tag}
changelog=${2:-CHANGELOG.md}
if [[ ! $tag =~ ^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$ ]]; then
	echo "release-prepare: $tag is not vX.Y.Z (a pre-release needs no preparation)" >&2
	exit 1
fi
version=${tag#v}
if grep -qF "## [$version]" "$changelog"; then
	echo "release-prepare: $changelog already has a '## [$version]' section" >&2
	exit 1
fi
# The notes of a pre-release are the Unreleased section; this fails if it is
# missing or empty.
"$(dirname "$0")/release-notes.sh" "$tag-check" "$changelog" >/dev/null

heading="## [$version] - $(date +%F)"
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
awk -v h="$heading" '
	!done && $0 == "## [Unreleased]" { print; print ""; print h; done = 1; next }
	{ print }
' "$changelog" >"$tmp"
cat "$tmp" >"$changelog"
citation=$(dirname "$changelog")/CITATION.cff
sed -i -e '/^version: /d' -e '/^date-released: /d' "$citation"
printf 'version: %s\ndate-released: %s\n' "$version" "${heading##* - }" >>"$citation"
echo "$changelog: '## [Unreleased]' is now '$heading', $citation has the version; review and commit both"
