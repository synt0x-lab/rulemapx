#!/usr/bin/env bash
# Prints the release notes of a tag from CHANGELOG.md and checks the tag.
#
#   tools/release-notes.sh v1.0.0-rc.1 > notes.md
#
# Tags are vX.Y.Z or vX.Y.Z-<pre-release> (Semantic Versioning, no build
# metadata). A pre-release takes the "## [Unreleased]" section; a release
# takes "## [X.Y.Z] - YYYY-MM-DD", which must carry a valid date. A missing
# or empty section stops the release, and so does a CITATION.cff with another
# version.
set -euo pipefail

tag=${1:?tag}
changelog=${2:-CHANGELOG.md}
semver='^v(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)(-[0-9A-Za-z-]+(\.[0-9A-Za-z-]+)*)?$'
if [[ ! $tag =~ $semver ]]; then
	echo "release-notes: $tag is not vX.Y.Z[-pre-release]" >&2
	exit 1
fi
version=${tag#v}
if [[ $version == *-* ]]; then
	heading='## [Unreleased]'
else
	line=$(grep -E "^## \[${version//./\\.}\] - [0-9]{4}-[0-9]{2}-[0-9]{2}$" "$changelog" || true)
	if [[ -z $line ]]; then
		echo "release-notes: no '## [$version] - YYYY-MM-DD' section in $changelog" >&2
		echo "release-notes: to make it from '## [Unreleased]', run: task release:prepare VERSION=$tag" >&2
		exit 1
	fi
	date -d "${line##* - }" +%F >/dev/null 2>&1 || {
		echo "release-notes: invalid date in '$line'" >&2
		exit 1
	}
	citation=$(dirname "$changelog")/CITATION.cff
	if ! grep -qxF "version: $version" "$citation" || ! grep -qxF "date-released: ${line##* - }" "$citation"; then
		echo "release-notes: $citation does not have version $version, released ${line##* - }" >&2
		exit 1
	fi
	heading=$line
fi
notes=$(awk -v h="$heading" '
	$0 == h { on = 1; next }
	on && /^## / { exit }
	on && /^\[[^]]+\]: / { exit }
	on { print }
' "$changelog" | sed -e '/./,$!d' | sed -e :a -e '/^\n*$/{$d;N;ba' -e '}')
if [[ -z ${notes//[[:space:]]/} ]]; then
	echo "release-notes: the section '$heading' is missing or empty" >&2
	exit 1
fi
printf '%s\n' "$notes"
