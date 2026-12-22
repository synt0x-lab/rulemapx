#!/usr/bin/env bash
# Builds the release files of the checked-out commit into a directory.
#
#   tools/release-assets.sh v1.0.0 bin/release/assets
#
# generatedAt is the time of the commit, so anyone can build the same bytes
# from the tag. A release has no directories, so tools/<tool>/<version>.json
# becomes <tool>-<version>.json.
set -euo pipefail

tag=${1:?tag}
assets=${2:?directory}
if [[ -n $(git status --porcelain) ]]; then
	echo "release-assets: the working tree differs from the commit" >&2
	exit 1
fi
SOURCE_DATE_EPOCH=$(git log -1 --format=%ct)
export SOURCE_DATE_EPOCH

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$assets"
if [[ -n $(ls -A "$assets") ]]; then
	echo "release-assets: $assets is not empty" >&2
	exit 1
fi
go build -o "$work/rulemapx" ./cmd/rulemapx
"$work/rulemapx" build -out "$work/dist" -dataset-version "${tag#v}"
mv "$work/dist/rulemapx.json" "$work/dist/rulemapx.csv" "$assets/"
for file in "$work"/dist/tools/*/*.json; do
	tool=$(basename "$(dirname "$file")")
	mv "$file" "$assets/$tool-$(basename "$file")"
done
"$work/rulemapx" validate "$assets"/*.json
cp schema/rulemapx.schema.json CHANGELOG.md DATA-LICENSE "$assets/"
