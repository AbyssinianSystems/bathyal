#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Fetch the SQLite amalgamation (public domain) into build/sqlite, for the M3
# workload test tests/programs/sqlite.c. The version and its SHA3-256, as
# published on https://www.sqlite.org/download.html, are pinned here.
set -euo pipefail

version=3550000
year=2026
sha3=d1ae05ff834bde94ce8d795034d3727ea12fae09711b96703539ba580b824214

root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/build/sqlite"
if [ -f "$out/.version" ] && [ "$(cat "$out/.version")" = "$version" ]; then
    exit 0
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
zip="sqlite-amalgamation-$version.zip"
curl -fsSL -o "$tmp/$zip" "https://www.sqlite.org/$year/$zip"
got=$(python3 -c 'import hashlib, sys; print(hashlib.sha3_256(open(sys.argv[1], "rb").read()).hexdigest())' "$tmp/$zip")
if [ "$got" != "$sha3" ]; then
    echo "SHA3-256 mismatch for $zip: got $got" >&2
    exit 1
fi
(cd "$tmp" && unzip -q "$zip")
rm -rf "$out"
mkdir -p "$out"
cp "$tmp/sqlite-amalgamation-$version"/{shell.c,sqlite3.c,sqlite3.h,sqlite3ext.h} "$out/"
echo "$version" >"$out/.version"
echo "fetched SQLite $version into build/sqlite"
