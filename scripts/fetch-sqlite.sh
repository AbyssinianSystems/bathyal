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
# The zip is kept in build/sqlite-cache (CI caches that directory) and its hash
# is checked every run, so a cached or partial download is never trusted.
cache="$root/build/sqlite-cache"
zip="sqlite-amalgamation-$version.zip"
mkdir -p "$cache"
if [ ! -f "$cache/$zip" ]; then
    curl -fsSL -o "$cache/$zip.part" "https://www.sqlite.org/$year/$zip"
    mv "$cache/$zip.part" "$cache/$zip"
fi
got=$(python3 -c 'import hashlib, sys; print(hashlib.sha3_256(open(sys.argv[1], "rb").read()).hexdigest())' "$cache/$zip")
if [ "$got" != "$sha3" ]; then
    rm -f "$cache/$zip"
    echo "SHA3-256 mismatch for $zip: got $got" >&2
    exit 1
fi
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
(cd "$tmp" && unzip -q "$cache/$zip")
rm -rf "$out"
mkdir -p "$out"
cp "$tmp/sqlite-amalgamation-$version"/{shell.c,sqlite3.c,sqlite3.h,sqlite3ext.h} "$out/"
echo "$version" >"$out/.version"
echo "fetched SQLite $version into build/sqlite"
