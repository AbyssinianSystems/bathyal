#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Fetch SQLite's official Windows command-line tools into build/sqlite-tools, for
# the test tests/programs/sqlite_official.c. sqlite3.exe is run, never committed:
# SQLite is public domain, but the build has Microsoft's C runtime linked in. The
# version and its SHA3-256, as published on https://www.sqlite.org/download.html,
# are pinned here.
set -euo pipefail

version=3550000
year=2026
sha3=44f171f4e6a60b71f07863c30047862cf0a0d0dc980e9db2c11bb14ed447d890

root=$(cd "$(dirname "$0")/.." && pwd)
out="$root/build/sqlite-tools"
# Kept beside fetch-sqlite.sh's download, and its hash is checked every run.
cache="$root/build/sqlite-cache"
zip="sqlite-tools-win-x64-$version.zip"
mkdir -p "$cache" "$out"
if [ ! -f "$cache/$zip" ]; then
    curl -fsSL -o "$cache/$zip.part" "https://www.sqlite.org/$year/$zip"
    mv "$cache/$zip.part" "$cache/$zip"
fi
got=$(python3 -c 'import hashlib, sys; print(hashlib.sha3_256(open(sys.argv[1], "rb").read()).hexdigest())' "$cache/$zip")
if [ "$got" != "$sha3" ]; then
    # Out of the way, so the next run downloads it again.
    mv -f "$cache/$zip" "$cache/$zip.bad"
    echo "SHA3-256 mismatch for $zip: got $got" >&2
    exit 1
fi
unzip -qo "$cache/$zip" sqlite3.exe -d "$out"
echo "fetched SQLite tools $version into build/sqlite-tools"
