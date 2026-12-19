#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Every third-party crate in Cargo.lock and guest/Cargo.lock, and the pinned
# Rust toolchain, must have a row in THIRD-PARTY.md at its exact version, so
# binary distributions never ship without their notices. Exits 1 on a gap.
set -euo pipefail
cd "$(dirname "$0")/.."
status=0

# Registry packages: [[package]] blocks with a source line.
pkgs=$(awk '
    /^\[\[package\]\]/ { name = ""; version = "" }
    /^name = /    { gsub(/"/, "", $3); name = $3 }
    /^version = / { gsub(/"/, "", $3); version = $3 }
    /^source = "registry/ { print name " " version }
' Cargo.lock guest/Cargo.lock | sort -u)

while read -r name version; do
    [ -z "$name" ] && continue
    if ! grep -qE "^\| \`${name}\` \| ${version//./\\.} \|" THIRD-PARTY.md; then
        echo "THIRD-PARTY.md has no row for $name $version" >&2
        status=1
    fi
done <<<"$pkgs"

rust=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
for crate in '`core`, `alloc`, `std`' '`compiler_builtins`'; do
    if ! grep -qF "| Rust ${crate} | ${rust} |" THIRD-PARTY.md; then
        echo "THIRD-PARTY.md has no Rust ${crate} row for toolchain $rust" >&2
        status=1
    fi
done

[ $status -eq 0 ] && echo "third-party: THIRD-PARTY.md covers every crate and Rust $rust"
exit $status
