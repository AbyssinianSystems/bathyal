#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build the archive a release ships: the bathyal binary, its guest DLLs beside it
# (where it looks for them) and the license texts.
#
#   scripts/package.sh [NAME]
#
# Writes target/dist/bathyal-NAME-x86_64-unknown-linux-gnu.tar.gz and its .sha256,
# and prints the archive's path last. NAME is the tag, or "dev" when left out.
set -euo pipefail

cd "$(dirname "$0")/.."
target=x86_64-unknown-linux-gnu
name="bathyal-${1:-dev}-$target"

cargo build --release --locked -p runner >&2
(
    cd guest
    cargo build --release --locked
    cargo build --release --locked --target i686-pc-windows-gnu
) >&2

dist=target/dist
rm -rf "${dist:?}/$name"
mkdir -p "$dist/$name"
cp target/release/bathyal README.md LICENSE THIRD-PARTY.md PROVENANCE.md CHANGELOG.md "$dist/$name/"
cp -R LICENSES "$dist/$name/"
for guest in x86_64-pc-windows-gnu i686-pc-windows-gnu; do
    mkdir -p "$dist/$name/guest/$guest"
    # By name: a DLL left over from an earlier build must not ship.
    for dll in ntdll kernel32 msvcrt user32 gdi32; do
        cp "guest/target/$guest/release/$dll.dll" "$dist/$name/guest/$guest/"
    done
done
# Bathyal refuses guest DLLs that every user can write to.
chmod -R u=rwX,go=rX "$dist/$name"

tar -C "$dist" --owner=0 --group=0 --numeric-owner --sort=name -czf "$dist/$name.tar.gz" "$name"
(cd "$dist" && sha256sum "$name.tar.gz" >"$name.tar.gz.sha256")
echo "$dist/$name.tar.gz"
