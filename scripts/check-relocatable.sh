#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Bathyal runs from any folder: copy the binary and its guest DLLs out of the build
# tree and compare tests with Windows output from there, 64-bit and 32-bit, also
# through a symbolic link to the binary.
#
#   scripts/check-relocatable.sh
#
# Needs the host build, both guest builds, and scripts/build-tests.sh hello hello_crt.
# Environment: BATHYAL_BIN, the binary to copy (default target/debug/bathyal).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# It would override the directory this checks.
unset BATHYAL_GUEST_DIR

# A space, as in a folder a person might pick.
home="$work/any folder"
mkdir -p "$home" "$work/bin"
cp "${BATHYAL_BIN:-$root/target/debug/bathyal}" "$home/bathyal"
for target in x86_64-pc-windows-gnu i686-pc-windows-gnu; do
    mkdir -p "$home/guest/$target"
    cp "$root/guest/target/$target/release"/*.dll "$home/guest/$target/"
done
ln -s "$home/bathyal" "$work/bin/bathyal"

status=0
for name in hello hello.32 hello_crt hello_crt.32; do
    BATHYAL_BIN="$home/bathyal" "$root/scripts/diff-run.sh" "$name" || status=1
done
BATHYAL_BIN="$work/bin/bathyal" "$root/scripts/diff-run.sh" hello_crt || status=1
exit $status
