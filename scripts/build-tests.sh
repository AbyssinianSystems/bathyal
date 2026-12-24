#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build every tests/programs/*.c with MinGW-w64 twice: build/tests/NAME.exe for
# x86_64 and build/tests/NAME.32.exe for i686. With arguments, build only those
# tests: scripts/build-tests.sh hello files
# Per-test compiler flags come from a "// bathyal-cflags: ..." line in the source,
# relative to the repository root; for i686, "-e entry" becomes "-e _entry",
# because 32-bit symbols carry a leading underscore. A "// bathyal-setup: SCRIPT"
# line names a script under scripts/ to run first, such as one that fetches
# third-party source. A "// bathyal-skip-32: REASON" line skips the i686 build
# while the test is not yet portable (M4 closes only when none is left).
# A "// bathyal-prebuilt: PATH" line means the test is the x64 program at PATH, which
# the setup script fetched: it is copied, not compiled, and has no i686 build.
# Each exe gets a NAME.meta beside it (input hash, flags, compiler), which
# diff-run.sh --capture commits with the Windows output.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/test-inputs.sh
. "$root/scripts/test-inputs.sh"
cc=${CC_MINGW:-x86_64-w64-mingw32-gcc}
cc32=${CC_MINGW32:-i686-w64-mingw32-gcc}
out="$root/build/tests"
mkdir -p "$out"
cd "$root"

# Warn when the local MinGW differs from the versions CI pins: a different
# compiler or CRT can change what a test prints.
if command -v dpkg-query >/dev/null; then
    while IFS='=' read -r pkg want; do
        have=$(dpkg-query -W -f='${Version}' "$pkg" 2>/dev/null || true)
        if [ "$have" != "$want" ]; then
            echo "warning: $pkg is ${have:-not installed}, CI pins $want (scripts/mingw-packages.txt)" >&2
        fi
    done < <(grep -vE '^(#|$)' "$root/scripts/mingw-packages.txt")
fi

# build COMPILER NAME: compile one exe and record what it was built from. The old
# meta goes first, so a failed build cannot leave one that describes another exe.
build() {
    local flags hash
    rm -f "$out/$2.meta"
    flags=$(test_flags "$2")
    hash=$(test_hash "$2")
    # The flags line is trusted repository content; word splitting is intended.
    # shellcheck disable=SC2086
    "$1" -o "$out/$2.exe" "$root/tests/programs/${2%.32}.c" $flags
    {
        echo "hash: $hash"
        echo "flags: $flags"
        echo "gcc: $("$1" --version | sed -n 1p)"
    } >"$out/$2.meta"
    echo "built build/tests/$2.exe"
}

# copy_prebuilt NAME: take the fetched exe as the test's, and record its hash.
copy_prebuilt() {
    rm -f "$out/$1.meta" "$out/$1.32.exe" "$out/$1.32.meta"
    cp "$root/$(test_prebuilt "$1")" "$out/$1.exe"
    {
        echo "hash: $(test_hash "$1")"
        echo "prebuilt: sha256 $(sha256sum "$out/$1.exe" | cut -d' ' -f1)"
    } >"$out/$1.meta"
    echo "copied build/tests/$1.exe"
}

sources=("$root"/tests/programs/*.c)
if [ $# -gt 0 ]; then
    sources=()
    for arg in "$@"; do
        src="$root/tests/programs/$arg.c"
        [ -f "$src" ] || { echo "no such test: tests/programs/$arg.c" >&2; exit 2; }
        sources+=("$src")
    done
fi

for src in "${sources[@]}"; do
    name=$(basename "$src" .c)
    setup=$(sed -n 's|^// bathyal-setup:[[:space:]]*||p' "$src" | head -n1)
    if [ -n "$setup" ]; then
        "$root/scripts/$setup"
    fi
    if [ -n "$(test_prebuilt "$name")" ]; then
        copy_prebuilt "$name"
        continue
    fi
    build "$cc" "$name"
    if grep -q '^// bathyal-skip-32:' "$src"; then
        rm -f "$out/$name.32.exe" "$out/$name.32.meta"
        continue
    fi
    build "$cc32" "$name.32"
done
