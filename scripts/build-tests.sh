#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build every tests/programs/*.c with MinGW-w64 twice: build/tests/NAME.exe for
# x86_64 and build/tests/NAME.32.exe for i686.
# Per-test compiler flags come from a "// bathyal-cflags: ..." line in the source,
# relative to the repository root; for i686, "-e entry" becomes "-e _entry",
# because 32-bit symbols carry a leading underscore. A "// bathyal-setup: SCRIPT"
# line names a script under scripts/ to run first, such as one that fetches
# third-party source. A "// bathyal-skip-32: REASON" line skips the i686 build
# while the test is not yet portable (M4 closes only when none is left).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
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

for src in "$root"/tests/programs/*.c; do
    name=$(basename "$src" .c)
    flags=$(sed -n 's|^// bathyal-cflags:||p' "$src" | head -n1)
    setup=$(sed -n 's|^// bathyal-setup:[[:space:]]*||p' "$src" | head -n1)
    if [ -n "$setup" ]; then
        "$root/scripts/$setup"
    fi
    # The flags line is trusted repository content; word splitting is intended.
    # shellcheck disable=SC2086
    "$cc" -O2 -Wall -Wextra -Werror -o "$out/$name.exe" "$src" $flags
    echo "built build/tests/$name.exe"
    if grep -q '^// bathyal-skip-32:' "$src"; then
        rm -f "$out/$name.32.exe"
        continue
    fi
    flags32=$(printf '%s' "$flags" | sed 's/-e entry\b/-e _entry/')
    # shellcheck disable=SC2086
    "$cc32" -O2 -Wall -Wextra -Werror -o "$out/$name.32.exe" "$src" $flags32
    echo "built build/tests/$name.32.exe"
done
