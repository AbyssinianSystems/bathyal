#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Build every tests/programs/*.c with MinGW-w64 into build/tests/*.exe.
# Per-test compiler flags come from a "// bathyal-cflags: ..." line in the source,
# relative to the repository root. A "// bathyal-setup: SCRIPT" line names a script
# under scripts/ to run first, such as one that fetches third-party source.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cc=${CC_MINGW:-x86_64-w64-mingw32-gcc}
out="$root/build/tests"
mkdir -p "$out"
cd "$root"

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
done
