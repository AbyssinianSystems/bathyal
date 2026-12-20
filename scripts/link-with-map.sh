#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Linker wrapper for scripts/check-guest-links.sh: runs the real MinGW linker
# ($BATHYAL_REAL_LINKER) and writes a link map next to the output (OUTPUT.map).
set -euo pipefail
out=
prev=
for arg in "$@"; do
    [ "$prev" = "-o" ] && out=$arg
    prev=$arg
done
if [ -n "$out" ]; then
    exec "$BATHYAL_REAL_LINKER" "$@" "-Wl,-Map=$out.map"
fi
exec "$BATHYAL_REAL_LINKER" "$@"
