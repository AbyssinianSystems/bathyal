#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Fails when rust-toolchain.toml pins a Rust release more than MAX_BEHIND minor
# versions behind current stable (Rust ships every six weeks, so the default of
# 2 is about twelve weeks). Run weekly by .github/workflows/toolchain-age.yml;
# a failure means: bump the pin, alone, in its own PR.
set -euo pipefail
cd "$(dirname "$0")/.."
max=${MAX_BEHIND:-2}

pinned=$(sed -n 's/^channel = "\(.*\)"/\1/p' rust-toolchain.toml)
stable=$(curl -fsSL https://static.rust-lang.org/dist/channel-rust-stable.toml |
    sed -n '/^\[pkg\.rust\]/,/^version/ s/^version = "\([0-9.]*\) .*/\1/p')

minor() { echo "$1" | cut -d. -f2; }
behind=$(( $(minor "$stable") - $(minor "$pinned") ))
echo "rust-toolchain.toml pins $pinned; stable is $stable ($behind minor versions behind)"
if [ "$behind" -gt "$max" ]; then
    echo "the pin is more than $max minor versions behind stable: bump rust-toolchain.toml in its own PR" >&2
    exit 1
fi
