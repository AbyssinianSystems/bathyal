#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Guest DLLs must contain only Bathyal's own code, the Rust sysroot (core, alloc,
# compiler_builtins) and windows-sys. rustc still passes MinGW's libgcc,
# libmingwex, libmingw32 and winpthreads to the linker even with -nodefaultlibs,
# so a new undefined symbol could pull their code in silently. This builds the
# guest DLLs with a link map and fails if any archive member comes from
# anywhere else. Run from anywhere: scripts/check-guest-links.sh
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
status=0

check() {
    local target=$1 linker=$2 var=$3
    export "$var=$root/scripts/link-with-map.sh"
    export BATHYAL_REAL_LINKER=$linker
    (cd "$root/guest" && cargo build --release --locked --target "$target" --quiet)
    unset "$var"
    local dir="$root/guest/target/$target/release"
    local crate dll built map
    for crate in "$root"/guest/*/Cargo.toml; do
        crate=$(basename "$(dirname "$crate")")
        dll="$dir/$crate.dll"
        # Cargo links in build/CRATE/HASH/out and keeps one HASH per configuration,
        # so take the map beside the DLL that was copied to release/.
        map=
        for built in "$dir/build/$crate"/*/out/"$crate.dll"; do
            if [ -e "$built.map" ] && cmp -s "$built" "$dll"; then map=$built.map; fi
        done
        if [ -z "$map" ]; then
            echo "no link map for $dll" >&2
            status=1
            continue
        fi
        # Archive members the linker pulled in, from the map's first section.
        bad=$(sed -n '1,/^Discarded input sections/p' "$map" |
            grep -oE '^[^ ]+\.(a|lib|rlib)\(' | sed 's/($//' | sort -u |
            grep -vE '/lib/rustlib/[^/]+/lib/lib(core|alloc|compiler_builtins)-[0-9a-f]+\.rlib$' |
            grep -vE '/guest/target/[^/]+/release/build/windows-(sys|link)/[0-9a-f]+/out/libwindows_(sys|link)-[0-9a-f]+\.rlib$' |
            grep -vE '/[A-Za-z0-9_]+\.dll_imports\.lib$' || true)
        if [ -n "$bad" ]; then
            echo "$(basename "$map" .map) ($target) links code from outside the allowed set:" >&2
            printf '  %s\n' $bad >&2
            status=1
        fi
    done
}

check x86_64-pc-windows-gnu x86_64-w64-mingw32-gcc CARGO_TARGET_X86_64_PC_WINDOWS_GNU_LINKER
check i686-pc-windows-gnu i686-w64-mingw32-gcc CARGO_TARGET_I686_PC_WINDOWS_GNU_LINKER

[ $status -eq 0 ] && echo "guest links: only Bathyal, the Rust sysroot and windows-sys"
exit $status
