#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Run before pushing: checks what this branch changed. CI runs the full suite.
#
#   scripts/check.sh [--list] [--base REF] [TEST...]
#
# Changed means different from the merge base with REF, uncommitted and untracked
# files included. REF defaults to the newest origin/release/X.Y, or origin/main
# when there is none. Each TEST (hello, files) also runs; name the ones your
# change is about. --list prints the steps without running them.
#
#   always                       licensing (SPDX lines, PROVENANCE.md)
#   *.sh                         bash -n, and shellcheck where installed
#   naming check                 its self-test
#   scripts/release, its workflows  the release tools' tests (needs Node 22 or newer)
#   Cargo manifests, toolchain   THIRD-PARTY.md, host and guest
#   platform*/, nt/, runner/     host build, clippy and unit tests
#   guest/, nt/src/abi.rs        both guest builds and clippy
#   host, guest or test harness  hello and hello_crt against Windows output
#   tests/                       each changed test against Windows output
#
# Left to CI: the other tests, cargo-deny and scripts/check-guest-links.sh.
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
cd "$root"
# shellcheck source=scripts/test-inputs.sh
. scripts/test-inputs.sh

usage() { sed -n '3,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2; exit 2; }

list=0 base="" named=()
while [ $# -gt 0 ]; do
    case "$1" in
        --list) list=1 ;;
        --base) [ $# -ge 2 ] || usage; base=$2; shift ;;
        -*) usage ;;
        *) named+=("$1") ;;
    esac
    shift
done

if [ -z "$base" ]; then
    # [0-9]* leaves out the release workflow's own release/vX.Y.Z branches.
    base=$(git for-each-ref --format='%(refname:short)' --sort=-version:refname 'refs/remotes/origin/release/[0-9]*' | sed -n 1p)
    base=${base:-origin/main}
fi
from=$(git merge-base "$base" HEAD) || { echo "no merge base with $base: run git fetch, or pass --base" >&2; exit 2; }
# --no-renames, so moving a file counts for the place it left too.
changed=$({ git diff --name-only --no-renames "$from"; git ls-files --others --exclude-standard; } | sort -u)
echo "checking $(printf '%s' "$changed" | grep -c . || true) changed files against $base"

host=0 guest=0 third=0 naming=0 release=0 smoke=0 shell=() tests=()
for name in ${named[@]+"${named[@]}"}; do
    name=${name%.32}
    [ -f "tests/programs/$name.c" ] || { echo "no such test: tests/programs/$name.c" >&2; exit 2; }
    tests+=("$name")
done
while IFS= read -r file; do
    case "$file" in
        *.sh) if [ -f "$file" ]; then shell+=("$file"); fi ;;
    esac
    case "$file" in
        Cargo.toml|Cargo.lock) host=1 third=1 ;;
        rust-toolchain.toml) host=1 guest=1 third=1 ;;
        guest/Cargo.lock) guest=1 third=1 ;;
        THIRD-PARTY.md|scripts/check-third-party.sh) third=1 ;;
        nt/src/abi.rs) host=1 guest=1 ;;
        platform/*|platform-linux/*|nt/*|runner/*) host=1 ;;
        guest/*) guest=1 ;;
        scripts/check-naming.sh) naming=1 ;;
        scripts/release/*|.github/workflows/release.yml|.github/workflows/merge-up.yml) release=1 ;;
        scripts/build-tests.sh|scripts/diff-run.sh|scripts/test-inputs.sh|scripts/mingw-packages.txt) smoke=1 ;;
        tests/expected/*)
            name=${file#tests/expected/}
            tests+=("${name%%.*}") ;;
        tests/programs/*.stdin)
            name=${file#tests/programs/}
            tests+=("${name%.stdin}") ;;
        scripts/*.sh)
            # A test's setup script is one of its inputs.
            while IFS= read -r src; do
                tests+=("$(basename "$src" .c)")
            done < <(grep -lE "^// bathyal-setup:[[:space:]]*${file#scripts/}[[:space:]]*\$" tests/programs/*.c || true) ;;
        tests/programs/*)
            # A source, or a file that sources include.
            for src in tests/programs/*.c; do
                name=$(basename "$src" .c)
                if grep -qxF "${file#tests/programs/}" < <(test_sources "$name.c"); then tests+=("$name"); fi
            done ;;
    esac
done <<<"$changed"
if [ $host -eq 1 ] || [ $guest -eq 1 ] || [ $smoke -eq 1 ]; then tests+=(hello hello_crt); fi

# Unique, and without tests this branch deleted.
selected=()
if [ ${#tests[@]} -gt 0 ]; then
    while IFS= read -r name; do
        if [ -f "tests/programs/$name.c" ]; then selected+=("$name"); fi
    done < <(printf '%s\n' "${tests[@]}" | sort -u)
fi

failed=()
# step LABEL COMMAND...: run one check and keep going, so one run shows every failure.
step() {
    local label=$1
    shift
    echo "== $label"
    if [ $list -eq 1 ]; then return 0; fi
    if ! "$@"; then failed+=("$label"); fi
}
in_guest() { (cd guest && "$@"); }

if [ -n "$(git ls-files --others --exclude-standard)" ]; then
    echo "note: the licensing check sees tracked files only; git add new files first"
fi
step "licensing" scripts/check-licensing.sh
for file in ${shell[@]+"${shell[@]}"}; do
    step "bash -n $file" bash -n "$file"
    if command -v shellcheck >/dev/null; then step "shellcheck $file" shellcheck -x "$file"; fi
done
if [ $naming -eq 1 ]; then step "naming self-test" scripts/check-naming.sh --self-test; fi
if [ $release -eq 1 ]; then step "release tools" node --test scripts/release/*.test.mjs; fi
if [ $third -eq 1 ]; then step "third-party" scripts/check-third-party.sh; fi
# The tests need both builds, whichever side changed.
if [ $host -eq 1 ] || [ ${#selected[@]} -gt 0 ]; then
    step "host build" cargo build --workspace --locked
fi
if [ $guest -eq 1 ] || [ ${#selected[@]} -gt 0 ]; then
    step "guest build, x86_64" in_guest cargo build --release --locked
    step "guest build, i686" in_guest cargo build --release --locked --target i686-pc-windows-gnu
fi
if [ $host -eq 1 ]; then
    step "host clippy" cargo clippy --workspace --all-targets --locked -- -D warnings
    step "host unit tests" cargo test --workspace --locked
fi
if [ $guest -eq 1 ]; then
    step "guest clippy, x86_64" in_guest cargo clippy --release --locked -- -D warnings
    step "guest clippy, i686" in_guest cargo clippy --release --locked --target i686-pc-windows-gnu -- -D warnings
fi
# A failed build leaves the previous binaries behind, and a pass on those says nothing.
if [ ${#selected[@]} -gt 0 ] && [[ " ${failed[*]-} " == *" build"* ]]; then
    echo "== skipped ${selected[*]}: a build failed"
elif [ ${#selected[@]} -gt 0 ]; then
    step "build tests: ${selected[*]}" scripts/build-tests.sh "${selected[@]}"
    for name in "${selected[@]}"; do
        step "$name" scripts/diff-run.sh "$name"
        step "$name.32" scripts/diff-run.sh "$name.32"
    done
fi

if [ $list -eq 1 ]; then exit 0; fi
if [ ${#failed[@]} -gt 0 ]; then
    echo "failed:" >&2
    printf '  %s\n' "${failed[@]}" >&2
    exit 1
fi
echo "changed-scope checks passed; CI runs the full suite"
