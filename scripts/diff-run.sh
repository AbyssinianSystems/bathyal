#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Run a test program and diff its stdout and exit code.
#
#   scripts/diff-run.sh TEST              Bathyal vs tests/expected (CI mode)
#   scripts/diff-run.sh --windows TEST    Bathyal vs a live run on Windows (WSL only)
#   scripts/diff-run.sh --capture TEST    run on Windows, write tests/expected (WSL only)
#
# TEST is a name (hello), a source (tests/programs/hello.c) or an exe (build/tests/hello.exe).
# Expected results live in tests/expected/TEST.stdout and tests/expected/TEST.exitcode.
# Stdout is captured through a pipe on both sides, so neither side has a console.
#
# Environment: BATHYAL_BIN (default target/debug/bathyal).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
mode=expected
case "${1:-}" in
    --windows) mode=windows; shift ;;
    --capture) mode=capture; shift ;;
esac
if [ $# -ne 1 ]; then
    sed -n '4,13p' "$0" | sed 's/^# \{0,1\}//' >&2
    exit 2
fi

name=$(basename "$1"); name=${name%.exe}; name=${name%.c}
exe="$root/build/tests/$name.exe"
bathyal=${BATHYAL_BIN:-$root/target/debug/bathyal}
expected="$root/tests/expected"
[ -f "$exe" ] || { echo "missing $exe: run scripts/build-tests.sh" >&2; exit 2; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT

# run_windows OUT_STDOUT OUT_EXITCODE: run the exe on the Windows host through WSL
# interop. Windows cannot run an exe from a \\wsl$ path reliably, so copy it to the
# Windows temp directory first.
run_windows() {
    command -v cmd.exe >/dev/null || { echo "Windows interop not available (needs WSL)" >&2; exit 2; }
    local wintemp
    wintemp=$(cd /mnt/c && cmd.exe /c 'echo %TEMP%' | tr -d '\r')
    local dir
    dir="$(wslpath "$wintemp")/bathyal-$$"
    mkdir -p "$dir"
    cp "$exe" "$dir/"
    local code=0
    (cd "$dir" && "./$name.exe" >"$1") || code=$?
    rm -rf "$dir"
    echo "$code" >"$2"
}

run_bathyal() {
    local code=0
    "$bathyal" "$exe" >"$1" || code=$?
    echo "$code" >"$2"
}

if [ "$mode" = capture ]; then
    run_windows "$expected/$name.stdout" "$expected/$name.exitcode"
    echo "captured tests/expected/$name.stdout (exit $(cat "$expected/$name.exitcode"))"
    exit 0
fi

if [ "$mode" = windows ]; then
    run_windows "$work/want.stdout" "$work/want.exitcode"
    label="windows"
else
    cp "$expected/$name.stdout" "$work/want.stdout"
    cp "$expected/$name.exitcode" "$work/want.exitcode"
    label="expected"
fi
run_bathyal "$work/got.stdout" "$work/got.exitcode"

status=0
if ! diff -u --label "$label/$name.stdout" --label "bathyal/$name.stdout" "$work/want.stdout" "$work/got.stdout"; then
    status=1
fi
if ! cmp -s "$work/want.exitcode" "$work/got.exitcode"; then
    echo "exit code: $label $(cat "$work/want.exitcode"), bathyal $(cat "$work/got.exitcode")"
    status=1
fi
if [ $status -eq 0 ]; then
    echo "PASS $name (exit $(cat "$work/got.exitcode"))"
else
    echo "FAIL $name"
fi
exit $status
