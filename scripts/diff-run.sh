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
# NAME.32 (hello.32) is the i686 build of tests/programs/NAME.c.
# Expected results live in tests/expected/TEST.stdout and tests/expected/TEST.exitcode.
# tests/expected/TEST.meta records what the capture came from: a hash of the test's
# inputs (scripts/test-inputs.sh), its flags, compiler and Windows version. When the
# inputs no longer match the hash, expected mode prints STALE and exits 1.
# Stdout is captured through a pipe or file on both sides, so it is never a console.
# If tests/programs/TEST.stdin exists, it is the program's standard input on both
# sides (a file, as with `program < TEST.stdin`); otherwise stdin is inherited.
# If tests/programs/TEST.typed exists, standard input and error are a console on both
# sides, and its lines are typed there; "^Z" on a line of its own ends the input. What
# the console shows is not compared. Windows uses a pseudo console
# (scripts/console-host.c), Linux a terminal (scripts/run-typed.py).
# A "// bathyal-args: ARGUMENTS" line gives the program arguments. cmd.exe and bash
# both read it, so write what means the same to both: plain words, and "..." with
# \" for a quote and \\ for a backslash before the closing quote. No $ ` % ! or ^.
# "// bathyal-env: NAME=VALUE" lines set environment variables on both sides, on top of
# whatever else each side has, so a test prints only those. No % ! or " in a value.
# Exit codes are compared as full 32-bit unsigned decimals: Windows reports them
# through cmd.exe's ERRORLEVEL, Bathyal through --exit-code-file.
#
# A test whose source has a "// bathyal-pending: REASON" line is expected to fail
# on Bathyal: in expected mode a failure prints PENDING and exits 0, and a pass
# exits 1 so the marker gets removed. "// bathyal-pending-32: REASON" does the same
# for the i686 build only, and "// bathyal-skip-32: REASON" prints SKIP for it.
#
# A test with a "// bathyal-prebuilt: PATH" line is a fetched x64 program
# (scripts/build-tests.sh), so its NAME.32 always prints SKIP.
#
# Bathyal runs under a time limit: BATHYAL_TIMEOUT seconds (default 120). A run
# that hits it prints TIMEOUT and fails (or is PENDING for a pending test).
# Bathyal's stderr is captured: a failing run prints it, and every run lists the
# distinct STATUS_NOT_IMPLEMENTED lines it logged, with counts.
#
# A stub hit fails the test unless its source allows it: one line per stub,
# "// bathyal-allow-stub: WHAT", where WHAT is the text Bathyal logs before
# ": STATUS_NOT_IMPLEMENTED", without a leading "guest " (for example
# kernel32.GetModuleHandleA). "// bathyal-allow-stub-32: WHAT" allows it for the
# i686 build only. A pending test stays PENDING whatever stubs it hits.
#
# Environment: BATHYAL_BIN (default target/debug/bathyal), BATHYAL_TIMEOUT.
# With BATHYAL_FAILURE_DIR set, a run that differs or times out also leaves what it wanted, what it
# got and Bathyal's stderr in BATHYAL_FAILURE_DIR/TEST (CI uploads it).
set -euo pipefail

root=$(cd "$(dirname "$0")/.." && pwd)
# shellcheck source=scripts/test-inputs.sh
. "$root/scripts/test-inputs.sh"
mode=expected
case "${1:-}" in
    --windows) mode=windows; shift ;;
    --capture) mode=capture; shift ;;
esac
if [ $# -ne 1 ]; then
    sed -n '3,/^set -euo/p' "$0" | sed '$d; s/^# \{0,1\}//' >&2
    exit 2
fi

name=$(basename "$1"); name=${name%.exe}; name=${name%.c}
base=${name%.32}
source="$root/tests/programs/$base.c"
pending_tag="bathyal-pending"
if [ "$base" != "$name" ]; then
    pending_tag="bathyal-pending-32"
    skip=$(sed -n 's|^// bathyal-skip-32:[[:space:]]*||p' "$source" 2>/dev/null | head -n1)
    if [ -z "$skip" ] && [ -f "$source" ] && [ -n "$(test_prebuilt "$name")" ]; then
        skip="a prebuilt x64 program"
    fi
    if [ -n "$skip" ]; then
        echo "SKIP $name: $skip"
        exit 0
    fi
fi
exe="$root/build/tests/$name.exe"
bathyal=${BATHYAL_BIN:-$root/target/debug/bathyal}
limit=${BATHYAL_TIMEOUT:-120}
timed_out=0
expected="$root/tests/expected"
[ -f "$exe" ] || { echo "missing $exe: run scripts/build-tests.sh" >&2; exit 2; }

stdin="$root/tests/programs/$base.stdin"
typed="$root/tests/programs/$base.typed"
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
    local redirect=""
    if [ -f "$stdin" ]; then
        cp "$stdin" "$dir/$name.stdin"
        redirect=" < $name.stdin"
    fi
    # WSL interop keeps only 8 bits of the exit code, so run through cmd.exe and
    # print ERRORLEVEL (signed 32-bit) to stderr; stdout stays a pipe.
    local winexe arguments variable settings=""
    while IFS= read -r variable; do
        if [ -n "$variable" ]; then settings+="@set \"$variable\""$'\r\n'; fi
    done < <(test_env "$name")
    arguments=$(test_args "$name")
    winexe=$(wslpath -w "$dir/$name.exe")
    case "$winexe" in
        *[!A-Za-z0-9_.:\\-]*) echo "unsupported characters in Windows path: $winexe" >&2; exit 2 ;;
    esac
    # Run from the exe's own fresh directory, so tests that create files do so there.
    if [ -f "$typed" ]; then
        ${CC_MINGW:-x86_64-w64-mingw32-gcc} -O2 -Wall -Wextra -Werror -o "$dir/console-host.exe" "$root/scripts/console-host.c"
        cp "$typed" "$dir/lines.typed"
        printf '%s@.\\%s %s >stdout.txt\r\n' "$settings" "$name.exe" "$arguments" >"$dir/run.cmd"
        (cd "$dir" && cmd.exe /v:on /c '.\console-host.exe lines.typed cmd.exe /c .\run.cmd & echo !ERRORLEVEL! 1>&2') 2>"$work/windows.stderr" >&2 || true
        cp "$dir/stdout.txt" "$1"
    elif [ -n "$arguments$settings" ]; then
        # From a batch file: quotes do not survive as part of a /c argument.
        printf '%s@.\\%s %s%s\r\n@echo %%ERRORLEVEL%% 1>&2\r\n' "$settings" "$name.exe" "$arguments" "$redirect" >"$dir/run.cmd"
        (cd "$dir" && cmd.exe /c '.\run.cmd') >"$1" 2>"$work/windows.stderr" || true
    else
        (cd "$dir" && cmd.exe /v:on /c "$winexe$redirect & echo !ERRORLEVEL! 1>&2") >"$1" 2>"$work/windows.stderr" || true
    fi
    # A test may leave read-only files.
    chmod -R u+w "$dir"
    rm -rf "$dir"
    local code
    code=$(tail -n 1 "$work/windows.stderr" | tr -d '\r ')
    if ! [[ "$code" =~ ^-?[0-9]+$ ]]; then
        echo "could not read the Windows exit code:" >&2
        cat "$work/windows.stderr" >&2
        exit 2
    fi
    if [ "$code" -lt 0 ]; then
        code=$((code + 4294967296))
    fi
    echo "$code" >"$2"
}

run_bathyal() {
    rm -f "$work/bathyal.code"
    # Run from an empty directory, as on Windows.
    rm -rf "$work/cwd"
    mkdir "$work/cwd"
    local status
    set +e
    # --foreground keeps an inherited terminal usable; Bathyal starts no children.
    local run=(timeout --foreground --kill-after=5 "$limit" "$bathyal" --exit-code-file "$work/bathyal.code") variable
    while IFS= read -r variable; do
        if [ -n "$variable" ]; then run+=(--env "$variable"); fi
    done < <(test_env "$name")
    run+=("$exe")
    # The arguments line is trusted repository content, quoted for a shell.
    local arguments=()
    eval "arguments=($(test_args "$name"))"
    run+=(${arguments[@]+"${arguments[@]}"})
    if [ -f "$typed" ]; then
        (cd "$work/cwd" && "$root/scripts/run-typed.py" "$typed" "$work/bathyal.stderr" "${run[@]}") | cat >"$1"
    elif [ -f "$stdin" ]; then
        (cd "$work/cwd" && "${run[@]}" <"$stdin" 2>"$work/bathyal.stderr") | cat >"$1"
    else
        (cd "$work/cwd" && "${run[@]}" 2>"$work/bathyal.stderr") | cat >"$1"
    fi
    status=${PIPESTATUS[0]}
    set -e
    if [ "$status" -eq 124 ] || [ "$status" -eq 137 ]; then
        timed_out=1
        echo "timed out after ${limit}s" >"$2"
    elif [ -s "$work/bathyal.code" ]; then
        cat "$work/bathyal.code" >"$2"
    else
        # No recorded code: Bathyal crashed or was killed.
        echo "none (bathyal status $status)" >"$2"
    fi
}

# meta_hash FILE: the input hash a meta file records, empty if there is none.
meta_hash() {
    [ ! -f "$1" ] || sed -n 's/^hash: //p' "$1"
}

if [ "$mode" = capture ]; then
    # The meta must describe the exe that ran, not a source edited since the build.
    built="$root/build/tests/$name.meta"
    if [ "$(meta_hash "$built")" != "$(test_hash "$name")" ]; then
        echo "$exe is older than its source: run scripts/build-tests.sh" >&2
        exit 2
    fi
    run_windows "$work/captured.stdout" "$work/captured.exitcode"
    winver=$(cd /mnt/c && cmd.exe /c ver | tr -d '\r' | grep -m1 .)
    cp "$work/captured.stdout" "$expected/$name.stdout"
    cp "$work/captured.exitcode" "$expected/$name.exitcode"
    { cat "$built"; echo "windows: $winver"; } >"$expected/$name.meta"
    echo "captured tests/expected/$name.stdout (exit $(cat "$expected/$name.exitcode"))"
    exit 0
fi

if [ "$mode" = windows ]; then
    run_windows "$work/want.stdout" "$work/want.exitcode"
    label="windows"
else
    # Before the pending check, so a pending test cannot hide a stale capture.
    if [ "$(meta_hash "$expected/$name.meta")" != "$(test_hash "$name")" ]; then
        echo "STALE $name: tests/expected/$name.meta is missing or does not match the test's source, flags or stdin."
        echo "  Recapture on Windows: scripts/build-tests.sh && scripts/diff-run.sh --capture $name"
        exit 1
    fi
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
# A stub hit the source does not allow fails the run (#53).
allow_tags="bathyal-allow-stub"
[ "$base" != "$name" ] && allow_tags="bathyal-allow-stub bathyal-allow-stub-32"
allowed=""
if [ -f "$source" ]; then
    for tag in $allow_tags; do
        allowed+=$(sed -n "s|^// $tag:[[:space:]]*||p" "$source")$'\n'
    done
fi
unlisted=""
if [ -s "$work/bathyal.stderr" ]; then
    while IFS= read -r what; do
        if ! grep -qxF -- "$what" <<<"$allowed"; then
            unlisted+="  $what"$'\n'
        fi
    done < <(sed -n 's/^bathyal: \(guest \)\{0,1\}\(.*\): STATUS_NOT_IMPLEMENTED$/\2/p' "$work/bathyal.stderr" | sort -u)
fi
if [ -n "$unlisted" ]; then
    echo "stubs hit that $base.c does not allow (see the bathyal-allow-stub note above):"
    printf '%s' "$unlisted"
    status=1
fi

# show_stderr: Bathyal's whole stderr after a failure, otherwise only the distinct
# STATUS_NOT_IMPLEMENTED lines, so stub hits are visible even when a test passes.
show_stderr() {
    local log="$work/bathyal.stderr"
    [ -s "$log" ] || return 0
    if [ "$1" = all ]; then
        # Repeated lines in a row are counted, so a stub in a loop is one line.
        echo "bathyal stderr ($name):"
        uniq -c "$log" | head -n 50 | sed -E 's/^ *([0-9]+) /  \1x /'
    else
        { grep -F 'STATUS_NOT_IMPLEMENTED' "$log" || true; } | sort | uniq -c | sort -rn | head -n 20 | sed -E 's/^ *([0-9]+) /  stub \1x /'
    fi
}

pending=""
if [ -f "$source" ]; then
    pending=$(sed -n "s|^// $pending_tag:[[:space:]]*||p" "$source" | head -n1)
fi
if [ -n "$pending" ] && [ "$mode" = expected ]; then
    if [ $status -eq 0 ]; then
        echo "UNEXPECTED PASS $name: remove its $pending_tag line"
        exit 1
    fi
    echo "PENDING $name: $pending"
    show_stderr stubs
    exit 0
fi
if [ $status -eq 0 ]; then
    echo "PASS $name (exit $(cat "$work/got.exitcode"))"
    show_stderr stubs
elif [ $timed_out -eq 1 ]; then
    echo "TIMEOUT $name (${limit}s)"
    show_stderr all
else
    echo "FAIL $name"
    show_stderr all
fi
if [ $status -ne 0 ] && [ -n "${BATHYAL_FAILURE_DIR:-}" ]; then
    mkdir -p "$BATHYAL_FAILURE_DIR/$name"
    cp "$work"/want.* "$work"/got.* "$BATHYAL_FAILURE_DIR/$name/"
    if [ -f "$work/bathyal.stderr" ]; then
        cp "$work/bathyal.stderr" "$BATHYAL_FAILURE_DIR/$name/"
    fi
fi
exit $status
