# SPDX-License-Identifier: GPL-3.0-or-later
# shellcheck shell=bash
#
# What a test program is built from, shared by build-tests.sh (builds it) and
# diff-run.sh (checks that its Windows capture came from the same inputs, #55).
# Sourced, not run. NAME is hello, or hello.32 for the i686 build.

test_root=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)

# test_flags NAME: every compiler flag for the build, on one line.
test_flags() {
    local base=${1%.32} flags
    flags=$(sed -n 's|^// bathyal-cflags:[[:space:]]*||p' "$test_root/tests/programs/$base.c" | head -n1)
    if [ "$base" != "$1" ]; then
        flags=$(printf '%s' "$flags" | sed 's/-e entry\b/-e _entry/')
    fi
    printf '%s\n' "-O2 -Wall -Wextra -Werror${flags:+ $flags}"
}

# test_args NAME: the command-line arguments the test runs with, or nothing.
test_args() {
    sed -n 's|^// bathyal-args:[[:space:]]*||p' "$test_root/tests/programs/${1%.32}.c" | head -n1
}

# test_env NAME: the environment variables the test runs with, one NAME=VALUE a line.
test_env() {
    sed -n 's|^// bathyal-env:[[:space:]]*||p' "$test_root/tests/programs/${1%.32}.c"
}

# test_prebuilt NAME: the path of the fetched x64 program that is the test, relative
# to the repository root, or nothing for a test compiled from its source.
test_prebuilt() {
    sed -n 's|^// bathyal-prebuilt:[[:space:]]*||p' "$test_root/tests/programs/${1%.32}.c" | head -n1
}

# test_sources FILE...: FILEs plus the files under tests/programs/ that they
# include, directly or not. An include found elsewhere (SQLite's shell.c) comes
# from the test's bathyal-setup script, which is hashed instead.
test_sources() {
    local dir="$test_root/tests/programs" queue=("$@") seen=" " file inc
    while [ ${#queue[@]} -gt 0 ]; do
        file=${queue[0]}
        queue=("${queue[@]:1}")
        case "$seen" in *" $file "*) continue ;; esac
        seen+="$file "
        printf '%s\n' "$file"
        while IFS= read -r inc; do
            if [ -f "$dir/$inc" ]; then queue+=("$inc"); fi
        done < <(sed -n 's/^[[:space:]]*#[[:space:]]*include[[:space:]]*"\([^"]*\)".*/\1/p' "$dir/$file")
    done
}

# test_hash NAME: one hash over everything in the repository that decides what
# the test prints: architecture, flags, sources, stdin, typed lines, arguments, environment and setup script. Lines
# that are only a // comment do not count, so a bathyal-pending line can go
# without a recapture; they do count in a file that uses __LINE__.
test_hash() {
    local base=${1%.32} arch=x86_64 dir="$test_root/tests/programs" file setup
    if [ "$base" != "$1" ]; then arch=i686; fi
    {
        echo "arch $arch"
        echo "flags $(test_flags "$1")"
        while IFS= read -r file; do
            echo "file $file"
            if grep -q '__LINE__' "$dir/$file"; then
                cat "$dir/$file"
            else
                sed '/^[[:space:]]*\/\//d' "$dir/$file"
            fi
        done < <(test_sources "$base.c")
        if [ -f "$dir/$base.stdin" ]; then
            echo "stdin"
            cat "$dir/$base.stdin"
        fi
        if [ -f "$dir/$base.typed" ]; then
            echo "typed"
            cat "$dir/$base.typed"
        fi
        if [ -n "$(test_env "$base")" ]; then test_env "$base" | sed 's/^/env /'; fi
        if [ -n "$(test_args "$base")" ]; then echo "args $(test_args "$base")"; fi
        setup=$(sed -n 's|^// bathyal-setup:[[:space:]]*||p' "$dir/$base.c" | head -n1)
        if [ -n "$setup" ]; then
            echo "setup $setup"
            cat "$test_root/scripts/$setup"
        fi
    } | sha256sum | cut -d' ' -f1
}
