#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# Checks a pull request's branch name (Conventional Branch) and title
# (Conventional Commits). A squash merge makes the title the commit and the
# release note, so commit messages themselves are not checked.
#
#   scripts/check-naming.sh BRANCH TITLE [AUTHOR [BASE]]
#   scripts/check-naming.sh --self-test
#
# claude/ is allowed for cloud threads, hotfix/ is for fixes that go straight to
# main, and release/vX.Y.Z is the release workflow's own branch. Dependabot's
# branches are skipped when AUTHOR is dependabot[bot].
#
# When BASE is main, only hotfix/ and release/vX.Y.Z branches pass, whoever the
# author is: everything else belongs on the open release/X.Y branch, Dependabot's
# security updates included.
set -euo pipefail

types='feat|fix|docs|style|refactor|perf|test|build|ci|chore|revert'
prefixes='feat|feature|fix|bugfix|hotfix|chore|claude'
title_re="^(${types})(\([^()]+\))?!?: [^[:space:]]"
branch_re="^(${prefixes})/[a-z0-9]+([.-][a-z0-9]+)*\$"
release_re='^release/v[0-9]+\.[0-9]+\.[0-9]+$'

check() {
    local branch=$1 title=$2 author=${3:-} base=${4:-} status=0
    if [[ $base == main && $branch != hotfix/* && ! $branch =~ $release_re ]]; then
        echo "pull request into main from $branch" >&2
        echo "  main takes only hotfix/ and release/vX.Y.Z branches; change the base to the open release/X.Y branch" >&2
        return 1
    fi
    if [[ $branch == dependabot/* && $author == 'dependabot[bot]' ]]; then
        echo "naming: skipped for Dependabot"
        return 0
    fi
    if ! [[ $branch =~ $branch_re || $branch =~ $release_re ]]; then
        echo "branch name: $branch" >&2
        echo "  use PREFIX/lowercase-words-with-hyphens, PREFIX one of: ${prefixes//|/, }" >&2
        status=1
    fi
    if ! [[ $title =~ $title_re ]]; then
        echo "pull request title: $title" >&2
        echo "  use \"type(scope): description\", type one of: ${types//|/, }; ! before the colon marks a breaking change" >&2
        status=1
    fi
    [ $status -eq 0 ] && echo "naming: branch and title follow the rules"
    return $status
}

self_test() {
    local failed=0 want got branch title author base
    while IFS=';' read -r want branch title author base; do
        got=fail
        if check "$branch" "$title" "$author" "$base" >/dev/null 2>&1; then got=pass; fi
        if [ "$got" != "$want" ]; then
            echo "self-test: wanted $want, got $got: branch '$branch', title '$title', author '$author', base '$base'" >&2
            failed=1
        fi
    done <<'CASES'
pass;feat/open-window;feat: open a window;Rihoj
pass;claude/project-thread-5ofyuz;feat(user32)!: change the window queue;Rihoj
pass;claude/meta-followup-179800889332290;fix: match Windows on wrapped ranges (#93);Rihoj
pass;hotfix/release-workflow;ci: fix the release workflow;Rihoj
pass;release/v0.1.0;chore(release): 0.1.0;app[bot]
pass;dependabot/cargo/libc-0.2.200;Bump libc from 0.2.199 to 0.2.200;dependabot[bot]
fail;dependabot/cargo/libc-0.2.200;Bump libc from 0.2.199 to 0.2.200;someone
fail;release/0.1;chore(release): 0.1.0;Rihoj
fail;main;fix: something;Rihoj
fail;feat/Open_Window;feat: open a window;Rihoj
fail;feat/open-;feat: open a window;Rihoj
fail;feat/open-window;M5: open a window;Rihoj
fail;feat/open-window;feat:open a window;Rihoj
fail;feat/open-window;feat: ;Rihoj
fail;feat/open-window;feature: open a window;Rihoj
pass;feat/open-window;feat: open a window;Rihoj;release/0.1
pass;dependabot/cargo/libc-0.2.200;Bump libc from 0.2.199 to 0.2.200;dependabot[bot];release/0.1
pass;hotfix/release-workflow;ci: fix the release workflow;Rihoj;main
pass;release/v0.1.0;chore(release): 0.1.0;app[bot];main
fail;hotfix/Release_Workflow;ci: fix the release workflow;Rihoj;main
fail;claude/project-thread-5ofyuz;fix: something;Rihoj;main
fail;feat/open-window;feat: open a window;Rihoj;main
fail;release/0.1;chore(release): 0.1.0;Rihoj;main
fail;dependabot/cargo/libc-0.2.200;Bump libc from 0.2.199 to 0.2.200;dependabot[bot];main
CASES
    [ $failed -eq 0 ] && echo "naming: self-test passed"
    return $failed
}

if [ "${1:-}" = --self-test ]; then
    self_test
elif [ $# -ge 2 ] && [ $# -le 4 ]; then
    check "$@"
else
    echo "usage: scripts/check-naming.sh BRANCH TITLE [AUTHOR [BASE]] | --self-test" >&2
    exit 2
fi
