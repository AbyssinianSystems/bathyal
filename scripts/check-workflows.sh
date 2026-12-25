#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Every workflow names the same full commit of release-workflows, and none uses
# pull_request_target. The release workflow refuses both too, but only once a
# release starts. It reads the text of the workflow files, so this check cannot
# be written inside one.
set -euo pipefail
cd "$(dirname "$0")/.."

status=0
pins=$(grep -rhoiE '^[^#]*uses:\s*AbyssinianSystems/release-workflows/[^@]+@\S+' .github/workflows | sed 's/.*@//' | sort -u)
if ! [[ $pins =~ ^[0-9a-f]{40}$ ]]; then
    echo "workflows have to name one full commit of release-workflows, not:" "$pins" >&2
    status=1
fi
if grep -rnE '^[^#]*\bpull_request_target\b' .github/workflows; then
    echo "pull_request_target is banned" >&2
    status=1
fi
[ $status -eq 0 ] && echo "workflows: one release-workflows commit, no pull_request_target"
exit $status
