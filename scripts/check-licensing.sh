#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
# ADR-018: every tracked source file carries the right SPDX line, and every
# tracked file has a row in PROVENANCE.md. Run from anywhere; exits 1 on a gap.
set -euo pipefail
cd "$(dirname "$0")/.."

status=0
plain='SPDX-License-Identifier: GPL-3.0-or-later'
guest='SPDX-License-Identifier: GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception'

# Source files: code, build files, scripts, CI. Docs, captured output and
# generated lock files are data and need no header.
while IFS= read -r f; do
    case "$f" in
        guest/*) want=$guest ;;
        *) want=$plain ;;
    esac
    # The SPDX line must be in the first 5 lines and match exactly (no trailing text).
    if ! head -n 5 "$f" | grep -qE "(//|#|;) ${want}\$"; then
        echo "missing or wrong SPDX line (want '$want'): $f" >&2
        status=1
    fi
done < <(git ls-files | grep -E '\.(rs|c|h|sh|mjs|toml|def|yml|yaml)$' | grep -vE '(^|/)Cargo\.lock$')

# PROVENANCE.md lists every tracked file in a table row that starts with its path.
listed=$(grep -oE '^\| `[^`]+`' PROVENANCE.md | sed 's/^| `//; s/`$//' | sort -u)
missing=$(comm -23 <(git ls-files | sort -u) <(printf '%s\n' "$listed"))
if [ -n "$missing" ]; then
    echo "tracked files missing from PROVENANCE.md:" >&2
    printf '  %s\n' $missing >&2
    status=1
fi

[ $status -eq 0 ] && echo "licensing: SPDX lines and PROVENANCE.md complete"
exit $status
