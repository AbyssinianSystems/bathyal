#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Unpack a release archive as a user would and compare every test with Windows
# output, using only the binary and the guest DLLs from the archive.
#
#   scripts/check-archive.sh ARCHIVE.tar.gz [VERSION]
#
# With VERSION, the binary also has to report that version. Needs the test
# programs from scripts/build-tests.sh.
set -euo pipefail

archive=$(realpath "$1")
version=${2:-}
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# It would override the DLLs this checks.
unset BATHYAL_GUEST_DIR

(cd "$(dirname "$archive")" && sha256sum -c "$(basename "$archive").sha256")
tar -C "$work" -xzf "$archive"
BATHYAL_BIN="$work/$(basename "$archive" .tar.gz)/bathyal"
export BATHYAL_BIN

says=$("$BATHYAL_BIN" --version)
echo "$says"
if [ -n "$version" ] && [ "${says##* }" != "$version" ]; then
    echo "the archive for $version says: $says" >&2
    exit 1
fi

status=0
for src in tests/programs/*.c; do
    name=$(basename "$src" .c)
    scripts/diff-run.sh "$name" || status=1
    scripts/diff-run.sh "$name.32" || status=1
done
exit $status
