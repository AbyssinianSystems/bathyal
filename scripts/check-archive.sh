#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Compare every test with Windows output, using only the binary and the guest DLLs
# from a release archive, unpacked as a user would.
#
#   scripts/check-archive.sh ARCHIVE.tar.gz [VERSION [FOLDER]]
#
# With VERSION, the binary also has to report that version. With FOLDER, the archive
# is already unpacked there, as the release workflow does. Builds the test programs
# first.
set -euo pipefail

archive=$(realpath "$1")
version=${2:-}
folder=${3:+$(realpath "$3")}
cd "$(dirname "$0")/.."
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
# It would override the DLLs this checks.
unset BATHYAL_GUEST_DIR

(cd "$(dirname "$archive")" && sha256sum -c "$(basename "$archive").sha256")
if [ -z "$folder" ]; then
    folder=$work
    tar -C "$folder" -xzf "$archive"
fi
BATHYAL_BIN="$folder/$(basename "$archive" .tar.gz)/bathyal"
export BATHYAL_BIN

says=$("$BATHYAL_BIN" --version)
echo "$says"
if [ -n "$version" ] && [ "${says##* }" != "$version" ]; then
    echo "the archive for $version says: $says" >&2
    exit 1
fi

scripts/build-tests.sh
status=0
for src in tests/programs/*.c; do
    name=$(basename "$src" .c)
    scripts/diff-run.sh "$name" || status=1
    scripts/diff-run.sh "$name.32" || status=1
done
exit $status
