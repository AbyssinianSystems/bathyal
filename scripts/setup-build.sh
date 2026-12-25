#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-3.0-or-later
#
# Install the system packages a build needs: MinGW-w64, at the versions pinned in
# scripts/mingw-packages.txt. For CI and the release workflow, on Ubuntu 24.04.
set -euo pipefail

cd "$(dirname "$0")/.."
mapfile -t packages < <(grep -vE '^(#|$)' scripts/mingw-packages.txt)
sudo apt-get update
sudo apt-get install -y --no-install-recommends "${packages[@]}"
