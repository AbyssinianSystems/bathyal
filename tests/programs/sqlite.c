// SPDX-License-Identifier: GPL-3.0-or-later
//
// M3 workload: the SQLite command-line shell, unmodified, built from the
// public-domain amalgamation that scripts/fetch-sqlite.sh fetches into
// build/sqlite. tests/programs/sqlite.stdin is the session it runs, the way a
// user runs `sqlite3 < script.sql`. Its own sources warn under -Wextra, hence -w.
//
// bathyal-pending: the shell needs kernel32 and msvcrt functions Bathyal lacks
// bathyal-setup: fetch-sqlite.sh
// bathyal-cflags: build/sqlite/sqlite3.c -Ibuild/sqlite -w
#include "shell.c"
