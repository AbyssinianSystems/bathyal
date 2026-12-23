// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
// bathyal-allow-stub-32: a WoW64 argument Bathyal does not convert yet
// (#52: the i686 ntdll does not convert one of sqlite's NT calls yet; drop that line with the fix.)
//
// M3 workload: the SQLite command-line shell, unmodified, built from the
// public-domain amalgamation that scripts/fetch-sqlite.sh fetches into
// build/sqlite. tests/programs/sqlite.stdin is the session it runs, the way a
// user runs `sqlite3 < script.sql`. Its own sources warn under -Wextra, hence -w.
//
// bathyal-setup: fetch-sqlite.sh
// bathyal-cflags: build/sqlite/sqlite3.c -Ibuild/sqlite -w
#include "shell.c"
