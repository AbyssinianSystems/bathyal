// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-setup: fetch-sqlite-tools.sh
// bathyal-prebuilt: build/sqlite-tools/sqlite3.exe
// bathyal-args: -readonly missing.db "select 1"
// bathyal-allow-stub: kernel32.GetModuleHandleExW
// bathyal-allow-stub: kernel32.LoadLibraryExW
//
// The official sqlite3.exe opening a database that does not exist, read-only so that
// it is not created. The error is on standard error, which is not compared; the exit
// code is. SQLite asks FormatMessageW about the failed open. See sqlite_official.c.
