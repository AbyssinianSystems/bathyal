// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-setup: fetch-sqlite-tools.sh
// bathyal-prebuilt: build/sqlite-tools/sqlite3.exe
// bathyal-args: a.db
// bathyal-pending: CreateFileW refuses FILE_FLAG_DELETE_ON_CLOSE (#137)
// bathyal-allow-stub: kernel32.GetModuleHandleExW
// bathyal-allow-stub: kernel32.LoadLibraryExW
//
// The official sqlite3.exe sorting and indexing 100,000 rows in a database file,
// which is too much for its cache, so it spills to temporary files that it opens
// with FILE_FLAG_DELETE_ON_CLOSE. See sqlite_official.c.
