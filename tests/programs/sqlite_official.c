// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-setup: fetch-sqlite-tools.sh
// bathyal-prebuilt: build/sqlite-tools/sqlite3.exe
// bathyal-allow-stub: kernel32.GetModuleHandleExW
// bathyal-allow-stub: kernel32.LoadLibraryExW
// bathyal-allow-stub: kernel32.SystemTimeToTzSpecificLocalTime
//
// The official sqlite3.exe from sqlite.org, unmodified, answering a query and
// then running the session in sqlite.stdin, from standard input: part of Bathyal's
// 0.1 goal. Nothing here is compiled.
// Its 32-bit build is not tested: SQLite's tools for Windows are x64.
