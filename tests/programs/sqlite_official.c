// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-setup: fetch-sqlite-tools.sh
// bathyal-prebuilt: build/sqlite-tools/sqlite3.exe
// bathyal-allow-stub: kernel32.GetModuleHandleExW
// bathyal-allow-stub: kernel32.LoadLibraryExW
//
// The official sqlite3.exe from sqlite.org, unmodified, answering one query from
// standard input: the first step of Bathyal's 0.1 goal. Nothing here is compiled.
// Its 32-bit build is not tested: SQLite's tools for Windows are x64.
