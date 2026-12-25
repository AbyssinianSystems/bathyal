// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-setup: fetch-sqlite-tools.sh
// bathyal-prebuilt: build/sqlite-tools/sqlite3.exe
// bathyal-allow-stub: kernel32.GetModuleHandleExW
// bathyal-allow-stub: kernel32.LoadLibraryExW
//
// Directories in the official sqlite3.exe: fsdir walks a small tree that writefile
// makes, because the current directory itself holds different files on each side.
// See sqlite_official.c.
