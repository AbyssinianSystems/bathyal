// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-setup: fetch-sqlite-tools.sh
// bathyal-prebuilt: build/sqlite-tools/sqlite3.exe
// bathyal-allow-stub: kernel32.GetModuleHandleExW
// bathyal-allow-stub: kernel32.LoadLibraryExW
//
// writefile with a mode and a time in the official sqlite3.exe, for files and
// directories, and what fsdir then reports. The last writefile is refused: its file
// is read-only. Directories are read with "limit 1", which stops before their
// entries are listed. See sqlite_official.c.
