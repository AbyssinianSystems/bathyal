// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-setup: fetch-sqlite-tools.sh
// bathyal-prebuilt: build/sqlite-tools/sqlite3.exe
// bathyal-allow-stub: kernel32.GetModuleHandleExW
// bathyal-allow-stub: kernel32.LoadLibraryExW
//
// Typing at the official sqlite3.exe: its banner and prompts, statements over several
// lines, text beyond ASCII, a mistake, and the end of input. See sqlite_official.c.
