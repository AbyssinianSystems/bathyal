// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-setup: fetch-sqlite-tools.sh
// bathyal-prebuilt: build/sqlite-tools/sqlite3.exe
// bathyal-allow-stub: kernel32.GetModuleHandleExW
// bathyal-allow-stub: kernel32.LoadLibraryExW
//
// .cd and .timer in the official sqlite3.exe, and attaching a database in a directory
// that does not exist. A .cd or .attach that fails says so on standard error, which is
// not compared; what is compared is that the session goes on where it was, and the
// exit code. The timer's line goes to a file, and only its form is compared, because
// the times differ on each run. See sqlite_official.c.
