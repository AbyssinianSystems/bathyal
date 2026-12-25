// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-setup: fetch-sqlite-tools.sh
// bathyal-prebuilt: build/sqlite-tools/sqlite3.exe
// bathyal-env: TZ=MST7MDT
// bathyal-allow-stub: kernel32.GetModuleHandleExW
// bathyal-allow-stub: kernel32.LoadLibraryExW
//
// Local time and file times in the official sqlite3.exe. TZ fixes the zone its C
// runtime converts with, on both sides. A file just written has the time of now in
// UTC, whatever the zone; a minute's difference is allowed for a slow machine.
// See sqlite_official.c.
