// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-setup: fetch-sqlite-tools.sh
// bathyal-prebuilt: build/sqlite-tools/sqlite3.exe
// bathyal-env: TZ=MST7MDT
// bathyal-allow-stub: kernel32.GetModuleHandleExW
// bathyal-allow-stub: kernel32.LoadLibraryExW
//
// Local time and file times in the official sqlite3.exe. TZ fixes the zone its C
// runtime converts with, on both sides. A file's time still goes through the
// machine's own zone, so it is only compared with the clock, to within 25 hours.
// See sqlite_official.c.
