// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-setup: fetch-sqlite-tools.sh
// bathyal-prebuilt: build/sqlite-tools/sqlite3.exe
// bathyal-args: -header my.db "create table t(name, n); insert into t values ('a \"b\"', 1), ('c', 41); select name, n from t; select sum(n) as total from t"
// bathyal-allow-stub: kernel32.GetModuleHandleExW
// bathyal-allow-stub: kernel32.LoadLibraryExW
//
// The official sqlite3.exe with a database file and a statement as arguments, the
// way people use it in scripts. See sqlite_official.c.
