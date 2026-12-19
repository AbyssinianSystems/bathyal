// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32
// bathyal-pending: files and directories are not implemented yet
//
// Files and directories by relative path: CreateFileW dispositions and the last
// error each leaves, reading, writing, the file pointer, sizes and end of file,
// access checks, case-insensitive names, attributes, directories, listing with
// wildcards, renaming and deleting. The harness runs it in an empty directory;
// it removes what it creates.

#include "seh_common.h"

static void put_dec(DWORD v)
{
    char buf[11];
    int i = sizeof(buf) - 1;
    buf[i] = 0;
    do {
        buf[--i] = (char)('0' + v % 10);
        v /= 10;
    } while (v != 0);
    put(buf + i);
}

static void line_dec(const char *label, DWORD v)
{
    put(label);
    put(": ");
    put_dec(v);
    put("\n");
}

static void result(const char *label, BOOL ok)
{
    put(label);
    if (ok) {
        put(": ok, error ");
    } else {
        put(": failed, error ");
    }
    put_dec(GetLastError());
    put("\n");
}

static void put_wide(const WCHAR *s)
{
    char buf[MAX_PATH];
    int i = 0;
    for (; s[i] != 0 && i < MAX_PATH - 1; i++)
        buf[i] = s[i] < 128 ? (char)s[i] : '?';
    buf[i] = 0;
    put(buf);
}

static HANDLE open_file(const char *label, const WCHAR *name, DWORD access, DWORD disposition)
{
    SetLastError(1234);
    HANDLE h = CreateFileW(name, access, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, disposition, FILE_ATTRIBUTE_NORMAL, NULL);
    result(label, h != INVALID_HANDLE_VALUE);
    return h;
}

static void write_text(HANDLE h, const char *text)
{
    DWORD n = 0, written = 0;
    while (text[n] != 0)
        n++;
    result("  write", WriteFile(h, text, n, &written, NULL));
    line_dec("  bytes written", written);
}

static void read_some(HANDLE h, DWORD count)
{
    char buf[64];
    DWORD got = 0;
    BOOL ok = ReadFile(h, buf, count, &got, NULL);
    buf[got < sizeof(buf) ? got : sizeof(buf) - 1] = 0;
    result("  read", ok);
    put("  bytes read: ");
    put_dec(got);
    put(" \"");
    put(buf);
    put("\"\n");
}

static void show_size(HANDLE h)
{
    LARGE_INTEGER size;
    result("  GetFileSizeEx", GetFileSizeEx(h, &size));
    line_dec("  size", (DWORD)size.QuadPart);
}

static void seek(const char *label, HANDLE h, LONGLONG distance, DWORD method)
{
    LARGE_INTEGER to, now;
    to.QuadPart = distance;
    BOOL ok = SetFilePointerEx(h, to, &now, method);
    put(label);
    put(": ");
    put(ok ? "ok, at " : "failed, error ");
    put_dec(ok ? (DWORD)now.QuadPart : GetLastError());
    put("\n");
}

static void attributes(const char *label, const WCHAR *name)
{
    SetLastError(0);
    DWORD a = GetFileAttributesW(name);
    put(label);
    put(": ");
    if (a == INVALID_FILE_ATTRIBUTES) {
        put("invalid, error ");
        put_dec(GetLastError());
    } else {
        put_hex(a);
    }
    put("\n");
}

static void list(const char *label, const WCHAR *pattern)
{
    WIN32_FIND_DATAW data;
    put(label);
    put(":");
    SetLastError(0);
    HANDLE find = FindFirstFileW(pattern, &data);
    if (find == INVALID_HANDLE_VALUE) {
        put(" none, error ");
        put_dec(GetLastError());
        put("\n");
        return;
    }
    do {
        put(" ");
        put_wide(data.cFileName);
        if (data.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)
            put("/");
        else {
            put("(");
            put_dec(data.nFileSizeLow);
            put(")");
        }
    } while (FindNextFileW(find, &data));
    put(", then error ");
    put_dec(GetLastError());
    put("\n");
    result("  FindClose", FindClose(find));
}

void entry(void)
{
    HANDLE h;
    char buf[8];
    DWORD got;

    out = GetStdHandle(STD_OUTPUT_HANDLE);

    put("-- create and write\n");
    h = open_file("CREATE_NEW", L"bathyal_files.txt", GENERIC_READ | GENERIC_WRITE, CREATE_NEW);
    write_text(h, "hello, world");
    show_size(h);
    seek("  seek to 7 from start", h, 7, FILE_BEGIN);
    read_some(h, 5);
    read_some(h, 10);
    seek("  seek -5 from current", h, -5, FILE_CURRENT);
    read_some(h, 2);
    seek("  seek -3 from end", h, -3, FILE_END);
    read_some(h, 10);
    seek("  seek before the start", h, -100, FILE_CURRENT);
    seek("  seek past the end", h, 20, FILE_BEGIN);
    write_text(h, "!");
    show_size(h);
    seek("  seek to 5", h, 5, FILE_BEGIN);
    result("  SetEndOfFile", SetEndOfFile(h));
    show_size(h);
    result("  close", CloseHandle(h));

    put("-- dispositions\n");
    h = open_file("CREATE_NEW on an existing file", L"bathyal_files.txt", GENERIC_READ, CREATE_NEW);
    h = open_file("OPEN_EXISTING", L"bathyal_files.txt", GENERIC_READ, OPEN_EXISTING);
    read_some(h, 20);
    result("  write to a read-only handle", WriteFile(h, "x", 1, &got, NULL));
    CloseHandle(h);
    h = open_file("OPEN_EXISTING, other case", L"BATHYAL_Files.TXT", GENERIC_READ, OPEN_EXISTING);
    read_some(h, 20);
    CloseHandle(h);
    h = open_file("OPEN_ALWAYS on an existing file", L"bathyal_files.txt", GENERIC_READ, OPEN_ALWAYS);
    CloseHandle(h);
    h = open_file("CREATE_ALWAYS on an existing file", L"bathyal_files.txt", GENERIC_WRITE, CREATE_ALWAYS);
    show_size(h);
    write_text(h, "abc");
    result("  read from a write-only handle", ReadFile(h, buf, 1, &got, NULL));
    CloseHandle(h);
    h = open_file("TRUNCATE_EXISTING", L"bathyal_files.txt", GENERIC_WRITE, TRUNCATE_EXISTING);
    show_size(h);
    CloseHandle(h);
    h = open_file("OPEN_EXISTING on a missing file", L"bathyal_missing.txt", GENERIC_READ, OPEN_EXISTING);
    h = open_file("TRUNCATE_EXISTING on a missing file", L"bathyal_missing.txt", GENERIC_WRITE, TRUNCATE_EXISTING);
    h = open_file("OPEN_EXISTING in a missing directory", L"bathyal_nodir\\x.txt", GENERIC_READ, OPEN_EXISTING);
    h = open_file("OPEN_ALWAYS on a missing file", L"bathyal_new.txt", GENERIC_WRITE, OPEN_ALWAYS);
    write_text(h, "12345");
    CloseHandle(h);
    h = open_file("CREATE_ALWAYS on a missing file", L"bathyal_new2.txt", GENERIC_WRITE, CREATE_ALWAYS);
    CloseHandle(h);

    put("-- attributes\n");
    attributes("file", L"bathyal_files.txt");
    attributes("missing", L"bathyal_missing.txt");
    attributes("missing directory", L"bathyal_nodir\\x.txt");

    put("-- directories\n");
    SetLastError(0);
    result("CreateDirectoryW", CreateDirectoryW(L"bathyal_dir", NULL));
    result("CreateDirectoryW again", CreateDirectoryW(L"bathyal_dir", NULL));
    result("CreateDirectoryW over a file", CreateDirectoryW(L"bathyal_files.txt", NULL));
    result("CreateDirectoryW in a missing directory", CreateDirectoryW(L"bathyal_nodir\\sub", NULL));
    attributes("directory", L"bathyal_dir");
    h = open_file("CreateFileW on a directory", L"bathyal_dir", GENERIC_READ, OPEN_EXISTING);
    result("CreateDirectoryW nested", CreateDirectoryW(L"bathyal_dir\\Sub", NULL));
    h = open_file("create in the directory", L"bathyal_dir\\b.txt", GENERIC_WRITE, CREATE_NEW);
    write_text(h, "bb");
    CloseHandle(h);
    h = open_file("create in the directory, other case", L"BATHYAL_DIR\\a.dat", GENERIC_WRITE, CREATE_NEW);
    write_text(h, "a");
    CloseHandle(h);
    h = open_file("create through a forward slash", L"bathyal_dir/C.txt", GENERIC_WRITE, CREATE_NEW);
    CloseHandle(h);
    list("list *", L"bathyal_dir\\*");
    list("list *.txt", L"bathyal_dir\\*.txt");
    list("list ?.dat", L"bathyal_dir\\?.dat");
    list("list *.none", L"bathyal_dir\\*.none");
    list("list a missing directory", L"bathyal_nodir\\*");
    result("RemoveDirectoryW, not empty", RemoveDirectoryW(L"bathyal_dir"));
    result("RemoveDirectoryW on a file", RemoveDirectoryW(L"bathyal_files.txt"));
    result("DeleteFileW on a directory", DeleteFileW(L"bathyal_dir\\sub"));

    put("-- rename and delete\n");
    result("MoveFileW", MoveFileW(L"bathyal_dir\\b.txt", L"bathyal_dir\\renamed.txt"));
    result("MoveFileW onto an existing file", MoveFileW(L"bathyal_dir\\renamed.txt", L"bathyal_dir\\a.dat"));
    result("MoveFileExW, replace", MoveFileExW(L"bathyal_dir\\renamed.txt", L"bathyal_dir\\a.dat", MOVEFILE_REPLACE_EXISTING));
    result("MoveFileW from a missing file", MoveFileW(L"bathyal_dir\\renamed.txt", L"bathyal_dir\\x.txt"));
    list("list after renames", L"bathyal_dir\\*");
    result("DeleteFileW", DeleteFileW(L"bathyal_dir\\a.dat"));
    result("DeleteFileW again", DeleteFileW(L"bathyal_dir\\a.dat"));
    result("DeleteFileW", DeleteFileW(L"bathyal_dir\\c.TXT"));
    result("RemoveDirectoryW nested", RemoveDirectoryW(L"bathyal_dir\\sub"));
    result("RemoveDirectoryW", RemoveDirectoryW(L"bathyal_dir"));
    result("RemoveDirectoryW again", RemoveDirectoryW(L"bathyal_dir"));
    result("DeleteFileW", DeleteFileW(L"bathyal_files.txt"));
    result("DeleteFileW", DeleteFileW(L"bathyal_new.txt"));
    result("DeleteFileW", DeleteFileW(L"bathyal_new2.txt"));
    attributes("deleted file", L"bathyal_files.txt");
    ExitProcess(0);
}
