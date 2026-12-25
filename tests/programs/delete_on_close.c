// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-pending: CreateFileW refuses FILE_FLAG_DELETE_ON_CLOSE (#137)
// bathyal-pending-32: CreateFileW refuses FILE_FLAG_DELETE_ON_CLOSE (#137)
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// Files opened with FILE_FLAG_DELETE_ON_CLOSE: when they go, and which file goes
// after a rename or a delete. Every open shares everything, because Bathyal does not
// keep share modes (#24).

#include <stdio.h>
#include <string.h>
#include <windows.h>

#define SHARE (FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
#define READ_WRITE (GENERIC_READ | GENERIC_WRITE)

static void result(const char *label, BOOL ok)
{
    DWORD error = GetLastError();
    if (ok)
        printf("%s: ok\n", label);
    else
        printf("%s: error %lu\n", label, error);
}

static void exists(const char *label, const wchar_t *name)
{
    DWORD attributes = GetFileAttributesW(name);
    if (attributes == INVALID_FILE_ATTRIBUTES)
        printf("%s: error %lu\n", label, GetLastError());
    else
        printf("%s: exists\n", label);
}

static HANDLE open_file(const char *label, const wchar_t *name, DWORD access, DWORD creation, DWORD flags)
{
    HANDLE file = CreateFileW(name, access, SHARE, NULL, creation, flags, NULL);
    result(label, file != INVALID_HANDLE_VALUE);
    return file;
}

static void close_file(HANDLE file)
{
    if (file != INVALID_HANDLE_VALUE)
        result("close", CloseHandle(file));
}

static void create(const wchar_t *name, const char *text)
{
    DWORD n;
    HANDLE file = CreateFileW(name, GENERIC_WRITE, SHARE, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    WriteFile(file, text, (DWORD)strlen(text), &n, NULL);
    CloseHandle(file);
}

static void contents(const char *label, HANDLE file)
{
    char text[32];
    DWORD n = 0;
    LARGE_INTEGER start = {0};
    SetFilePointerEx(file, start, NULL, FILE_BEGIN);
    BOOL ok = ReadFile(file, text, sizeof text - 1, &n, NULL);
    text[n] = 0;
    result(label, ok);
    printf("  \"%s\"\n", text);
}

static void one_handle(void)
{
    DWORD n;
    puts("-- a new file, opened as SQLite opens its temporary files");
    HANDLE file = open_file("create", L"a.tmp", READ_WRITE, CREATE_ALWAYS,
                            FILE_ATTRIBUTE_TEMPORARY | FILE_ATTRIBUTE_HIDDEN | FILE_FLAG_DELETE_ON_CLOSE | FILE_FLAG_RANDOM_ACCESS);
    result("write", WriteFile(file, "hello", 5, &n, NULL));
    contents("read", file);
    exists("while open", L"a.tmp");
    close_file(file);
    exists("after closing", L"a.tmp");

    puts("-- an existing file, opened only to read");
    create(L"a.tmp", "old");
    file = open_file("open", L"a.tmp", GENERIC_READ, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE);
    contents("read", file);
    close_file(file);
    exists("after closing", L"a.tmp");

    puts("-- an open that fails deletes nothing");
    create(L"a.tmp", "old");
    close_file(open_file("create new", L"a.tmp", READ_WRITE, CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE));
    exists("after failing", L"a.tmp");
    close_file(open_file("missing", L"missing.tmp", READ_WRITE, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE));

    puts("-- a read-only file");
    SetFileAttributesW(L"a.tmp", FILE_ATTRIBUTE_READONLY);
    close_file(open_file("open", L"a.tmp", GENERIC_READ, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE));
    exists("afterwards", L"a.tmp");
    SetFileAttributesW(L"a.tmp", FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(L"a.tmp");
    close_file(open_file("create", L"a.tmp", READ_WRITE, CREATE_NEW, FILE_ATTRIBUTE_READONLY | FILE_FLAG_DELETE_ON_CLOSE));
    exists("afterwards", L"a.tmp");
    SetFileAttributesW(L"a.tmp", FILE_ATTRIBUTE_NORMAL);
    DeleteFileW(L"a.tmp");
}

static void two_handles(void)
{
    puts("-- the other handle closes first");
    HANDLE file = open_file("create", L"b.tmp", READ_WRITE, CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE);
    HANDLE other = open_file("open again", L"b.tmp", READ_WRITE, OPEN_EXISTING, 0);
    close_file(other);
    exists("after closing the other", L"b.tmp");
    close_file(file);
    exists("after closing both", L"b.tmp");

    puts("-- the delete-on-close handle closes first");
    create(L"b.tmp", "hello");
    file = open_file("open", L"b.tmp", READ_WRITE, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE);
    other = open_file("open again", L"b.tmp", READ_WRITE, OPEN_EXISTING, 0);
    close_file(file);
    exists("after closing it", L"b.tmp");
    close_file(open_file("open a third time", L"b.tmp", GENERIC_READ, OPEN_EXISTING, 0));
    contents("read through the other", other);
    close_file(other);
    exists("after closing both", L"b.tmp");
}

static void names_change(void)
{
    puts("-- renamed while open, and another file takes the name");
    create(L"c.tmp", "first");
    HANDLE file = open_file("open", L"c.tmp", READ_WRITE, OPEN_EXISTING, FILE_FLAG_DELETE_ON_CLOSE);
    result("rename", MoveFileExW(L"c.tmp", L"d.tmp", 0));
    create(L"c.tmp", "second");
    close_file(file);
    exists("the new name", L"d.tmp");
    exists("the other file", L"c.tmp");
    DeleteFileW(L"c.tmp");
    DeleteFileW(L"d.tmp");

    puts("-- deleted while open, and another file takes the name");
    file = open_file("create", L"c.tmp", READ_WRITE, CREATE_NEW, FILE_FLAG_DELETE_ON_CLOSE);
    result("delete", DeleteFileW(L"c.tmp"));
    exists("deleted", L"c.tmp");
    HANDLE next = open_file("create again", L"c.tmp", READ_WRITE, CREATE_NEW, 0);
    close_file(next);
    close_file(file);
    exists("the other file", L"c.tmp");
    DeleteFileW(L"c.tmp");
}

int main(void)
{
    one_handle();
    two_handles();
    names_change();
    return 0;
}
