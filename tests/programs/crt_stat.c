// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// The C runtime's _stat64 and _wstat64 on files and directories: mode bits
// (including execute bits by extension), size, link count, drive numbers, and
// times close to now; and the failures, with errno, for missing names, wildcards
// and a trailing separator. The harness runs it in an empty directory; it
// removes what it creates.

#include <errno.h>
#include <stdio.h>
#include <sys/stat.h>
#include <time.h>
#include <windows.h>

static __time64_t now;

static int recent(__time64_t t)
{
    return t >= now - 120 && t <= now + 120;
}

static void show(const char *label, int rc, const struct _stat64 *st)
{
    if (rc != 0) {
        printf("%-12s rc %d, errno %d\n", label, rc, errno);
        return;
    }
    printf("%-12s rc 0, mode %06o, size %lld, nlink %d, dev %u, rdev %u, ino %u, uid %d, gid %d, times recent %d %d %d\n", label,
           st->st_mode, st->st_size, st->st_nlink, st->st_dev, st->st_rdev, st->st_ino, st->st_uid, st->st_gid, recent(st->st_atime),
           recent(st->st_mtime), recent(st->st_ctime));
}

static void narrow(const char *name)
{
    struct _stat64 st;
    errno = 0;
    show(name, _stat64(name, &st), &st);
}

static void wide(const wchar_t *name, const char *label)
{
    struct _stat64 st;
    errno = 0;
    show(label, _wstat64(name, &st), &st);
}

static void make(const wchar_t *name, DWORD size)
{
    HANDLE h = CreateFileW(name, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    char buf[512] = {0};
    DWORD n;
    WriteFile(h, buf, size, &n, NULL);
    CloseHandle(h);
}

int main(void)
{
    _time64(&now);
    make(L"data.txt", 300);
    make(L"empty.bin", 0);
    make(L"run.bat", 10);
    make(L"tool.EXE", 20);
    make(L"script.cmd", 5);
    make(L"lib.com", 7);
    CreateDirectoryW(L"sub", NULL);
    make(L"sub\\inner.txt", 42);

    narrow("data.txt");
    narrow("DATA.TXT");
    narrow("empty.bin");
    narrow("run.bat");
    narrow("tool.EXE");
    narrow("script.cmd");
    narrow("lib.com");
    narrow("sub");
    narrow("sub\\inner.txt");
    narrow("sub/inner.txt");
    narrow(".");
    narrow("sub\\..\\data.txt");
    narrow("sub\\");
    narrow("sub/");
    narrow("missing.txt");
    narrow("nodir\\x.txt");
    narrow("*.txt");
    narrow("data.tx?");
    narrow("");
    wide(L"data.txt", "w data.txt");
    wide(L"sub", "w sub");
    wide(L"missing", "w missing");

    DeleteFileW(L"sub\\inner.txt");
    RemoveDirectoryW(L"sub");
    DeleteFileW(L"data.txt");
    DeleteFileW(L"empty.bin");
    DeleteFileW(L"run.bat");
    DeleteFileW(L"tool.EXE");
    DeleteFileW(L"script.cmd");
    DeleteFileW(L"lib.com");
    return 0;
}
