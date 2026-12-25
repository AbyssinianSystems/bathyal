// SPDX-License-Identifier: GPL-3.0-or-later
//
// For find_times.rs: each file's last write and access times from FindFirstFileW and
// FindNextFileW, and whether all three times are those of the open file.

#include <stdio.h>
#include <windows.h>

static unsigned long long ticks(FILETIME t)
{
    return (unsigned long long)t.dwHighDateTime << 32 | t.dwLowDateTime;
}

int main(void)
{
    WIN32_FIND_DATAW found;
    HANDLE find = FindFirstFileW(L"*.dat", &found);
    if (find == INVALID_HANDLE_VALUE)
        return 1;
    do {
        BY_HANDLE_FILE_INFORMATION info;
        HANDLE file = CreateFileW(found.cFileName, FILE_READ_ATTRIBUTES, FILE_SHARE_READ, NULL, OPEN_EXISTING, 0, NULL);
        if (!GetFileInformationByHandle(file, &info))
            return 1;
        CloseHandle(file);
        printf("%lc %I64u %I64u, created %d, same %d %d %d\n", found.cFileName[0], ticks(found.ftLastWriteTime), ticks(found.ftLastAccessTime),
               ticks(found.ftCreationTime) != 0, ticks(found.ftCreationTime) == ticks(info.ftCreationTime),
               ticks(found.ftLastAccessTime) == ticks(info.ftLastAccessTime), ticks(found.ftLastWriteTime) == ticks(info.ftLastWriteTime));
    } while (FindNextFileW(find, &found));
    FindClose(find);
    return 0;
}
