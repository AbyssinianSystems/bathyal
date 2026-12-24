// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// FileTimeToSystemTime over its whole range, back through SystemTimeToFileTime,
// and the times it refuses.

#include <stdio.h>
#include <windows.h>

static void show(ULONGLONG ticks)
{
    FILETIME in = {(DWORD)ticks, (DWORD)(ticks >> 32)}, back = {0, 0};
    SYSTEMTIME t;
    memset(&t, 0xAA, sizeof t);
    SetLastError(0);
    BOOL ok = FileTimeToSystemTime(&in, &t);
    DWORD error = GetLastError();
    printf("%08lx%08lx: %d", in.dwHighDateTime, in.dwLowDateTime, ok);
    if (!ok) {
        printf(", error %lu, untouched %d\n", error, t.wYear == 0xAAAA);
        return;
    }
    printf(", %u-%02u-%02u (%u) %02u:%02u:%02u.%03u", t.wYear, t.wMonth, t.wDay, t.wDayOfWeek, t.wHour, t.wMinute, t.wSecond, t.wMilliseconds);
    BOOL returned = SystemTimeToFileTime(&t, &back);
    ULONGLONG again = (ULONGLONG)back.dwHighDateTime << 32 | back.dwLowDateTime;
    printf(", back %d, within a millisecond %d\n", returned, ticks - again < 10000);
}

int main(void)
{
    static const ULONGLONG times[] = {
        0,
        9999,
        10000,
        864000000000ULL - 1,
        864000000000ULL,
        116444736000000000ULL,  // 1970-01-01
        125962560000000000ULL,  // 2000-02-29
        125963424000000000ULL,  // 2000-03-01
        157766399999999999ULL,
        134115840123456789ULL,
        0x7FFF35F4F06C7FFFULL,  // the last moment of 30827, all SystemTimeToFileTime takes
        0x7FFF35F4F06C8000ULL,
        0x7FFFFFFFFFFFFFFFULL,
        0x8000000000000000ULL,
        0xFFFFFFFFFFFFFFFFULL,
    };
    for (unsigned i = 0; i < sizeof times / sizeof times[0]; i++)
        show(times[i]);
    return 0;
}
