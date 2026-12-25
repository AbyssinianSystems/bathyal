// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub: kernel32.GetProcAddress of a function kernel32 lacks
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// GetProcessTimes the way SQLite's .timer finds and calls it: LoadLibraryA,
// GetProcAddress, then the current process's times before and after some work. The
// times themselves differ on each run, so only what must hold of them is printed.

#include <stdio.h>
#include <string.h>
#include <windows.h>

typedef BOOL(WINAPI *GetTimes)(HANDLE, FILETIME *, FILETIME *, FILETIME *, FILETIME *);

static ULONGLONG ticks(FILETIME time)
{
    return (ULONGLONG)time.dwHighDateTime << 32 | time.dwLowDateTime;
}

static ULONGLONG now(void)
{
    FILETIME time;
    GetSystemTimeAsFileTime(&time);
    return ticks(time);
}

int main(void)
{
    SetLastError(0);
    HMODULE library = LoadLibraryA("Kernel32.dll");
    printf("Kernel32.dll: found %d\n", library != NULL);
    printf("same without .dll and in another case: %d %d\n", LoadLibraryA("KERNEL32") == library, LoadLibraryA("kernel32.DLL") == library);

    FARPROC found = GetProcAddress(library, "GetProcessTimes");
    printf("GetProcessTimes: found %d\n", found != NULL);
    SetLastError(0);
    FARPROC missing = GetProcAddress(library, "BathyalNoSuchFunction");
    DWORD error = GetLastError();
    printf("a missing function: found %d, error %lu\n", missing != NULL, error);
    // Names are matched exactly.
    SetLastError(0);
    missing = GetProcAddress(library, "getprocesstimes");
    error = GetLastError();
    printf("in another case: found %d, error %lu\n", missing != NULL, error);
    if (found == NULL)
        return 1;
    GetTimes get_times;
    memcpy(&get_times, &found, sizeof get_times);

    FARPROC tick = GetProcAddress(library, "GetCurrentProcessId");
    DWORD(WINAPI * get_id)(void);
    memcpy(&get_id, &tick, sizeof get_id);
    printf("a found function works: %d\n", get_id() == GetCurrentProcessId());

    FILETIME created, ended, kernel, user;
    memset(&ended, 0xAA, sizeof ended);
    printf("times: %d\n", get_times(GetCurrentProcess(), &created, &ended, &kernel, &user));
    LONGLONG age = (LONGLONG)(now() - ticks(created));
    printf("created before now and within a minute: %d\n", age >= 0 && age < 600000000LL);
    printf("used less than a minute: %d %d\n", ticks(kernel) < 600000000ULL, ticks(user) < 600000000ULL);

    // Windows counts processor time in clock ticks, so work until some shows up.
    FILETIME created2, kernel2 = kernel, user2 = user;
    volatile unsigned work = 0;
    ULONGLONG give_up = GetTickCount64() + 20000;
    while (ticks(user2) - ticks(user) < 1000000 && GetTickCount64() < give_up) {
        for (int i = 0; i < 1000000; i++)
            work += i;
        get_times(GetCurrentProcess(), &created2, &ended, &kernel2, &user2);
    }
    printf("user time grew by 0.1 s: %d\n", ticks(user2) - ticks(user) >= 1000000);
    printf("kernel time did not shrink: %d\n", ticks(kernel2) >= ticks(kernel));
    printf("same creation time: %d\n", ticks(created2) == ticks(created));

    // Waiting is not work.
    get_times(GetCurrentProcess(), &created, &ended, &kernel, &user);
    Sleep(300);
    get_times(GetCurrentProcess(), &created, &ended, &kernel2, &user2);
    printf("sleeping 0.3 s used less than 0.1 s: %d\n", ticks(user2) - ticks(user) + ticks(kernel2) - ticks(kernel) < 1000000);

    SetLastError(0);
    BOOL ok = get_times(NULL, &created, &ended, &kernel, &user);
    error = GetLastError();
    printf("a null handle: %d, error %lu\n", ok, error);
    return 0;
}
