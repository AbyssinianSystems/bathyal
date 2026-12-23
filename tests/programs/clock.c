// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32 -fno-tree-loop-distribute-patterns
//
// Clocks: QueryPerformanceCounter, GetTickCount, GetTickCount64 and the system time
// functions never run backwards, on one thread or across several, measure the same
// interval, agree on the time of day, and leave the last error alone. Values are
// compared, never printed. The tolerances allow for Windows' 15.6 ms clock tick.

#define _WIN32_WINNT 0x0602
#include "seh_common.h"

#define THREADS 4
#define READS 50000

static CRITICAL_SECTION lock;
static LONGLONG last_seen;
static volatile LONG backwards;

static LONGLONG counter(void)
{
    LARGE_INTEGER v;
    QueryPerformanceCounter(&v);
    return v.QuadPart;
}

static LONGLONG ticks(FILETIME f)
{
    return (LONGLONG)(((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime);
}

static LONGLONG system_time(void)
{
    FILETIME f;
    GetSystemTimeAsFileTime(&f);
    return ticks(f);
}

static int within(LONGLONG a, LONGLONG b, LONGLONG tolerance)
{
    LONGLONG d = a - b;
    return d <= tolerance && d >= -tolerance;
}

// Under the lock, each read must be at least the one before it, whichever thread
// made that one.
static DWORD WINAPI shared_reads(void *param)
{
    (void)param;
    for (int i = 0; i < READS; i++) {
        EnterCriticalSection(&lock);
        LONGLONG now = counter();
        if (now < last_seen)
            backwards = 1;
        last_seen = now;
        LeaveCriticalSection(&lock);
    }
    return 0;
}

void entry(void)
{
    LARGE_INTEGER frequency, again;
    HANDLE threads[THREADS];
    FILETIME f;
    SYSTEMTIME st;

    out = GetStdHandle(STD_OUTPUT_HANDLE);

    yes_no("QueryPerformanceFrequency", QueryPerformanceFrequency(&frequency) != 0);
    yes_no("frequency is 10 MHz", frequency.QuadPart == 10000000);
    QueryPerformanceFrequency(&again);
    yes_no("frequency is fixed", again.QuadPart == frequency.QuadPart);
    yes_no("QueryPerformanceCounter", QueryPerformanceCounter(&again) != 0);

    int ordered = 1;
    LONGLONG first = counter(), previous = first;
    for (int i = 0; i < READS; i++) {
        LONGLONG now = counter();
        ordered &= now >= previous;
        previous = now;
    }
    yes_no("counter never goes back", ordered);
    yes_no("counter advances", previous > first);

    ordered = 1;
    ULONGLONG tick = GetTickCount64();
    for (int i = 0; i < READS; i++) {
        ULONGLONG now = GetTickCount64();
        ordered &= now >= tick;
        tick = now;
    }
    yes_no("tick count never goes back", ordered);
    // GetTickCount is the low half; a tick may pass between the reads.
    yes_no("GetTickCount matches GetTickCount64", (DWORD)(GetTickCount() - (DWORD)GetTickCount64() + 100) <= 200);

    InitializeCriticalSection(&lock);
    for (int i = 0; i < THREADS; i++)
        threads[i] = CreateThread(NULL, 0, shared_reads, NULL, 0, NULL);
    for (int i = 0; i < THREADS; i++) {
        WaitForSingleObject(threads[i], INFINITE);
        CloseHandle(threads[i]);
    }
    DeleteCriticalSection(&lock);
    yes_no("counter never goes back across threads", !backwards);

    // One sleep, measured by three clocks, in milliseconds.
    LONGLONG c0 = counter(), s0 = system_time();
    ULONGLONG t0 = GetTickCount64();
    Sleep(200);
    // 32-bit division: the i686 build has no libgcc to divide 64-bit integers.
    LONG by_counter = (LONG)(counter() - c0) / (LONG)(frequency.LowPart / 1000);
    LONG by_tick = (LONG)(GetTickCount64() - t0);
    LONG by_system = (LONG)(system_time() - s0) / 10000;
    yes_no("counter sees the sleep", by_counter >= 180);
    yes_no("tick count agrees with the counter", within(by_tick, by_counter, 50));
    yes_no("system time agrees with the counter", within(by_system, by_counter, 50));

    GetSystemTimePreciseAsFileTime(&f);
    yes_no("precise time agrees with system time", within(ticks(f), system_time(), 500000));
    GetSystemTime(&st);
    SystemTimeToFileTime(&st, &f);
    yes_no("GetSystemTime agrees with system time", within(ticks(f), system_time(), 500000));
    yes_no("the year is plausible", st.wYear >= 2026 && st.wYear < 2100);

    SetLastError(1234);
    counter();
    GetTickCount();
    GetTickCount64();
    system_time();
    yes_no("last error kept", GetLastError() == 1234);

    ExitProcess(0);
}
