// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32
// bathyal-pending: threads are not implemented yet
//
// Threads: CreateThread with a parameter, return value and ExitThread as exit codes,
// thread ids, WaitForSingleObject with and without a timeout, STILL_ACTIVE, Sleep,
// CloseHandle, TLS slots per thread, critical sections and interlocked operations
// under contention, and ExitProcess while another thread still runs. Thread ids
// are compared, never printed.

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

static volatile DWORD seen_id;
static volatile LONG release;
static volatile int forever = 1;
static DWORD tls_index;
static CRITICAL_SECTION lock;
static volatile LONG counter;
static LONG interlocked;

static DWORD WINAPI add_one(void *param)
{
    seen_id = GetCurrentThreadId();
    return (DWORD)(ULONG_PTR)param + 1;
}

static DWORD WINAPI exits_early(void *param)
{
    (void)param;
    ExitThread(7);
    return 99;
}

static DWORD WINAPI waits_for_release(void *param)
{
    (void)param;
    while (release == 0)
        Sleep(1);
    return 5;
}


static DWORD WINAPI blocks_forever(void *param)
{
    (void)param;
    while (forever)
        Sleep(1000);
    return 0;
}

static DWORD WINAPI tls_thread(void *param)
{
    (void)param;
    DWORD result = 0;
    if (TlsGetValue(tls_index) == NULL && GetLastError() == 0)
        result |= 1;
    TlsSetValue(tls_index, (void *)0x2222);
    if (TlsGetValue(tls_index) == (void *)0x2222)
        result |= 2;
    return result;
}

static DWORD WINAPI contend(void *param)
{
    (void)param;
    for (int i = 0; i < 20000; i++) {
        EnterCriticalSection(&lock);
        counter = counter + 1;
        LeaveCriticalSection(&lock);
        InterlockedIncrement(&interlocked);
    }
    return 0;
}

void entry(void)
{
    HANDLE h, many[6];
    DWORD id = 0, code = 0, r;

    out = GetStdHandle(STD_OUTPUT_HANDLE);

    h = CreateThread(NULL, 0, add_one, (void *)41, 0, &id);
    yes_no("created", h != NULL);
    line_dec("wait infinite", WaitForSingleObject(h, INFINITE));
    GetExitCodeThread(h, &code);
    line_dec("exit code from return", code);
    yes_no("thread id matches CreateThread's", id == seen_id);
    yes_no("thread id differs from main", id != GetCurrentThreadId());
    line_dec("wait again on an exited thread", WaitForSingleObject(h, 0));
    yes_no("close", CloseHandle(h));
    r = WaitForSingleObject(h, 0);
    put("wait on closed handle: ");
    put_dec(r);
    put(" error ");
    put_dec(GetLastError());
    put("\n");

    h = CreateThread(NULL, 0, exits_early, NULL, 0, NULL);
    WaitForSingleObject(h, INFINITE);
    GetExitCodeThread(h, &code);
    line_dec("exit code from ExitThread", code);
    CloseHandle(h);

    h = CreateThread(NULL, 0, waits_for_release, NULL, 0, NULL);
    line_dec("wait 0 on running thread", WaitForSingleObject(h, 0));
    line_dec("wait 20 ms on running thread", WaitForSingleObject(h, 20));
    GetExitCodeThread(h, &code);
    line_dec("exit code while running", code);
    release = 1;
    line_dec("wait after release", WaitForSingleObject(h, INFINITE));
    GetExitCodeThread(h, &code);
    line_dec("exit code after release", code);
    CloseHandle(h);

    tls_index = TlsAlloc();
    yes_no("TlsAlloc", tls_index != TLS_OUT_OF_INDEXES);
    SetLastError(1234);
    yes_no("TlsGetValue clears last error", TlsGetValue(tls_index) == NULL && GetLastError() == 0);
    TlsSetValue(tls_index, (void *)0x1111);
    h = CreateThread(NULL, 0, tls_thread, NULL, 0, NULL);
    WaitForSingleObject(h, INFINITE);
    GetExitCodeThread(h, &code);
    line_dec("thread TLS: starts empty (1), keeps its own (2)", code);
    yes_no("main TLS kept", TlsGetValue(tls_index) == (void *)0x1111);
    CloseHandle(h);
    yes_no("TlsFree", TlsFree(tls_index));

    InitializeCriticalSection(&lock);
    for (int i = 0; i < 6; i++)
        many[i] = CreateThread(NULL, 0, contend, NULL, 0, NULL);
    for (int i = 0; i < 6; i++) {
        WaitForSingleObject(many[i], INFINITE);
        CloseHandle(many[i]);
    }
    DeleteCriticalSection(&lock);
    line_dec("critical section counter", (DWORD)counter);
    line_dec("interlocked counter", (DWORD)interlocked);

    CreateThread(NULL, 0, blocks_forever, NULL, 0, NULL);
    Sleep(10);
    put("ExitProcess with a thread still running\n");
    ExitProcess(3);
}
