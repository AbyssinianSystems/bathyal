// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32 -fno-tree-loop-distribute-patterns
//
// Many threads blocked on one object: how many each signal releases. SetEvent on an
// auto-reset event called back to back, a semaphore released by less than its number
// of waiters, a manual-reset event, WaitForMultipleObjects for all, a mutex whose
// owner exits, and a wait that timed out before the signal.

#include "seh_common.h"

#define WAITERS 8

static HANDLE objects[2];
static DWORD object_count, timeout;
static volatile LONG started, released, timed_out, abandoned;

static void line(const char *label, LONG v)
{
    put(label);
    put(": ");
    put_hex((ULONG_PTR)v);
    put("\n");
}

static DWORD WINAPI waiter(void *is_mutex)
{
    DWORD r;
    InterlockedIncrement(&started);
    r = WaitForMultipleObjects(object_count, objects, TRUE, timeout);
    if (r == WAIT_TIMEOUT)
        InterlockedIncrement(&timed_out);
    else if (r == WAIT_ABANDONED)
        InterlockedIncrement(&abandoned);
    if (is_mutex != NULL)
        ReleaseMutex(objects[0]);
    if (r != WAIT_TIMEOUT)
        InterlockedIncrement(&released);
    return r;
}

// Take the mutex, let the others queue behind it, and exit still owning it.
static DWORD WINAPI owner(void *param)
{
    (void)param;
    WaitForSingleObject(objects[0], INFINITE);
    InterlockedIncrement(&started);
    while (started < WAITERS + 1)
        Sleep(1);
    Sleep(200);
    return 0;
}

static void start(HANDLE *threads, HANDLE first, HANDLE second, DWORD ms)
{
    objects[0] = first;
    objects[1] = second;
    object_count = second != NULL ? 2 : 1;
    timeout = ms;
    started = released = timed_out = abandoned = 0;
    for (int i = 0; i < WAITERS; i++)
        threads[i] = CreateThread(NULL, 0, waiter, NULL, 0, NULL);
    // Every thread is about to wait; give the last ones time to block.
    while (started < WAITERS)
        Sleep(1);
    Sleep(200);
}

// How many waits were satisfied, once `want` were or 5 seconds passed, and after
// giving any extra ones time to show.
static LONG settled(LONG want)
{
    for (int i = 0; i < 500 && released < want; i++)
        Sleep(10);
    Sleep(100);
    return released;
}

static void finish(HANDLE *threads)
{
    WaitForMultipleObjects(WAITERS, threads, TRUE, INFINITE);
    for (int i = 0; i < WAITERS; i++)
        CloseHandle(threads[i]);
}

void entry(void)
{
    HANDLE threads[WAITERS], autoev, manual, sem, mtx, h;

    out = GetStdHandle(STD_OUTPUT_HANDLE);
    autoev = CreateEventW(NULL, FALSE, FALSE, NULL);
    manual = CreateEventW(NULL, TRUE, FALSE, NULL);
    sem = CreateSemaphoreW(NULL, 0, 100, NULL);
    mtx = CreateMutexW(NULL, FALSE, NULL);

    put("-- auto-reset event, 8 waiters\n");
    start(threads, autoev, NULL, INFINITE);
    line("released by none", settled(0));
    for (int i = 0; i < 3; i++)
        SetEvent(autoev);
    line("released after 3 sets in a row", settled(3));
    for (int i = 0; i < 5; i++)
        SetEvent(autoev);
    line("released after 5 more", settled(8));
    line("event afterwards", (LONG)WaitForSingleObject(autoev, 0));
    for (int i = 0; i < WAITERS; i++)
        SetEvent(autoev);
    finish(threads);
    ResetEvent(autoev);

    put("-- semaphore, 8 waiters\n");
    start(threads, sem, NULL, INFINITE);
    ReleaseSemaphore(sem, 3, NULL);
    line("released by a count of 3", settled(3));
    ReleaseSemaphore(sem, 6, NULL);
    line("released by 6 more", settled(8));
    finish(threads);
    line("one count left", (LONG)WaitForSingleObject(sem, 0));
    line("then none", (LONG)WaitForSingleObject(sem, 0));

    put("-- manual-reset event, 8 waiters\n");
    start(threads, manual, NULL, INFINITE);
    SetEvent(manual);
    line("released by one set", settled(8));
    finish(threads);
    ResetEvent(manual);

    put("-- wait for all of a semaphore and an event, 8 waiters\n");
    start(threads, sem, manual, INFINITE);
    ReleaseSemaphore(sem, 5, NULL);
    line("released by a count of 5", settled(0));
    SetEvent(manual);
    line("released by the event", settled(5));
    ReleaseSemaphore(sem, 3, NULL);
    line("released by 3 more", settled(8));
    finish(threads);

    put("-- timed out waits\n");
    start(threads, autoev, NULL, 50);
    finish(threads);
    line("timed out", timed_out);
    SetEvent(autoev);
    line("the event is still signaled", (LONG)WaitForSingleObject(autoev, 0));

    put("-- mutex whose owner exits, 8 waiters\n");
    objects[0] = mtx;
    object_count = 1;
    timeout = INFINITE;
    started = released = timed_out = abandoned = 0;
    h = CreateThread(NULL, 0, owner, NULL, 0, NULL);
    while (started < 1)
        Sleep(1);
    for (int i = 0; i < WAITERS; i++)
        threads[i] = CreateThread(NULL, 0, waiter, mtx, 0, NULL);
    finish(threads);
    WaitForSingleObject(h, INFINITE);
    line("released", released);
    line("told it was abandoned", abandoned);

    ExitProcess(0);
}
