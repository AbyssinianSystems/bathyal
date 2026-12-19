// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32
// bathyal-pending: events, mutexes and semaphores are not implemented yet
//
// Unnamed events, mutexes and semaphores: signaled state, auto and manual reset,
// counts and limits, ownership, recursion and abandonment, WaitForSingleObject and
// WaitForMultipleObjects (any and all) with timeouts, signals from other threads,
// and a kernel mutex under contention.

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
        put(": ok\n");
    } else {
        put(": error ");
        put_dec(GetLastError());
        put("\n");
    }
}

static HANDLE mtx, sem;
static volatile LONG counter;

static DWORD WINAPI set_later(void *event)
{
    Sleep(20);
    SetEvent((HANDLE)event);
    return 0;
}

static DWORD WINAPI release_later(void *param)
{
    (void)param;
    Sleep(20);
    ReleaseSemaphore(sem, 1, NULL);
    return 0;
}

static DWORD WINAPI take_mutex_and_exit(void *param)
{
    (void)param;
    return WaitForSingleObject(mtx, INFINITE);
}

static DWORD WINAPI release_foreign_mutex(void *param)
{
    (void)param;
    return ReleaseMutex(mtx) ? 0 : GetLastError();
}

static DWORD WINAPI count_under_mutex(void *param)
{
    (void)param;
    for (int i = 0; i < 2000; i++) {
        WaitForSingleObject(mtx, INFINITE);
        counter = counter + 1;
        ReleaseMutex(mtx);
    }
    return 0;
}

static DWORD exit_code_of(HANDLE thread)
{
    DWORD code = 0;
    WaitForSingleObject(thread, INFINITE);
    GetExitCodeThread(thread, &code);
    CloseHandle(thread);
    return code;
}

void entry(void)
{
    HANDLE manual, autoev, h, pair[2], many[4];
    LONG previous = -1;

    out = GetStdHandle(STD_OUTPUT_HANDLE);

    put("-- events\n");
    manual = CreateEventW(NULL, TRUE, FALSE, NULL);
    yes_no("manual event created", manual != NULL);
    line_dec("manual, unsignaled", WaitForSingleObject(manual, 0));
    result("SetEvent", SetEvent(manual));
    line_dec("manual, signaled", WaitForSingleObject(manual, 0));
    line_dec("manual, still signaled", WaitForSingleObject(manual, 0));
    result("ResetEvent", ResetEvent(manual));
    line_dec("manual, reset", WaitForSingleObject(manual, 10));
    autoev = CreateEventW(NULL, FALSE, TRUE, NULL);
    line_dec("auto, initially signaled", WaitForSingleObject(autoev, 0));
    line_dec("auto, reset by the wait", WaitForSingleObject(autoev, 0));
    SetEvent(autoev);
    SetEvent(autoev);
    line_dec("auto, set twice, first wait", WaitForSingleObject(autoev, 0));
    line_dec("auto, set twice, second wait", WaitForSingleObject(autoev, 0));
    h = CreateThread(NULL, 0, set_later, autoev, 0, NULL);
    line_dec("auto, set by another thread", WaitForSingleObject(autoev, INFINITE));
    exit_code_of(h);
    result("SetEvent on a thread handle", SetEvent(h));

    put("-- semaphores\n");
    sem = CreateSemaphoreW(NULL, 2, 3, NULL);
    yes_no("semaphore created", sem != NULL);
    line_dec("count 2, wait", WaitForSingleObject(sem, 0));
    line_dec("count 1, wait", WaitForSingleObject(sem, 0));
    line_dec("count 0, wait", WaitForSingleObject(sem, 0));
    result("release 1", ReleaseSemaphore(sem, 1, &previous));
    line_dec("previous count", (DWORD)previous);
    result("release 3 past the maximum", ReleaseSemaphore(sem, 3, &previous));
    result("release 2 up to the maximum", ReleaseSemaphore(sem, 2, &previous));
    line_dec("previous count", (DWORD)previous);
    result("release 0", ReleaseSemaphore(sem, 0, &previous));
    yes_no("initial count above maximum fails", CreateSemaphoreW(NULL, 4, 3, NULL) == NULL);
    line_dec("error", GetLastError());
    yes_no("zero maximum fails", CreateSemaphoreW(NULL, 0, 0, NULL) == NULL);
    line_dec("error", GetLastError());
    for (int i = 0; i < 3; i++)
        WaitForSingleObject(sem, 0);
    h = CreateThread(NULL, 0, release_later, NULL, 0, NULL);
    line_dec("released by another thread", WaitForSingleObject(sem, INFINITE));
    exit_code_of(h);

    put("-- mutexes\n");
    mtx = CreateMutexW(NULL, TRUE, NULL);
    yes_no("owned mutex created", mtx != NULL);
    line_dec("owner waits again", WaitForSingleObject(mtx, 0));
    line_dec("other thread's release error", exit_code_of(CreateThread(NULL, 0, release_foreign_mutex, NULL, 0, NULL)));
    result("release 1", ReleaseMutex(mtx));
    result("release 2", ReleaseMutex(mtx));
    result("release 3", ReleaseMutex(mtx));
    line_dec("thread's wait for the free mutex", exit_code_of(CreateThread(NULL, 0, take_mutex_and_exit, NULL, 0, NULL)));
    line_dec("wait after its owner exited", WaitForSingleObject(mtx, 0));
    line_dec("wait again", WaitForSingleObject(mtx, 0));
    result("release after abandonment", ReleaseMutex(mtx));
    result("release again", ReleaseMutex(mtx));
    result("release once more", ReleaseMutex(mtx));
    result("ReleaseMutex on an event", ReleaseMutex(manual));
    for (int i = 0; i < 4; i++)
        many[i] = CreateThread(NULL, 0, count_under_mutex, NULL, 0, NULL);
    for (int i = 0; i < 4; i++)
        exit_code_of(many[i]);
    line_dec("counter under mutex", (DWORD)counter);

    put("-- multiple objects\n");
    ResetEvent(manual);
    pair[0] = manual;
    pair[1] = autoev;
    line_dec("any, none signaled", WaitForMultipleObjects(2, pair, FALSE, 0));
    line_dec("all, none signaled", WaitForMultipleObjects(2, pair, TRUE, 10));
    SetEvent(autoev);
    line_dec("any, second signaled", WaitForMultipleObjects(2, pair, FALSE, 0));
    line_dec("auto event consumed", WaitForSingleObject(autoev, 0));
    SetEvent(manual);
    SetEvent(autoev);
    line_dec("any, both signaled", WaitForMultipleObjects(2, pair, FALSE, 0));
    line_dec("auto event left signaled", WaitForSingleObject(autoev, 0));
    ReleaseSemaphore(sem, 1, NULL);
    pair[0] = sem;
    line_dec("all, one signaled", WaitForMultipleObjects(2, pair, TRUE, 0));
    line_dec("semaphore not consumed", WaitForSingleObject(sem, 0));
    ReleaseSemaphore(sem, 1, NULL);
    h = CreateThread(NULL, 0, set_later, autoev, 0, NULL);
    line_dec("all, completed by another thread", WaitForMultipleObjects(2, pair, TRUE, INFINITE));
    exit_code_of(h);
    line_dec("semaphore consumed", WaitForSingleObject(sem, 0));
    line_dec("auto event consumed", WaitForSingleObject(autoev, 0));
    line_dec("zero handles", WaitForMultipleObjects(0, pair, FALSE, 0));
    line_dec("error", GetLastError());
    pair[1] = (HANDLE)(ULONG_PTR)0x1234;
    line_dec("a bad handle", WaitForMultipleObjects(2, pair, FALSE, 0));
    line_dec("error", GetLastError());

    result("close event", CloseHandle(manual));
    result("close event", CloseHandle(autoev));
    result("close semaphore", CloseHandle(sem));
    result("close mutex", CloseHandle(mtx));
    ExitProcess(0);
}
