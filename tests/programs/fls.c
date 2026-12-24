// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// Fiber-local storage in a program without fibers: values are per thread, and a
// slot's callback runs when a thread ends, when the slot is freed and when the
// process exits. Also InitializeCriticalSectionEx and interlocked lists, which C
// runtimes use beside it.

#include <stdio.h>
#include <windows.h>

static DWORD slot;

static void put(const char *s)
{
    DWORD written;
    WriteFile(GetStdHandle(STD_OUTPUT_HANDLE), s, (DWORD)strlen(s), &written, NULL);
}

static void WINAPI callback(void *value)
{
    char line[80];
    sprintf(line, "callback %d, slot now %d\n", (int)(INT_PTR)value, (int)(INT_PTR)FlsGetValue(slot));
    put(line);
}

static DWORD WINAPI worker(void *arg)
{
    char line[80];
    sprintf(line, "thread %d starts with %d\n", (int)(INT_PTR)arg, (int)(INT_PTR)FlsGetValue(slot));
    put(line);
    if ((INT_PTR)arg != 3)
        FlsSetValue(slot, arg);
    if ((INT_PTR)arg == 2)
        ExitThread(0);
    return 0;
}

typedef struct {
    SLIST_ENTRY entry;
    int id;
} item;

/* Page aligned, which is more than lists need. */
static void *aligned(SIZE_T size)
{
    return VirtualAlloc(NULL, size, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
}

#define PUSHES 5000
static SLIST_HEADER *shared;

static DWORD WINAPI pusher(void *arg)
{
    item *items = arg;
    for (int i = 0; i < PUSHES; i++)
        InterlockedPushEntrySList(shared, &items[i].entry);
    return 0;
}

int main(void)
{
    char line[80];
    slot = FlsAlloc(callback);
    DWORD plain = FlsAlloc(NULL);
    sprintf(line, "slots: %d %d, different %d\n", slot != FLS_OUT_OF_INDEXES, plain != FLS_OUT_OF_INDEXES, slot != plain);
    put(line);

    SetLastError(5);
    void *value = FlsGetValue(slot);
    DWORD error = GetLastError();
    sprintf(line, "unset: %d, error %lu\n", (int)(INT_PTR)value, error);
    put(line);
    FlsSetValue(slot, (void *)10);
    FlsSetValue(plain, (void *)20);
    sprintf(line, "set: %d %d\n", (int)(INT_PTR)FlsGetValue(slot), (int)(INT_PTR)FlsGetValue(plain));
    put(line);

    for (INT_PTR i = 1; i <= 3; i++) {
        HANDLE thread = CreateThread(NULL, 0, worker, (void *)i, 0, NULL);
        WaitForSingleObject(thread, INFINITE);
        CloseHandle(thread);
    }

    SetLastError(0);
    BOOL ok = FlsSetValue(0xFFFFFF, NULL);
    error = GetLastError();
    sprintf(line, "bad slot, set: %d, error %lu\n", ok, error);
    put(line);
    SetLastError(0);
    value = FlsGetValue(0xFFFFFF);
    error = GetLastError();
    sprintf(line, "bad slot, get: %d, error %lu\n", (int)(INT_PTR)value, error);
    put(line);
    ok = FlsFree(plain);
    SetLastError(0);
    BOOL again = FlsFree(plain);
    error = GetLastError();
    sprintf(line, "free: %d, again %d, error %lu\n", ok, again, error);
    put(line);
    DWORD freed = FlsAlloc(callback);
    DWORD real = slot;
    slot = freed;
    FlsSetValue(freed, (void *)30);
    FlsFree(freed);
    slot = real;

    CRITICAL_SECTION section;
    ok = InitializeCriticalSectionEx(&section, 4000, CRITICAL_SECTION_NO_DEBUG_INFO);
    sprintf(line, "critical section: %d, lock count %ld, recursion %ld\n", ok, section.LockCount, section.RecursionCount);
    put(line);
    EnterCriticalSection(&section);
    LeaveCriticalSection(&section);
    DeleteCriticalSection(&section);

    shared = aligned(sizeof *shared);
    InitializeSListHead(shared);
    item *few = aligned(3 * sizeof(item));
    for (int i = 0; i < 3; i++) {
        few[i].id = i;
        SLIST_ENTRY *before = InterlockedPushEntrySList(shared, &few[i].entry);
        sprintf(line, "push %d onto %d\n", i, before ? ((item *)before)->id : -1);
        put(line);
    }
    for (SLIST_ENTRY *e = InterlockedFlushSList(shared); e; e = e->Next) {
        sprintf(line, "flushed %d\n", ((item *)e)->id);
        put(line);
    }
    sprintf(line, "empty after: %d\n", InterlockedFlushSList(shared) == NULL);
    put(line);

    HANDLE threads[4];
    for (int t = 0; t < 4; t++)
        threads[t] = CreateThread(NULL, 0, pusher, aligned(PUSHES * sizeof(item)), 0, NULL);
    WaitForMultipleObjects(4, threads, TRUE, INFINITE);
    int count = 0;
    for (SLIST_ENTRY *e = InterlockedFlushSList(shared); e; e = e->Next)
        count++;
    sprintf(line, "four threads pushed %d\n", count);
    put(line);

    put("exit\n");
    ExitProcess(7);
}
