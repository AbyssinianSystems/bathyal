// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// What the official sqlite3.exe calls and no other test did: the process heap,
// SRW locks held exclusive, the process id, flushing a file and registering a
// console control handler. The id itself is never printed: it differs between
// runs. The harness runs it in an empty directory; it removes what it creates.

#include <stdio.h>
#include <windows.h>

#define THREADS 4
#define ROUNDS 100000

static SRWLOCK shared_lock = SRWLOCK_INIT;
static volatile LONG counter;
static HANDLE start;
static volatile LONG entered;
static DWORD thread_pid;

static DWORD WINAPI count(void *arg)
{
    (void)arg;
    WaitForSingleObject(start, INFINITE);
    for (int i = 0; i < ROUNDS; i++) {
        AcquireSRWLockExclusive(&shared_lock);
        // Read, pause, write: without the lock, another thread's count is lost.
        LONG seen = counter;
        YieldProcessor();
        counter = seen + 1;
        ReleaseSRWLockExclusive(&shared_lock);
    }
    return 0;
}

static DWORD WINAPI blocked(void *arg)
{
    AcquireSRWLockExclusive((SRWLOCK *)arg);
    thread_pid = GetCurrentProcessId();
    entered = 1;
    ReleaseSRWLockExclusive((SRWLOCK *)arg);
    return 0;
}

static BOOL WINAPI handler(DWORD event)
{
    (void)event;
    return FALSE;
}

static int all(const unsigned char *block, size_t from, size_t to, unsigned char value)
{
    for (size_t i = from; i < to; i++)
        if (block[i] != value)
            return 0;
    return 1;
}

static void heap(void)
{
    HANDLE process = GetProcessHeap();
    printf("process heap: %d, the same again %d\n", process != NULL, process == GetProcessHeap());

    unsigned char *block = HeapAlloc(process, HEAP_ZERO_MEMORY, 100);
    printf("alloc 100: %d, aligned %d, zeroed %d, size %d\n", block != NULL,
           (UINT_PTR)block % MEMORY_ALLOCATION_ALIGNMENT == 0, all(block, 0, 100, 0), (int)HeapSize(process, 0, block));
    memset(block, 'a', 100);

    block = HeapReAlloc(process, HEAP_ZERO_MEMORY, block, 1000);
    printf("grow to 1000: %d, kept %d, new part zeroed %d, size %d\n", block != NULL, all(block, 0, 100, 'a'),
           all(block, 100, 1000, 0), (int)HeapSize(process, 0, block));
    block = HeapReAlloc(process, 0, block, 10);
    printf("shrink to 10: %d, kept %d, size %d\n", block != NULL, all(block, 0, 10, 'a'), (int)HeapSize(process, 0, block));

    void *huge = HeapReAlloc(process, 0, block, (SIZE_T)-1 / 2);
    printf("grow too far: null %d, the block kept %d, size %d\n", huge == NULL, all(block, 0, 10, 'a'),
           (int)HeapSize(process, 0, block));
    printf("alloc too much: null %d\n", HeapAlloc(process, 0, (SIZE_T)-1 / 2) == NULL);

    void *empty = HeapAlloc(process, 0, 0);
    printf("alloc 0: %d, size %d\n", empty != NULL, (int)HeapSize(process, 0, empty));
    BOOL freed_empty = HeapFree(process, 0, empty) != 0;
    BOOL freed_block = HeapFree(process, 0, block) != 0;
    BOOL freed_null = HeapFree(process, 0, NULL) != 0;
    printf("free: %d %d, free null %d\n", freed_empty, freed_block, freed_null);
}

static void locks(void)
{
    HANDLE threads[THREADS];
    start = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (int i = 0; i < THREADS; i++)
        threads[i] = CreateThread(NULL, 0, count, NULL, 0, NULL);
    SetEvent(start);
    WaitForMultipleObjects(THREADS, threads, TRUE, INFINITE);
    for (int i = 0; i < THREADS; i++)
        CloseHandle(threads[i]);
    CloseHandle(start);
    printf("counted under the lock: %ld\n", counter);

    SRWLOCK lock;
    InitializeSRWLock(&lock);
    AcquireSRWLockExclusive(&lock);
    printf("try while held: %d\n", TryAcquireSRWLockExclusive(&lock) != 0);
    HANDLE thread = CreateThread(NULL, 0, blocked, &lock, 0, NULL);
    Sleep(100);
    printf("second thread in while held: %ld\n", entered);
    ReleaseSRWLockExclusive(&lock);
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
    printf("second thread in after release: %ld, same process id %d\n", entered,
           thread_pid == GetCurrentProcessId() && thread_pid != 0);
    int got = TryAcquireSRWLockExclusive(&lock) != 0;
    printf("try when free: %d\n", got);
    ReleaseSRWLockExclusive(&lock);
}

static void flush(void)
{
    DWORD n;
    HANDLE file = CreateFileW(L"flushed.bin", GENERIC_WRITE, 0, NULL, CREATE_NEW, FILE_ATTRIBUTE_NORMAL, NULL);
    WriteFile(file, "data", 4, &n, NULL);
    printf("flush written file: %d\n", FlushFileBuffers(file) != 0);
    CloseHandle(file);

    file = CreateFileW(L"flushed.bin", GENERIC_READ, 0, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    SetLastError(0);
    BOOL ok = FlushFileBuffers(file);
    DWORD error = GetLastError();
    printf("flush read-only handle: %d, error %lu\n", ok, error);
    CloseHandle(file);

    SetLastError(0);
    ok = FlushFileBuffers(INVALID_HANDLE_VALUE);
    error = GetLastError();
    printf("flush invalid handle: %d, error %lu\n", ok, error);
    DeleteFileW(L"flushed.bin");
}

int main(void)
{
    heap();
    locks();
    flush();
    BOOL added = SetConsoleCtrlHandler(handler, TRUE) != 0;
    BOOL removed = SetConsoleCtrlHandler(handler, FALSE) != 0;
    printf("control handler: added %d, removed %d\n", added, removed);
    return 0;
}
