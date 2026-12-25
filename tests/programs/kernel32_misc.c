// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// Functions the official sqlite3.exe imports and none of its runs here reach
// (#128): AreFileApisANSI, SetErrorMode, GetDriveTypeW, LocalFree,
// OutputDebugStringA, DebugBreak, TryEnterCriticalSection and
// WaitForSingleObjectEx. The unwinding functions are in unwind.c. The error mode a
// program starts with comes from its parent on Windows, so it is not printed.

#include <stdio.h>
#include <windows.h>

static CRITICAL_SECTION section;
static volatile BOOL thread_entered;
static ULONG_PTR break_low, break_high;

static DWORD WINAPI try_section(void *arg)
{
    (void)arg;
    thread_entered = TryEnterCriticalSection(&section) != 0;
    if (thread_entered)
        LeaveCriticalSection(&section);
    return 0;
}

static int other_thread_enters(void)
{
    HANDLE thread = CreateThread(NULL, 0, try_section, NULL, 0, NULL);
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
    return thread_entered;
}

static void critical_section(void)
{
    InitializeCriticalSection(&section);
    printf("try a free section: %d\n", TryEnterCriticalSection(&section) != 0);
    printf("try it again on the same thread: %d\n", TryEnterCriticalSection(&section) != 0);
    printf("another thread, held twice: %d\n", other_thread_enters());
    LeaveCriticalSection(&section);
    printf("another thread, held once: %d\n", other_thread_enters());
    LeaveCriticalSection(&section);
    printf("another thread, free: %d\n", other_thread_enters());
    printf("try after the other thread left: %d\n", TryEnterCriticalSection(&section) != 0);
    LeaveCriticalSection(&section);
    DeleteCriticalSection(&section);
}

static DWORD WINAPI finish(void *arg)
{
    Sleep(50);
    return (DWORD)(ULONG_PTR)arg;
}

static DWORD WINAPI abandon(void *mutex)
{
    WaitForSingleObjectEx(mutex, INFINITE, FALSE);
    return 0;
}

static void waits(BOOL alertable)
{
    printf("waits, alertable %d\n", alertable);
    HANDLE event = CreateEventW(NULL, FALSE, FALSE, NULL);
    printf("  unset event, no time: %#lx\n", WaitForSingleObjectEx(event, 0, alertable));
    printf("  unset event, 20 ms: %#lx\n", WaitForSingleObjectEx(event, 20, alertable));
    SetEvent(event);
    printf("  set event: %#lx\n", WaitForSingleObjectEx(event, INFINITE, alertable));
    printf("  it reset itself: %#lx\n", WaitForSingleObjectEx(event, 0, alertable));
    CloseHandle(event);

    DWORD code = 0;
    HANDLE thread = CreateThread(NULL, 0, finish, (void *)7, 0, NULL);
    DWORD result = WaitForSingleObjectEx(thread, INFINITE, alertable);
    GetExitCodeThread(thread, &code);
    printf("  thread: %#lx, its code %lu\n", result, code);
    CloseHandle(thread);

    HANDLE mutex = CreateMutexW(NULL, FALSE, NULL);
    thread = CreateThread(NULL, 0, abandon, mutex, 0, NULL);
    WaitForSingleObject(thread, INFINITE);
    CloseHandle(thread);
    printf("  abandoned mutex: %#lx\n", WaitForSingleObjectEx(mutex, INFINITE, alertable));
    ReleaseMutex(mutex);
    CloseHandle(mutex);

    SetLastError(0);
    result = WaitForSingleObjectEx(NULL, 0, alertable);
    DWORD error = GetLastError();
    printf("  null handle: %#lx, error %lu\n", result, error);
}

static LONG CALLBACK on_break(EXCEPTION_POINTERS *e)
{
    const EXCEPTION_RECORD *r = e->ExceptionRecord;
    if (r->ExceptionCode != (DWORD)EXCEPTION_BREAKPOINT)
        return EXCEPTION_CONTINUE_SEARCH;
#ifdef _WIN64
    DWORD64 *pc = &e->ContextRecord->Rip;
#else
    DWORD *pc = &e->ContextRecord->Eip;
#endif
    printf("  breakpoint: flags %#lx, parameters %lu, at the context's pc %d, outside the program %d\n", r->ExceptionFlags,
           r->NumberParameters, (ULONG_PTR)r->ExceptionAddress == *pc, *pc < break_low || *pc >= break_high);
    // The breakpoint is one byte.
    *pc += 1;
    return EXCEPTION_CONTINUE_EXECUTION;
}

static void debugging(void)
{
    // Before the handler: Windows reports the string as an exception of its own.
    OutputDebugStringA("a string for a debugger\n");
    OutputDebugStringA("");
    printf("debug strings sent\n");

    break_low = (ULONG_PTR)GetModuleHandleW(NULL);
    const IMAGE_NT_HEADERS *nt = (const IMAGE_NT_HEADERS *)(break_low + ((const IMAGE_DOS_HEADER *)break_low)->e_lfanew);
    break_high = break_low + nt->OptionalHeader.SizeOfImage;
    void *handler = AddVectoredExceptionHandler(1, on_break);
    printf("DebugBreak\n");
    DebugBreak();
    printf("  returned\n");
    RemoveVectoredExceptionHandler(handler);
}

static void drive_type(const char *label, const WCHAR *root)
{
    printf("drive type of %s: %u\n", label, GetDriveTypeW(root));
}

int main(void)
{
    printf("file APIs use the ANSI code page: %d\n", AreFileApisANSI() != 0);

    SetErrorMode(SEM_FAILCRITICALERRORS | SEM_NOOPENFILEERRORBOX);
    printf("error mode was %#x\n", SetErrorMode(SEM_NOGPFAULTERRORBOX));
    printf("error mode was %#x\n", SetErrorMode(0));
    printf("error mode was %#x\n", SetErrorMode(0));

    drive_type("C:\\", L"C:\\");
    drive_type("c:\\", L"c:\\");
    drive_type("C:/", L"C:/");
    drive_type("C:", L"C:");
    drive_type("null (current directory)", NULL);
    drive_type("an empty string", L"");
    drive_type("1:\\", L"1:\\");
    drive_type("C:\\no such directory\\", L"C:\\no such directory\\");

    // A fixed local block is a block of the process heap.
    SetLastError(0);
    void *left = LocalFree(HeapAlloc(GetProcessHeap(), 0, 100));
    DWORD error = GetLastError();
    printf("LocalFree: null %d, error %lu\n", left == NULL, error);
    printf("LocalFree of null: null %d\n", LocalFree(NULL) == NULL);

    critical_section();
    waits(FALSE);
    // Nothing is queued to the thread, so an alertable wait ends the same way.
    waits(TRUE);
    debugging();
    return 0;
}
