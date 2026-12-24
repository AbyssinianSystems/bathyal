// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub: kernel32.GetModuleHandleExW
// bathyal-allow-stub: kernel32.LoadLibraryExW
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// What a C runtime asks about its process as it starts: startup information, the
// command line, the environment block, the executable's path, module handles, and
// the modes of standard handles that are not consoles; and how it opens files, with
// security attributes that only say whether a child inherits the handle. Only what does not depend on
// the machine is printed.

#include <stdio.h>
#include <wchar.h>
#include <windows.h>

static BOOL starts(const WCHAR *s, const WCHAR *with)
{
    while (*with != 0)
        if (*s++ != *with++)
            return FALSE;
    return TRUE;
}

int main(void)
{
    STARTUPINFOW info;
    memset(&info, 0xAA, sizeof info);
    GetStartupInfoW(&info);
    printf("startup info: size right %d\n", info.cb == sizeof info);

    const WCHAR *wide = GetCommandLineW();
    const char *narrow = GetCommandLineA();
    size_t n = wcslen(wide);
    int same = strlen(narrow) == n;
    for (size_t i = 0; same && i < n; i++)
        same = (WCHAR)(unsigned char)narrow[i] == wide[i];
    printf("command line: has text %d, A matches W %d\n", n > 0, same);
    printf("same pointers each time: %d %d\n", GetCommandLineW() == wide, GetCommandLineA() == narrow);

    WCHAR *env = GetEnvironmentStringsW();
    size_t end = 0;
    while (env[end] != 0)
        end += wcslen(env + end) + 1;
    printf("environment: block %d, ends in two NULs %d, freed %d\n", env != NULL, end == 0 ? env[1] == 0 : env[end - 1] == 0,
           FreeEnvironmentStringsW(env));

    WCHAR path[MAX_PATH], cut[8];
    SetLastError(1234);
    DWORD len = GetModuleFileNameW(NULL, path, MAX_PATH);
    DWORD error = GetLastError();
    const WCHAR *file = path;
    for (const WCHAR *p = path; *p != 0; p++)
        if (*p == L'\\')
            file = p + 1;
    printf("path: length right %d, error %lu, drive %d, file name %d\n", len == wcslen(path), error, path[1] == L':' && path[2] == L'\\',
           starts(file, L"startup"));
    WCHAR again[MAX_PATH];
    printf("by handle: same %d\n", GetModuleFileNameW(GetModuleHandleW(NULL), again, MAX_PATH) == len && starts(again, path));
    SetLastError(0);
    len = GetModuleFileNameW(NULL, cut, 4);
    error = GetLastError();
    printf("cut: %lu, error %lu, terminated %d, start right %d\n", len, error, cut[3] == 0, starts(path, cut));
    SetLastError(0);
    len = GetModuleFileNameW(NULL, cut, 0);
    error = GetLastError();
    printf("no buffer: %lu, error %lu\n", len, error);

    HMODULE module = NULL;
    BOOL ok = GetModuleHandleExW(0, NULL, &module);
    printf("module handle: %d, the executable %d\n", ok, module == GetModuleHandleW(NULL));
    module = (HMODULE)1;
    SetLastError(0);
    ok = GetModuleHandleExW(0, L"bathyal-no-such.dll", &module);
    error = GetLastError();
    printf("missing module: %d, error %lu, handle null %d\n", ok, error, module == NULL);
    SetLastError(0);
    module = LoadLibraryExW(L"bathyal-no-such.dll", NULL, LOAD_LIBRARY_SEARCH_SYSTEM32);
    error = GetLastError();
    printf("missing library: null %d, error %lu\n", module == NULL, error);

    // Standard output is a pipe under the test harness.
    HANDLE out = GetStdHandle(STD_OUTPUT_HANDLE);
    DWORD mode = 77;
    SetLastError(0);
    ok = GetConsoleMode(out, &mode);
    error = GetLastError();
    printf("GetConsoleMode of a pipe: %d, error %lu, mode %lu\n", ok, error, mode);
    SetLastError(0);
    ok = SetConsoleMode(out, 3);
    error = GetLastError();
    printf("SetConsoleMode of a pipe: %d, error %lu\n", ok, error);

    SECURITY_ATTRIBUTES inherit = {sizeof inherit, NULL, TRUE};
    HANDLE file_handle = CreateFileW(L"a.txt", GENERIC_WRITE, 0, &inherit, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    error = GetLastError();
    printf("open with security attributes: %d, error %lu\n", file_handle != INVALID_HANDLE_VALUE, error);
    CloseHandle(file_handle);
    DeleteFileW(L"a.txt");
    return 0;
}
