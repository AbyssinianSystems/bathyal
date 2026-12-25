// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub: kernel32.FormatMessageW for an error without a text
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// FormatMessageW as SQLite calls it: the text for a system error in a buffer the call
// allocates. The text itself is not printed: Bathyal has its own wording (#144).

#include <stdio.h>
#include <wchar.h>
#include <windows.h>

static void message(DWORD error)
{
    WCHAR *text = NULL;
    SetLastError(1234);
    DWORD length = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, error,
                                  0, (WCHAR *)&text, 0, NULL);
    DWORD last = GetLastError();
    if (length == 0) {
        printf("%lu: no text, error %lu\n", error, last);
        return;
    }
    int printable = 1;
    for (DWORD i = 0; i + 2 < length; i++)
        printable &= text[i] >= L' ';
    printf("%lu: text %d, length right %d, ends in CR LF %d, one line %d, last error %lu", error, length > 10, length == wcslen(text),
           length > 2 && text[length - 2] == L'\r' && text[length - 1] == L'\n', printable, last);
    printf(", freed %d\n", LocalFree(text) == NULL);
}

int main(void)
{
    // What opening, reading and writing a database can run into.
    static const DWORD errors[] = {ERROR_FILE_NOT_FOUND, ERROR_PATH_NOT_FOUND, ERROR_ACCESS_DENIED, ERROR_INVALID_HANDLE,
                                   ERROR_LOCK_VIOLATION, ERROR_HANDLE_EOF, ERROR_FILE_EXISTS, ERROR_INVALID_PARAMETER,
                                   ERROR_INVALID_NAME, ERROR_MOD_NOT_FOUND, ERROR_PROC_NOT_FOUND, ERROR_ALREADY_EXISTS,
                                   ERROR_FILENAME_EXCED_RANGE, ERROR_DIRECTORY};
    for (unsigned i = 0; i < sizeof errors / sizeof *errors; i++)
        message(errors[i]);
    // Bit 29 marks numbers that are never the system's.
    message(0x20000001);
    return 0;
}
