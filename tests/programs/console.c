// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// Typing at a console: standard input and error are a console, standard output is
// not. Console modes, ReadConsoleW and ReadFile on typed lines (console.typed), the
// end of input, and what the console functions say about the wrong kind of handle.

#include <stdio.h>
#include <windows.h>

static HANDLE in, out, err;

static void result(const char *what, BOOL ok)
{
    DWORD error = GetLastError();
    if (ok)
        printf("%s: 1\n", what);
    else
        printf("%s: 0, error %lu\n", what, error);
}

static void mode(const char *what, HANDLE console)
{
    DWORD m = 0xAAAA;
    BOOL ok = GetConsoleMode(console, &m);
    DWORD error = GetLastError();
    printf("%s: %d, mode %lx", what, ok, m);
    if (!ok)
        printf(", error %lu", error);
    printf("\n");
}

static void read_wide(const char *what, HANDLE console, DWORD size)
{
    WCHAR text[64];
    DWORD n = 77;
    BOOL ok = ReadConsoleW(console, text, size, &n, NULL);
    DWORD error = GetLastError();
    printf("%s: %d, %lu:", what, ok, n);
    if (!ok)
        printf(" error %lu", error);
    for (DWORD i = 0; ok && i < n; i++)
        printf(" %x", text[i]);
    printf("\n");
}

static void read_bytes(const char *what, DWORD size)
{
    unsigned char text[64];
    DWORD n = 77;
    BOOL ok = ReadFile(in, text, size, &n, NULL);
    printf("%s: %d, %lu:", what, ok, n);
    for (DWORD i = 0; ok && i < n; i++)
        printf(" %x", text[i]);
    printf("\n");
}

int main(void)
{
    in = GetStdHandle(STD_INPUT_HANDLE);
    out = GetStdHandle(STD_OUTPUT_HANDLE);
    err = GetStdHandle(STD_ERROR_HANDLE);
    printf("types: %lu %lu\n", GetFileType(in), GetFileType(err));
    printf("output code page: %u\n", GetConsoleOutputCP());

    mode("input", in);
    mode("screen", err);
    mode("redirected", out);
    mode("no handle", NULL);
    result("screen without wrap", SetConsoleMode(err, 5));
    mode("screen", err);
    result("screen with all", SetConsoleMode(err, 0x1f));
    mode("screen", err);
    result("screen, unknown bit", SetConsoleMode(err, 0x27));
    mode("screen", err);
    result("screen back", SetConsoleMode(err, 7));
    result("input without mouse", SetConsoleMode(in, 0x1e7));
    mode("input", in);
    result("input back", SetConsoleMode(in, 0x1f7));
    result("redirected", SetConsoleMode(out, 7));

    CONSOLE_SCREEN_BUFFER_INFO info;
    memset(&info, 0, sizeof info);
    result("screen buffer", GetConsoleScreenBufferInfo(err, &info));
    printf("size %d by %d, colors %x, window %d,%d to %d,%d\n", info.dwSize.X, info.dwSize.Y, info.wAttributes, info.srWindow.Left,
           info.srWindow.Top, info.srWindow.Right, info.srWindow.Bottom);
    result("screen buffer of the input", GetConsoleScreenBufferInfo(in, &info));
    result("screen buffer of a file", GetConsoleScreenBufferInfo(out, &info));

    DWORD n = 77;
    result("write", WriteConsoleW(err, L"h\u00e9\n", 3, &n, NULL));
    printf("written: %lu\n", n);
    result("write to the input", WriteConsoleW(in, L"x", 1, &n, NULL));

    // By name, whatever the standard handles are. C runtimes write wide text this way.
    HANDLE screen = CreateFileW(L"CONOUT$", GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    result("open CONOUT$", screen != INVALID_HANDLE_VALUE);
    printf("type: %lu\n", GetFileType(screen));
    n = 77;
    result("write to it", WriteConsoleW(screen, L"named\n", 6, &n, NULL));
    printf("written: %lu\n", n);
    result("write bytes to it", WriteFile(screen, "bytes\n", 6, &n, NULL));
    printf("written: %lu\n", n);
    result("close it", CloseHandle(screen));
    result("the screen is still there", WriteConsoleW(err, L"x\n", 2, &n, NULL));
    screen = CreateFileW(L"conout$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    result("open conout$", screen != INVALID_HANDLE_VALUE);
    mode("its mode", screen);
    CloseHandle(screen);
    HANDLE keyboard = CreateFileW(L"CONIN$", GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    result("open CONIN$", keyboard != INVALID_HANDLE_VALUE);
    mode("its mode", keyboard);
    read_wide("line from it", keyboard, 64);
    CloseHandle(keyboard);

    read_wide("read from the screen", err, 64);
    read_wide("read from a file", out, 64);
    read_wide("line", in, 64);
    read_wide("three units", in, 3);
    read_wide("the rest", in, 64);
    read_wide("empty line", in, 64);
    read_wide("end of input", in, 64);
    read_bytes("bytes", 64);
    read_bytes("four bytes", 4);
    read_bytes("the rest", 64);
    read_bytes("end of input", 64);

    char line[64];
    printf("fgets: %s", fgets(line, sizeof line, stdin) ? line : "nothing\n");
    printf("fgets at the end: %d\n", fgets(line, sizeof line, stdin) == NULL);
    return 0;
}
