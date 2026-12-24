// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-env: BATHYAL_TWO=two words
// bathyal-env: bathyal_lower=x
// bathyal-env: BATHYAL_EQUALS=a=b;c
// bathyal-env: TMP=C:\some dir
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// Reading environment variables: GetEnvironmentVariableW, the block from
// GetEnvironmentStringsW, getenv and main's third argument. Only variables the
// harness sets are printed (ADR-013). GetTempPathW follows TMP.

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <windows.h>

// For printing, without MinGW's own %ls. ASCII only; valid until the next call.
static const char *narrow(const wchar_t *text)
{
    static char out[128];
    int i = 0;
    for (; text[i] && i < 127; i++)
        out[i] = (char)text[i];
    out[i] = 0;
    return out;
}

static void get(const wchar_t *name, DWORD size)
{
    wchar_t value[64];
    for (int i = 0; i < 64; i++)
        value[i] = L'#';
    SetLastError(0);
    DWORD n = GetEnvironmentVariableW(name, size ? value : NULL, size);
    DWORD error = GetLastError();
    printf("%s, room for %lu: %lu, error %lu", narrow(name), size, n, error);
    if (n && n < size)
        printf(", [%s]", narrow(value));
    else if (size)
        printf(", buffer starts %x", value[0]);
    printf("\n");
}

static void show(const char *what, const char *value)
{
    printf("%s: %s\n", what, value ? value : "none");
}

int main(int argc, char **argv, char **envp)
{
    (void)argc;
    (void)argv;
    get(L"BATHYAL_TWO", 64);
    get(L"bathyal_two", 64);
    get(L"BATHYAL_EQUALS", 64);
    get(L"BATHYAL_TWO", 0);
    get(L"BATHYAL_TWO", 9);
    get(L"BATHYAL_TWO", 10);
    get(L"BATHYAL_MISSING", 64);
    get(L"BATHYAL", 64);
    get(L"", 64);

    wchar_t *block = GetEnvironmentStringsW();
    for (wchar_t *p = block; *p; p += wcslen(p) + 1)
        if ((p[0] | 0x20) == 'b' && (p[1] | 0x20) == 'a' && (p[2] | 0x20) == 't')
            printf("block: %s\n", narrow(p));
    FreeEnvironmentStringsW(block);

    show("getenv", getenv("BATHYAL_TWO"));
    show("getenv, other case", getenv("Bathyal_Lower"));
    show("getenv, equals sign", getenv("BATHYAL_EQUALS"));
    show("getenv, missing", getenv("BATHYAL_MISSING"));
    show("getenv, part of a name", getenv("BATHYAL"));
    for (char **e = envp; *e; e++)
        if (strncmp(*e, "BATHYAL_", 8) == 0 || strncmp(*e, "bathyal_", 8) == 0)
            printf("main: %s\n", *e);

    printf("defaults: %d %d %d\n", getenv("SystemRoot") != NULL, getenv("TEMP") != NULL, getenv("PATH") != NULL);
    wchar_t temp[64];
    DWORD n = GetTempPathW(64, temp);
    printf("temporary files: %lu, %s\n", n, narrow(temp));
    return 0;
}
