// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// What a C runtime asks about the ANSI code page: GetCPInfo, conversions with
// code page 1252 by number, character classes (GetStringTypeW) and case mapping
// (LCMapStringW) of every character in it. GetACP and GetOEMCP depend on the
// machine's settings, so the test prints only whether they are valid code pages.

#include <stdio.h>
#include <windows.h>

static void cp_info(UINT page)
{
    CPINFO info;
    memset(&info, 0xAA, sizeof info);
    SetLastError(0);
    BOOL ok = GetCPInfo(page, &info);
    printf("GetCPInfo(%u): %d", page, ok);
    if (ok)
        printf(", max %u, default %02x %02x, lead bytes %02x %02x", info.MaxCharSize, info.DefaultChar[0], info.DefaultChar[1],
               info.LeadByte[0], info.LeadByte[1]);
    else
        printf(", error %lu", GetLastError());
    printf("\n");
}

static void row(const char *label, const WCHAR *w, int n)
{
    printf("%s:", label);
    for (int i = 0; i < n; i++)
        printf("%s%04x", i % 16 ? " " : "\n  ", w[i]);
    printf("\n");
}

static void map(const char *label, DWORD flags, const WCHAR *in, int n)
{
    WCHAR out[256] = {0};
    SetLastError(0);
    int size = LCMapStringW(LOCALE_INVARIANT, flags, in, n, NULL, 0);
    int got = LCMapStringW(LOCALE_INVARIANT, flags, in, n, out, 256);
    printf("%s: size %d, mapped %d, error %lu\n", label, size, got, GetLastError());
    row("  result", out, 256);
}

int main(void)
{
    printf("ANSI valid %d, OEM valid %d\n", IsValidCodePage(GetACP()), IsValidCodePage(GetOEMCP()));
    printf("1252 valid %d, 65001 valid %d, 0 valid %d, 12345 valid %d\n", IsValidCodePage(1252), IsValidCodePage(65001),
           IsValidCodePage(0), IsValidCodePage(12345));
    cp_info(1252);
    cp_info(437);
    cp_info(65001);
    cp_info(12345);

    char bytes[256], back[256];
    WCHAR wide[256];
    for (int i = 0; i < 256; i++)
        bytes[i] = (char)i;
    int n = MultiByteToWideChar(1252, MB_PRECOMPOSED | MB_ERR_INVALID_CHARS, bytes, 256, wide, 256);
    printf("to wide: %d\n", n);
    row("1252", wide, 256);
    BOOL used = TRUE;
    n = WideCharToMultiByte(1252, 0, wide, 256, back, 256, NULL, &used);
    printf("back: %d, same %d, default used %d\n", n, memcmp(bytes, back, 256) == 0, used);
    SetLastError(0);
    n = MultiByteToWideChar(CP_UTF8, MB_PRECOMPOSED, "x", 1, wide, 256);
    printf("MB_PRECOMPOSED with UTF-8: %d, error %lu\n", n, GetLastError());

    // Uppercase of U+0192, which the code page has; C runtimes convert it back.
    used = FALSE;
    char one = 0;
    n = WideCharToMultiByte(1252, 0, L"\x0191", 1, &one, 1, NULL, &used);
    printf("U+0191: %d, %02x, default used %d\n", n, (unsigned char)one, used);

    WCHAR all[256];
    MultiByteToWideChar(1252, 0, bytes, 256, all, 256);
    WORD types[256];
    memset(types, 0, sizeof types);
    BOOL typed = GetStringTypeW(CT_CTYPE1, all, 256, types);
    printf("GetStringTypeW: %d\n", typed);
    row("CT_CTYPE1", (WCHAR *)types, 256);
    memset(types, 0, sizeof types);
    typed = GetStringTypeW(CT_CTYPE1, L"a1", -1, types);
    printf("GetStringTypeW to the NUL: %d, %04x %04x %04x %04x\n", typed, types[0], types[1], types[2], types[3]);
    SetLastError(0);
    typed = GetStringTypeW(CT_CTYPE1, L"a", 0, types);
    printf("GetStringTypeW of nothing: %d, error %lu\n", typed, GetLastError());

    map("lower", LCMAP_LOWERCASE, all, 256);
    map("upper", LCMAP_UPPERCASE, all, 256);
    WCHAR small[4] = {0};
    SetLastError(0);
    n = LCMapStringW(LOCALE_INVARIANT, LCMAP_UPPERCASE, L"abcdef", 6, small, 3);
    printf("too small: %d, error %lu\n", n, GetLastError());
    n = LCMapStringW(LOCALE_INVARIANT, LCMAP_UPPERCASE, L"ab", -1, small, 4);
    printf("to the NUL: %d, %04x %04x %04x\n", n, small[0], small[1], small[2]);
    SetLastError(0);
    n = LCMapStringW(LOCALE_INVARIANT, LCMAP_UPPERCASE, L"ab", 0, small, 4);
    printf("nothing: %d, error %lu\n", n, GetLastError());
    return 0;
}
