// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -fno-builtin
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// The msvcrt functions MinGW's default CRT startup relies on, called directly:
// heap (malloc, calloc, free), memory (memcpy, memmove, memset, memcmp), strings
// (strlen, strncmp), argc/argv, atexit ordering, and the exit code main returns.
// Output goes through WriteFile: printf is not part of this test. -fno-builtin
// keeps GCC from inlining the library calls away.

#include <windows.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

static HANDLE out;

static void put(const char *s)
{
    DWORD written;
    WriteFile(out, s, (DWORD)strlen(s), &written, NULL);
}

static void put_int(long v)
{
    char buf[24];
    int i = sizeof(buf) - 1;
    unsigned long u = v < 0 ? (unsigned long)-v : (unsigned long)v;
    buf[i] = 0;
    do {
        buf[--i] = (char)('0' + u % 10);
        u /= 10;
    } while (u != 0);
    if (v < 0)
        buf[--i] = '-';
    put(buf + i);
}

static void line(const char *label, const char *value)
{
    put(label);
    put(": ");
    put(value);
    put("\n");
}

static int sign(int v) { return v < 0 ? -1 : v > 0 ? 1 : 0; }

static void bye_first(void) { put("atexit: registered first, runs last\n"); }
static void bye_second(void) { put("atexit: registered second, runs first\n"); }

int main(int argc, char **argv)
{
    char s[16];
    char *a, *b;
    int i, zero;

    out = GetStdHandle(STD_OUTPUT_HANDLE);

    line("argc >= 1", argc >= 1 ? "yes" : "no");
    line("argv[argc] is null", argv[argc] == NULL ? "yes" : "no");
    line("argv[0] non-empty", argv[0] != NULL && argv[0][0] != 0 ? "yes" : "no");

    a = malloc(100);
    line("malloc(100)", a != NULL ? "non-null" : "null");
    memset(a, 'x', 99);
    a[99] = 0;
    put("strlen after memset 99: ");
    put_int((long)strlen(a));
    put("\n");
    // 16 bytes on x64, 8 on x86: more than that is luck.
    line("malloc aligned to MEMORY_ALLOCATION_ALIGNMENT",
         ((uintptr_t)a & (MEMORY_ALLOCATION_ALIGNMENT - 1)) == 0 ? "yes" : "no");

    b = calloc(64, 4);
    zero = 1;
    for (i = 0; i < 256; i++)
        if (b[i] != 0)
            zero = 0;
    line("calloc(64, 4) zeroed", zero ? "yes" : "no");
    line("calloc overflow", calloc(SIZE_MAX, 2) == NULL ? "null" : "non-null");
    line("malloc(0)", malloc(0) != NULL ? "non-null" : "null");
    free(a);
    free(b);
    free(NULL);

    memcpy(s, "abcdef", 7);
    memmove(s + 1, s, 4);
    line("memmove forward overlap", s);
    memcpy(s, "abcdef", 7);
    memmove(s, s + 1, 4);
    line("memmove backward overlap", s);

    put("memcmp abc/abd, abc/abc, abd/abc: ");
    put_int(sign(memcmp("abc", "abd", 3)));
    put(" ");
    put_int(sign(memcmp("abc", "abc", 3)));
    put(" ");
    put_int(sign(memcmp("abd", "abc", 3)));
    put("\n");
    put("memcmp high bytes \\x80 vs \\x01: ");
    put_int(sign(memcmp("\x80", "\x01", 1)));
    put("\n");

    put("strncmp abcd/abce n=3, n=4, abc/abcd n=4, a/b n=0: ");
    put_int(sign(strncmp("abcd", "abce", 3)));
    put(" ");
    put_int(sign(strncmp("abcd", "abce", 4)));
    put(" ");
    put_int(sign(strncmp("abc", "abcd", 4)));
    put(" ");
    put_int(sign(strncmp("a", "b", 0)));
    put("\n");
    put("strncmp high bytes \\x80 vs \\x01: ");
    put_int(sign(strncmp("\x80", "\x01", 1)));
    put("\n");

    atexit(bye_first);
    atexit(bye_second);
    put("main returns 7\n");
    return 7;
}
