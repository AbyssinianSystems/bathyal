// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// C runtime streams shared between threads: four threads fprintf and fputs
// whole lines into one FILE at once, then the file is read back. Each call locks
// the stream, so every line comes back whole and each thread's lines in order.
// The harness runs it in an empty directory; it removes what it creates.

#include <stdio.h>
#include <string.h>
#include <windows.h>

#define THREADS 4
#define LINES 3000

static FILE *shared;

static DWORD WINAPI writer(void *arg)
{
    int t = (int)(INT_PTR)arg;
    for (int i = 0; i < LINES; i++) {
        if (i % 2) {
            fprintf(shared, "thread %d line %04d end\n", t, i);
        } else {
            char line[32] = "thread 0 line 0000 end\n";
            line[7] = (char)('0' + t);
            line[14] = (char)('0' + i / 1000);
            line[15] = (char)('0' + i / 100 % 10);
            line[16] = (char)('0' + i / 10 % 10);
            line[17] = (char)('0' + i % 10);
            fputs(line, shared);
        }
    }
    return 0;
}

static int digits(const char *s, int n)
{
    int v = 0;
    for (int i = 0; i < n; i++) {
        if (s[i] < '0' || s[i] > '9') {
            return -1;
        }
        v = v * 10 + (s[i] - '0');
    }
    return v;
}

int main(void)
{
    HANDLE threads[THREADS];
    shared = fopen("lines.txt", "w");
    if (!shared) {
        puts("fopen failed");
        return 1;
    }
    for (int t = 0; t < THREADS; t++) {
        threads[t] = CreateThread(NULL, 0, writer, (void *)(INT_PTR)t, 0, NULL);
    }
    WaitForMultipleObjects(THREADS, threads, TRUE, INFINITE);
    for (int t = 0; t < THREADS; t++) {
        CloseHandle(threads[t]);
    }
    printf("fclose: %d\n", fclose(shared));

    FILE *in = fopen("lines.txt", "r");
    int next[THREADS] = {0};
    int lines = 0, bad = 0, out_of_order = 0;
    char line[64];
    while (fgets(line, sizeof(line), in)) {
        lines++;
        int t = digits(line + 7, 1);
        int n = digits(line + 14, 4);
        if (strlen(line) != 23 || strncmp(line, "thread ", 7) || strncmp(line + 8, " line ", 6) || strcmp(line + 18, " end\n") ||
            t < 0 || t >= THREADS || n < 0) {
            bad++;
            continue;
        }
        if (n != next[t]) {
            out_of_order++;
        }
        next[t] = n + 1;
    }
    printf("eof %d, error %d\n", feof(in) != 0, ferror(in) != 0);
    fclose(in);
    printf("lines %d, bad %d, out of order %d\n", lines, bad, out_of_order);
    for (int t = 0; t < THREADS; t++) {
        printf("thread %d wrote %d lines\n", t, next[t]);
    }
    printf("delete: %d\n", DeleteFileW(L"lines.txt") != 0);
    return 0;
}
