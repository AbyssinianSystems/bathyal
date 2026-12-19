// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -Wno-array-bounds
// bathyal-pending: needs msvcrt.dll and the kernel32 exports MinGW CRT startup imports (M2)
//
// M2: the M1 hello program, built with MinGW's default C runtime instead of
// -nostdlib. The CRT startup code runs before main: it reads the TEB through GS,
// initializes the C runtime from msvcrt.dll, and only then calls main, which runs
// the unchanged M1 program. (-Wno-array-bounds: see hello.c.)

#include "hello.c"

int main(void)
{
    entry();
    return 0; // not reached: entry() ends with ExitProcess(42)
}
