// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -nostdlib -e entry -lkernel32
// bathyal-skip-32: not yet ported to i686 (M4)
//
// Exit with a code that needs all 32 bits. Its low byte (0x78) differs from every
// other byte, so a harness that keeps only 8 bits fails this test.

#include <windows.h>

void entry(void)
{
    ExitProcess(0x12345678);
}
