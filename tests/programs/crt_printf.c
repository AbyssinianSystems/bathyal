// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-cflags: -D__USE_MINGW_ANSI_STDIO=0 -fno-builtin
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// msvcrt's own fprintf (MinGW's ANSI stdio is off, so its formatter is not
// linked in): integers with flags, widths, precisions and Microsoft's size
// prefixes, strings, characters, pointers, and floating point in %f, %e and %g,
// including infinities and NaNs, which msvcrt prints in its own form.

#include <math.h>
#include <stdio.h>

static void floats(const char *label, double v)
{
    fprintf(stdout, "%-6s [%f] [%e] [%g] [%.2f] [%12.3e] [%-10g] [%+.0f] [%E] [%G]\n", label, v, v, v, v, v, v, v, v, v);
}

int main(void)
{
    volatile double zero = 0.0;
    fprintf(stdout, "[%d] [%5d] [%-5d] [%05d] [%+d] [% d] [%.3d] [%x] [%#X] [%o] [%#o] [%u]\n", 42, 42, 42, -42, 42, 42, 7, 255, 255,
            8, 8, -1);
    fprintf(stdout, "[%I64d] [%lld] [%I64x] [%hd] [%ld] [%Iu]\n", -1234567890123LL, 9876543210LL, 0xDEADBEEFCAFEULL, 70000,
            -5L, (size_t)77);
    fprintf(stdout, "[%s] [%10s] [%-10s] [%.3s] [%c] [%5c] [%%] [%S]\n", "text", "right", "left", "truncate", 'x', 'y', L"wide");
    fprintf(stdout, "[%p]\n", (void *)0x1234ABCD);
    floats("zero", 0.0);
    floats("neg0", -zero);
    floats("pi", 3.14159265358979);
    floats("big", 1.5e300);
    floats("tiny", 2.5e-300);
    floats("round", 0.5);
    floats("g6", 123456789.0);
    floats("inf", 1.0 / zero);
    floats("-inf", -1.0 / zero);
    floats("nan", zero / zero);
    floats("-nan", -(zero / zero));
    floats("qnan", NAN);
    return 0;
}
