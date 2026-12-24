// SPDX-License-Identifier: GPL-3.0-or-later
// bathyal-args: my.db "two words" "" "say \"hi\"" "ends in a backslash\\" "a\\\"b" --option=1 -- /x
// bathyal-allow-stub-32: kernel32.GetModuleHandleA
//
// Command-line arguments: spaces, an empty one, quotes, and backslashes before a
// quote, as the C runtime splits them. argv[0] depends on how the program was
// started, so only its presence is printed.

#include <stdio.h>

int main(int argc, char **argv)
{
    printf("program name: %d\n", argv[0] != NULL && argv[0][0] != 0);
    for (int i = 1; i < argc; i++)
        printf("%d: [%s]\n", i, argv[i]);
    printf("after the last: %d\n", argv[argc] == NULL);
    return argc;
}
