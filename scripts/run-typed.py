#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
"""run-typed.py TYPED SHOWN COMMAND...: run COMMAND with standard input and error on a
new terminal, type the file TYPED into it, and write what the terminal showed to SHOWN.
Standard output is inherited. A line "^Z" ends the input, which is Ctrl+D on Linux.
Exits with the command's status. The Linux half of console-host.c, for diff-run.sh."""

import os
import pty
import re
import sys
import termios

typed, shown, command = sys.argv[1], sys.argv[2], sys.argv[3:]
with open(typed, "rb") as f:
    lines = f.read().splitlines(keepends=True)
text = b"".join(b"\x04" if line.rstrip() == b"^Z" else line for line in lines)
# All of it waits in the terminal until the program reads it.
if len(text) > 4000:
    sys.exit("run-typed.py: more typed text than a Linux terminal holds")

terminal, side = pty.openpty()
# No echo: it would mix the typed text into what the program shows.
settings = termios.tcgetattr(side)
settings[3] &= ~termios.ECHO
termios.tcsetattr(side, termios.TCSANOW, settings)
os.write(terminal, text)

child = os.fork()
if child == 0:
    os.setsid()
    os.dup2(side, 0)
    os.dup2(side, 2)
    os.close(terminal)
    os.close(side)
    os.execvp(command[0], command)
os.close(side)
output = b""
while True:
    try:
        data = os.read(terminal, 4096)
    except OSError:  # The program has ended and closed the terminal.
        break
    if not data:
        break
    output += data
with open(shown, "wb") as f:
    # Bathyal's log lines start a line of their own, whatever the program wrote last.
    f.write(re.sub(rb"(?<=[^\n])bathyal: ", b"\nbathyal: ", output.replace(b"\r\n", b"\n")))
status = os.waitstatus_to_exitcode(os.waitpid(child, 0)[1])
sys.exit(status if status >= 0 else 128 - status)
