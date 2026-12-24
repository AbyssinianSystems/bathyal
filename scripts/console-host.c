// SPDX-License-Identifier: GPL-3.0-or-later
//
// console-host.exe TYPED COMMAND LINE: run the command on a new Windows pseudo
// console and type the file TYPED into it, Enter after each line. diff-run.sh builds
// and uses it to capture tests that have a NAME.typed file. A line "^Z" ends the
// input. What the console shows is thrown away: tests redirect standard output.
// Exits with the command's exit code, or 250 if this program itself fails.

#define _WIN32_WINNT 0x0A00
#define NTDDI_VERSION 0x0A000006
#include <stdio.h>
#include <string.h>
#include <windows.h>

static void check(BOOL ok, const char *what)
{
    if (!ok) {
        fprintf(stderr, "console-host: %s: error %lu\n", what, GetLastError());
        ExitProcess(250);
    }
}

static DWORD WINAPI drain(void *pipe)
{
    char buffer[4096];
    DWORD n;
    while (ReadFile(pipe, buffer, sizeof buffer, &n, NULL) && n)
        ;
    return 0;
}

int main(int argc, char **argv)
{
    if (argc < 3)
        return 250;
    // The rest of the command line, quotes included, is the command.
    char *command = strstr(GetCommandLineA(), argv[1]) + strlen(argv[1]);
    command += strspn(command, "\" ");

    FILE *typed = fopen(argv[1], "rb");
    check(typed != NULL, "open the typed lines");
    HANDLE in_read, in_write, out_read, out_write;
    check(CreatePipe(&in_read, &in_write, NULL, 0) && CreatePipe(&out_read, &out_write, NULL, 0), "CreatePipe");
    HPCON console;
    HRESULT made = CreatePseudoConsole((COORD){80, 25}, in_read, out_write, 0, &console);
    SetLastError((DWORD)made);
    check(SUCCEEDED(made), "CreatePseudoConsole");

    SIZE_T size = 0;
    InitializeProcThreadAttributeList(NULL, 1, 0, &size);
    STARTUPINFOEXA start = {0};
    start.StartupInfo.cb = sizeof start;
    // Without this the child would inherit this program's redirected handles.
    start.StartupInfo.dwFlags = STARTF_USESTDHANDLES;
    start.lpAttributeList = HeapAlloc(GetProcessHeap(), 0, size);
    check(InitializeProcThreadAttributeList(start.lpAttributeList, 1, 0, &size), "InitializeProcThreadAttributeList");
    check(UpdateProcThreadAttribute(start.lpAttributeList, 0, PROC_THREAD_ATTRIBUTE_PSEUDOCONSOLE, console, sizeof console, NULL, NULL),
          "UpdateProcThreadAttribute");
    PROCESS_INFORMATION child;
    check(CreateProcessA(NULL, command, NULL, NULL, FALSE, EXTENDED_STARTUPINFO_PRESENT, NULL, NULL, &start.StartupInfo, &child),
          "CreateProcess");
    CloseHandle(in_read);
    CloseHandle(out_write);
    CreateThread(NULL, 0, drain, out_read, 0, NULL);

    char line[1024];
    DWORD n;
    while (fgets(line, sizeof line - 1, typed)) {
        line[strcspn(line, "\r\n")] = 0;
        if (strcmp(line, "^Z") == 0)
            strcpy(line, "\x1a");
        strcat(line, "\r");
        check(WriteFile(in_write, line, (DWORD)strlen(line), &n, NULL), "type a line");
    }

    DWORD code = 250;
    if (WaitForSingleObject(child.hProcess, 60000) != WAIT_OBJECT_0) {
        fprintf(stderr, "console-host: the program did not end; does it read more lines than were typed?\n");
        TerminateProcess(child.hProcess, 250);
    }
    GetExitCodeProcess(child.hProcess, &code);
    ExitProcess(code);
}
