# ADR-026: How Read-Only Is Stored on the Host

Status: Approved
Date: 2026-12-25
Owners: Rihoj
Approvers: Rihoj

## Context

Windows programs set, clear and read a read-only attribute on files and directories. The official `sqlite3.exe` does when `writefile` gets a mode (#130). The state has to outlive the program, so it is a format on users' disks, and every backend must read what another wrote.

Linux has no such attribute. Write permission is close to it for files. It does not fit directories: Linux refuses new files in a directory without write permission, and Windows allows them in a read-only one (`tests/programs/file_attributes.c`).

## Decision

- A file is read-only when its host mode has no write permission bit (`mode & 0222 == 0`). Setting the attribute clears those bits. Clearing it gives write permission to the owner only.
- A directory is read-only when it carries the extended attribute `user.bathyal.read_only`. Setting it writes `1`; only its presence counts. The directory's permissions do not change.
- `nt/` enforces the attribute: it refuses to open a read-only file for writing, and to overwrite, replace or delete it, or remove a read-only directory. A backend only keeps and reports it, through `Platform::set_read_only` and `FileInfo::read_only`.
- Bathyal's own kernel reads and writes the same format on file systems shared with Linux.

## Consequences

- Linux tools see and change a file's state with `ls` and `chmod`, and files the host already made read-only are read-only to programs.
- A program cannot delete or replace a host file with mode 0444 until it clears the attribute, though Linux would allow it.
- The write bits a file had before it became read-only are lost: 0664 comes back as 0644.
- Setting read-only on a directory fails, and is logged, where the host file system has no extended attributes. Copying a directory without them loses the mark.
- Hidden, system and other attributes are still not kept (#11). Keeping them needs a record of its own.

## Alternatives Considered

- An extended attribute for files too: the earlier permissions survive, but Linux programs would write to files marked read-only, and `chmod` would not show or change it.
- Clearing write permission on directories: new files in them fail, unlike on Windows.
- Not keeping read-only on directories: `writefile` with a read-only mode on an existing directory fails.
- A database of attributes beside the files: it goes stale when Linux tools move or rename them.

## Related

- #130, #11
- ADR-002, ADR-015, ADR-019
- `platform-linux/src/lib.rs`, `nt/src/files.rs`, `tests/programs/file_attributes.c`
- `docs/syscalls.md` (Files)
