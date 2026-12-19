# ADR-017: Drive C: Paths Resolve Inside Its Root

Status: Approved
Date: 2026-12-19
Owners: Rihoj
Approvers: Rihoj

## Context

ADR-015 makes the host working directory the root of drive C:, and `nt/` strips `..` at the root. The Linux backend then opened the resulting relative paths with ordinary path lookup, which follows symbolic links anywhere: a link under the working directory led outside drive C: (#23). A Windows program has no way to name the host's files, so reaching them through a link is a host detail leaking into the guest, and it breaks the rule that tests do not depend on Linux details.

This is containment for well-behaved programs, not a sandbox: guest code can still make Linux system calls itself until M9 (docs/security.md).

## Decision

- The Linux backend opens the working directory once (`O_PATH`) as the root of drive C:.
- Every file operation resolves its path with `openat2` and `RESOLVE_IN_ROOT | RESOLVE_NO_MAGICLINKS` from that descriptor. Symbolic links are followed as if the root were `/`: an absolute target or a `..` that climbs past the root stays inside drive C:. Magic links (`/proc/self/fd/...`) are refused.
- Operations on a name (create a directory, remove, rename) open the parent that way and act on the last component with the `*at` calls, so removing or renaming a link acts on the link.
- Links are reported as what they point to (a file or directory), as before; Windows reparse points are not modelled.

## Consequences

- No path a guest names reaches a host file outside the working directory, whatever links the directory holds. Checked by `platform-linux` unit tests with links pointing out of the root.
- Needs Linux 5.6 or later for `openat2`; Bathyal already needs 5.11 for Syscall User Dispatch.
- Bathyal's own kernel resolves paths in its own file system and does not need this.

## Alternatives Considered

- Refuse every symbolic link: simpler, but breaks working directories that use links legitimately, such as a prefix built from links in M7.
- `RESOLVE_BENEATH`: fails any lookup that would leave the root instead of clamping it, so an absolute link to a file inside the drive would fail. `RESOLVE_IN_ROOT` matches how a Windows drive root behaves.
- Canonicalize the path and check its prefix: racy, since a link can change between the check and the open.

## Related

- #23, ADR-015, docs/syscalls.md (Drive C:), docs/security.md
- `platform-linux/src/lib.rs`
