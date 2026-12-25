# ADR-013: Guest Environment From Fixed Defaults and --env

Status: Approved
Date: 2026-12-19
Owners: Rihoj
Approvers: Rihoj
Partly superseded by: ADR-025 (the host's `TZ` selects the time zone; the rest stays)

## Context

Programs read environment variables. Passing the host environment makes output depend on the machine, which breaks the Windows diff and leaks host details into the guest.

## Decision

Now: the runner builds the guest environment from fixed defaults (`SystemRoot`, `TEMP`, `PATH` in Windows form) plus explicit `--env NAME=VALUE` flags. No host variable passes through. M7: the environment comes from the prefix registry (`HKCU\Environment` and the machine key), as on Windows. `GetEnvironmentVariableW`, `GetEnvironmentStringsW` and msvcrt `getenv` read that block.

## Consequences

- Deterministic output on every machine.
- Tests print only variables whose values the harness fixes on both sides.
- Needs a follow-up when M7 starts.

## Alternatives Considered

- Pass host `environ`: machine-dependent output.
- A host-variable allowlist: still machine-dependent and grows over time.

## Related

- Issue #33
