# ADR-025: Guest Programs Use the Host's Time Zone

Status: Approved
Date: 2026-12-25
Owners: Rihoj
Approvers: Rihoj
Partly supersedes: ADR-013 (no host variable passes through: `TZ` now selects the time zone)

## Context

Programs convert UTC to local time with the machine's time zone. Bathyal had none, and the official `sqlite3.exe` then showed US Pacific time on every machine, because its C runtime falls back to that when `GetTimeZoneInformation` fails (#111).

ADR-013 lets no host variable through, so that output is the same on every machine. On Linux the zone comes from the `TZ` variable or `/etc/localtime`, so taking it from the host breaks that rule in one place.

## Decision

- A program gets the host's time zone, through `Platform::time_zone`. On Linux that is `TZ` if set, else `/etc/localtime`. A zone that cannot be read is logged and counts as UTC.
- Only the zone passes through. The `TZ` variable itself does not appear in the program's environment; `--env TZ=...` sets the one its C runtime reads. The rest of ADR-013 stays.
- Tests do not depend on the host's zone. A test compared with Windows passes its own zone, sets `TZ` with `bathyal-env`, or checks the machine's zone only against itself.

## Consequences

- Local times match the user's machine, as on Windows.
- A program's output can now depend on the host's zone. `TZ=UTC0 bathyal program.exe` makes it the same everywhere.
- The guest can learn the host's time zone.
- A zone's rule in force now applies to every year, as in Windows' `TIME_ZONE_INFORMATION`.
- M7's registry can hold a zone of its own. Whether it then replaces the host's is decided there.

## Alternatives Considered

- Always UTC: the same output everywhere, but wrong local times for nearly every user.
- A `--time-zone` option with UTC as the default: right only for users who know to set it.
- `/etc/localtime` without `TZ`: no host variable is read, but it ignores the way Linux users pick a zone for one program.

## Related

- #111, #33
- ADR-013 (partly superseded), ADR-002
- `platform-linux/src/time_zone.rs`, `runner/tests/host_zone.rs`, `tests/programs/timezone.c`
- `docs/syscalls.md` (Time zone)
