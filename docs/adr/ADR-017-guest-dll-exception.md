# ADR-017: Guest DLLs Carry a GPL-3.0 Section 7 Exception for Guest Programs

Status: Approved
Date: 2026-12-19
Owners: Rihoj
Approvers: Rihoj

## Context

Bathyal is GPL-3.0-or-later. Its guest DLLs (`ntdll`, `kernel32`, `msvcrt`, `user32`, and later ones under `guest/`) are loaded into the address space of every Windows program Bathyal runs, and those programs call them directly. Most of those programs are proprietary; M10 targets a real game.

Under the FSF's reading of dynamic linking, a program combined with a GPL library forms one work. Running a program is never restricted by the GPL, but conveying Bathyal together with a non-GPL program (a launcher, a packaged game, a commercial build) would raise the question of whether that program must be GPL. `BDR-006` stated the strict reading: "GPL-3.0-or-later governs any code that links Bathyal". Wine avoids the question by being LGPL-2.1-or-later.

Rihoj is the only copyright holder today, so an exception can be added now without asking anyone else. After outside contributions land, it would need every contributor's consent.

## Decision

- Files under `guest/`, and the DLLs built from them, are `GPL-3.0-or-later WITH AdditionRef-Bathyal-guest-exception`. The text is `LICENSES/AdditionRef-Bathyal-guest-exception.txt`: an additional permission under GPL-3.0 section 7.
- The permission lets anyone run and convey a Windows program that was not derived from the guest DLLs together with them, under terms of their choice for that program. The guest DLLs themselves, modified versions of them and code compiled into them stay under GPL-3.0-or-later, with source obligations unchanged.
- Everything outside `guest/` (`nt/`, `platform/`, `platform-linux/`, `runner/`, later `kernel/`) stays plain GPL-3.0-or-later. Guest programs never link those; they reach them only through system calls.
- SPDX headers in `guest/` use the expression above. `AdditionRef-` is SPDX 3.0 syntax for an exception that is not on the SPDX list.
- `BDR-008` in AbyssinianSystems records the product-level side and supersedes `BDR-006`.

## Consequences

- Bathyal can be shipped beside, or bundled with, proprietary Windows programs without claiming them.
- A proprietary fork could not hide changes to the guest DLLs: the exception does not cover them.
- One license file plus one exception, rather than two licenses in one repository.
- Code ported into `guest/` must allow this exception. GPL-3.0-only or GPL-3.0-or-later code from another project cannot go into `guest/` unless its authors grant the same permission; LGPL, MIT, BSD, Apache-2.0 and similar code can. Wine code (LGPL-2.1-or-later) still can.
- Tools that only know SPDX 2.3 may not parse `AdditionRef-`. Cargo accepts it for builds; crates.io would not, and Bathyal does not publish crates.
- This is a reading of the GPL, not legal advice. If a lawyer reviews it before a binary release, this ADR is the record to update.

## Alternatives Considered

- Relicense `guest/` to LGPL-2.1-or-later, as Wine does: well understood, but splits the repository across two licenses and lets modified guest DLLs be linked into proprietary code statically.
- Keep plain GPL and only reword `BDR-006` to say guest programs are not derivative works: no license change, but a statement of opinion rather than a grant, so it gives distributors no permission they can rely on.
- An existing listed exception such as `Classpath-exception-2.0`: written for GNU Classpath and GPL-2.0, and its "independent modules" wording would not cover guest programs as precisely.

## Related

- `LICENSES/AdditionRef-Bathyal-guest-exception.txt`, `LICENSE`, `guest/Cargo.toml`
- ADR-006 (provenance rules for ported code)
- AbyssinianSystems `bdr/BDR-008-bathyal-guest-dll-exception.md`, superseding `bdr/BDR-006-bathyal-open-source-runtime.md`
- Dependency and license audit, 2026-12-19, finding 1
