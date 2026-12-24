# ADR-001: Record Architecture Decisions

Status: Superseded by ADR-024
Date: 2026-12-19
Owners: Rihoj
Approvers: Rihoj

## Context

Bathyal's decisions are spread across `CLAUDE.md` (Architecture, Open decisions), `docs/syscalls.md`, `docs/wow64.md`, `docs/handoff.md` and issue comments. Some exist only in an issue (#26, #31, #33), and one of those (#31) contradicts the current `docs/wow64.md`. The org governance matrix in `AbyssinianSystems/AbyssinianSystems` expects each product to point at an ADR record.

## Decision

Record each architecture decision as an ADR in `docs/adr/`, following the rules in `docs/adr/README.md`. A decision made in an issue gets an ADR in the same pull request that implements it. `CLAUDE.md` keeps the short rule and links the ADR for the reasoning.

## Consequences

- One place to find why Bathyal works the way it does, with a date and an approver.
- The org ownership matrix can link a real ADR index.
- Each decision costs a short document.
- Existing decisions are backfilled as ADR-002 to ADR-015, dated to when each was made.

## Alternatives Considered

- Keep decisions in `CLAUDE.md` and docs: no status, date or supersession, and issue-only decisions get lost.
- Keep decisions in issues: not in the repository, not versioned with the code.

## Related

- `AbyssinianSystems/AbyssinianSystems`: `README.md` (BDR rules, decision hygiene), `governance/product-service-ownership-matrix.md`
- Issues #26, #31, #33
