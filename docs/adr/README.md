# Architecture Decision Records

Bathyal's technical decisions. Product-level decisions (what Bathyal is, its boundary in the portfolio) live in the org repository as Business Decision Records: `AbyssinianSystems/AbyssinianSystems`, `bdr/BDR-006-bathyal-open-source-runtime.md`. Cross-system interfaces would live in `AbyssinianSystems/Contracts`; Bathyal has none.

## Rules

These mirror the org's BDR rules.

- File name: `ADR-XXX-short-title.md`, lowercase kebab-case title.
- `XXX` is zero-padded and sequential (`001`, `002`). Never renumber.
- Status is one of `Draft`, `Approved`, `Superseded`, `Deprecated`.
- A superseded ADR names its replacement, and the replacement names what it supersedes.
- Each ADR has: status, decision date, owners and approvers, context, decision, consequences and tradeoffs, related records (issues, docs, tests).
- Change an Approved ADR only to mark it Superseded or Deprecated. A new decision gets a new ADR.
- Start from `_template.md`.

## Index

| ADR | Title | Status |
| --- | --- | --- |
| [ADR-001](ADR-001-record-architecture-decisions.md) | Record architecture decisions | Draft |
