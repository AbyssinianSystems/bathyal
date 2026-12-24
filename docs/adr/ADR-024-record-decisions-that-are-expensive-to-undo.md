# ADR-024: Record Only Decisions That Are Expensive to Undo

Status: Approved
Date: 2026-12-23
Owners: Rihoj
Approvers: Rihoj
Supersedes: ADR-001

## Context

ADR-001 records every architecture decision. In practice most changes that settle anything get a record: 7 of the 18 pull requests merged by 2026-12-23 added one. Under the shared project playbook a pull request that adds a record waits for Rihoj, so a low threshold makes routine work wait too.

The playbook sets one threshold for Bathyal, Hadal, RustyTavern and Kitban: write a record only when undoing the decision would be expensive.

## Decision

- Write an ADR only when undoing the decision would be expensive. Examples: the platform trait boundary, the system call mechanism, the ABI between guest DLLs and host, licensing, a dependency the design rests on, or how behavior is proven correct.
- Otherwise the pull request says that nothing new was settled, or explains the choice in its text and next to the code.
- When unsure, ask Rihoj instead of writing a record to be safe.
- The rest of ADR-001 stays: ADRs live in `docs/adr/` under the rules in its README, and a decision made in an issue gets its ADR in the pull request that implements it, if it meets the threshold.
- A pull request that adds or supersedes an ADR waits for Rihoj, unless they already made that choice in chat or on a card. The coordinator assigns the number.
- ADR-002 to ADR-023 stay as they are, whether or not they would meet the threshold today.

## Consequences

- Fewer records, and fewer pull requests that wait.
- The index holds the decisions worth reading before a large change.
- Small choices are found through `git log` and pull requests, which takes longer than reading an index.
- The threshold is a judgment. A choice that later proves expensive to undo gets its record then.

## Alternatives Considered

- Keep ADR-001: every settled detail becomes a record that waits for approval.
- No records at all: the reasons behind the platform boundary, WoW64 and the licensing rules would be lost.

## Related

- ADR-001 (superseded)
- `docs/adr/README.md`, `CLAUDE.md` (Rules)
