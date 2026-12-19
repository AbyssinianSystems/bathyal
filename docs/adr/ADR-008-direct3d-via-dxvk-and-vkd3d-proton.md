# ADR-008: Direct3D via DXVK and vkd3d-proton

Status: Approved
Date: 2026-12-17
Owners: Rihoj
Approvers: Rihoj

## Context

M6 needs Direct3D. Reimplementing it is a project on its own, and mature GPL/LGPL-compatible translations to Vulkan exist.

## Decision

Direct3D comes from DXVK and vkd3d-proton, loaded as PE DLLs. Bathyal does not reimplement Direct3D. Graphics tests use lavapipe (software Vulkan) so results are deterministic.

## Consequences

- Bathyal must load and run those DLLs as ordinary PE guests and provide the Vulkan path they need.
- Graphics correctness follows DXVK and vkd3d-proton.
- Their use needs `PROVENANCE.md` entries when they enter the build.

## Alternatives Considered

- None recorded when the decision was made. Backfilled from `CLAUDE.md` on 2026-12-19.

## Related

- `CLAUDE.md` (Architecture, Environment)
- `docs/milestones.md` (M6)
