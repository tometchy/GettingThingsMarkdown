# Instructions for contributors and coding agents

## Maintain the big picture with every change

Read [docs/MVP-SPECIFICATION.md](docs/MVP-SPECIFICATION.md) before changing
anything in this repository. It is the authoritative big-picture product
and architecture specification. Also read relevant parts of
[docs/mvp-acceptance.md](docs/mvp-acceptance.md), pricing and component docs.

For **every change**, including fixes, tests, infrastructure, refactors,
documentation and small follow-up PRs:

- Check the impact on the whole product, security model, architecture,
  recovery, costs, dependencies, user experience and MVP requirements.
- Update the relevant sections of MVP-SPECIFICATION.md in the same PR
  whenever a requirement, design, decision, integration, limitation or
  implementation status changes. Reconcile obsolete or contradictory
  text in place; do not merely append a running changelog or duplicate
  the architecture. If no specification change is warranted, explicitly
  explain why in the PR summary.
- Keep docs/mvp-acceptance.md aligned with actual implementation and
  test evidence. Distinguish implemented, tested, partially implemented,
  experimental and planned. Never mark a gate complete because code
  exists or CI was merely started.
- Keep component documentation and pricing assumptions consistent with
  the specification. Do not silently change an agreed requirement,
  safety guarantee, product price or security boundary. Record tradeoffs
  and unresolved decisions; seek owner approval for material changes.
- Before finishing, review the diff against the big picture and state
  what changed, actual test/CI results, and remaining limitations.

## Simplicity, cost and safety

Prefer the simplest sufficient design, existing components and native
platform mechanisms. Maintain two permanent data containers per tenant,
one complete Git repository per replica, no LFS/S3 dependency in the
target MVP and no unnecessary resident services, databases, queues or
third permanent full data copy. Use shared capacity and one-shot repair
where possible. Never trade away data integrity, mandatory seven-day logical retention,
E2EE, failure-domain independence or safe recovery for lower costs.
Per owner decision in MVP-SPECIFICATION.md §15, provider-enforced WORM
against full infrastructure root/provider control is optional, not a
release gate. Prefer it if equally priced or cheaper overall. Do not misrepresent logical retention as physical
immutability. Ordinary application administrators must still have no
standing destructive infrastructure access.
Select two genuinely independent providers by lowest total cost for usable
capacity and the required performance/recovery envelope. No fixed vendor,
local RAID, provider backup, snapshot or privileged-operator-proof storage
requirement for MVP. Prefer included additional protection only when it
does not increase effective cost (including lost disk capacity). Default
comparison is independent per-disk pools, not RAID0 across the node. E2EE
and no access to user plaintext/keys remain mandatory; strong prevention of
full infrastructure root/provider access to ciphertext is optional for MVP.
Never substitute a local RAID or provider backup for cross-provider copies.

No paid resource provisioning, production migration, destructive repair
or unsafe cutover without explicit owner authorization. Keep development
fixtures clearly distinct from production guarantees. Use real tests
where practical, and report failures or missing verification honestly.
