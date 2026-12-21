# Instructions for contributors and coding agents

## Maintain the big picture with every change

Read [docs/MVP-SPECIFICATION.md](docs/MVP-SPECIFICATION.md) before changing
anything in this repository. It is the authoritative big-picture product
and architecture specification. Also read relevant parts of
[docs/mvp-acceptance.md](docs/mvp-acceptance.md), pricing and component docs.

Read the accepted [architecture decisions (ADRs)](docs/adr/README.md)
before architectural or infrastructure changes. Important owner decisions
must be recorded in a versioned ADR and reconciled with the authoritative
MVP specification in the same PR. Never rely on chat history or memory as
the only record. Do not supersede an accepted ADR without explicit owner
approval.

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

## One active pull request at a time (owner workflow decision, 2026-11-30)

Prefer substantial, coherent increments, even very large PRs, over many
small or competing PRs. Deliver working code, tests and reconciled docs
in the same PR; use focused commits within that PR for reviewability.

- Before starting, inspect current main, every open PR and actual CI.
  Pin the exact base and branch head SHA for each change. Continue the
  existing active PR rather than opening another competing PR.
- Keep at most one active implementation PR at a time. Parallel work
  may produce separate commits on the same integration branch, not
  independent PRs touching the same files. Assign a single integration
  writer for shared files (especially this file, specification,
  acceptance, WITNESS and CI); apply edits to the latest shared version,
  not independently captured stale copies.
- If concurrent work exists, consolidate compatible changes into the
  active branch, preserving all commits and test coverage; explicitly
  link and close superseded PRs only after verifying their changes are
  included. Never discard changes to resolve conflicts.
- Check current main and branch head again before every ref update.
  Use an expected-head lease; on mismatch re-read and reconcile rather
  than force-pushing stale files. Integrate main and resolve conflicts
  yourself before reporting readiness or merging.
- Verify GitHub mergeability and CI for the exact integrated head,
  including all new tests; merge only after required checks pass.
  Confirm the merge and start the next PR from the actual new main.
  If CI is still running or failing, keep working in the same PR and
  report the real state. Do not leave conflict resolution to the owner.

### Three delivery milestones (owner decision, 2026-12-04)

Finish the existing MVP in three substantial integration PRs, targeting one
PR per milestone. Multiple commits and chat sessions may continue the SAME
active PR. Do not merge a narrow primitive and open the next PR just because
a session ends or one test turns green. Follow [MVP-DELIVERY.md](docs/MVP-DELIVERY.md).
Prioritize an owner-testable end-to-end product over further isolated
infrastructure refinements. A milestone ends on demonstrated functional
acceptance, not a count of mechanisms. Do not waive security requirements
or fabricate evidence to meet the PR count. Explain necessary exceptions to
the owner rather than silently fragmenting the plan.

## Outcome-driven sessions and progress reporting (owner decisions, 2026-12-14 and 2026-12-16)

A session is a delivery unit, not a report or a single technical primitive.
After verifying the exact current branch, CI and acceptance gates, select the
highest-impact incomplete user/operator workflow on the critical path. State
the end-to-end success condition, implement the connected code paths, run
positive and relevant failure/retry tests, and integrate the largest coherent
safe increment feasible in that session. Continue into the next unblocked
part if capacity remains. Do not stop merely because one helper, test,
commit, CI run or documentation update is complete.

- Start from the functional acceptance gap, not an open-ended hardening list.
  Reuse existing mechanisms; add a security/infrastructure primitive only
  when tied to an explicit mandatory guarantee or concrete failure and
  wire it into its caller and end-to-end test in the same increment where
  feasible. No invented gates or speculative architecture.
- **Long, milestone-oriented implementation sessions (owner decision,
  2026-12-16):** target the entire remaining milestone in one session, or
  the largest coherent functional scope the actual execution limits allow.
  Use the available time and context for implementation, not short cycles
  of diagnosis, one fix, push, status report and handoff. A substantial
  session of 30 minutes or more is preferred when the environment permits;
  this is a working preference, not a promise of duration or background
  work. Do not voluntarily end just because a helper, commit or check is
  finished, or because full CI has started. Continue into every unblocked
  required workflow; report actual limits, not invented ones.
- **Batch integration and CI:** prefer a local checkout/terminal when
  available, with focused fast tests during development; if unavailable,
  use the available repository tools and record the missing validation.
  Accumulate related changes, tests and proportional documentation in
  a coherent batch, using local commits or safely prepared Git objects
  where feasible. Recheck main/head and use expected-head CAS when
  publishing. By default run full GitHub Actions only after the integrated
  functional batch is ready, not after each small edit or isolated
  primitive. If remote CI is the only way to resolve a concrete blocking
  failure, a targeted earlier validation is justified; explain why and
  continue independent implementation. Do not disable required workflows,
  weaken assertions, evade branch protection or cancel valuable running CI
  merely to reduce check count. Fix failures and repeat full CI for the
  final integrated head; keep working while CI runs when safe. Do not
  pretend to run tasks after a session ends.
- Prioritize existing MVP acceptance criteria over speculative hardening,
  repeated documentation updates or extra abstractions. Prefer direct
  implementation of complete user/operator workflows and reuse native
  mechanisms; do not add unagreed requirements. Mandatory safety,
  failure/retry tests, maintainability and acceptance gates are unchanged.
- If blocked, record the exact failing command, evidence, remaining
  acceptance condition and next action; switch to another unblocked
  mandatory workflow when possible. A genuine safety boundary, tool limit,
  or unavailable owner authorization is a valid blocker, not a reason to
  silently waive a requirement.
- Keep routine documentation edits proportional. Maintain current evidence
  in acceptance and a compact current checkpoint in SESSION-HANDOFF;
  avoid spending most of a session rewriting past status or creating
  competing plans. Preserve mandatory documentation and ADR rules above.
- At the end of **every implementation session**, report the approximate
  completion percentage of the current delivery milestone (including sessions
  that only diagnose or fix CI), previous estimate, delta and reason, with
  the rubric in [MVP-DELIVERY.md](docs/MVP-DELIVERY.md). Distinguish progress
  from CI pass rate, completed gates, time remaining and context usage.
  Estimate honestly, permit decreases on new evidence, and never inflate
  for commits or isolated tests. Give the exact CI/head, delivered functional
  outcome, remaining critical blockers and next integrated goal. Record
  the same estimate and evidence in SESSION-HANDOFF before ending.
- A milestone is complete only after its mandatory acceptance gates pass,
  the PR is merged and exact post-merge main CI and functionality are
  verified. If post-merge CI fails, repair it before calling the milestone
  finished; no new milestone while unresolved. Never report 100% before
  that verification. Keep the mandatory copy-ready continuation prompt.

## Session handoff (owner workflow reminder, 2026-12-01)

The copy-ready continuation instructions and latest session checkpoint live in
[docs/SESSION-HANDOFF.md](docs/SESSION-HANDOFF.md). Read this file when starting
a continuation session and update its checkpoint in the same active PR before
handing work to a new session. Keep the durable rules; replace stale status,
exact heads, CI evidence, blockers and next steps rather than accumulating
old prompts. Always verify the actual repository after reading it.

Keep work in substantial coherent PRs, but do not rely on an indefinitely
long chat. When a session becomes large or context compression is likely,
provide a copy-ready continuation prompt with repo, authoritative docs,
exact current main/open PR and CI, completed work, unresolved risks and
next prioritized step. Recheck all current GitHub facts in the new session.
Warn around 50% context if an actual reliable meter is exposed; otherwise
state that the percentage is unavailable. A context warning alone is
not a reason to end the session; continue safely while actual capacity
remains. Hand off only at a recoverable coherent checkpoint when a real
execution/context/authorization limit prevents further useful work. The new session must
inherit these repo rules, not only a transient chat summary.

**Mandatory owner instruction (2026-12-03):** Every time you recommend
starting a new session, include the complete, ready-to-copy continuation
prompt in that very same user-facing response. Do not merely refer to a
previous prompt or tell the owner to reuse it. The prompt must identify
this repository, require reading AGENTS.md and docs/SESSION-HANDOFF.md,
checking open PRs for the newest handoff, working directly in the repo,
and preserving all repository rules, including this mandatory prompt
requirement. Update the handoff first; include the active PR reference
when applicable. No additional request from the owner is needed.

## Maintainability without AI (owner decision, 2026-11-30)

The owner must be able to understand, operate and debug GTMD without an
AI assistant. Prefer fewer mechanisms and one documented path, not
clever code, abstractions for hypothetical needs, or parallel recovery
protocols. Preserve all agreed safety guarantees; simplify the mechanism,
not the guarantee. **This is an MVP acceptance gate, not post-MVP cleanup.**
A PR is incomplete if it makes an essential operation harder to understand,
diagnose or recover without documenting and justifying that complexity.
The release is not accepted until an operator can independently run the
critical procedures and explain failures from safe diagnostics.

- Before adding a component, state what failure it covers and why an
  existing native Git, Syncthing, Gitea, Linux or Kubernetes mechanism
  cannot cover it. Reuse shared primitives instead of copying checks.
- Prefer small named functions, direct control flow, explicit invariants,
  bounded waits and standard commands. Avoid extra services, persistent
  state, generic frameworks, hidden retries and unbounded state machines.
- Every failure must identify the phase and a stable, safe reason code;
  provide a read-only diagnosis and operator action. Never log secrets,
  plaintext, full commands containing credentials or raw sensitive paths.
- Keep a practical recovery runbook with exact commands and interpretation,
  including when to stop. Test failure paths and real native components,
  not just mocks. A successful diagnostic is not authorization to repair.
- Review existing complexity as part of each coherent PR; remove duplicated
  logic or obsolete paths when regression tests preserve guarantees.
  Document deliberate tradeoffs and keep the overview current.
- In every implementation PR summary explicitly answer: what was simplified
  or why no simplification was safe; how a human reproduces and diagnoses
  the failure; what remains unverified. Keep the MVP maintainability gate
  in docs/mvp-acceptance.md current. Never defer it to post-MVP.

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

**[ADR-0001: Provider-agnostic is a product requirement.](docs/adr/0001-provider-agnostic-price-first.md) We do not build the product
around a particular provider; providers compete for us on price.** Keep
application data and protocols portable (Linux, standard Kubernetes,
Git, Syncthing, HTTPS/mTLS and portable encrypted configuration). Limit
vendor-specific code to provisioning, networking, physical storage and
provider fencing/support adapters. Prefer native standard capabilities
and simple configuration over an unnecessary abstraction framework.
A planned provider replacement must reuse the same verified staging,
recovery and fencing mechanisms as disk/node recovery. Move one role
at a time, preserve tenant UUID, device identity, client-facing endpoints,
keys, all refs, retention and billing state. Allow a temporary isolated
staging copy during migration, never a third permanent active replica.
Do not require customer-side reconfiguration or access to plaintext.
Include setup, transfer/egress, temporary overlap, retirement, hardware
availability and actual migration downtime in total cost. Do not tie
trust keys, routing or portable backups to a single provider's services.
Never switch or destroy the old replica merely because a copy succeeded.

No paid resource provisioning, production migration, destructive repair
or unsafe cutover without explicit owner authorization. Keep development
fixtures clearly distinct from production guarantees. Use real tests
where practical, and report failures or missing verification honestly.
