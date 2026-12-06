# MVP acceptance and blockers

Status: Engineering preview. The account/Stripe flow, browser/desktop Avalonia
account screens, two-tenant kind provisioning, non-S3 E2EE -> encrypted Git ->
HTTPS Gitea -> native offline decrypt have passed selected GitHub Actions jobs.
**Production multi-cloud operation, hard history quotas, live storage migration, paid Stripe flows and Android/iOS are not yet proven.**

## Delivery milestones (2026-12-04)

See [MVP-DELIVERY.md](MVP-DELIVERY.md). Stage 1 automated engineering-preview acceptance passed at exact head de5311d3e79f381b4c49a0864f9d984f15efa35e, [CI 47500509636](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47500509636) 10/10; .NET 91/91. Rootless-preview job 145613311757 verifies the actual dev.sh preview launcher on rootless Podman/kind and actual Avalonia routed controls on X11: registration, clipboard export, wrong-code gate, pairing, Markdown edit/preview, fresh login and local restore. Images job 145613311606 independently verifies real native client, trial and disabled payment API, provisioning, encrypted vault in both Git replicas, two matching encrypted revisions, task automation, clean-profile exact decrypt of both revisions with source preserved, GUI workflow and SMTP STARTTLS dual Git. Linux x64 and ARM64 checksum/native binary and window startup passed; full ARM64 integration, system folder chooser and owner-machine usability are not verified. BillingFlowTests uses a fake Stripe transport and real API, no network/charges. Local API-only image avoids compiling WASM for desktop; full image retained. No filesystem-wide CAS guarantee, no production recovery, mail keys/rotation, PDF/keystore, rollback/fencing, strict quota or live Stripe acceptance. The prototype account store is not redundant. Only synthetic data; manual owner acceptance remains open. Documentation checkpoint d2c24e32 (CI 47504375888) reached 9/10, including images and rootless-preview PASS. The storage-controller-kind fixture failed before freeze because pod/sync-0 did not yet exist. The follow-up waits for the existing StatefulSet rollout before checking the exact pod; all admission assertions remain unchanged. Final exact-head CI [47525451801](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47525451801) 10/10 PASS. PR #63 merged; verified main b5aa061c2b71ebaf774a5f7df392b9dc033ec71b.

Stage 2 in progress: shared account email canonicalization and DNS-compatible HMAC alias implementation. Unit and registration/login regression tests added, not yet verified by CI. No dual reservation, DNS projection, rollback or Git-only account store yet. No new service or storage; no change to pricing.

Stage 2 billing increment: webhook queries the current Stripe subscription and paid invoice, checks owner/customer/subscription/price, rejects conflicts, leaves failed lookups retryable, and ignores one-off invoices. BillingFlowTests now exercises signed wrong-owner/customer, delayed cancellation events, old/new invoice reference forms and failed lookup/retry using the fake transport. Tests added, CI pending. SQLite transaction is preview-only; dual Git CAS, periodic reconciliation, real Stripe sandbox and cross-provider behavior remain open.

Stage 2 SMTP: existing private writer now finishes earlier partial replication before new mail; exact remote and local ref equality is required before ACK, divergence/remote-only blocks. Pending count and 512 MiB current-tree queue cap plus physical Git reserve are independent of subscriber main limit; retry remains idempotent. Local real-Git regression tests cover failed push, unavailable B, retry, queue count/size, full plan quota and divergent B. CI pending. No claim of production fencing, independent watermark, cleanup after dual import or final cost.

Stage 2 signed account configuration increment (development): schema 2 extends the existing signed encrypted tenant blob with a closed account snapshot; exact reviewed dual Git CAS with independent decryption before target ref publication and idempotent retry. Real Git/age regressions added (CI pending). No live API, bootstrap, routing reservation or acknowledgment; existing SQLite remains. No additional service/storage or change to pricing.

Stage 2 provisioning simplification: removed the actual ProvisioningDb and all runtime creation of tenants.sqlite. Existing endpoints now read a live Kubernetes/native projection; expired folder pause is observed rather than assumed, History-only reads can survive a missing Sync role. Worker reconciles from account entitlement without persistent operational status. Legacy shared backup schema 2 includes only the remaining preview accounts DB. New status unit cases and kind assertion of no provisioning SQLite; CI pending. No new service, no account DB removal or claim of production HA; fleet polling cost remains unmeasured.

Stage 2 alias coordination: existing private witness API reserves opaque HMAC alias to UUID with signed metadata, quorum CAS and independent digest watermark, before tenant enrollment. A dedicated mTLS certificate is disjoint from recovery and retention. Expiry is fail-closed pending reconciliation, never automatic reuse; no account or routing authorization. Real etcd concurrent/partition/substitution tests and mTLS scope tests added, CI pending. No API registration integration, bootstrap reconciliation, dual DNS projection, release or rotation yet; no new service/database or price change. Safety passed on 17fd07f70f6dbcb09b4cfe1105f9baf350a4257e / CI 47572502879.

Stage 2 bootstrap (pre-enrolled trust, no writers): existing reserved HMAC alias is bound in the signed first schema 2 record, first four Git refs and dual independent attestations; the existing anchor CAS commits accountWatermark and opaque alias binding together. Both preallocated bare replicas can then read and update the signed account (including email verification) before writer enrollment using the same stage/replicate/CAS. Alias status bound is derived, not routing authorization; no new service or store. Added real Git/age and watermark fixture tests, CI pending. Dynamic tenant trust enrollment/PVC allocation, registration API wiring, public routing, alias changes, active writer path and SQLite removal remain incomplete.

Stage 2 account watermark: actual frozen-anchor transaction can commit signed account version and record digest in the same existing watermarked CAS as the dual Git manifest. Independently decrypt and attest each replica, reject mismatch/rollback, block account reads and subsequent candidate writes without the matching watermark. Real Git/age and witness transaction test with local CAS fixture (not production quorum), CI pending. No new store or service; live account API, enrollment and bootstrap still missing.

Stage 2 account/API alignment: register/verify/resend now reuse AccountRegistration; verification rejects missing expiry. Closed AccountGitSnapshot maps actual ASP.NET Identity account state to schema 2 (nullable trial before email verification; UUID from verified envelope, legacy quota rejected, UTC seconds). Python schema enforces matching trial/verification chronology. Actual .NET password and token transition roundtrip plus Git/age invalid-state regression tests added, CI pending. No new store, no live Git persistence or account API authorization yet.

## Newly hardened, but still not production redundancy

- [x] Gitea reader is a separate, unprivileged collaborator. Only Sync holds
  its Git-writer password; account-facing history requests no longer use the
  repository owner/admin identity. Added per-role ingress NetworkPolicies.
- [x] Optional provider-specific nodeAffinity: Sync on a `hetzner`-labeled
  worker, History on an `ovh`-labeled worker, validated for distinct values.
- [ ] Kubernetes NetworkPolicy actually enforced by a suitable production CNI;
  kind default networking alone is NOT proof.
- [ ] Real, fenced automatic failover; cross-cloud network, independent storage
  recovery, active quorum/witness and separate cloud bootstrap credentials.
- [x] On Sync start, a background recovery job backfills historical LFS objects
  from remote Gitea/S3 (including tenants whose old versions were pruned);
  CI exercises delete-local-object + rehydrate. No full quota guarantee.
- [x] Sync retains encrypted Git LFS source objects after push; allocated
  Sync PVC nominally 2× plan quota in LFS mode. This still needs actual history
  byte quota, capacity enforcement and fault-injection recovery.
- [x] Optional, age-encrypted Syncthing identity/config snapshot pushed to
  Gitea on a separate Git branch, retained in local Sync Git too. CI must
  prove a cold decrypt + exact key/cert recovery. Offline key is operator-held.
- [ ] **Shared account/payment state**: Control Plane SQLite, Stripe event
  reconciliation, JWT secrets and entitlement decisions independently backed
  up on both providers. Per-tenant identity/config encrypted Git backups exist.
- [ ] **Legacy LFS tenants only:** migrate all historical objects to native
  full Git with verified checksums; LFS pointers do not store full bytes.
- [ ] 7-day password/MFA-protected history erasure request/Undo, rewrite and
  post-expiry native Git garbage collection on BOTH replicas. Current 30-day WORM backup conflicts
  with this policy: do not enable it for production.

## History protection and non-privileged operations (2026-11-23)

- [x] Durable per-account history deletion intents using opaque encrypted paths, fresh account password verification, replay/idempotence controls, seven-day minimum deadline and Undo while pending.
- [x] Admin can only **extend**, not shorten, a whole-tenant retention hold for reported ransomware incidents; reason and change are audited. No admin route can read the tenant's Git objects or access its pods.
- [x] Read-only admin observability summary (aggregate tenant/provisioning health, pending intents, holds and explicit disabled safety flags) plus database-backed readiness probe.
- [ ] No automatic purge after the seven-day period. An intent records a requested operation; it neither rewrites Git nor frees disk. Requires independently enforced immutable retention, separately privileged double-replica rewrite, verified GC, concurrency control and reproducible chaos tests.
- [ ] Incident-hold/intent state plus account/Stripe state must survive losing either provider without rollback; the single SQLite control-plane PVC is not redundant.
- [x] Production administrator API is disabled by default, even if an administrator token is configured; local Development remains authenticated.
- [ ] Operator SSO/MFA, non-public admin ingress, separate read-only admin identity, independent security audit ledger and verified root-resistant retention in both physical sites.
- [ ] Full automatic A↔B failover with real fencing/quorum, new local volumes, restored secrets and routing; not safe to switch on automatically in this branch.

See [history-protection-operations.md](history-protection-operations.md).

## New full-Git direction

- [x] Manual, explicitly fenced placement override may schedule both tenant
  roles on surviving provider; still requires two separate surviving nodes.
  Does **not** make a failed provider PVC magically attachable elsewhere.
- [x] Operator-only encrypted secrets export to the `gtm-infra` branch
  in the same Git repo, under >=2 independent age public recipients.
  Each cloud must independently hold the matching private age key securely.
- [x] Cold full-Git Sync restore script uses operator-supplied private age key,
  restores same Syncthing certificate and encrypted Git working directory;
  offline integration exercises A->B and B->A.


- [x] New tenants default to **full local Git** without S3/LFS; when production-sized,
  Sync PVC requests 3× plan GiB and Gitea/History PVC requests 2× to reserve
  space for active encrypted data and independently complete Git history.
  These are reserve assumptions; Git history must have an enforced cap.
- [x] Admin-gift model: audited, optional free 1..1024 GiB bonus expiring in
  1..30 days, visible in shared Avalonia account view and editable from
  administrator page; existing paid plan and Stripe price are unchanged.
- [ ] Test no-LFS recovery of both pods from one surviving provider, with
  complete Git refs and encrypted service secrets.
- [ ] Existing LFS tenants need validated `git lfs migrate export` and
  cross-provider verification before turning off legacy LFS; never silently
  point new plain Git at LFS pointer-only history.
- [ ] Physical quotas must include history and reserve space; currently
  gift changes the declared PVC size, but does not enforce a logical cap.

## Plus / Pro SMTP → tasks (engineering preview)

- [x] Random 192-bit forwarding recipient aliases, Plus/Pro eligibility checks and independently authenticated encrypted mail queue (no plaintext mail disk writes).
- [x] Hybrid RSA-3072/OAEP-SHA256 and AES-256-GCM ciphertext envelopes; trusted desktop keeps private key locally and produces native `ToDo/*.md` files for standard Syncthing E2EE.
- [x] Alias registration/rotation, HTML forwarding verification URL handling, mailbox/queue endpoints, bounded message size/dedup and automatic import polling while trusted desktop is running.
- [x] Optional shared SMTP service/deployment (not one SMTP container per tenant), encrypted queue ingress, localhost kind smoke script.
- [x] CI passed standalone SMTP/STARTTLS → encrypted inbox → ACK using disposable kind (run #45232220656). External Gmail verification and public DNS/MX/TLS are still untested.
- [ ] Durable multi-cloud inbox/account persistence, independent recovery keys, strong spam/flood/throttle policy, production auth/network hardening and tested mobile import/background behavior.
- [x] Non-destructive ACK and 30-day encrypted mail recovery archive, with incident-hold extension, idempotent ACK and a trusted-client restore action. Retained ciphertext is capped and the cleanup worker never removes unacknowledged mail.
- [x] Serialize manual and automatic imports on the same desktop engine.
- [ ] Confirm mailbox sync/commit has reached **both** encrypted Git replicas before relying only on normal mail/archive retention; idempotent filenames alone cannot provide a distributed exactly-once guarantee.

See [SMTP feature and security contract](smtp-encrypted-inbox.md).

## Release acceptance checks

- [x] Backend with 1-month trial, admin extension, Stripe test-mode Checkout
  and signed webhooks implemented. Six recurring prices validated against the
  public three-plan catalog (amount, USD, interval), no amount from client.
- [x] Linux Mint development-only 100-year trial gated by Development flag.
- [x] Shared Avalonia desktop/WebAssembly PL/EN subscription UI; no duplicated
  markup for subscription management.
- [x] Kubernetes tenant namespaces with two long-running tenant workloads on
  separate worker nodes.
- [x] End-to-end **without S3**: E2EE transfer, Git commit and push, native
  decrypt of encrypted Git historical snapshot.
- [x] Independent affordable-storage code path: Gitea Git LFS backed by S3,
  per-tenant prefix, small Gitea metadata volume; pricing stress model.
- [x] Old 15/200/1024 GiB accounts retain their quotas on migration.
- [ ] Verify full Gitea Git LFS restore and Syncthing plaintext recovery after
  retrieving all historical objects from S3 in an isolated test.
- [ ] Verify 30-day Object Lock COMPLIANCE retention and real restoration
  using provider-specific credentials. Test code presently uses stubs.
- [ ] Real disk hard quotas enforced by storage driver and tested at capacity;
  plan upgrade PVC expansion requires allowVolumeExpansion.
- [ ] Production node choice, independent failure domains, exposed Syncthing
  relay/discovery, TLS ingress, monitoring, backpressure, security review.
- [ ] Control-plane database, Syncthing identity, secrets and encrypted S3
  objects all backed up and restored in a documented outage drill.
- [x] Production email verification is required before allocating tenant pods;
  tokens are hashed, expire after 24h and are rate-limited. Paid checkout is blocked until verification. Existing users are
  migrated as verified; Development auto-verifies locally.
- [ ] Provider SMTP deliverability and abuse controls, Stripe sandbox invoices,
  failed payments, cancellations, refunds and tax settings; no live charges.
- [ ] Android embedded Syncthing native engine and iOS app functionality,
  signing and mobile background lifecycle tests.
- [ ] Local desktop GUI whole workflow validated on Linux Mint, including
  successful packaging, native process start, restoration and shutdown.
- [ ] Load test the two-container-per-tenant density and validate the
  $1.99 / $5.99 / $24.99 price structure against actual invoices.

Do not mark the project production-ready or promise data-loss protection until
all relevant mandatory checks have passed.

## Git-only inbound mail and access isolation (PR #9)

- [x] Implementation: full original MIME retained in public-key envelope, attachments extracted on trusted client, independent RSA device recipients, Git-only mailbox branch in the two existing archives, no time-based expiry.
- [x] Implementation: client reads paginated Git history and imports locally; Syncthing only synchronizes normal task, attachment and receipt files. No extra Syncthing peer.
- [x] Implementation: private-IP Scaleway workers, outbound NAT, deny-public API and scoped operator IAM configuration. Real provider access verification remains necessary.
- [ ] Production independent cloud recovery, account/mail registry recovery, mobile clients, history purge and quotas.

See [Git-only mail design](gtmd-mail-files.md). Previous 30-day archive and additional mailbox peer descriptions are superseded.

## Storage and recovery safeguards (PR #10)

- [x] Fix legacy LFS smoke test to wait for the actual encrypted file, not an empty initialization commit.
- [x] Measure Sync encrypted live bytes and allocated Git/recovery bytes, expose a tenant-scoped read-only usage API and display in desktop pairing UI. Conservative history budget 1.8x effective live allowance and disk reserve; new SMTP data rejected before Git commit if projected usage exceeds budget.
- [x] Reconcile paid/gift quota and pause Sync at capacity or failed metering. No deletion to enforce quota. This is sampled admission, NOT a hard storage-driver limit; already-in-flight Syncthing writes and the replica B physical disk remain independent limits. A paused tenant may need a temporary free allowance to synchronize deletions.
- [x] Include the Git mail ref in A-to-B and B-to-A cold recovery and fail closed if remote ref existence cannot be verified.
- [x] Implementation: optional shared backup container with SQLite online backup, age encryption for two recipients, independently configured S3-compatible destinations, checksum verification after download and stale-backup readiness gate. Restore into a fresh staged directory only. Each DB snapshot is internally consistent, not an atomic cross-database transaction; live failover and Stripe reconciliation still required.
- [x] Isolated Git purge candidate builder: rewrite a literal opaque path, preserve unrelated refs, refuse a still-live main file, GC unreachable blobs inside candidate only, report blobs still referenced elsewhere. No publication or live deletion.
- [ ] Provider-enforced hard quotas, immutable seven-day retention, serialized hold/purge authorization and dual-replica cutover/retired-storage destruction, independently fenced failover, Android/iOS and real production acceptance remain mandatory.

See [storage and recovery operations](storage-recovery-operations.md).

## Selective quota and mail ledger (PR #11)

- [x] Remove quota-triggered whole-folder pause for eligible accounts; existing quota-paused accounts are resumed during reconciliation. Subscription expiry behavior unchanged.
- [x] Fresh full-Git tenants can use separate bounded live PVC without additional pods or increased nominal total reservation; existing PVC layout retained; no automatic migration.
- [x] New Kubernetes SMTP deliveries no longer write SQLite mail receipt rows; deterministic Git digest and serialized commit history enforce retry/rate policy.
- [ ] Verify real CSI physical capacity and native Syncthing deletion/download at full live volume, history-budget admission and safe downgrade/gift expiry. Shared PVC legacy migration, actual failover/purge and mobile apps remain open.

## Kontynuacja 2026-11-26 — logiczna historia i ekonomia

Nadrzędne wymagania: MVP-SPECIFICATION.md; wcześniejsze pozycje o migracjach, LFS/S3, centralnym SQLite i mnożnikach PVC opisują przeszły prototyp, nie kryteria nowego MVP.
- Stan main 80f38b152278ee8bebf582b85a7fe6c1c0d25dfb: CI 45817121204 — dotnet, browser, safety, infrastructure success; images failure w SMTP kind (HTTP 503). Poprzedni main 45797835070 success. Drugi curl --fail-with-body wskazuje na rejestrację mailboxa; przyczyna 503 niepotwierdzona. Wykryta osobna luka gotowości: Gitea mogła mieć repo bez main. Ready wymaga teraz odpowiedzi read-only dla branch main; dodano nazwy etapów smoke bez wypisywania sekretów. Nie osłabiono testu.
- Implementacja: niezależny pomiar unikalnych blobów main + refs/gtmd/protected/*, bez liczenia innych gałęzi lub fizycznej wielkości packfile; CLI dostępne wewnątrz obrazu Sync (nie na ścieżce SMTP). Brak automatycznego wyłączania technicznych ścieżek; jawnie ciphertext bytes. Nie włączono do publicznego limitu ani admission, nie istnieje jeszcze protokół chronionych refów, inkrementalny indeks, fencing lub dowód zgodności A/B. Testy Git: dedup, usunięcie, inna gałąź, GC, protected ref i brak obiektu.
- Implementacja: model kosztów czterech planów i pełnego wykorzystania, jawne założenia, scenariusz opłat mobilnych, nieustalona roczna cena max blokuje roczny gate. Nie uruchomiono zasobów płatnych. Wynik nowego CI do odczytania z PR; nie deklarujemy zaliczenia przed wynikiem.
- Nadal BLOKER: native selective admission przed materializacją i ACK, niezależna 7-dniowa retencja, sejf i obowiązkowy recovery kit, quorum/fencing i automatyczny failover; żadna z tych funkcji nie została uznana za gotową. Live purge pozostaje wyłączony. Nie osłabiać wymagań ani deklarować RPO=0.

## Git-native integrity and self-healing (mandatory, 2026-11-26)

Requirements: MVP-SPECIFICATION.md §17.1. Plan only; not implemented or tested by this change.
- [ ] Every transfer validates new Git objects and required committed refs; independently anchored manifest/fencing prevents silent rollback and stale-replica resurrection.
- [ ] Scheduled bounded full-content scrubs of A and B, all required/protected refs, and encrypted working tree; hourly ref/lag checks, continuous rolling full-content scrub (target 24h, critical 48h), missed-deadline and corruption alerts in both clouds.
- [ ] Automatic quarantining/fencing, verified source selection, targeted repair of missing/corrupt objects and indexes with forced transfer, full replica rebuild on new storage when required, verified atomic publication and safe resume; healthy replica stays protected.
- [ ] Fail closed on ambiguous source or unavailable quorum; audit, retry and incident visibility without manual SSH or leaking tenant content.
- [ ] Fault injection covers bit rot, missing objects, corrupt packs/indexes, rollback, legitimate concurrent changes, interrupted repair, total disk failure, retention/purge race, both copies corrupt and network partition. Test successful E2EE decrypt after repair.
- [ ] Benchmark HDD/JBOD with independent per-disk failure domains vs RAID6/mirror, fully used plans, repair and scrub cost, measured RPO/RTO, spare capacity, provider replacement SLA and logical retention. Baseline independent disk pools, RAID/backup/WORM optional; choose by total usable-capacity cost if all mandatory acceptance criteria pass; no third persistent copy or relaxation of two independent replicas.

### Continuous scrub and hardware lifecycle (§17.2)
- [ ] All branches, tags, refs, reflogs, loose/packed and not-yet-GCed objects checked in both replicas; actual disk reads, per-segment age and watchdog. Target 24h, critical at 48h; no silent extension. Test saturated pools, concurrent commits/repack, restart and repair, distinguish legally unreachable/purged objects.
- [ ] Node/disk health agent and stable disk identity; simulated SMART degradation, silent corruption, I/O errors, readonly filesystem, total disk/node failure; quarantine, alert and begin verified restore without awaiting vendor intervention.
- [ ] GTMD storage controller provisions new isolated local PV/PVC, fences old writer, restores and validates staging, preserves identity and retention, then switches workload/routing; no blind PV deletion or empty Syncthing startup. Test both directions and stale-node return.
- [ ] Provider-specific hardware ticket automation where supported (otherwise actionable alert), documented replacement SLA and workflow, no tenant content in ticket, validate replacement disk before reuse. Verify spare capacity for largest local disk failure, node/cloud disaster capacity, actual throughput, full recovery duration and costs. No paid deployment before approval.

### Implementation increment — Git integrity worker / isolated rebuild (2026-11-26)
- Implemented in server/integrity/git_integrity.py, installed in both existing images (no additional tenant container). Local full fsck/strict including unreachable objects and reflogs, verify-pack, missing pack/index pair detection, ref/pack stability checks, rejection of incomplete/alternate stores; low CPU priority rolling watch, five-minute gap between scans, 24-hour scan timeout. Independent local watchdog (60s sampling, 24h warning/48h critical, missing/stalled status detection), atomic per-replica status files (/data/integrity.json, /var/lib/gitea/integrity.json) and redacted JSON log events. Git transfer verification enabled on A/B. Scan failure does not mutate data or authorize any destructive action.
- Implemented stage-rebuild: fresh isolated bare Git, fetch all refs, no hardlinks/alternates, expected exact ref manifest and full verification. Caller must obtain authenticated manifest independently; no trusted manifest issuance/verification, no live publication. Reflog-only/unreachable protected content must be explicitly rooted before cutover; current legacy separate recovery repositories not covered by A main scan. Existing prototype LFS bytes not validated by this worker. All required data must ultimately be in one full-Git repository per replica.
- CI tests added: loose/old/unreachable blob corruption, non-main missing blob, corrupt pack, missing index, stale-but-valid ref set, alternate refusal, isolated rebuild and status redaction. First PR CI safety job 140161998237 failed because read-only Git objects could not be mutated by the unprivileged fault-injection fixture (three PermissionError cases); corrected fixture to chmod only disposable test files and added independent corrupt-index/watchdog tests. New CI result not asserted until run completes.
- [ ] Physical uncached scrub, per-segment age, actual 24/48h SLO, filesystem/SMART and node agent, cluster-external watchdog for stopped/missing pod, scrape/alert routing and cross-cloud manifest/lag. Local full scan can race writers/repack and retry; no global writer lease or stable snapshot yet. Local Git validation alone cannot recognize corruption that was already committed as valid new data.
- [ ] Secure source selection, automatic quarantine, targeted repair, working-tree byte verification, protected refs and mandatory logical retention, fenced Kubernetes volume repair and cutover, provider tickets, all-branch full-Git tenant state, chaos/load tests. No live automatic repair or data-loss protection claim. No paid infrastructure.

### Hardware health implementation increment (2026-11-27)
- Added opt-in root host systemd probe (server/integrity/disk_health.py, infrastructure/storage-health) for inventoried physical ATA/NVMe disks with stable by-id and serial verification; bounded SMART collection, missing/unsupported/identity mismatch = unknown, media degradation and current failure detection, optional Linux SCSI I/O error counter. Structured redacted events and atomic Prometheus textfile metrics, private mode-0600 hardware mapping; independent scrape freshness/health rules. No extra tenant container or Kubernetes credentials, no disk write/eviction. Fixtures for degradation, failure, absent disk, malformed telemetry, replacement identity and invalid inventory wired to CI. Hardware deployment is not yet enabled and requires provider-specific host provisioning and real hardware verification.
- Host service intentionally not deployed as a privileged tenant DaemonSet; SMART requires host privileges. Still open: real node_exporter wiring and expected-node disappearance, kernel logs, mapping disks→PV, automated quarantine and rebuild, physical uncached Git scrub, provider tickets, independent retention and quorum. No automatic repair claim. See infrastructure/storage-health/README.md.

- Added optional temperature telemetry and increasing interface CRC alert, explicit failing SMART status even when other commands fail, and executable promtool rule fixtures for missing/stale/unknown/degraded/failed hardware. No claim of a running production monitoring stack.

- Added minimal private local Git health metrics endpoint in both existing containers and tenant NetworkPolicy ingress restricted to the dedicated monitoring namespace/pod label; scrape configuration example and alert rules, no public Service or content. No actual monitoring cluster deployment; expected-tenant target disappearance and real CNI enforcement need tests, as does physical scrub.

### Storage incident controller and verified staging increment (2026-11-27)
- Implemented shared optional controller with host report publishing scoped to one ConfigMap, independent expected inventory (node UID, cloud, disk/mount identity), explicit mapping to local PV and bound claim UID, missing/stale report = unknown, repair proposals with healthy same-cloud candidate PV names. Audit-only by default; opt-in CAS reservation of unclaimed Available Retain managed PVs, never touches bound volumes or auto-releases quarantined PVs. See infrastructure/storage-health/CONTROLLER.md. Real provisioning must verify physical mount identity; capacity, quota, allocator coordination, production admission policy and race tests remain open.
- Implemented Ed25519-signed staging ticket validation with pinned public key, exact generation/tenant/role/cloud/PVC UID and bounded expiry; fetch and verify all required branches/protected refs into fresh staging; receipt explicitly cannot authorize activation. No external signer/coordinator or independent retention implemented. Legacy split repos rejected; all protected objects must be rooted. No automatic publication or destructive writes.
- Implemented offline/stable-snapshot O_DIRECT physical read plus comparison against buffered SHA256 and full Git verification, no fallback if unsupported. Not yet a continuous physical scrub: stable snapshots, actual mount/driver support, scheduling, segment progress, encrypted working tree, load benchmarks and 24/48h measured SLO remain open.
- Tests for node/disk mapping, stale telemetry, replacement, CAS conflict, read-only default, scoped redaction, signed ticket tamper/expiry/target mismatch, incomplete/stale source, isolated staged rebuild and direct-read mismatch. CI pending; no hardware or paid infrastructure provisioned.

- Extended with private shared-controller health/count metrics, Prometheus alarms for failed/missing reconciliation and bound repair demand, Ed25519 key-format enforcement and total rebuild timeout. Added real kind PV reservation/binder fixture using synthetic local paths and scoped report publisher; tests audit/read-only and CAS also run as Python fixtures. Actual production admission enforcement, durable intent/repair scheduling, mount identity and storage quotas still open.

- Write-mode Helm now requires an explicit storage class allowlist and installs ValidatingAdmissionPolicy/binding (Kubernetes >=1.30): deny arbitrary controller PV updates and forbid creation of quarantine PVCs. CI kind fixture asserts binder behavior and API denial; before production use confirm admission enforcement before granting patch RBAC, including provider Kubernetes compatibility. No claims about bound volume fencing or race-free allocator admission.

- Runtime write-mode guard: a forbidden dry-run reservation must receive the expected admission-policy denial before any actual CAS mutation; absent/ambiguous policy or conflict results in review, not write. Tested with fake API and included in real kind fixture. No live activation.

- Added offline/stable-snapshot ciphertext working-tree verification against independently expected main OID, stream Git tree and disk-backed path metadata, hash every actual regular file using Git blob format, reject missing/extra/symlink/mismatch, then verify full Git; tests include same-size corruption and raw filename bytes. No technical path exemptions until verified by snapshot/provisioner. Live writer coordination and scheduling remain open; no automatic overwrite of user changes.

### Follow-up 2026-11-27: PR #18 CI
PR #18 was merged with CI 45966709186 failing the real kind PV binder fixture (free PV not reserved within 90s); Python/safety, .NET, browser and infrastructure passed. Root cause not yet proven because cleanup removed controller logs. Added pre-cleanup logs, redacted rejection classification, dry-run diagnostics and optional-field-aware CEL. Do not mark quarantine integration passed until new CI proves it.

### Recovery witness implementation increment (2026-11-27)
- Independent metadata-only reference witness: distinct pinned Ed25519 keys per replica/witness, single-use signed challenge, dual full Git evidence/append-only ancestry, monotonic generation and protected ref checks, atomic per-tenant flock/fsync state. Durable staging operation, signed ticket compatible with existing worker, retry/expiry, signed physical-scrub receipt and explicit activationAllowed=false. Real Git and OpenSSL tests including stale/forged evidence, replay, rollback, concurrent challenge and restart. No network API, actual replica credential provisioning, externally protected watermark, witness HA, live writer fencing or automatic cutover. No third full copy or paid infrastructure. See infrastructure/storage-health/WITNESS.md.

- Witness now rejects missing state unless explicit offline initialize, and exposes optional TLS1.3 mTLS API with pinned coordinator certificate fingerprint and bounded worker/request handling. Remote genesis, fencing or activation not exposed. Separate image and real TLS integration tests. Still not a distributed consensus service or rollback-proof authority.

- Signed entire witness state and trust configuration digest; verify generation anchor/ref digest on read; missing state explicitly fails closed, no automatic genesis. Initial challenge budget 48h with <=24h evidence age supports long scans; benchmark required. Trusted staging runner obtains signed ticket from witness, validates separate mount identity/operation, serializes attempts with flock, requires physical scrub and signs/submits receipt, re-verifies completed staging after lost response. Incomplete attempts retained, no overwrite. Actual PVC mount provisioning, worker scheduling and cutover remain open; no data-plane fencing claim.

- Retry safety: expiry alone no longer creates a new attempt or permits abort. Existing ticket is stable across retries; expired tickets can only re-verify already completed staging for receipt delivery, never start new fetch. Fresh signed target evidence of stopped/isolated old attempt is required before reissue or abort. This is a trusted agent assertion, not physical provider fencing; do not activate or reuse old data.

- Optional consensus backend: etcd v3 linearizable range + mod_revision CAS for signed metadata; 3 voting members intended across A/B/witness, mTLS required in production, no blind mutation replay on ambiguous timeout. Disposable real etcd three-member CI fixture races transitions, removes majority and restores. No deployed cluster, no full-cluster-rollback protection or actual writer fencing yet.

- mTLS test follow-up: strict Python 3.14 CA key usage and leaf extensions fixed; approved cert and no remote activation tests passed on intermediate CI. Unauthorized valid-cert test exposed TCP reset caused by closing with unread request body; bounded body drain before authorization denial (no parse/dispatch) and explicit HTTP error close added. Final CI required.

- Moved real PV binder/admission integration to dedicated storage-controller-kind CI job, independent of .NET and tenant image builds; preserve failure diagnostics before cleanup. PR #18 and merged main had red binder checks; do not mark the fix proven until this job is green.

### PR #19 follow-up (2026-11-27)
Merged main 1231371b5581932c5985a910facaf6c6e85bd756 CI 46007938584: all jobs passed except storage-controller-kind. Diagnostic log 140535758154 proves a legitimate reservation dry-run succeeds, but deliberately forbidden dry-run returns HTTP 422 with reservation admission rejection; client only recognized 403. Accept either status ONLY with exact expected policy name/message; explicitly set admission reason Forbidden. Capacity CEL type-check warning remains to review; do not remove capacity checks. Real binder test must pass before write-mode use.

### Writer-fencing implementation increment (2026-11-27)
- Opt-in enrolled writer pair bound to pod/PVC/node UID, witness-signed 60-second permits from independently role-signed renewal requests, monotonic sequence/replay checks, freeze advances epoch and blocks renewals. Stop evidence requires both independently signed role reports after previous permit deadlines; no repair challenge/ticket for enrolled tenant before frozen. No reopen/activation path. Legacy reference staging remains non-activating.
- Both images now have a PID1 writer guard in explicit required mode: check signed permit before starting any data service; monitor deadline using wall and monotonic clocks, kill process group and exit container on invalid/missing/expired token. Development mode retains previous init/entrypoint behavior. Host-side permit publisher, no private keys in data pod. Real provisioning/read-only permit mount/clock and PID namespace enforcement, host/provider proof collection, production enablement still open. Lease expiry is not proof of volume isolation. No live cutover.

- Writer fencing tests exercise Ed25519 request identity/replay, freeze vs renewal concurrency, cancellation of pending anchor, dual stop evidence and deadline, host atomic permit publication, real process-group termination on expired permit and monotonic deadline. Guard uses original init in dev mode only. No claim of production deployment or host isolation evidence collection.

- Read-only recovery source: independent signed generation/ref digest and complete Git validation, require read-only filesystem mount in production CLI, pinned mTLS client certificate, only Git upload-pack endpoints (no receive-pack), bounded streaming process and recheck refs. Test actual HTTPS Git fetch of all refs and rejected push/unauthorized cert. Host snapshot/mount provisioning and service scheduling not yet automated; no third permanent copy.

- Witness-persisted immutable incident plan (generation/anchor and fresh target PVC UID) written atomically with freeze. Reference recovery_orchestrator.py reconciles after restart: await both stop proofs, issue/recover signed repair challenge, verify independent source evidence, start durable staging operation and idempotently issue ticket. No Kubernetes writes or activation; external allocator and worker scheduler still required. Tests run full state machine with real signatures and synthetic refs; actual Git transfer tested separately.

- First HTTPS recovery-source integration failed fetch exit 128 with no production stderr (intentional redaction). Added explicit HTTP/1.1 chunked streaming and successful terminator, and synthetic-only Git transport diagnostics on failure. Actual fetch test must pass before claiming this integration.

- Fence identity now binds every data PVC UID (including optional sync-live), not only Git volume. Read-only recovery_binding.py inspects real-shaped Kubernetes pod/PVC/PV/node identities and expected disk reports, rejects shared PID namespace, mismatched binding, attached/too-small/unhealthy/wrong-cloud target. No Kubernetes or physical mount mutation; fixture tests added. Real allocator and host mount proof still required.


### Host-runtime observation increment (2026-11-27)
- PR #20 merged at cbb016244166a5af1f94a45c3ce8829ad9dc2bef; all six jobs of run 46014002316 passed, including real Kubernetes PV reservation.
- Host-only collector verifies witness-signed freeze and independently supplied writer/PVC identity, queries local CRI, scans visible Linux cgroups and mount namespaces, reports ambiguous or writable state, and optionally stops the exact enrolled sandbox after the permit deadline. No private signing key, no authorizing stop proof, no automatic production action. Independently verified physical PVC/device inventory is required; durable restart prevention and storage isolation remain missing.
- Witness mTLS resume-freeze returns the original signed challenge; orchestrator separately exports it for a trusted host. Writer guard ages leases using Linux CLOCK_BOOTTIME (including suspend).
- New safety tests exercise signed challenges, runtime churn, replacement UID protection, cgroup/mount parsing and real kernel mountinfo. Added real CRI smoke test in existing kind job using disposable pod and exact sandbox stop. New PR CI pending; do not count as passed until verified.
- No change to cutover/retention blockers, no production provisioning or paid resources. Next integrate durable admission and storage fencing, then allow independently signed role proofs only under those verified conditions.


### Kubernetes writer admission barrier increment (2026-11-27)
- PR #21 merged at 2a6e7026a629b4ae9f425c18ec0c7509748edda7. All six jobs of run 46039675125 passed, including the actual CRI and PV binder tests.
- Optional writerFence Helm policies deny new pods, alternate pod writers, binding, pod mutations and connections, and PVC changes in a namespace carrying the immutable freeze digest. Prevent removal of the marker, namespace deletion/finalization and unrelated mutations by the dedicated actor. Generated per-tenant service account and exact resourceName GET/PATCH permission; not deployed by default.
- namespace_fence.py checks a current online signed witness freeze and independent namespace UID/local writer identity, probes expected marker policy rejection, uses resourceVersion/UID CAS, verifies persistence and resumes idempotently. No automatic controller invocation or unfreeze. API-level only: no physical fencing, no guarantee against API cache/in-flight requests or host/root access. Host CLI stop additionally requires active online witness challenge equality.
- Tests added for actual kind admission and StatefulSet recreation denial, separate tenant access, role scoping, immutable marker, and unit fixtures for conflicts/signature/missing policy. New PR CI pending; do not claim these pass until verified.
- Durable physical storage fencing, external witness rollback protection, automatic provisioning/allocator and staging, independent retention and cutover remain open. No paid resources or production changes.

- CI follow-up: first run 46041245588 passed safety/infrastructure but real namespace marker patch returned 422. Diagnostic run 46041466507 was blocked by the prior CRI test's default 2-second RPC deadline; use explicit 15-second CRI timeout matching the host collector and run independent kind checks after earlier failures when setup passed. Run 46041744832 confirmed CRI stop succeeded and identified the namespace failure precisely: CEL `no such key: subResource` on a normal Namespace update. Normalize the absent request field to the empty string, preserving the actor and finalization restrictions. Final real kind test must still pass; no production admission or stop proof is authorized.


### Local per-PVC LVM isolation candidate (2026-11-27)
- PR #22 merged at e4da87bc76d0983f4642406175fd76a4f33847e0; run 46041997232 passed real kind admission including StatefulSet recreation, CRI and PV reservation, safety, infrastructure, .NET and browser. Images pending at initial check.
- Experimental local_lvm_fence.py validates independent namespace/host/role/PVC/LVM identity and exact current signed witness freeze, checks CRI, mounts, device open state and sysfs DM UUID, persistently restricts and deactivates only selected linear per-PVC LVs. Read-only default, no auto-unmount, no rollback to writable on partial failure, no stop proof or activation.
- New unit fixtures and actual loop-backed LVM CI with two volumes on a shared physical backing device: reject mounted LV, isolate after clean unmount, attempt ordinary and explicit override activation, test kernel read-only/raw-write rejection, preserve fixture bytes and neighboring writable volume. CI pending; physical hardware/provider/storage provisioning and actual PVC mount lifecycle still unverified.
- No production storage architecture selected; no paid resources, migration, destructive action on existing PV, activation or retention claim. Healthy source read-only export lifecycle, host/provider isolation against unreachable node, external rollback watermark, allocator and provisioning remain open.

- Initial run 46043475439: real loop-backed LVM test and safety passed; read-only metadata, skipped ordinary activation, read-only override and preserved neighboring volume verified in actual Linux. Additional pre-enrollment mount check added: exact Kubernetes binding and real mountinfo/device match, no fallback to parent filesystem; actual ext4 mount/unmount rejection test plus unit fixtures. Final CI pending.
- PR #22 final run 46041997232: all six jobs succeeded, including Images/E2E.


### Freeze-first repair allocation (2026-11-27)
- PR #23 merged at faad4bf7c5368a6e21c0990a43d3aee6544e8d01; all seven jobs in run 46043818901 passed, including real LVM and Kubernetes, safety and Images/E2E.
- Freeze immediately without target capacity; witness CAS can attach exactly one target later, preserving challenge/epoch/deadline and stop proofs. Existing orchestrator resumes emergency freezes.
- One-shot repair_allocator.py selects best-fit pre-created static local spare in same cloud on distinct healthy node/disk, verifies old enrolled primary claim and native binding, deterministic incident claim and exact PV UID. No PV write, delete, dynamic provision, extra daemon/DB/queue or paid resource. One shared spare pool. Optional host-only recovery namespace, restricted RBAC and native admission. No live cutover.
- Tests added for freeze-first, idempotence, lost POST response, capacity/health, overlap and substitution; real kind native binder, denied ordinary claims, pods and mutation. CI pending. Physical mounted target verification, provisioning spare slots, full sync role (including live PVC), external rollback watermark, independent retention and provider fence remain open.

- Run 46048172956: safety, real LVM, infrastructure, .NET passed. The new kind fixture failed parsing a missing closing brace before reaching the API; corrected and added early compileall in safety. Integrated allocator into existing orchestrator via --allocate-development; stop proofs can be recorded while capacity is unavailable. Final integrated kind CI pending.


### Mandatory physical staging mount check (2026-11-27)
- PR #24 merged at a903b923c23dd2cfa2f67bfc09ea81f4b6471870. Run 46048453321 passed real kind static repair allocation (freeze without capacity, native best-fit binding, immutable target, no pod/ordinary claim escape), safety, LVM, infrastructure, .NET and browser; Images pending at initial check.
- Existing stage_runner CLI now verifies allocated target using read-only allocator, current witness repair, pinned PV/PVC/host/LVM UUID and actual mountinfo before writing, before rebuilding and before receipt. Hold root directory FD across job; reject substitution, fallback and unrelated root contents, preserve existing attempts. No new daemon or DB. Manual mount-dev shortcut removed. No activation.
- Unit fixtures check guard failures, root substitution, receipt withholding and retry; real loop-backed LVM test checks stage binding, ordinary unmount refusal while directory open and fallback rejection. CI pending. Actual native binding and actual LVM tested separately; provisioning spare slot, fully integrated multi-cloud stage, sync-live restoration, independent retention, external rollback and cutover remain unverified. Current CLI trusted host root; production least-privilege execution hardening remains required.


### Offline Sync state and canonical identity backup (2026-11-27)
- PR #24 and #25 merged; all seven jobs in runs 46048453321 and 46049295286 passed, including Images/E2E, actual LVM and kind.
- Existing stage runner optionally prepares Sync state after exact witness-recorded Git receipt, with the same mount/identity guard. No remote fetch, new repo, user-data decrypt or Syncthing start. Restore age-encrypted config/cert/key from anchored ref, bounded safe archive, original Device ID with real Syncthing CLI and matching certificate/private key, encrypted folder only; materialize exact main and verify raw hashes, recheck completed state, refuse incomplete/foreign state.
- Opt-in canonical identity backup in existing gtm-tenant branch via temporary index/CAS and non-force push retry, preserves other metadata, no extra clone/daemon or legacy dual write. Legacy default not migrated. Real age/Syncthing/Git fixture in existing Sync image with --network none; tests for loss/retry, wrong key, unsafe archive, mismatched identity and corruption. CI pending.
- Separate sync-live volume, physical capacity/ownership, complete tenant configuration, DB/index and deletion-safe restart/cutover, durable provider fencing, independent retention and external rollback protection remain open. No production activation or paid resource.


### Strict Sync startup and repository-wide specification discipline (2026-11-27)
- PR #26 merged at defadc5b4f3a137666ff4d4accfee8f7a1601e8e; all seven CI jobs in 46051657300 passed, including seven new real Syncthing/age/Git tests.
- Root AGENTS.md now requires every change to review and reconcile the authoritative big-picture MVP specification, acceptance evidence, cost/security architecture and component docs in the same PR (or explain why no update is needed). Consolidated outdated recovery status in §17.2 without changing agreed requirements.
- Opt-in strict Sync preflight inside existing entrypoint before any writes/serve; exact distinct data/live mounts and read-only host trust mount, signed permit + signed anchor and matching all refs/HEAD, pinned identity bytes and actual Syncthing Device ID, exact ciphertext tree and Git. Missing state blocks; no automatic generation in required mode. Shared identity validator reused by offline restore. One-shot host startup record publisher checks current open enrollment, actual named PVC/LVM mount binding and current signed anchor, atomic no-overwrite publication. No new resident workload.
- Tests added for host record, signed anchor/permit and real identity/tree, wrong HEAD, missing file, incorrect identity and epoch; actual LVM mount checks and strict entrypoint refusal on empty /data. PR #27 merged at 3582d0a3dfd752e3325491a34ad1e0db70f7052a; CI 46054625143 six jobs green, Images failed after strict preflight correctly blocked because the test required an empty bind mount while OCI WORKDIR=/data/files creates a directory. Corrected fixture to --workdir / in follow-up; full recheck pending. Production admission/provisioning, ordinary dirty restart, safe offline Syncthing index rebuild, History bootstrap, full cutover, retention and anti-rollback remain open. Do not claim production activation or migrate existing tenants.


### External witness watermark (2026-11-29)
- Guarded etcd backend checks exact digest of full signed witness state, including permit/freeze, against independent durable directory, per-tenant lock and intent→CAS→readback→fsync completion. Only exact pending successor resolves ambiguous commits; initial implementation blocked predecessor/missing/substituted state. CLI/API require watermark for etcd unless explicit unsafe development override. No new daemon or customer data copy.
- Unit tests cover ambiguous outcomes before/after commit, concurrent CAS, missing/unsafe journal and rollback with higher revision. Real etcd integration injects an older valid signed open state after freeze, requires rejection of status and permit even at higher mod_revision, then restores exact latest signed value. PR #28 merged 170ad9abd1c94d4acc5ab27584e504cecc953e70; all seven jobs in 46226846030 green, including the corrected strict startup and real etcd test.
- Single trusted host/directory reference only; separate durable storage, independent IAM/rollback resistance and HA not demonstrated. Loss/rollback of both stores and ambiguity before CAS require independent recovery evidence; no automatic override or reinitialization. Production IOPS/latency, failover and independently enforced retention remain gates. No paid resources.


### Recoverable watermark and native index evidence (2026-11-29)
- PR #29 was merged to the PR #28 branch (a55edd55a0d2673a254846d28a3ddadd48fabbdb), not main. CI 46227263988: six jobs green, real Images E2E failed with index_probe_missing_or_invalid_entry. Main-based follow-up carries the probe and safety fixtures. Exact receive-only pending invalid flag 8 is reported separately from transferable entries; all other unknown invalid/ignored/missing entries fail. Compare real original REST metadata (version, size, block count) for exact commit; no index publication or activation even on an observed scan.
- Watermark schema 2 persists exact signed successor only during pending intent. Resume CAS safely on exact predecessor (or exact successor completion); reject unrelated state, corrupted intent, missing committed state and old digest-only unresolved pending. No re-signing or lease extension. Exact no-op witness mutations revalidate without redundant CAS/fsync. New fault tests and real etcd resumed freeze/duplicate-freeze test. PR #30 merged ba555531b5ff60c35fdede54b0ffcb98d7a31c8f; all seven jobs in 46236332185 green. Actual cold-index observation: 1 indexed, 0 valid, 1 receive-only pending, 0 version matches, 1 size match, 0 block-count matches, 0 local deletions, 0 peers, activationAllowed=false. A green diagnostic test is not a green recovery gate.
- Independent watermark deployment, availability, rollback of both domains, performance, native index reconnect/tombstone safety, safe cutover and independent retention remain production blockers. No new permanent service or paid resources.


### Logical retention roots (2026-11-29)
- Witness reserves current anchored main commit with signed short-lived ticket; create-only ref CAS in both existing repos (read-only default, development apply). Exact dual signed anchor confirms and starts >=7-day deadline. Partial replica, stale generation, missing/changed/unreserved ref, forged/expired ticket, symbolic ref and clock regression fail closed. No release or purge allowed even after deadline. Bound 64 holds per tenant; whole main ancestry protected, not yet per-selection.
- Real Git/OpenSSL tests use two independent object stores, simulate GC on disposable repo, verify protected blob remains reachable, logical charge deduplicated, isolated stage rebuild includes hold; PR #31 merged 0d5bcae15b127a9dda81ac4a84fb9848bdab4526, all seven jobs in 46237609131 passed.
- Provider docs reviewed: https://www.scaleway.com/en/docs/dedibox-scaleway/how-to/terminate-dedibox/ and https://www.worldstream.com/en/knowledge-base/articles/api demonstrate destructive server lifecycle operations. No independent provider-enforced 7-day local-disk WORM guarantee established. Git refs only logical protection. Independent enforcement, production host binding, real auth intent/cancel/hold, selective retention/release and dual purge remain blocked. No new persistent data copy, daemon, database, paid resource or live destructive action.


### MVP retention decision and restricted intent bridge (2026-11-29)
- Owner approved mandatory seven-day logical retention instead of provider-enforced WORM against full infrastructure administrator. Ordinary app admin still cannot shorten hold or have standing destructive access. Two independent Git copies, fresh password, undo, verified dual roots, incident extensions and safe purge remain mandatory. Physical WORM deferred, no third copy/S3 added. Big picture §15, pricing and AGENTS updated; cutover still explicitly blocked by logical_retention_enforcement.
- Existing password-authenticated Control Plane endpoints opt in to a separate mTLS retention-only witness credential. Stable attempt ID and SHA-256 opaque path bind intent; witness records cancellation (including before open) and monotonic incident deadline. No authority to freeze, issue writer permit, access general status or purge. Retry after communication failure, 503 until witness accepts. Local deadlines are lower bounds, not proof of dual root protection. Existing local SQLite remains prototype; no new DB, no release or live purge, no actual provisioning of certs or automatic installation on both replicas.
- Tests: real TLS scope refusal, real Git hold/undo/extension and tombstone lifecycle, .NET stable IDs. CI pending. End-to-end CP-to-witness with actual configured cert, dual-Git reconciliation, bounded hold lifecycle, UI and verified publication remain unproven. No paid resources.


### Price-first infrastructure decision (2026-11-29)
- PR #32 merged bf73f4c593f9abead8f0f9b465a6d2f9cadb2aa4; workflow 46280262450 completed successfully.
- Owner clarified that cost is the leading provider-selection criterion; no fixed vendor pair, no mandatory local RAID, additional backup, snapshot, physical WORM or technical prevention of full infrastructure root/provider ciphertext access for MVP. Prefer extra protections at equal or lower total cost, not at the expense of cheaper usable capacity. E2EE, no ordinary app-admin access to plaintext/private user keys or destructive application actions, logical seven-day retention, independent dual Git copies and verified integrity/recovery remain mandatory.
- Updated AGENTS, big-picture specification and pricing shortlist. Hetzner SX65-2 and Worldstream 40 TB are preliminary low-entry-cost candidates; Scaleway 144 TB is a scale candidate. Public prices and theoretical capacity are not verified production economics, stock, measured RPO/RTO or a provider contract. Confirm physical independence, hardware replacement, automated provisioning/fencing, headroom, I/O and total fleet costs. No procurement, migration, production activation or plan price change.

### Provider-agnostic migration preflight (2026-11-29)
- PR #33 merged e0a8d8d80cb1fcd58fb1300ad954ab57872b48a5, workflow 46295197800 successful. Owner explicitly requires portable migration to cheaper independent providers; documented in AGENTS and §§3/17.0, pricing. No paid resources or migration of existing infrastructure.
- Implemented offline witness plan/review and candidate-side direct-I/O + Git validation, signed new independent key proof. Exact current generation/anchor/refs, trust digest, epoch and retention digest; distinct target cloud label, endpoint host, key and PVC IDs. No live writes, no enrollment change, no permission to copy/delete/activate. Tests use actual isolated Git rebuild and signatures; PR #34 merged 7d939305aee47714a44066eda290f14332f9fd46; workflow 46296611981 all seven jobs green. Distinct labels are not proof of separate physical operators, and inventory IDs do not prove mount ownership.
- Remaining: real target provisioning and mount binding, independent endpoint/key attestation, incremental transfer and final frozen anchor, durable trust transition preserving signed state/retention and old-key rejection, portable control-plane/global secrets, Sync index safety, History start, routing, guarded retirement, test both roles between three actual failure domains and measure cost/downtime. Reuse recovery paths; no third permanent replica.


### Frozen provider trust handoff (development reference)
- Existing witness CLI adds frozen plan and old-scan challenge, dry-run/explicit development commit. Both old stop proofs, exact anchored refs from both old role keys, fresh direct-I/O candidate proof with new key, matching retention/freeze/epoch and target config. New trust digest and signed handoff record committed atomically using existing CAS/watermark or file lock. No generation reset, no ref/retention/writer identity changes, no new service. Old config rejected, new config reads frozen state; both old and new permit requests fail; repair/freeze mutation blocked while handoff pending. Incident extension remains possible. No remote handoff API.
- Tests use actual three separate local Git object stores and Ed25519 signatures, dry run, old/new config and keys, stale/mismatched proofs, retention change and watermark lost-response/replayed older signed state with in-memory CAS fault injection. PR #35 merged d383cfcaf1f1da46906cf54c6760a137f22f5601; workflow 46300949760 had six green jobs including safety, images still running at initial check. Stop proofs are test attestations, not physical fencing evidence; watermark replay test here uses a fixture, not an actual new-provider migration or actual etcd handoff.
- Only exact existing anchor supported: newer/lagging refs rejected, no proof of clean working tree or final post-stop anchor. Explicit development commit has no activation/resume/rollback path; production config distribution, identity/volume binding, role recovery (incl. Syncthing index), fresh enrollment and routing/cutover/retirement remain blockers. No paid resources or live migration.

### Final frozen anchor (development reference)
- Offline signed frozen-anchor-challenge and finalize-frozen-anchor use existing witness, both old replica keys, append-only Git scans, exact matching refs, current freeze/epoch/trust/retention, and existing protected-ref/retention validation. Dry run does not mutate state; explicit development commit advances generation while retaining freeze, lease history, writer identities and trust. Existing anchor API cannot consume stateless final challenge. No new permanent service or paid resource.
- Tests add actual last replicated Git commit, divergent replica, protected ref deletion, stale retention, expiry, replay and subsequent handoff on newer generation. PR #36 merged 17d907e16fcaf6233457f20ac84ebaf40948fb93; workflow 46301773251 all seven jobs successful. Actual stop proofs remain fixture assertions; no physical provider isolation or proof of uncommitted Sync data. No activation, transfer of lagging commits, role restoration, deployment or live migration.

### Strict History startup (development reference)
- Reuses startup mount checks, host publisher, signed current anchor, permit and Git integrity scan. Exact history-data binding, bare Git with complete anchored refs, HEAD=main and existing local Gitea DB path required before setup. No missing-repo or technical-user creation in required mode, even after API failure; development bootstrap unchanged. No new permanent resource.
- Regression tests added (real Git and signatures, simulated mount observations, wrong epoch, missing state, corruption and empty image mount); CI pending. Gitea SQLite contents and permissions reconstruction, full positive fenced image launch, real binding/enrollment and routing isolation remain unverified. No cutover or production rollout.

### Native index checkpoint and stale-peer reconnect experiment
- PR #39 initial run 46362045225: 6/7 jobs passed. In the real three-device receiveencrypted fixture the original deletion tombstone and live version survived Git byte restoration and native home restart through the first index comparison; the images job then failed on a missing directory after scan, before stale reconnect. The follow-up keeps exact pre-start directory restoration, allows only missing empty scaffolding after engine scans, and still checks exact ciphertext names/hashes, live entry and tombstone. Re-run 46411446093: all 7 jobs passed, exact live version/tombstone and stale-peer reconnect verified (1/1/1); activation remains forbidden. PR #39 merged.
- Durable encrypted checkpoint in the same Git, independently anchored generation, crash consistency, size/retention costs and safe recovery of lagging checkpoints remain open. No extra permanent store or activation.

### Encrypted generation-bound checkpoint storage (development primitive)
- Candidate age blob appended to existing gtm-tenant with local ref CAS, exact main, parent, next generation, previous anchor digest, engine version and payload hash. Offline load checks independently current frozen witness twice and exact refs. Test exercises real Git replication and age, synthetic archive and simulated signed witness; Initial targeted real Git/age test passed in CI 46411992750; merged-main rerun pending. No automatic push/anchor, native capture/extraction, abrupt-loss reconciliation, activation or production size support. Old/uncertain candidates block; never reset refs to retry.

- Extended native three-device reconnect fixture uses the same encrypted checkpoint primitive, two age identities and independent Git rebuild; real native home/marker/metadata recovered from replica B instead of directly copied. Simulated witness and bounded test archive only; PR #40 CI 46413224468 7/7 including extended native reconnect; merged.

### Isolated History metadata reconstruction (development)
- Fresh Gitea metadata via native migration/users/private repo creation in a loopback-only namespace, native push of main, offline fetch of all verified refs into the registered repository, then permission/read/denied-write checks and SQLite integrity check. Real Gitea CI 46413696067: 6/7; Gitea startup tried to write its global Git config to /dev/null. Use a private staging Git config file; Combined CI 46422757790 failed at Ubuntu package download before Gitea; #42 was merged, real Gitea success remains unverified. Rerun moved before Control Plane build. No existing destination reuse, no live route or activation, no recovered production configuration or mount binding. Requires witnessed staging and independently recovered technical credentials for production.

### Exact logical history growth projection (development)
- Read-only project compares current and append-only candidate history across pinned main and protected roots. Rejects stale main, rewrite, external/incomplete objects and changed roots; handles zero-growth deletion/duplicate even above a downgraded limit and new version growth. Existing CI safety invokes real Git tests. No reservation, write acceptance, native interception, quota publication or durable concurrent admission. Full scan cost must be measured before production; Prior PR #42 CI 46413510240 passed 7/7, integrated safety passed, overall 6/7 due Ubuntu mirror timeout (46422757790); #42 merged.

### Integration workflow (owner decision, 2026-11-30)
- Consolidated #41 and #42 on the current main after #40; preserve both implementations and tests, one active PR only. See AGENTS.md. Previous individual CI does not prove the combined head.

### Signed Git-only technical tenant configuration (development)
- Closed development schema for History technical credentials at tenant.json.age, canonical Ed25519 envelope encrypted to two age recipients, frozen current witness and exact full refs, monotonic CAS and parent binding, no acknowledgment/activation. Real Git/age tests cover independent replica/key, replay under later anchored append-only commit, wrong signer/key, stale version, forbidden schema and unanchored candidate. Tests also cover preserved checkpoint blob, rejected recipient rotation, changed witness during read, and deleted config refusing bootstrap. Native prepare_from_config checks current witness before and after isolated reconstruction using recovered replica B credentials. Initial CI 46424653242: real Git/age PASS, real native reconnect PASS, Gitea starts but fails the combined repository permission/metadata check after first push. Explicit per-field fail-closed checks and bounded wait for non-empty publication added; CI 46425103007: 6/7, two of three config tests passed; the deletion fixture used a worktree-dependent Git operation against bare Git, so Gitea was not reached. #43 merged. Fix with native index-info; shared anchored_git.py handles witness, scan, age and CAS for both metadata types, now requiring both stop proofs for checkpoints. PR #44 merged, CI 46428245602 7/7; complete real Git/age and native Gitea from replica B passed, including permissions and denied reader write. Not the complete account schema, dual write, independent configuration-version coordination, live routing or production restore.

### Shared offline metadata and read-only replica diagnosis
- One anchored_git.py for both checkpoint and technical config; two stop proofs and exact manifest, native Git transaction, safe operation-specific error codes. diagnose_replicas.py compares two isolated full scans to the independently current anchor, uses native ancestry, classifies equal/unreplicated/replicated candidate/blocked, never mutates refs or authorizes activation. PR #44 CI 46428245602 7/7, four real Git diagnosis tests and all native recovery fixtures passed. See recovery-runbook.md and ADR-0002.

### Maintainability is an MVP release gate (ADR-0002, owner reaffirmed 2026-11-30)
- [ ] Every essential flow has one clear entry point, named stages and standard native commands where sufficient; duplicate and obsolete paths removed or explicitly justified.
- [ ] Operator can locate relevant code, reproduce a failure and interpret its stable, secret-free diagnostic without AI, using repository docs and a disposable fixture.
- [ ] Operator independently performs the recovery drill from diagnosis to validated role staging and safe cutover, including failure/retry cases, without relying on an AI-generated ad hoc command; record actual evidence before MVP release.
- [ ] Review each implementation PR for simplification, diagnosis and remaining limitations; no new component without a concrete failure case and no post-MVP deferral of essential maintainability.
- Evidence so far: PR #44 CI 7/7, common native metadata transaction and read-only diagnosis, PL runbook. The operator drill and full production path have not yet been completed.

### Explicit reviewed unreplicated candidate staging (development)
- Reuse diagnosis and existing native stage_rebuild. Default is read-only; stage only to a new isolated directory with matching reviewed snapshot/candidate digest, one exact anchored replica and one append-only ahead. No force, no overwrite of either input, protected roots unchanged, current witness and refs rechecked after copy. Divergence, stale review, reused/overlapping path and witness changes block. Both original copies remain. Test real Git/opaque blobs in both directions and interrupted post-copy validation; first #45 safety step PASS. Existing mTLS status now includes exact refs, trustDigest and retentionDigest (no raw retention records); require projection in client, test real mTLS with signed fixture state and real Git, retention-only invalidation and missing fields. PR #45 merged after CI 46431680622 7/7, real mTLS and Git staging passed. Not a commit of witness, activation, mount binding, reconciliation of uncommitted Sync data, or safe retirement. Temporary staging capacity only.

### Preserve uncommitted stopped Sync ciphertext (development)
- Extend the existing CLI and raw worktree verifier; no new service, permanent copy or separate protocol. Digest pins reviewed Git/witness context; capture only when Sync has a safe latest history, never History-only ahead/divergence. Native git add in a fresh staged copy, exact raw hashes, append-only main (prior bytes/deletions preserved in Git history), all other refs unchanged, root native marker excluded separately; unknown technical paths and special files block. Original repo/index/worktree unchanged except possible read atime. Result explicitly nativeIndexVerified=false, activationAllowed=false. Real Git regression for changed/deleted/raw bytes, unsafe paths, unchanged tree and mutation; native stopped receiver fixture now begins with uncommitted data and then preserves through real Git/age/checkpoint/reconnect. PR #46 merged after CI 46439802179 7/7, native stopped receiver capture, checkpoint and stale reconnect passed. Not proof of legitimate data, mount binding, crash-consistent native capture or production reconciliation/cutover.

### Shared mount and stopped-role preflight
- Reuse startup_mounts parser and exact mount validation in host LVM checks and both pod startup checks; reject nested/stacked mounts, including same-device bind. Compare complete mount observations within each namespace, stage runner verifies mnt_id on pinned directory FD and rechecks before receipt. Common local tree checks reject symlink/special/external entries in staged repo and role state. History host/pod check clean stopped SQLite via native integrity_check and minimal Gitea table presence, no WAL/SHM/journal ignored, no creation or repair. PR #47 merged after CI 46456852341 7/7; real Linux/LVM nested bind fixture, rebuilt Gitea DB and regression cases passed. This is not a full native Sync index validation, provider independence proof, new enrollment, routing, activation or retirement.

### Native checkpoint startup binding (development)
- Existing host publisher validates exact current enrolled OPEN witness and full Git, decrypts generation-bound checkpoint using shared read_at_anchor (frozen load unchanged), checks archive structure/limits and native index DB presence, exact restored home/marker and live metadata/raw hashes, then rechecks mount and current witness. Existing root-owned startup record has only three digests and engine version, never key or decrypted archive. Required pod preflight compares actual binary version, exact checkpoint state plus raw anchored Git, marker excluded only from Git scan and verified separately. Old or missing checkpoint blocks. Atime intentionally ignored; no extraction by validator. Limits 32 MiB compressed/128 MiB expanded/20k entries/4 MiB metadata; extra one-shot file scan budget. First run 46661330765: Git/age and host tests passed; the previous real strict-startup fixture expected identity-only restore to start and was rejected by the new mandatory checkpoint record. Updated that fixture to explicitly assert rejection, then exercise the real encrypted Git/age and signed permit path with synthetic SQLite state (the native reconnect fixture uses real Syncthing state). Second run 46661709342: strict startup fixture, real Git/age and safety passed; real native reconnect blocked with checkpoint_home_mismatch before start. The fixture restores exact ordinary mode bits after the safe TAR data filter (which normalizes permissions), verifies the original source against the archive and reports synthetic mismatch counts without exposing paths. No relaxation of validation. PR #48 merged, CI 46662151779 7/7, real native checkpoint and reconnect passed. No production capture/restore, semantic native DB attestation, arbitrary dirty restart, enrollment, routing or activation proof.

### Native checkpoint restoration in existing repair staging
- Reuse the bounded checkpoint parser and Git checkout/raw verifier in sync_state, wired to stage_runner after recorded repair receipt, exact signed current anchor and both stop proofs. All three inputs required (inventory, one-shot key, exact engine version). Fresh isolated paths, explicit regular member writes, no extractall or overwrite, fsync before ready marker, exact raw bytes/modes/mtime and native state verification, repeat verification on retry and recheck witness/mount. Real reconnect uses same restore function; separate fixture verifies age-bound repair restore and corrupted retry rejection. PR #49 merged, CI 46695526358 7/7. No production capture, native semantic proof, separate sync-live promotion, enrollment/routing/activation, scaling beyond current limits or retirement.

### Stopped native checkpoint capture (development)
- Existing sync_checkpoint.py one-shot trusted host CLI, independently pinned old Sync LVM inventory, machine identity, current signed freeze + namespace marker, both stop proofs, exact current anchored isolated bare Git. Source RO whole filesystems on read-only LVs with activation skip, no nested/alias mounts; pinned descriptors and repeated checks. Shared bounded capture_archive validates and packs only native home/marker and metadata/raw hashes, not user ciphertext, never writes unencrypted archive to disk. Git raw-byte verifier, config/identity/version checks, pre-CAS state/mount/witness recheck, no acknowledgment, activation or deletion. Real native fixture uses same capture function with synthetic stop guard; PR #50 merged; CI 46723913508 6/7, capture/restore/reconnect and real RO LVM mount/alias and mutation/limits tests passed; final images job failed on optional LFS emulator smoke test. No production remount/freeze orchestration, dirty crash consistency, semantic native DB proof, scaling, dual write/ack, routing or retirement.

### Reviewed checkpoint replication and frozen anchor (development)
- Two isolated bare copies, exact current frozen witness and reviewed full refs digest; only direct tenant child and checkpoint blob may change. Decrypt and validate prospective generation, fetch object with no ref update, native CAS of tenant plus verification of other refs, full scan and decrypted payload comparison; retry exact candidate, reject divergent target. Existing scoped mTLS witness API exposes frozen-anchor-challenge and frozen-anchor-commit with required reviewed digest and distinct signed replica proofs, preserving freeze and retention transaction. No activation/permit/source deletion. Native integration exercises actual Witness and real independent Git scans/keys with synthetic stop evidence, rejects one-copy anchor, stale review, divergent replica and replay. No production physical binding/remote transfer or new services, no chunking or cutover. PR #51 merged after exact-head CI 46727078365 7/7, including native checkpoint replication/frozen anchor/reconnect and LFS smoke PASS. LFS smoke test pipefail/grep early-close hypothesis addressed by consuming full output; successful rerun does not establish the original cause conclusively. No LFS dependency for MVP.

### Combined stopped ciphertext and checkpoint candidate (development)
- Explicit --preserve-uncommitted reuses native Git staging/raw verification on an exact anchored isolated bare copy and existing trusted RO host capture. Prepare the main commit as an object, verify its bytes while the real main ref stays pinned; publish main and tenant checkpoint together in one native CAS, other refs unchanged. Replicate both changed commits in one transaction, accept only direct append-only main and tenant children, exact reviewed digest and current frozen state. Default capture remains strict. Native reconnect fixture now tests default rejection, changed guard without published refs, combined candidate with original copies intact, divergence, retry, independent signed anchor and stale-peer reconnect in one generation. Initial head fd0e8bfc0d5eb200d646cdd398afe90f78f89bed: encrypted native reconnect step PASS in run 47106890647; further tests add real Git lock rejection at source and target plus strict unchanged-main replication. Shared publish_existing_refs now used by both capture and replication. Native prepare failure is all-or-none; crash/power-loss atomicity or concurrent-reader atomic visibility are not claimed. PR #53 merged at 63cbdf5839a18049bf4812eaff4c8c9fe43827d5 with final CI 47107499974 6/7: encrypted native reconnect failed at initial git fsck with exit 8 when the lock was installed before capture. The follow-up moves real lock injection to the native transaction boundary (without mocking Git execution), checks one transaction attempt, and adds both mixed-ref interruption cases, which must block load and replication without modifying refs or witness. Root cause of fsck exit 8 not independently confirmed; early lock is a plausible explanation. Full fsck stays mandatory. Git failure traceback now suppresses chained command arguments; regression checks no private path in formatted exception. Follow-up PR #54 merged after CI 47109292507 7/7, including native lock/mixed-ref cases and encrypted reconnect. No proof of semantic crash consistency, independent physical providers, production mount/remount, cutover or authorization to acknowledge/delete source.

### Native process crash and SQLite sidecar recovery (development, idle SIGKILL verified)
- Shared archive parser rejects orphan/directory SQLite sidecars, never deletes or opens source databases for write. Explicit nativeIndexVerified=false in candidate, replication and staged restore reports; structural/byte validation is not semantic approval. Separate network-none native Syncthing test uses real SIGKILL after idle/deletion, both clients stopped, same encrypted dual Git/witness/restore path, compares original home digest throughout and requires exact versions/tombstone plus stale reconnect. Real SQLite child exits with committed WAL, restored isolated copy must read committed row via native integrity check; source digest unchanged and orphan/directory cases refused. Existing clean tests remain. First head c1b165fcdf550c1d2fa6c9633d030a45a3453600, CI 47111614510: real Git/age storage incl. SQLite WAL and clean encrypted reconnect passed; SIGKILL capture/dual Git/restore passed but old-home digest changed before restart, failing the test. Suspect surviving worker after killing the monitor (not proven). Follow-up starts every fixture device in a private process group, kills all members, waits until no non-zombie member remains, retains original digest assertions and cleans up the whole group. Final #55 head dbf432b5d78d10fdcb5c6bf728a2ef7471ccdb58, CI 47112122671 6/7: checkpoint_home_mismatch at pre-CAS recheck after group kill. Merged main 4c2cb82e2a5438b564bc515400037e7791054785, CI 47121962975 6/7: crash capture/dual Git/restore and exact native live/tombstone passed, but restarted receiver exited after API port 23000 was already in use, before stale-peer reconnect. Follow-up runs only crash receiver as direct worker using pinned v2.1.7 STMONITORED=yes, requires one worker at kill, separately checks /proc home arguments and both TCP ports before reuse/capture, and counts changed/missing/added native DB/sidecar/other entries on failure. Real child and listener guard regressions added to fixture; existing native digest checks unchanged. Cause of original home changes not established. PR #57 merged at 4645e0a30d8ac9035b469e3ac83bea23d96ed154; CI 47122832062 seven jobs reported success, images log explicitly confirms shutdown=sigkill, liveVersions=1, deletionTombstones=1, stalePeersReconnected=1, activationAllowed=false. No proof of crash during active write, power failure, physical provider fencing, production recovery or activation.

### Separate native-home and encrypted live filesystem restoration (development)
- Extend the existing restore_checkpoint_tree, not a second restore protocol. Separate destination parents must be disjoint, canonical and on distinct filesystem devices; new paths only, no overlap with Git. Independent conservative native-home and live Git/marker/metadata capacity checks must both pass before either tree is created; fsync both parents. Existing single-volume staging still supported. Real Git/age storage test rejects same-device split, repo overlap and occupied destination. Existing native crash fixture now runs on two real tmpfs mounts, injects only independent insufficient-capacity observations, then performs real capture, dual Git, restore, exact native index and stale reconnect. Original native home, ciphertext tree and marker preserved. PR #58 merged after CI 47131046587 7/7; actual two tmpfs capacity refusals, restoration and idle SIGKILL stale reconnect PASS. No mount action, permanent copy, ready marker or activation. Distinct st_dev is not PVC/LV identity proof; stage_runner still uses the existing single authorized mount. Next: independently pin both target PVC/LV identities to the frozen repair and integrate split staging, without adding a resident service.

### Paired static repair allocation (development)
- Existing allocator derives split from enrolled Sync PVC set, validates exact original claim UIDs, selects distinct eligible static PVs on the same replacement node before requesting either claim; names retain the primary incident digest and add -live. Re-read both bindings/health, witness epoch/generation and immutable pair before attaching targetPvcUid and targetLivePvcUid together in existing witness freeze CAS. Reject old UID, alias, retarget, partial/mismatched plan and conflicting PV; preserve partial claims after lost response and wait for capacity, no delete/PV mutation. Existing single-volume development and History retain same path. Admission only permits -live for Sync. Real kind binder fixture now exercises both claims and immutable annotations; synthetic allocator and real witness signature tests exercise no capacity, lost reply, partial binding and immutable pair. PR #59 merged after CI 47299520008 7/7, real kind paired binding and admission PASS. No activation, no new resident service or persistent data copy.

### Paired physical staging and checkpoint placement (development)
- Existing stage guard requires the independently supplied live inventory when allocated pair is present, checks exact frozen plan, both PV/PVC and LV UUIDs on same host, distinct whole ext4/XFS devices and mount IDs without aliases; rechecks witness. Existing runner pins both directory FDs and locks, checks before writes and receipt/after restore, never mounts or activates. Recorded Git receipt remains primary; schema 3 local ready binds live UID and both attempt trees. Retry verifies both trees and refuses partial or mismatched state. Real loop-backed LVM pair guard and Git/age split placement tests plus negative FD guard tests passed in PR #60, CI 47309896292 7/7. No native index semantic attestation, production fencing, replacement enrollment, provider independence or cutover.

### Integrated native recovery on paired LVM (development)
- Extend the existing SIGKILL/stale-peer experiment, not a second restore implementation. New storage-lvm CI step extracts the pinned Syncthing binary from the existing image, runs in a private Linux mount/network namespace with loopback only, provisions two disposable ext4 LVs, real witness repair challenge/attestation/ticket/receipt, actual mTLS upload-pack, stage runner and retry with both mount guards. Native identity checks are not mocked. Only after non-activating verified staging, bind the restored files to the native fixture path and reconnect the stale synthetic peer; preserve old home/live/marker and exact live version/tombstone. Kubernetes allocation/PV API observations and stop proofs are synthetic, source Git is a stable fixture not a proven physical RO mount. No production enrollment, activation, real provider fencing or power-loss claim. PR #61 merged after exact-head CI 47322176030 7/7.

### Read-only paired checkpoint re-verification before replacement enrollment (development)
- Existing stage_runner --verify-prepared-sync requires the paired physical guard, existing locks, recorded receipt and complete schema 3 checkpoint; uses the same scrub, checkpoint and native Device ID checks with repeated witness/mount observations. No target signing key required, no new ticket, receipt, restored trees or ready marker, no writer enrollment or permit. Native paired-LVM fixture verifies successful retry and missing-ready refusal without mutation; PR #62 merged after exact-head CI 47332691717 7/7. No new service, permanent copy or guarantee of native index semantics.
