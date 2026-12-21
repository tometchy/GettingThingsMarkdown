# Recovery witness (reference implementation, not live fencing)
Independent trust domain, separate from A and B, only recovery metadata.
No tenant contents, no storage credentials, no third persistent data copy.
Run Python 3 + OpenSSL with a root-owned private 0700 state directory,
separate pinned Ed25519 keys for witness and each replica agent, config
managed by trusted provisioning. Config schema:

    {"tenants":{"gtm-<32 hex>":{"sync":{"cloud":"a","publicKey":"/keys/a.pub","sourceUrl":"https://a.internal/repo.git"},"history":{"cloud":"b","publicKey":"/keys/b.pub","sourceUrl":"https://b.internal/repo.git"}}}}

Do not place the witness key or the independent replica evidence keys in
tenant workloads. Commands in server/integrity/recovery_witness.py:
explicitly initialize each new tenant offline exactly once; challenge anchor; collect replica_evidence.py attest on stable snapshots in
both clouds; anchor with both signed files. A challenge is single-use,
time-bounded and bound to the previous generation/ref map. Both agents
verify full Git and append-only ancestry. Non-head refs cannot be rewritten
or removed. No purge support. The witness serializes each tenant transition
with flock, atomic file replace and fsync of file and directory, and signs both the
monotonic generation record and complete witness metadata state. Reads verify
signatures, generation/ref digest and configured trust fingerprints; trust
changes require an explicit future protocol, not silent key replacement. Ref maps are metadata only. No implicit
reset on missing or invalid state. Reinitialization is an offline privileged
provisioning action and still requires an independent watermark in production. Restore from an old witness backup is not safe:
independent anti-rollback storage/watermark and HA remain required.
 
For repair: challenge repair --target-role sync --target-pvc <uid>;
collect signed history evidence matching the anchor; start-repair; ticket
<operation> <new-output-directory>. The ticket matches authorized_rebuild.py
and pins all refs and target identity. Staging must occur on a verified
new volume, never an existing live repo. The target trusted agent signs
the receipt after independently verifying its provenance. The witness
requires physicalScrub=true and matching ticket digest/identity. It records
staged_verified, never activation. Repeated issue always returns the same ticket, even after expiry. Expiry
is not proof that a running transfer stopped. A new attempt or abort after
issuance requires fresh signed target evidence that the expired attempt is
stopped and isolated (retire-attempt). A completed attempt can still submit
its signed receipt; staged_verified never authorizes activation. The trusted
target must actually establish stop/isolation before signing; no automatic
provider fence is inferred. The CLI and optional private mTLS API are for trusted orchestration; actual
agent authentication channel, external monotonic watermark,
automatic ticket worker or storage/job binding yet. A ticket expiry governs
start, not guaranteed termination of an in-flight rebuild. Do not activate
or reuse a staging target while a job may still be running.
 
Challenges permit up to 48 hours for a complete scan on a stable snapshot;
submitted evidence must have completed within the last 24 hours. These are
initial budgets to benchmark under real load, not a measured 24/48h SLO. The witness deliberately
freezes generation advancement during active repair (not actual writers).
Actual writer enforcement, quorum during partitions, independent retention,
provider fencing, stable snapshot, correct full-Git branch consolidation,
and verified cutover are still mandatory. This CLI does not authorize writes
or make the service production ready.

## Private network API
Build server/recovery-witness/Dockerfile and deploy only in the independent
trust domain, not alongside tenant data. Mount the private persistent state
(0700 UID 1000), config/public keys, witness Ed25519 private key and separate
TLS certificate/key/client CA. The API defaults to loopback, bind to a private
interface only after firewall approval. TLS 1.3 and mutual certificate
authentication plus exact SHA256 DER coordinator certificate allowlist are
required. No public ingress or general admin API. POST /v1/recovery supports
status, challenge, anchor, start-repair, ticket, receipt, retire-attempt, abort; never
initialize or activate. Use witness_client.py with a pinned server CA and
coordinator cert/key. API cert holder still cannot forge either replica's
independent evidence. CI tests real TLS with approved and unapproved certs.
No remote provisioning or automatic HA deployment is performed.

## Trusted staging runner
stage_runner.py connects via mTLS, obtains the current witness repair/ticket,
checks independently supplied tenant/generation/PVC UID/role/cloud, uses a
verified separately provisioned mount (real mountpoint + expected device
major:minor + restrictive owner permissions), and locks the staging root.
It rebuilds into a unique attempt directory, runs physical scrub, signs and
submits a receipt. If submission fails after completion, a repeat on the
same attempt re-verifies all staged data before signing again, even after
expiry. An expired ticket cannot begin a new fetch.
Incomplete staging is never overwritten; retire the old attempt with
verified target evidence before separately authorizing another attempt.
The trusted host must provision the physical PVC→LV association; the worker now
independently verifies this association against the active allocator/witness
binding and actual LVM device before execution and before signing a receipt. The target signing
key and mTLS credentials belong to a trusted host/repair service, never a
normal tenant pod. No Kubernetes write permission, no activation. Do not
reuse the volume until any old job is stopped/fenced. Real Git and OpenSSL
CI fixture simulates interrupted receipt delivery and verifies restart.

The development host staging CLI now requires --binding-inventory,
--storage-inventory, --repair-class and --kube-endpoint/--kube-ca/--kube-token
in addition to its existing witness identity, operation and credentials.
The former manually supplied --mount/--mount-dev shortcut is removed.
Install with both server/integrity and server/storage-controller on PYTHONPATH.
Independent root-owned binding inventory:

    {"tenant":"gtm-<32 hex>","role":"sync","incident":"<ID>",
     "machineId":"<32 hex>","nodeName":"<node>","pvName":"<PV>",
     "pvUid":"<UUID>","pvcUid":"<UUID>","mount":"/managed/spare/slot",
     "vgName":"gtmd-pool","vgUuid":"<LVM UUID>","lvUuid":"<LVM UUID>"}

The host must independently prepare the exact LV, name pvc-<PVC UID>,
owner tags and mounted ext4/XFS path; no implicit formatting, rename or
mount action. Use the gtm-repair-stage service account from the optional allocator chart
(short-lived TokenRequest; no claim creation or mutation), and private
witness/target signing keys.
The CLI currently runs on trusted root host because LVM inspection needs
privileged access; production privilege separation and hardening remain
required. Reuses allocator inspection in read-only mode, so actual bound
PVC/PV, current freeze and fresh healthy target node/disk must still match.
The original enrolled PVC must remain present. A held directory FD prevents
ordinary unmount during execution, and device/inode/mount binding is checked
before any writes, before rebuilding and before submitting receipt. Unknown
root contents block; only empty lost+found, lock and exact operation attempt
directories are permitted. No cleanup of unknown data. Lazy unmount or
malicious root is outside this guarantee. This gate is not a cutover proof.

## Consensus metadata backend (optional)

For distributed operation use an independently provisioned three-member
etcd cluster, one voting member in A, B and the independent witness failure
domain. Store only signed recovery metadata under /gtmd/recovery/v1/;
no Git objects, data files, keys or third data copy. Configure mutual TLS
for peers and clients, encryption/permissions and a prefix-scoped read/write
identity for witness API; deny all other access. Use --etcd-config together with --watermark-dir (see below) instead
of --state-dir with JSON:

    {"endpoints":["https://etcd-a.internal:2379","https://etcd-b.internal:2379","https://etcd-w.internal:2379"],"ca":"/tls/ca.crt","cert":"/tls/client.crt","key":"/tls/client.key"}

The v3 gateway client uses linearizable range and transaction compare of
mod_revision; concurrent witness transitions cannot overwrite newer state.
A failed/ambiguous transaction is not replayed blindly. Read current state
before retrying. No quorum means no new decisions. Max signed value 512 KiB;
large ref sets fail closed pending measured metadata design. Local backend
is for testing/one authority only. CI launches three real etcd members,
races CAS and witness challenges, stops two members, verifies minority
cannot read/write, restores quorum and compares state. HTTP is accepted
only through explicit loopback test mode, not CLI production config.
Real multi-cloud mTLS/IaC, peer latency and failure-domain validation,
external anti-rollback watermark after full cluster restore, writer
enforcement/fencing and independent retention are not yet complete.

## Writer freeze and short-lived permits (opt-in)
Offline enroll-writers binds both roles to exact pod, all PVC and node UIDs. The
trusted host agent signs renewal requests with its role key and publishes
witness-signed 60s permits in a host-owned directory, mounted read-only at
/run/gtmd-writer-fence with pinned witness.pub. Renew every 10–15s, not via
slow Kubernetes Secret refresh. The data image uses GTM_WRITER_FENCE_MODE=required,
GTM_FENCE_TENANT, GTM_FENCE_POD_UID, GTM_FENCE_PVC_UIDS (comma-separated all data PVC UIDs), GTM_FENCE_NODE_UID;
the guard must be PID1 in an unshared container PID namespace. Default
development mode preserves legacy behavior and is NOT production fenced.
No deployment automatically sets these variables yet. Provisioner must
verify exact mount and identity and forbid override/bypass/exec and shared PID.
Freeze-writers advances epoch atomically and denies renewals. Both roles must
provide signed stop/isolation evidence after all prior permits expire plus
clock-skew allowance. A stopped pod status, elapsed lease or deleted API
object is NOT by itself proof of actual isolation. Trusted host or provider
adapter must establish runtime stop, revoked write access and isolated volume.
Only then can an enrolled tenant proceed to a repair challenge. The source
must be served by a separately authenticated read-only snapshot endpoint;
normal Gitea/Syncthing writers are stopped. The endpoint is implemented below;
production snapshot provisioning and durable isolation evidence remain open. No release/unfreeze
or replacement writer activation. cutover-status lists mandatory blockers.

## Read-only recovery source
Trusted host service recovery_source.py serves a verified stable snapshot
through HTTPS Git upload-pack only (/repo.git). Require a read-only mount,
exact refs manifest, signed generation anchor from witness, pinned witness
public key and independent target client TLS certificate fingerprint.
No receive-pack or web UI, no Git private data beyond the authorized repo.
Configure sourceUrl in witness trust provisioning to this endpoint, not an
unavailable stopped Gitea. TLS client cert/key/CA passed to the staging Git
process through GIT_SSL_CERT/GIT_SSL_KEY/GIT_SSL_CAINFO from a trusted host.
Service must be isolated and launched only after verified source selection;
source must be the existing replica or a transient filesystem snapshot of
it, not a third persistent data copy. CLI verifies read-only mount and exact
refs; it does not mount disks or prove physical isolation. Tests use a
stable disposable repo and real mTLS Git fetch, not a real provider mount.

## Restartable orchestration
recovery_orchestrator.py reconciles one immutable incident in the witness.
plan-repair atomically freezes enrolled writers and pins target role, NEW
PVC UID, anchor and generation. The orchestrator accepts fresh trusted stop
proofs, waits for both, issues or resumes a signed source challenge, consumes
source evidence and creates/reuses a durable staging operation. The separate
stage runner fetches the signed ticket and submits its receipt. Later calls
report staged_verified with cutover blockers. Pass challenge-output to write
private challenge metadata; ordinary status logs omit refs. No automatic
allocator/host fencing evidence collection, staging Job scheduling, live PVC
changes, unfreeze or provider API operations. The controller is not yet wired
to this orchestrator; run only in trusted test/orchestration environment.

The read-only recovery_binding.py inspector derives writer identities from
all PVC references (including sync-live where present), exact bound claim/PV
UIDs, node inventory and separate clouds. It validates an already allocated
new bound Retain PVC on a different healthy node in the same cloud, with
compatible storage class/mode/capacity, no references by tenant pods.
This is API-level validation only, not actual mount or physical isolation.
Needs read-only scoped pod/PVC API access; does not allocate or mutate.


## Host runtime observation and scoped stop

The independent witness now exposes resume-freeze through the existing
pinned mTLS API; the immutable signed challenge can be fetched after an
orchestrator restart. Use --freeze-output with recovery_orchestrator.py
to export it privately (not the separate repair scan challenge).

Install server/integrity/host_runtime_fence.py and its existing Python
dependencies in a root-controlled directory on the actual Linux node.
Use crictl at /usr/bin/crictl with the local runtime Unix socket. The
root-owned inventory file (not writable by group or others) must be
provisioned independently of tenant pods. Example schema (actual UUIDs,
not names; replace placeholders with independently verified values):

    {"tenant":"gtm-<32 hex>","role":"sync",
     "identity":{"podUid":"<UUID>","nodeUid":"<UUID>","pvcUids":["<UUID>"]},
     "devices":{"<PVC UUID>":"8:1"}}

Map ALL data PVCs to actual filesystem device major:minor on this boot,
including sync-live. The collector does not derive physical identity or
verify this mapping against Kubernetes/provider inventory; use it only
after the trusted host provisioner independently verifies the binding.
Shared filesystems conservatively report every potentially writable mount
of the mapped filesystem, including unrelated tenants. Device numbers
are not persistent identifiers. No support for virtual/anonymous
filesystems whose device major is zero.

    python3 host_runtime_fence.py --inventory /etc/gtmd/writer.json \
      --freeze-challenge /run/gtmd/freeze.json \
      --witness-public /etc/gtmd/witness.pub \
      --cri-socket /run/containerd/containerd.sock

Default is read-only. --stop-enrolled is an explicit development-only
operational action: after the signed challenge's not-before deadline it
calls CRI StopPodSandbox on exact enrolled sandbox IDs only, never on a
replacement UID. It does not delete the Pod/PVC or stop unrelated
tenants. Run only after checking that the signed freeze is the current
incident and the node identity is correct. The collector reads the local
CRI twice around the kernel sample, counts non-exited containers,
matching pod cgroups and all visible mount namespaces, and flags
potentially writable mounts (including ro bind mounts on rw superblocks).
Unknown runtime state, orphaned containers, malformed inventory, failed
CRI requests and inaccessible process observations fail closed.
It emits aggregate counts, no raw mount paths, file names or container IDs.

The resulting writer_runtime_observation is deliberately NOT a
writer_stopped attestation: stopEvidenceEligible=false and
activationAllowed=false even when every observation is clean. No private
key is accepted. CRI stop does not prevent kubelet recreation; proc
sampling cannot prove absence of detached mounts, raw-device writers,
unreachable hosts or future writes. Independent durable restart
prevention, actual physical binding and storage isolation, and trusted
provider fencing are still needed before the role agent may sign stop
evidence. Do not translate this report into the existing stop proof.
Tests cover signatures, identity, runtime races, actual /proc mountinfo,
and a real CRI sandbox stop in disposable kind. CI results must be checked
before declaring the integration verified.

Writer guard now uses Linux CLOCK_BOOTTIME for lease expiry across host
suspend; a resumed process may still run before the next supervisor
poll. This is not a replacement for external host/storage fencing.


## Kubernetes admission barrier (development, no release path)

Install the optional Helm writerFence.enabled=true policy and its Deny
bindings on Kubernetes >=1.30 before granting any actor RBAC. Provision
one independent service account per tenant in the configured chart system
namespace, named <tenant>-fence, using namespace_fence.actor_manifest().
It grants only GET/PATCH of that exact Namespace resource name; no pod,
PVC, PV, policy, secret or RBAC writes. Use short-lived TokenRequest
credentials outside tenant pods. Do not give tenant users token creation
or service-account impersonation permissions in the system namespace.
The actor can cause denial of service to its tenant if compromised, but
cannot remove the marker or activate a writer. CEL does not verify the
witness signature; the trusted actor does. A cluster administrator who
can remove admission policies remains outside this guarantee.

Install server/storage-controller/namespace_fence.py and kube_client.py
with the existing server/integrity Python modules on a trusted coordinator
(PYTHONPATH must include both directories). The inventory is independently
provisioned and pinned to the real Namespace UID and local role's enrolled
pod/node/PVC identities:

    {"tenant":"gtm-<32 hex>","namespaceUid":"<UUID>","role":"sync",
     "identity":{"podUid":"<UUID>","nodeUid":"<UUID>","pvcUids":["<UUID>"]}}

The adapter fetches the CURRENT signed freeze from the mTLS witness,
validates the signature and identity, then compares Namespace UID,
resourceVersion, and phase. Read-only by default. With explicit
--apply-development-freeze it dry-runs a malformed marker write and
requires the exact expected admission denial (generic 403/422 is
insufficient), then installs gtmd.io/freeze-digest with JSON Patch CAS.
Reconciliation is idempotent; different marker, missing policy, missing
namespace, CAS conflict or unavailable witness block the operation.
On both clouds apply against each independently provisioned namespace
and role. This is an explicit development operation, not yet automatically
called by the incident controller.

The marker is immutable, including for the actor; namespace delete and
finalize are denied. The dedicated actor cannot modify unrelated
annotations, labels, status or namespace spec. Frozen tenant namespaces
deny new pods (any name/label), pod updates including ephemeral containers,
binding, resize, new/changed/deleted PVCs, and pod exec/attach/portforward
connections. Pod deletion and pod/PVC status updates remain allowed.
No in-namespace staging Job is allowed: later use the separately trusted
host runner or another explicitly isolated staging location. Allocate the
replacement claim before freeze. No release/unfreeze mechanism exists yet.
Never remove a production policy binding to bypass the barrier.

This is admission-level prevention, NOT physical storage fencing.
API-server caches, already admitted requests, kubelet restarts of existing
containers, existing exec connections, static pods, host root/raw device
access, an unreachable cluster and rollback of its datastore are not
covered. Marker presence and marker-policy dry-run do NOT prove the
workload policy is currently enforced on every API server. The adapter
always reports workloadAdmissionVerified=false, stopEvidenceEligible=false
and activationAllowed=false. Durable host/provider isolation is mandatory.
Existing CRI collector --stop-enrolled now additionally requires
--witness-endpoint, --witness-ca, --witness-cert, --witness-tls-key and
compares the challenge against the current online witness freeze before
requesting a stop. This still cannot prove physical isolation.

CI tests real Kubernetes admission with an enrolled disposable StatefulSet,
real witness signatures and a scoped service account token, attempts
alternate pod access to the old claim, tests immutable marker and
cross-tenant isolation, and verifies StatefulSet recreation rejection.
These are development tests, not production multi-cloud proof.


## Experimental per-PVC LVM isolation (development only)

Local PV directories on a shared filesystem cannot be individually fenced
by making the whole block device read-only: that affects other tenants.
This candidate backend requires a dedicated **linear, single-segment LV per
PVC**, on an independently provisioned shared storage VG. It is not a choice
of final storage filesystem, nor a migration of existing volumes. No thin
pools, snapshots, RAID/cache, multi-segment or shared tenant LV supported.
Each LV is named pvc-<PVC UID> in a gtmd-<pool> VG and tagged
gtmd.tenant.<tenant>, gtmd.role.<role>, gtmd.pvc.<PVC UID>. Provisioning must
independently pin VG and LV UUIDs, machine-id, Kubernetes Namespace UID and
all enrolled PVC/pod/node UIDs in root-owned inventory, and verify the
actual PVC to LV/filesystem/mountpoint relationship. That provisioning and
mount lifecycle is not yet implemented; tags alone are not proof of ownership.

Install local_lvm_fence.py and existing integrity/storage-controller
modules on the trusted host (PYTHONPATH includes both directories), LVM2
and crictl. Example inventory schema:

    {"tenant":"gtm-<32 hex>","role":"sync","namespaceUid":"<UUID>",
     "machineId":"<32 hex>","identity":{"podUid":"<UUID>","nodeUid":"<UUID>",
      "pvcUids":["<UUID>"]},"volumes":{"<PVC UID>":{"vgName":"gtmd-pool",
      "vgUuid":"<LVM UUID>","lvUuid":"<LVM UUID>"}}}

CLI requires root, root-owned non-writable trust files, private token/key,
local CRI socket, witness mTLS credentials and pinned signing public key,
Kubernetes CA/endpoint and token with GET on exactly the tenant namespace.
No kube writes. A host lock excludes concurrent local adapter invocations.
Read-only by default; explicit --apply-development-isolation only on an
approved disposable host. Fetch the current signed witness challenge and
matching immutable namespace marker before each transition; wait out all
prior writer permits. Read LVM metadata and match the exact device-mapper
UUID in sysfs, not an unstable major:minor alone. Require all enrolled
volumes, no live or replacement writer, no process, no mount in visible
namespaces, no open LV and no stacked holder. No forced/lazy unmount and
no automatic removal of a live mount. Existing host filesystem mount must
be cleanly unmounted through trusted lifecycle; busy/unreachable/unknown
state blocks. Never unmount a shared host disk.

Persist read-only LV permission and activation-skip flag via lvchange
with exact VG/LV UUID/name selection, then deactivate and verify metadata
and absence of device-mapper mappings. On partial failure do not undo
restrictions; re-read and retry idempotently. Explicit root override can
reactivate the LV, but persistent read-only metadata remains unless root
changes it. Normal activation should respect skip; verify this in CI.
Reference: https://man7.org/linux/man-pages/man8/lvchange.8.html and
https://man7.org/linux/man-pages/man8/lvs.8.html .

This only protects a specific locally reachable, correctly provisioned
device under the trusted-host assumption. It does not prove durable
provider fencing, rollback resistance of LVM metadata, protection against
raw access to the underlying PV or privileged host/cluster actors, or
prevent empty directory fallback if mount lifecycle is misconfigured.
Neither a namespace marker nor clean CRI sample proves those properties.
A healthy source still needs a separately authorized read-only export
lifecycle; do not apply this adapter to it expecting the existing export
to remain online. There is no unfreeze/activation operation. The adapter
always returns stopEvidenceEligible=false and activationAllowed=false;
never feed this observation to confirm-writer-stop as a stop proof.
CI loop devices are not physical hardware or a two-provider test.


Pre-enrollment read-only lvm_mount_binding.py checks the actual API
Namespace/node/pod/PVC/PV identities, exact Retain local PV path
<managed-root>/<PVC UID>, hostname affinity, RWO Filesystem mode,
non-privileged pod with expected claims, and the actual host mountinfo
entry plus stat.st_dev against the LVM device-mapper identity. Reject
missing/stacked/subdirectory mounts, read-only filesystem and parent
filesystem fallback. Currently candidate ext4/XFS only. No mount creation,
no enrollment action. CLI takes --inventory, --node-name, --mount-root,
--kube-endpoint, --kube-ca, --kube-token. Root-owned independent
configuration and narrowly scoped read-only API credentials required.
Checks are repeated, not an atomic enrollment or runtime mount guard;
the caller must prevent changes during enrollment. Full provisioning
and enforced mount lifecycle remain open.


## Offline Sync state preparation (development, not cutover)

After a successful Git staging receipt recorded by the witness, rerun the
same guarded stage_runner with --sync-inventory and --sync-age-key.
Both files must be independently provisioned, root-owned and private.
Inventory:

    {"deviceId":"<original Syncthing Device ID>","folderId":"<expected folder ID>",
     "identityRef":"refs/heads/gtm-tenant"}

The old explicit refs/heads/gtm-recovery layout is also accepted ONLY
if the branch is included in the exact authenticated manifest. No
fallback to unanchored refs or a live remote. The archive must be the
age ciphertext identity.tar.gz.age at the selected committed ref.
The key is an infrastructure recovery identity, not a user encryption
password or vault key. Supply it only to a trusted one-shot host job.
Do not keep it in the long-lived tenant pod. The stage runner reuses its
current witness/PV/LVM/mount guard, open mount descriptor and lock;
requires the exact recorded ticket digest and local Git receipt, and
does not fetch another repository or start Syncthing.

sync_state.py scrubs existing repository.git, decrypts only the bounded
identity archive in memory, rejects unexpected/duplicate/link members
and invalid XML, verifies exactly one expected receiveencrypted folder
at /data/files and the original Device ID using the actual Syncthing
CLI (device-id, not serve). OpenSSL checks the certificate/private-key
pair. All restored identity files are mode 0600. Main is materialized
with a temporary Git index in sync-state/files and verified against the
anchored raw Git blob hashes. Reject unsafe tree entries, unexpected
technical paths and any mismatch. A completed marker permits an
idempotent full recheck; incomplete or conflicting state is preserved
and blocked rather than erased. No user ciphertext is decrypted.
The local marker is not witness cutover authorization. It is on the
primary staging mount in this development implementation; dedicated
sync-live provisioning, space validation, final placement/ownership,
index rebuilding in a fully fenced startup, and externally verified
activation remain open. Do not run Syncthing from this directory.
Physical retention and rollback protection are unchanged.

For the canonical Git layout set GTM_RECOVERY_LAYOUT=git-only explicitly
on Sync (legacy default until coordinated production migration). The
existing identity backup loop calls identity-backup-git.py instead
of creating the separate recovery/settings repository. It snapshots the
three files consistently, age-encrypts in memory to at least two distinct
recipients, commits identity.tar.gz.age and identity.sha256 to gtm-tenant
in the existing Git repository using a temporary index and CAS update-ref,
preserves other tenant metadata, retries non-force push even when unchanged.
No new loop, dual-write or extra repository. This is not automatic
migration of old branches, full tenant.json.age/vault provisioning or
a guarantee of latest configuration anchoring. Production must coordinate
all writers to gtm-tenant and verify the current committed state.
Reference: https://docs.syncthing.net/users/syncthing and
https://docs.syncthing.net/dev/device-ids.html .


## Strict Sync startup (development reference, not production activation)

GTM_WRITER_FENCE_MODE=required now runs sync_startup.py before any
mkdir, Git config/bootstrap/commit, mail/identity/commit loop or
Syncthing serve. Requires GTM_RECOVERY_LAYOUT=git-only and no LFS.
The existing PID1 lease supervisor must wrap the entrypoint. The new
check does not grant a permit or override the frozen witness.
Legacy development retains fresh initialization, but missing config
with a remaining certificate/key refuses regeneration.

Trusted root host runs sync_startup_record.py once before launch
(PYTHONPATH=server/integrity:server/storage-controller). Arguments:
--inventory (existing LVM binding inventory), --expected-identity,
--node-name, --mount-root, --permit-directory and existing kube/witness
CA, token/mTLS and signing-public-key arguments. Read-only default;
--apply-development-publish atomically creates startup.json, idempotent
only for identical contents. Use a fresh, independently assigned
root-owned directory per enrolled startup. Do not overwrite stale
records or bind private keys into the pod. Expected identity JSON:

    {"deviceId":"<expected original ID>","folderId":"<expected folder>",
     "identitySha256":{"config.xml":"<sha256>","cert.pem":"<sha256>","key.pem":"<sha256>"}}

Supply the hashes from independently verified provisioned or restored
identity, not blindly from the potentially faulty live files.
The publisher verifies actual named sync-data and sync-live PVCs,
mountinfo, LVM UUID/device, node/pod identity, current OPEN witness
enrollment and signed anchor, local refs digest and repeated samples.
It publishes only public metadata (no private key or plaintext content).
Mount the permit directory read-only into the container at
/run/gtmd-writer-fence, alongside witness.pub and renewed permit.json.

The pod checks exact two different ext4/XFS filesystem-root mounts
/data and /data/files against the host device numbers, rejects missing,
stacked and unexpected nested mounts, verifies root-owned read-only
trust mount, signed permit/epoch, signed anchor and all refs including
the four required branches and HEAD=main. It verifies exact expected
identity bytes, receiveencrypted folder, actual Device ID and matching
certificate/private key, then existing worktree_integrity.verify checks
all ciphertext blobs and Git. Recheck identities, mounts and permit
before returning. Required mode refuses missing repo or identity rather
than initializing. The preflight itself performs no writes to tenant
storage and is not an independent activation authorization.

No new daemon or persistent storage. One full scan per strict start
can be expensive for large tenants; measure RTO and consider a verified
host snapshot/checkpoint optimization later, not a silent bypass.
This development mode intentionally blocks dirty trees, legitimate
unanchored changes, unexpected technical files and obsolete startup
records. No automatic cleanup. An ordinary restart and deletion-safe
Syncthing index reconstruction still need a coordinated protocol.
The host record is current at publication; it is not a durable
external rollback watermark and cannot prove the latest generation
after a rollback. Production provisioning must enforce the trusted
mounts, entrypoint and host record lifecycle; History metadata recovery and
replacement enrollment/cutover remain gated. The current implementation
does not launch a new writer from a frozen incident.


## External witness rollback watermark (development reference)

A valid Ed25519 signature and a newer etcd mod_revision alone do not
prove that a signed state is the latest. A restored snapshot could reopen
a previously frozen writer. The etcd-backed witness CLI and API now
require --watermark-dir, or the explicit unsafe development override
--allow-unwatermarked-development (mutually exclusive). The local
single-host state-dir backend remains a development reference.

Provision an existing absolute private directory (0700, owned by the
witness service UID) on independently durable storage OUTSIDE the etcd
cluster snapshot/restore domain. Never mount it from an etcd data volume
or include it in the same rollback procedure. The code checks ownership,
permissions and paths, but cannot prove physical independence or
provider IAM. All guarded writers must use the same authoritative
directory/locks. This is a single trusted host/authority design; do not
deploy separate API instances with divergent local watermark directories.
Use the existing independent witness host; no additional resident
service, customer data or second metadata database is introduced.

WatermarkedStore wraps linearizable reads and CAS for every tenant
transition, not just Git generation (also enrollment, lease issuance,
freeze, repair and receipts). Each tenant has a private file with
the exact SHA-256 of the current signed state and, during a transaction,
the exact successor digest and its bounded signed bytes (at most 512 KiB, encoded in the temporary intent record; cleared after completion). The sequence is:
1. Lock, check actual etcd state against the committed digest.
2. Durably record the exact successor intent and signed bytes (file and directory fsync).
3. CAS the signed state in etcd; read it back linearly.
4. Durably commit the successor digest before returning success.

On retry, only the exact prepared successor may complete a pending
intent. If etcd already contains it, finish the journal. If the exact
predecessor remains or was restored, CAS the previously prepared signed
bytes using the current linearizable revision, then verify the result.
For pending genesis, absent state is the expected predecessor. Never
return the old state, regenerate a successor, extend a permit or clear
an unresolved intent. Any other value, including missing committed
state, blocks. Legacy digest-only pending records can only resolve when
etcd contains the exact successor. Completed journal records keep
only digests; signed state bytes are removed, not an additional full
metadata store. Exact no-op witness retries recheck the current state
without a new revision, CAS or fsync. Restoring the exact latest signed
value can recover a committed state; no automatic rollback or adoption
of an unguarded store. A missing watermark with existing etcd state
is rejected; loss of both requires independent provisioning evidence.
Remote initialize remains prohibited.

This does not protect against loss, tampering or rollback of the
watermark itself, a compromised authority, bypass by unguarded writers,
or simultaneous rollback of both stores. Do not claim production HA
or independently immutable metadata yet. Availability is deliberately
sacrificed on unrelated state, unresolved transitions or unavailable watermark; existing
permits expire under the PID1 guard. The future deployment must enforce
single authority/shared durable lock semantics, independent IAM and
restore policy, safe incident recovery and measured latency/IOPS
(two small fsync-backed writes per successful mutation, including
permit renewals). No paid storage is provisioned here.


## Native encrypted index feasibility (not activation)

See https://docs.syncthing.net/specs/untrusted.html and
https://docs.syncthing.net/rest/db-file-get.html. The encrypted trailer
supports offline decryption and potentially a cold database scan.
PR #29's real experiment failed with missing_or_invalid_entry. Native
Syncthing FlagLocalReceiveOnly (8) contributes to IsInvalid and must
not be mistaken for either a missing entry or a transferable entry.
See upstream protocol/bep_fileinfo.go and model/folder_recvenc.go.

The test is now carried onto a main-based branch. In a disposable
container (--network none, --read-only, no capabilities, no-new-privileges,
temporary /tmp), mount only original test identity, encrypted Git export
and pre-failure REST metadata read-only. Require no connected peers,
no local deletions, no ignored or unknown invalid flags; classify
valid entries separately from exact receive-only pending entries.
Compare version vectors, sizes and block counts against the original
index for the exact exported Git commit. Report only aggregate counts.
Neither classification authorizes activation, even if all entries match.
Unexpected invalid flags or missing entries fail the test. Do not
revert, reset or override the engine or modify the export. Discard
temporary DB and terminate the duplicate device. Real stale-peer and
deletion reconnect, durable index placement and cutover remain gated.

The separate sync-checkpoint-reconnect.py experiment restores all ciphertext
bytes from verified Git and a cleanly stopped native home, marker and file
metadata in a disposable network-none container with three synthetic devices.
Initial CI 46362045225 reached the exact live/tombstone comparison after restart,
then failed on missing directory scaffolding before reconnect. Require all
original directories before startup; after scan permit removal only of empty
scaffolding, never missing ciphertext, changed live index or tombstones.
The stale peer must accept the deletion without resurrecting ciphertext.
Re-run 46411446093 passed all seven jobs: exact live version, deletion tombstone and stale reconnect verified; no production checkpoint, crash recovery or activation proof.


## Logical retention roots (development reference; MVP scope approved 2026-11-29)

The existing two Git object stores are sufficient for logical reachability:
a protected ref adds only metadata, not a full copy or duplicate charge.
The trusted coordinator reserves a random 32-hex holdId against the
current open enrolled witness generation using reserve-retention
(mTLS API {holdId,generation}; offline CLI reserve-retention ID GENERATION).
This is NOT user password reauthorization or a purge intent.

Witness returns a signed 15-minute retention_root ticket binding tenant,
hold ID, exact anchored main commit, source generation and anchor digest.
The trusted host may run retention_protection.py --repo ... --ticket ...
--witness-public ... --tenant ... on each disposable test replica.
Default verifies only; --apply-development creates the exact immutable
ref via Git update-ref create-only CAS. It checks signature, tenant,
expiry, local commit/ancestry, rejects symbolic or conflicting refs.
No push, deletion, rewrite, extra clone or destructive command. The
operator must independently establish tenant/repo mapping and isolation;
there is no production host enrollment/admission adapter for this tool.

The subsequent ordinary dual-attested anchor must include the exact
reserved ref on both replicas. The same witness transaction records
protectedSinceUnix, notBeforeUnix >= protectedSince + 7 days, and
confirmedGeneration. Partial or disagreeing replicas cannot confirm.
Unreserved or substituted retention refs are rejected; once confirmed
the anchor cannot omit or alter the root even after the deadline.
Clock regression relative to confirmed protection fails closed.
The existing stage_rebuild and logical_history include these refs.
Read-only retention-status {holdId} reports state, deadline and
purgeAllowed=false, independentRetentionVerified=false. No release
endpoint exists. A maximum of 64 holds per tenant bounds signed metadata.
The prototype roots all history reachable from the selected main commit,
not just selected user versions. It is deliberately not integrated into
user purge, cancellation, holds, account deletion or production rollout.
Before enabling, implement scoped candidate selection, authenticated
dual-Git intent/hold/cancel, verified root installation and safe release/dual purge.

Git refs are NOT independently immutable to a host root, service owner
or provider with reinstall/cancel access. No claim that expiry permits
destruction; cutover blockers are unchanged. Scaleway Dedibox and
Worldstream bare-metal lifecycle documentation does not demonstrate
provider-enforced immutable retention on their ordinary local disks.
Independent IAM and break-glass separation can reduce risk but not
defeat a compromised authority controlling both copies. Owner accepts
logical retention for MVP, not physical WORM against full infrastructure
root/provider. No extra data store or cost. See specification §15.

Opt-in Control Plane bridge: GTM_RETENTION_WITNESS_URL=https://HOST:PORT/v1/recovery,
GTM_RETENTION_CLIENT_CERT, GTM_RETENTION_CLIENT_KEY, GTM_RETENTION_WITNESS_CA
are file paths (except URL). Use a separate client cert pinned with
--retention-client-fingerprint on witness; never reuse coordinator cert.
This cert may only open/cancel/status opaque retention intents and extend
incident holds. After password verification and local intent persistence,
open sends stable hold ID derived from request ID/time and full SHA-256
of the opaque encrypted path. No password or plaintext filename leaves
Control Plane. A canceled attempt cannot reopen; cancellation before
registration writes a tombstone. New attempts after undo have new IDs.
Incident hold only increases. Errors return 503 (retry same request),
no physical purge. The local SQLite prototype can diverge after partial
failure; before activation require durable Git-only intent reconciliation,
automatic verified dual root installation, UI status and bounded lifecycle.
No release endpoint, and cutover remains blocked by logical_retention_enforcement.


## Provider-neutral migration preflight

A provider replacement is planned replica recovery, not a new resident
service. Keep both current replicas and all signed metadata. The target
is a temporary isolated staging copy with no tenant traffic. Do not
change the pinned witness config, initialize a replacement witness,
reuse the old replica key, or delete the old volume based on a copy.

Trusted offline operator creates a target inventory JSON with exactly:
cloud (new independent provider label), sourceUrl (distinct HTTPS
endpoint without credentials/query/fragment), publicKeyFingerprint
(SHA-256 of the new Ed25519 public DER), pvcUids (sorted unique IDs,
two for Sync, one for History). Generate the new key on its trusted
host, outside tenant containers. Independently verify actual provider
independence, endpoint ownership, storage bindings and key custody;
the JSON alone is not proof.

Use recovery_witness.py with its existing --config --key --tenant
and --state-dir or guarded --etcd-config/--watermark-dir options,
then plan-provider-migration ROLE INVENTORY GENERATION. Save the
signed JSON output privately. This reads a current open enrolled
anchor under the same witness transaction/CAS, does not change state
or authorize a new writer. The plan expires after 48h. It binds the
exact refs, anchor, trust digest, epoch, retention digest and proposed
identity. Do not use it as a transfer credential.

Using an independently authorized isolated Git export and the existing
verified rebuild primitive, prepare a candidate repository. On the
candidate trusted host, run provider_migration.py with --repo,
--plan, --witness-public, --new-key, --tenant, --role and
--target-inventory. It requires an independently supplied matching
inventory, original signed plan, matching new key, full direct-I/O
comparison and Git integrity scan of all exact refs. No repo mutation.
Save its signed evidence privately. On the witness use
review-provider-migration PLAN EVIDENCE NEW_PUBLIC_KEY. It checks
the new signature, freshness and the current guarded witness state,
including generation, epoch and retention. A stale plan, changed
retention, freeze, wrong candidate key/volume/endpoint or wrong refs
must not be accepted.

The review is only candidate_git_verified; activationAllowed,
trustChangeAllowed and sourceDeletionAllowed are always false.
It does not bind a physical mount, restore full Sync/History state,
move the witness trust, switch DNS or prove the candidate remained
unchanged after scanning. Final frozen anchor, delta transfer,
independently verified mount and role state, atomic trust handoff,
writer fencing, routing and safe retirement remain production gates.
No paid resource, migration or cutover is performed.


## Frozen provider trust handoff (development only)

After independent actual writer isolation and both accepted stop proofs,
create a NEW plan-provider-migration ROLE INVENTORY GENERATION --frozen.
It binds the frozen epoch, freeze digest and all existing anchored refs.
Use migration-scan-challenge PLAN to obtain a separate signed challenge
for the existing replica_evidence.py attest command on both old stores.
It cannot be submitted as an ordinary anchor. Scan the isolated
candidate with provider_migration.py using the frozen plan. All three
proofs must be fresh and match the exact existing committed anchor.
Any unanchored advance or disagreement blocks this handoff. Use the
separate final frozen anchor protocol below for identical replicated
advances; dirty working-tree reconciliation remains unimplemented.

Prepare a separate new witness config with ONLY the migrating role
changed to the exact planned cloud, endpoint and public key. Keep the
survivor and all other tenants unchanged. Keep the old and new config
and public-key files available until durable completion is known.
With the OLD witness config, run commit-provider-handoff PLAN
OLD_SYNC_EVIDENCE OLD_HISTORY_EVIDENCE CANDIDATE_EVIDENCE NEW_CONFIG.
Default validates without mutation. Explicit --apply-development
changes the signed trustDigest and stores a signed providerHandoff
record in one existing transaction, protected by the existing
watermark for the guarded etcd backend. This is deliberately not a
production operation. Both writers remain frozen, old enrollments and
stop proofs retained, old config fails closed, new config can read
status. No writer permit, repair or freeze modification allowed;
incident retention extensions are still permitted.

After ambiguous commit, do not reset or roll back anything. Reopen
using the new config to inspect the signed providerHandoff record.
The watermark can finish the exact prepared successor; if the old
config still reads the unchanged frozen state, review the evidence
again. If neither config works, block and investigate. Do not
reinitialize or overwrite the watermark. No activation, rollback,
config deployment, final anchor, host mount attestation, role restore,
new writer enrollment, routing or retirement implemented. A dry-run
or committed record does not authorize these operations.

## Final frozen anchor (development only)

After both current writers are independently stopped and their signed
stop proofs are accepted, use the existing witness CLI with OLD config:

1. frozen-anchor-challenge (signed stateless anchor challenge; one hour).
2. Use existing replica_evidence.py attest on both isolated old repos.
3. finalize-frozen-anchor CHALLENGE SYNC_EVIDENCE HISTORY_EVIDENCE
   (dry run); --apply-development commits matching append-only refs.
4. Obtain a new frozen migration plan and new candidate evidence for the
   resulting generation. Previous challenges/plans cannot be replayed.

The exact generation, refs, freeze, trust, epoch and retention digests
must still match current state. Both independent signatures must match
all refs, with protected refs intact; normal retention rules apply.
Neither writer is re-enrolled or unfrozen. The ordinary anchor API
cannot consume the final challenge, which is not placed in s.challenge.
No writes to repositories, no reconciliation of lagging Git or dirty
Sync state, no actual host stop proof collection, no production cutover.

## Strict History startup (development reference)

The existing sync_startup_record.py host publisher also accepts
--role history (omit --expected-identity). It verifies the current OPEN
enrollment, exact named history-data PVC, LVM device, signed anchor
and repeated observations of the existing bare Git and local Gitea DB
paths. Same root-owned no-overwrite startup.json publication and
read-only permit directory; no new host daemon.

GTM_WRITER_FENCE_MODE=required and GTM_RECOVERY_LAYOUT=git-only in
History run history_startup.py before docker-setup, migrate or web.
The fixed /var/lib/gitea mount, exact bare git/repositories/archive/history.git,
data/gitea.db (existing nonempty file), signed anchor and permit, all
anchored refs, HEAD=main, no symbolic refs or external object stores
and a full Git integrity scan must pass. Reject nested mounts and
symlinked repository entries. Recheck record, mount, refs and permit.
The strict entrypoint pins Gitea repository and SQLite paths and never
creates missing technical users or a missing/unavailable repo registration.
Legacy development bootstrap remains unchanged. No new persistent data.

The DB presence test does not prove metadata contents, authorization,
Gitea hooks or TLS are correctly restored. The API registration check
runs after local Gitea web starts; routing/network isolation before
activation is mandatory. Full offline reconstruction of Gitea metadata
from authenticated tenant configuration and positive fenced image launch
remain release gates. A missing DB blocks; do not copy unverified DB,
initialize an empty repo or bypass this check to recover. No production
admission, enrollment, migration or cutover is authorized.

## Encrypted native checkpoint storage primitive (development)

The offline sync_checkpoint.py primitive stages a bounded opaque archive in
an age-encrypted blob on gtm-tenant, not a new ref or service. Requires current
frozen witness, full ref scan, exact main, previous anchor digest, next
generation, tenant parent and engine version. Local CAS preserves other tree
entries; no automatic replication or witness mutation. Load checks actual
current witness status and exact refs twice; unanchored or old generation
fails closed. A failed operation after CAS leaves a candidate for explicit
reconciliation, never reset. Tests use actual Git/age and synthetic bytes with
a simulated witness. No proof of native capture, independent fencing, restart,
crash recovery or production capacity. A later anchor without a fresh
checkpoint blocks; no automatic cutover is permitted.

The first real Git/age primitive test passed in run 46411992750. The extended
three-device fixture now additionally seals the real stopped native home,
marker and filesystem metadata into Git; reconstructs B from exact refs;
loads with each independent age identity; restores home and marker only
from the decrypted checkpoint, and repeats the exact live/tombstone/reconnect
checks. This is a synthetic bounded test archive with simulated witness, not
a production extraction/capture format or abrupt-loss guarantee. CI pending.

## Isolated History metadata reconstruction (development)

history_metadata_rebuild.py rebuilds technical Gitea metadata in a new
loopback-only directory from an already verified full Git manifest. Native
Gitea creates users and repository metadata/hooks, receives main via HTTP,
then stops while remaining refs are fetched locally into the registered repo.
Checks private/default main, archive/sync/reader permissions, reader Git
read and rejected write, SQLite integrity and exact manifest after shutdown.
CI 46413696067 failed at web startup because Gitea initializes its global
Git config and /dev/null cannot be locked for writing. Use a private
staging Git config instead; combined rerun pending. No existing destination is overwritten and no
live activation is allowed. Actual witness-authorized staging, production
configuration and credential recovery, mount binding and route isolation
remain mandatory. No dependency on repository adoption APIs or a third store.

## Signed technical tenant configuration (development)

The existing gtm-tenant branch stores tenant.json.age with a closed
technical-credentials-only development schema. Separate Ed25519 signer,
two age recipients, monotonic local CAS, exact current frozen witness
manifest and both stop proofs. A record is bound to the single parent
of the commit changing its blob; a later unchanged configuration remains
readable, replay at another parent is rejected. The immediate previous
signed record hash/version/generation is verified; recipient rotation is
rejected pending a defined protocol. Deletion does not permit bootstrap.
The isolated prepare_from_config orchestration rechecks witness after native
Gitea reconstruction. No activation or ack.
Real Git/age with synthetic witness and native Gitea recovery fixture from
replica B: initial CI 46424653242 passed real Git/age and native reconnect;
Gitea startup succeeded, combined permissions/metadata check failed after
push. Bounded non-empty publication wait and precise checks added; CI 46425103007: 6/7, two of three config tests passed; the bare-Git deletion
fixture failed before Gitea. #43 merged. Use native index-info and a shared
anchored_git.py for current frozen witness, scan, age and local CAS for both
metadata types. Both stop proofs now required for checkpoints too. PR #44 CI 46428245602 7/7, native recovery tests passed. Full account schema, independent config version
coordination, dual replication/ack, fencing and production credential
management are not implemented. No additional permanent storage.

Development schema 2 adds a closed account snapshot to the same signed
age blob; no account database replacement or live authorization yet.
`tenant_config.replicate_candidate` checks the current frozen witness,
reviewed full manifest, single-parent single-blob change and decrypts with
the target recipient before native all-ref CAS. Exact retry is accepted;
divergent refs block without reset. Existing independent frozen anchor
remains the only authority; this helper does not acknowledge or activate.
Real Git/age fixture with synthetic witness, CI pending.

## Operator diagnosis and shared primitive

anchored_git.py now owns the common frozen snapshot, exact full manifest,
age and append-only local Git CAS; no additional service or state. The
read-only diagnose_replicas.py compares isolated repositories to that
current witness with native ancestry, reports an actionable reason and
never fetches/resets/pushes/anchors/activates/deletes. Distinct paths alone
do not prove failure-domain independence or mount binding. See
[operator runbook](../../docs/recovery-runbook.md). PR #44 CI 46428245602 7/7, all four diagnosis tests passed.

The same diagnostic CLI optionally stages a reviewed unreplicated candidate
into a NEW directory using existing stage_rebuild, with exact snapshot/ref
digest, two current frozen inputs and post-copy rechecks. It cannot choose
a divergent history, overwrite either input, authorize a witness commit,
activate or delete. Failure preserves isolated staging. Real regression tests passed in #45 CI 46431680622 (7/7); no new permanent service/store. Operator runbook and ADR-0002 are
MVP acceptance gates, not deferred cleanup.

Existing coordinator-only mTLS status exposes exact refs, trustDigest and
retentionDigest computed from the actual state, without raw retention
records. The shared recovery client requires this projection; changes to
retention invalidate a reviewed candidate. Real mTLS/Git integration uses
synthetic signed witness state, not a production deployment; #45 CI 46431680622 7/7.

The existing CLI now optionally preserves uncommitted stopped Sync bytes in
an isolated new Git using native add and the existing raw verifier. Review
digest pins refs/witness, not bytes; only root native marker excluded,
unknown technical/special paths block. Prior main remains ancestor; both
originals intact; no native index approval/activation. Real stopped receiver
fixture with initially uncommitted data, checkpoint and reconnect passed in #46 CI 46439802179 (7/7).

Host LVM and both pod startup checks now share startup_mounts.py, reject
nested/stacked mounts even with the same device, and compare observed mount
IDs within each namespace. Stage runner also compares the kernel mnt_id of
its open directory FD, revalidates before receipt, rejects external state.
The History publisher/preflight checks stopped SQLite integrity and minimal
schema without ignoring WAL/SHM/journal. This neither opens a writer nor
proves production role readiness; actual LVM/bind and Gitea tests passed in #47 CI 46456852341 (7/7).

The existing Sync startup publisher reads the exact current OPEN signed
anchor and enrollment, scans Git, decrypts generation-bound checkpoint on
the trusted host with shared read_at_anchor, compares its bounded archive
manifest against stopped native home, marker, live metadata and raw bytes.
Rechecks witness and binding; pod sees only compact digests and engine
version in existing startup.json, no age key. Required preflight compares
actual binary version, same exact state, raw Git (root marker separately
verified), mounts and permit. Old record or later-generation stale
checkpoint fails closed. No extraction/capture, semantic index approval,
production activation or enrollment; native regression CI pending.

PR #48 CI 46662151779 7/7, merged. Existing stage_runner now requires the current signed repair anchor, both stop proofs and exact checkpoint for optional Sync state restoration. It uses shared bounded parser, native Git checkout, explicit safe archive member writes, fsync and verified ready marker; rechecks witness and mount before reporting. No activation, no promotion of staging to separate live PVC. Real native reconnect uses the same restoration function; PR #49 CI 46695526358 7/7, merged.

Stopped capture uses sync_checkpoint.py on the trusted source host with old
Sync LVM inventory, signed current freeze + namespace marker and two stop
proofs. Source RO full ext4/XFS on RO LVs, activation skip preserved, no
alias/nested mounts, pinned FD. Shared bounded archive capture (home,
marker, metadata only), exact raw Git tree, repeat source/witness checks
before local CAS and after. No production remount orchestration, no push,
acknowledgment, activation or deletion. Real native fixture uses same code
with synthetic stop guard; actual LVM and capture regression CI pending.

PR #50 merged with CI 46723913508 6/7: new native capture and RO LVM tests passed, unrelated optional LFS smoke failed. Reviewed checkpoint replication is a one-shot operation between already isolated bare copies, requires current frozen witness and exact reviewed refs, single direct tenant child and only checkpoint blob change. Fetch object without refs, CAS then full scan and decrypt comparison, no acknowledgment. Coordinator mTLS exposes frozen-anchor-challenge and frozen-anchor-commit (explicit expectedRefsDigest) via existing frozen anchor transaction and two independently signed scan proofs. Retention and fence unchanged. Native fixture uses actual witness transaction and real Git/keys, synthetic physical stop evidence. PR #51 merged after CI 46727078365 7/7, native reconnect and LFS smoke passed; no remote physical binding or activation.

Combined stopped capture (development, PR #54 CI 47109292507 7/7): explicit --preserve-uncommitted on the existing verified RO host path prepares an unpublished main commit using shared raw ciphertext verification, binds the checkpoint to that hash, and publishes both main and tenant refs in one CAS. Replication validates both direct children, fetches both objects without refs and updates both in a single transaction. Default strict capture unchanged. Same frozen final anchor and two independent proofs; no activation, no deletion, no semantic crash-consistency or remote physical independence claim. See recovery-runbook.md.

Both capture and replication share anchored_git.publish_existing_refs. PR #53 CI 47107499974 6/7 failed in native reconnect at fsck before the injected lock reached update-ref. Follow-up injects a real lock at the transaction boundary, not during preflight, and tests both mixed-ref manifests without changing refs/witness. No fsck relaxation; cause of initial fsck exit 8 not independently established. Native lock/prepare failure is tested without ref publication; this is not a power-loss atomicity guarantee. Preserve and diagnose uncertain outcomes, never reset or activate. Strict unchanged-main replication remains supported.

Crash experiment (development, CI pending): existing parser rejects orphan/directory SQLite sidecars and preserves valid associated WAL/SHM/journal bytes without opening the source. Explicit nativeIndexVerified=false in capture/replication/staged restore. Separate real SIGKILL native fixture after idle and both peers stopped uses the existing encrypted Git/witness/restore/stale reconnect path, checks original native home unchanged. Real SQLite WAL child-exit test reads committed row only on disposable restored copy. No new service, no production activation, no active-write/power-loss proof. See recovery-runbook.md.

First #55 run 47111614510 passed real Git/age storage and clean encrypted reconnect, but SIGKILL failed old-home digest after restore. A surviving worker is a hypothesis, not a proven cause. Fixture now uses separate process groups, SIGKILL of the whole group, bounded /proc verification and retains digest checks. Final #55 head dbf432b5d78d10fdcb5c6bf728a2ef7471ccdb58, CI 47112122671 6/7, failed checkpoint_home_mismatch at pre-CAS recheck. Main CI 47121962975 6/7: native crash restore and exact live/tombstone passed, then API port 23000 was already in use and receiver exited before stale reconnect. Follow-up direct-worker fixture (pinned v2.1.7 STMONITORED=yes), independent home-process and TCP port checks and secret-free category counts on mismatch; no change to production fencing or native digests. Root cause of home mutation remains unconfirmed. PR #57 merged; CI 47122832062 seven jobs reported success; actual SIGKILL live/tombstone/stale reconnect 1/1/1 with activationAllowed=false.

Split restore primitive (development): restore_checkpoint_tree supports new disjoint paths on separate filesystem devices with independent pre-write native-home and live capacity budgets and fsync of both parents. Existing native SIGKILL fixture exercises two actual tmpfs mounts and both capacity refusals, PR #58 CI 47131046587 7/7 confirmed. This primitive is not authorization or enrollment; it is now reused by paired staging below. No activation.

Paired allocation (development): the existing freeze plan CAS may include targetLivePvcUid for Sync with two enrolled source PVCs, in addition to targetPvcUid for Git. Both new UIDs must be distinct and not enrolled. The allocator derives the pair from the exact frozen source claim set, selects two static PVs on one healthy replacement node and reserves deterministic primary/-live claims with existing admission and read-only verification. Both must be Bound before plan-repair; no retarget, no deletion, no new witness action. A legacy single target remains non-activating. PR #59 merged after CI 47299520008 7/7; native kind paired claims and admission PASS. The signed Git staging ticket still targets the primary PVC only, and no activation is granted.

Paired physical staging (development): --live-binding-inventory is required when the read-only allocator returns a pair. Reuse shared PV/LV/mount verification, check current frozen plan, both mount IDs and disjoint devices without aliases, retain both directory FDs and exclusive locks. After recorded Git receipt the same checkpoint preparation writes separate attempt trees and local schema 3 ready.json binding the live UID; retries revalidate both trees. No mount action or authorization to activate; PR #60 CI 47309896292 7/7. No new witness action or persisted user data outside Git except existing derived state.

Integrated native paired-LVM experiment (development): the existing SIGKILL/reconnect fixture additionally runs on a private host mount/network namespace, two disposable ext4 LVs, real signed repair ticket/receipt and mTLS upload-pack, actual stage_runner and native Device ID verification plus retry. Kubernetes allocation/PV observations and old-volume stop proofs are fixtures; actual kind binder is tested separately. The test reconnects only a synthetic stopped device after staging, not a production writer or cutover. Stable source Git fixture is not proof of RO physical isolation. PR #61 CI 47322176030 7/7, merged.

Before future replacement enrollment, the same stage_runner supports --verify-prepared-sync on an existing paired allocation only. It opens existing locks without creation, checks current frozen witness/receipt, both bindings and the same schema 3 checkpoint and native identity, refuses missing ready instead of preparing it, and returns sync_checkpoint_reverified without authorization. No target receipt-signing key required; no new witness action, ticket, receipt, ready marker or activation. Real paired-LVM regression pending CI.


### Account alias coordination (development)

The existing watermarked etcd witness accepts the disjoint HMAC base32
alias key (e- plus 52 symbols) in the same coordination namespace. Only
an explicitly pinned, separate `--alias-client-fingerprint` may call
alias-status or alias-reserve. The latter requires a preselected tenant
UUID, not enrollment or account contents; a signed reservation stores
only the opaque alias, UUID and fixed deadline. The linearizable CAS and
independent journal prevent competing owners and stale substitution.
Before a new alias CAS, consume one admission slot in the same watermarked
etcd namespace (registration-admission). The signed bounded record contains
timestamps only; maximum 20 attempts per rolling 24 hours in development.
Exact existing reservation retry does not consume another slot; failed or
uncertain operations may conservatively waste a slot. Clock rollback,
counter rollback and quorum loss fail closed. No scope or API action was
added. This global ceiling is not per-client rate limiting or production
capacity admission. The 15-minute timeout leaves expired_pending, not reusable: release must
wait for verified dual Git bootstrap reconciliation (not implemented).
No public DNS, registration/login, activation or tenant-data authority is
granted. Do not configure this scope in production yet. The same single
authority / independent watermark limitation applies; separate directories
are not safe HA. Real etcd and certificate-scope regressions use disposable
fixtures. No additional permanent service, tenant data copy or price change.

## Account config watermark (stage 2, frozen replicas)

The existing frozen-anchor-commit accepts two replica_scan attestations augmented by independently decrypting the signed tenant.json.age via replica_evidence.py attest --config-public and --age-key. The accountConfig evidence contains only version, recordDigest, previousConfig and generation. The same signed witness state CAS, guarded by WatermarkedStore, commits the signed accountWatermark and anchor; no extra key/store or business data. Once committed, an ordinary anchor cannot advance gtm-tenant and a frozen anchor cannot change it without both matching proofs. Config reads and later candidate writes reject unwatermarked account records. Generic pre-enrollment anchors are not account admission; never use them to publish an initial account candidate. This is still isolated/stopped operation, not live account API. Test in tests/integration/tenant-config.py uses real Git/age, replica signatures and watermark with local CAS fixture; production quorum/HA and API integration remain open.

### Pre-writer account genesis and updates

An explicitly pre-enrolled tenant trust may request the existing anchor challenge with an opaque reserved alias before writer enrollment. Generation 0 requires a pending watermarked reservation for the same UUID; the challenge cannot outlive its deadline. The two independent role agents attest the exact four-ref initial Git layout, empty root and signed schema 2 account record (generation/version 1, routingAlias, unverified). Same witness CAS commits the anchor, accountWatermark and alias binding. Alias status bound is derived from the signed tenant state; the reservation is never released by time and bound does not authorize DNS. Subsequent pre-writer updates use existing config stage/replicate_candidate and an alias-bound anchor challenge; no ordinary anchor or account email change is allowed before enrollment. No additional service/state store, no workload before the bootstrap. Preallocated bare paths remain a development prerequisite. Trust may now be enrolled dynamically as described below; actual provisioning, public API and live writer admission remain open.

### Dynamic account trust enrollment (pre-writer)

Development paired pre-writer allocation: the existing Sync host authority now signs schema 2 with livePvcUid when sync-live is allocated. The witness rejects a missing, invalid or colliding second UID in schema 2, the coordinator compares it with the native binder and the guarded host checks it again on subsequent operations. Schema 1 remains pre-writer-only for single-volume development fixtures; it cannot establish a strict Sync handoff. The actual account HTTP E2E now allocates three final PVCs and native LVs (two on the Sync host, one History), verifies signed UIDs and distinct Sync devices, and preserves every earlier assertion. Kind fixture rejects substituted live PVC; real etcd regression rejects collisions with either primary. No workload, new service, permanent replica, price or admission change. Native Sync identity and generation-bound checkpoint remain unimplemented; exact-head CI pending.

Configure the existing witness API with `--account-enrollment-config` pointing to JSON keyed by both roles (`sync` and `history`), each with `cloud`, `publicKey` (pinned allocation authority PEM path), and `sourceUrlTemplate` (HTTPS with exactly one `{tenant}` and ending `/repo.git`). Authorities, clouds and hosts must differ; no private role keys in the witness. The coordinator-only `account-enroll` request carries `tenant`, `alias`, and `allocations` (both independently signed `account_repo_allocation` envelopes). The alias-only certificate cannot invoke it. Claims bind exact role, UUID, alias, cloud, PVC/node UID, replica Ed25519 public DER, native X25519 public ageRecipient, source URL, issued time and affirmative emptyBareGit/writersAbsent observations. The first call requires the still-pending reservation and existing WatermarkedStore; one CAS creates signed genesis including accountEnrollment, not a second store. Exact retry returns the committed state without rewriting or extending deadlines; conflicts or ambiguous results fail closed. A new witness process reconstructs tenant trust from the signed watermarked state with the same pinned authority digest. Existing alias-bound bootstrap/anchor handles account data, not account-enroll. This operation grants no activation, routing or writer permit; dynamic writer enrollment and provider handoff remain explicitly blocked. Tests use synthetic allocation observations, not proof of actual mount binding or physical cloud independence. The existing account_allocator and account_host now have a development native final allocation/mount/sign path; account_coordinator invokes two pinned SSH forced commands and submits these same proof envelopes. Each role host derives its binding from the actual binder and a root-owned PV slot table and creates its local Ed25519 key once. The witness receives only public keys and signed proofs. No private role key is centralized. Real SSH deployment, role-local age/Git execution, independent key recovery and public API integration remain necessary. No new resident service or permanent replica.

#### Role-local account bootstrap transfer (development)

The existing private status response exposes only public accountEnrollment bindings; no account or private keys. Both independently attested ageRecipient values must be distinct. Host-local native age identity creation shares the existing atomic key creation path outside the PVC. Source bootstrap validates its local identity and the exact enrolled recipient pair before writes; target validates its local identity and the signed record recipients before publishing refs. Pre-writer update target also verifies its local enrolled identity. Older development enrollment without ageRecipient fails closed. CI 47791124969: 9/10 PASS przy kontroli; images w toku. Actual host execution on final mounts and independent key backup/rotation remain incomplete. The source and receiver reuse the existing signed replica_scan contract and exact Git CAS. The receiver verifies the source proof with the enrolled public key/trust digest, uses the enrolled HTTPS source URL, fetches the exact commit, independently decrypts and signs its own scan. The existing read-only recovery_source upload-pack server can export the verified bootstrap candidate (not an anchor), including an exact tenant-prefixed repository path. The local two-key wrapper is fixture-only. The final anchor operation and accountWatermark remain the sole acknowledgment. Native Git/age/mTLS step PASS in CI 47661943740. Pre-writer update reuses the same stage, exact candidate validation, local-key source review (verify_update_source), enrolled HTTPS receiver (account_update_target), shared fetch and Git CAS. The receiver verifies the prior watermark and next signed record with its own age key; the review alone never grants ACK. Both existing independent scan proofs and alias-bound anchor are still required. Incorrect age key or digest leaves old receiver refs; retry must match exactly. CI 47662527491 for the update regression awaits verification. No production mount/process admission, final PVC allocator or public registration integration yet.


**Development 2026-12-07 — zintegrowany pre-writer bootstrap na finalnych mountach:** poprzedni exact head bdefe2a3a393b5eeb3a76b99ac8f8fd40aba894a [CI 47792586297](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/47792586297) 10/10 PASS; 4aab72be CI 47791124969 9 PASS, images cancelled. Host-local Ed25519 i niezależne age X25519 w root-owned key root poza PVC, przypięte publiczne recipienty w podpisanym accountEnrollment. Nowy kod łączy istniejący allocator/enrollment, role-local bootstrap_source/target, wspólny locked_role (native binding, CRI, host lock i FD/flock), istniejący recovery_source HTTPS/mTLS i witness anchor/accountWatermark. Po enrollment brak LV blokuje zamiast tworzyć nowy; istniejący LV może zostać ponownie zamontowany bez formatowania. Sync używa tylko własnego klucza, utrzymuje blokadę podczas krótkotrwałego eksportu upload-pack; History pobiera dokładny commit i odszyfrowuje swoim kluczem. Eksport bootstrapu z RW mount jest chroniony guardem i brakiem writerów, nie jest fizycznym RO fencingiem recovery. Koordynator zamyka sesję źródła, przekazuje dwa podpisane dowody do istniejącego anchor i sprawdza aktualny podpisany watermark i bound alias; activationAllowed=false, routingAllowed=false. Retry po już zatwierdzonym anchor blokuje do czasu read-and-compare zamiast fałszywego ACK. Certyfikat hosta ma osobny scope tylko status/alias-status. Dodano regresje real loop-LVM Git/age source, real restricted OpenSSH (fixture forced command), real Git/age/mTLS z koordynatorem (fixture SSH), scope mTLS. Wyniki nowego exact-head CI nieznane przy commicie; sprawdź je. To jeszcze nie pełne E2E dwóch niezależnych hostów, produkcyjna instalacja SSH, trwały mount po restarcie, niezależne backup/rotation sekretów, hostowy pre-writer update/read, publiczne register/verify/resend/login, routing, live account operations ani usunięcie AppDb/accounts.sqlite. Żadna bramka etapu 2 nie jest zamknięta. Bez nowej stałej usługi, magazynu, kopii, płatnych zasobów ani zmiany cen.


### Anonymous auth admission (Development)

The existing alias mTLS scope authorizes auth-admit. The fixed auth-admission coordination record is signed and independently watermarked; 60 entries in a rolling 60 seconds, 10 per pseudonymous source or alias. The private coordinator charges before public email lookup or allocation. Exhaustion is a negative reply without mutation; uncertainty blocks work. Existing allocation budget remains separate. Role hosts and other scopes cannot charge. Direct-peer identity may represent a shared ingress. Production ingress identity, capacity and isolation remain open; exact-head CI pending.


### Initial paired Sync checkpoint anchor (development)

The existing coordinator-scoped challenge operation accepts the explicit purpose account_sync_checkpoint with the bound alias, positive generation, no writerFence and signed Sync allocation schema 2 with livePvcUid. Active retries must have the same purpose. The ordinary account update challenge remains separate. Only the gtm-tenant ref may advance, with a single-parent checkpoint-only candidate independently validated and decrypted on each role. Both signed scan proofs include the same accountConfig and syncCheckpoint (engine, device/folder, identity, archive, home/marker/files digests); the witness verifies both role signatures and matching exact refs/digests, preserves the existing signed accountWatermark and commits the usual next anchor CAS. The host checks both final LV mounts and native stopped state; History validates archive structure, not an actual running index. Readback/retry requires the current anchor and both role-local decryptions. No permit, routing, admission release or third permanent replica. Exact-head test pending.

### Initial account handoff readiness (development, not activation)

The existing `account_sync_checkpoint` anchor transaction additionally signs `accountCheckpoint` over the common independently attested summary digest, current generation/anchor, refs, account watermark, trust and complete dynamic allocation. Private `--prepare-writer-handoff` on the existing coordinator obtains role-local `handoff-ready` proofs through the existing restricted SSH transport. Both original replica keys must sign the exact binding and their own allocation digest after native verification on the final volumes; History must already be promoted. `account-handoff-ready` verifies both under the same signed/watermarked witness CAS and persists an idempotent `accountHandoff` receipt. While both original proofs remain fresh (600 seconds, 5-second clock skew), a retry with a valid current pair returns the identical receipt. If either expires, the same CAS requires both fresh signed observations and rejects observation or clock rollback before replacing the receipt; generation, refs, enrollment and watermark are unchanged. New ordinary anchor challenges are then denied until an explicit verified admission/closure transition. A fresh receipt alone is not authorization. No writer enrollment, pod creation, admission relaxation, routing or permit is authorized by this receipt; the next guarded admission transition is mandatory. This prepared development increment requires exact-head integration CI before any claim of success.

Development 2026-12-15 — pre-admission handoff cancellation: private --close-writer-handoff uses the existing restricted SSH and coordinator mTLS path, requires the exact receipt digest and fresh independent native stopped-role proofs with a distinct signed purpose. The same watermarked CAS closes only the active receipt, preserves the anchor/checkpoint/watermark/allocation, records one signed closure bound to the anchor, and rejects old proof replay including clock skew. Exact lost-ACK retry returns the closure; a subsequent ordinary anchor removes the obsolete checkpoint and closure. No writer enrollment, admission release, permit, routing, new service/store, permanent replica or price change. Native HTTP E2E now exercises closure, wrong digest, retry, stale readiness replay and a real password change afterwards; real quorum test covers expiry, swapped proofs, reopening and old cancellation. New tests are unverified until exact-head CI. This is cancellation before admission, not successful admission consumption; the future reservation/consumption CAS must exclude cancellation once workload admission begins.

### Initial admission consumption and gated permit publication (development)

Prior exact-head CI 50143419685 passed 10/10. The new coordinator-only
`account-admission-consume` operation takes the digest of the complete signed
reservation and an exact pair of original role signatures. Each signs its
strict startup record, checkpoint summary, reservation, original role
allocation and current anchor binding after checking the actual immutable
gated Pod and native final volumes with empty CRI. Only a fresh independent
pair can atomically exchange the reservation/handoff for the signed
`accountAdmissionConsumed` receipt and epoch 1 with empty leases inside the
existing watermarked CAS. No separate database or third authority; no gate
release. The historical receipt is not a routing or lease authorization.
Exact lost-response retry is a readback, not enrollment reset.

The existing account-host mTLS credential can call `status`, `alias-status`
and only the new `account-startup-permit` action. It still cannot invoke
generic `writer-permit`, enrollment, alias mutation, freeze, anchor or
retention. The new action uses the ordinary independently signed role
request and the existing permit CAS, restricted to the original consumed
generation/anchor, open first epoch and no repair/challenge. The host checks
the digest of the already published startup file, actual gated UID and
native mounts/refs, then publishes the signed lease in that same read-only
trust directory. A still-fresh committed lease can be republished after a
lost ACK; expiry is never extended locally. Coordinator checks both signed
publication proofs and current leases. Scheduling remains disabled until
a narrowly authorized release with sustained renewal exists; verify the
separate runtime projection below before reservation. No permit can depend solely on reservation/readiness.
Exact-head native E2E is required; the fast synthetic CAS fixture does not
prove independent providers or running data Pods.

### Runtime credentials binding (development)

The exact admission plan now also includes runtimeCredentialsDigest,
derived by the approver from the native Syncthing API key and the three
committed History passwords, after requiring both private enrolled host
projections and the same sync password in both Secrets. The host checks
this digest independently against the decrypted current checkpoint and
account record in both admission and startup proofs. Only the digest and
immutable Secret UIDs enter the signed witness state, never credentials.
The same consumed receipt preserves the exact plan (and verifies its digest
against the signed original); subsequent initial permit calls need only the
receipt digest, even after lost ACK. If a slow second native host leaves less
than the required safety margin on the first role lease, the coordinator may
ask only the stale role for up to two bounded refresh rounds. Final proof
verification and >10-second expiry margin for both remain unchanged. The approver validates the native History TLS CA/DNS SAN/key, uses the same CA for both roles and mounts the private TLS key only on History; the History startup HTTPS probe uses the validated CA rather than the leaf. The immutable
runtime inputs before pinning the plan. No witness action or scope is
expanded. A reservation from the previous development schema without the
digest cannot be used: stop, do not bypass the closed schema. The older development schema is not supported for production admission. Local checks passed;
real HTTP/LVM/SSH/Kubernetes verification remains required. A verified
runtime projection still does not authorize gate removal.

### Initial runtime lease renewal and gate release (development)

The existing signed consumed receipt is also the only admitted plan for
`handoff-renew`: first epoch, original anchor, exact writer IDs, no repair,
challenge or provider handoff. No new witness operation, schema, trust
scope, quorum key or persistence. Each role checks its original native
allocation, physical devices, actual CRI task/cgroup/mount namespace and
root-owned public trust path. Startup digests and current permit envelopes
remain signed; the renewal publication proof additionally includes a
boolean runtimeVerified, which attests physical running mounts, not
application readiness or routing authorization. When the task is absent,
original refs must still match. The gate-release coordinator confirms both
signed fresh proofs and overlapping witness leases before each exact
UID/resourceVersion patch; on a lost ACK, retry reviews both roles again.
The native scheduler alone may bind; no arbitrary workloads, exec or manual
gate removal. Initial isolation and private History Service precede gate
release. This development path cannot activate public routes or advance
live anchors; the signed consumption receipt is historical, not a live
routing record. Native test evidence required.

**Development 2026-12-19 — closed first-epoch live account read and native image import:** CI 50486743460 at 9e41cbe7e182ddb76858baeea30292e63568874c failed native storage-controller-kind on the direct OCI import before scheduled runtime assertions. The fixture now uses native kind image-archive loading for the exact target nodes and validates prepared image config ID, imported manifest digest/config and CRI digest alias; no mutable tag admission. The unchanged account may be read from both original running replicas via the private host command read-live (exact signed consumption digest, original anchor/watermark, current permit, native task/mount proof). Git reads the fixed gtm-tenant ref as UID/GID 1000 with no groups/capabilities, pinned no-symlink/no-cross-mount repository components, bounded output and timeout; host verifies the record and coordinator compares both independently decrypted records against the signed watermark. Only lease revision churn is tolerated. The native fixture also checks existing authenticated account and login after encrypted main moves. New exact-head native CI is mandatory. This does not authorize public routing, live account mutation, restart from a changed live anchor, new service, permanent replica or production cutover.

The witness schema, CAS and signing authorities are unchanged. The shared
first_account_writer_state check authenticates the historical consumption
against the current initial epoch and original writer identities. A live
read is not an ordinary frozen recovery snapshot and never advances
the watermark or sets activationAllowed/routingAllowed.

Development 2026-12-19 — private resumable initial writer workflow: account_coordinator.py --start-initial-writers reuses existing signed checkpoint, handoff, immutable runtime projection, admission reservation, gated creator, strict startup publication, consumption CAS and initial permits. Exact pre-checkpoint generation, immutable settings/materials and all four distinct Kubernetes actor credentials required; no public endpoint or new service. First invocation returns the consumed digest with both gates still closed; after the independent role-local renewal timers are arranged, identical input plus exact confirmConsumptionDigest reuses/reviews the same consumed pair, releases gates and waits for both signed actual runtime mount observations. Lost ACK retries reuse the original pair; no replacement, reset, route or weakening. Fast tests use signed witness records and exercise stage order, exact retry, invalid digest/generation/material and no premature release. Native fixture adds the private command resume from consumed state and physical mount confirmation. Actual exact-head CI remains required; no production provider evidence.
Scope tightening: an enrolled account's first writer epoch only accepts
account-startup-permit through the role-host mTLS fingerprint set, with
the independently signed role request and the same full
first_account_writer_state check (current original anchor, exact writer
IDs, open epoch, no repair/challenge/handoff). The ordinary coordinator
writer-permit path rejects that epoch even with a valid role signature;
generic static/non-account handling is unchanged. No new witness
operation, trust key, schema, lease duration or persistent state.

The private initial-start command retains native role-local preparation and checkpoint-bound History promotion as root-only prerequisites; it reports account_initial_history_promotion_required (no admission or activation) until the local promotion has succeeded. Repeat the exact input after promotion. It does not expose promotion through the forced SSH command.

Exact head 58432d3386921f58452b5c348569a94a323acb91, [CI 50488166426](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50488166426), final 9/10 PASS. Native image import, HTTP/SMTP recovery, native preparation/checkpoint, gated UID binding, CAS and permit assertions succeeded; gate release returned success but first subsequent live renewal failed with live_renewal_host_account_live_git_read_failed. Local Git reproduces failure (exit 128) with a container-only core.worktree path and missing intermediate host directory. The pinned read-only Git invocation now sets explicit --work-tree=. while retaining the role UID/GID, cleared capabilities/groups, no network protocol and closed commands. Added real native privilege-drop preflight, local regression, synthetic note UID ownership and bounded startup diagnostics; full native running mount proof/E2EE transfer/live account read must still pass on the new exact head. No routing activation or stage-2 gate accepted.

Development 2026-12-19: exact Git 2.56.1 and 2.47.3 read-only regression uses explicit common-dir and bare mode on the already-pinned repository FD, avoiding inaccessible host ancestor/worktree resolution without broadening the existing permit, mTLS, signature, mount or role identity enforcement. The fresh Sync native preparation and immutable workload include the existing data LV's private runtime directory; both actual host and in-Pod startup checks remain mandatory. No witness schema or CAS changes and no new service. Private vault/mail activity is not public routing or a new signed account/checkpoint generation. See SESSION-HANDOFF for exact-head CI evidence.

Exact prior HEAD 104f898f0ac0004c77a8b2fa1ddcf7f91730ecca [CI 50506222985](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50506222985) completed 9/10 PASS; safety now passed the previously failing Git 2.56/common-dir regression. Native storage-controller-kind job 155840277068 confirmed real UID/GID 1000 preflight, actual native PVs, HTTP/SMTP recovery, password change, both native preparations/checkpoint, exact admission reservation/Pod UIDs, three mounted devices, strict startup publication, consumption CAS and scoped host permits. After gate-release path, the Sync container terminated Error and History was Running; start command ultimately returned account_initial_start_runtime_timeout. Native runtime pair, public vault and real E2EE sync not confirmed. Closed previous diagnostics did not identify exact child failure. Reproduced a concrete startup bug: git init --bare --template= (the actual enrolled repository initializer) does not create top-level info/, yet the Sync entrypoint unconditionally wrote info/exclude. New native helper initializes only this local metadata after strict preflight, atomically replaces the exclude file without following a symlink, and leaves original refs/user files untouched. Local real Git regression verifies template-free directory, retry and refusal of symlink. Required Syncthing runs with the same no-restart/no-upgrade/no-port-probing options as native preparation; legacy start semantics preserved. Signed first-epoch restartPolicy Never now rejects the terminated original CRI task immediately, rather than renewing it or waiting for the runtime timeout. Closed phase-only startup/child-exit diagnostics and container exit code make remaining failures diagnosable without exposing secrets. Actual native exact-head CI still required.

Development 2026-12-19 — first running-pair append-only anchoring and authenticated ciphertext vault (exact-head native CI required). The existing coordinator mTLS anchor challenge now has the explicit account_live_append purpose, limited to the original consumed OPEN epoch 1, same signed account watermark/enrollment, plan, writer identities and physical running tasks. Both original hosts verify the current native mounts, startup record, permit and independently decrypted unchanged account, then run the existing full fsck/verify-pack/stable-ref scan as UID/GID 1000 in a private non-propagating read-only bind of the pinned repository FD; no writable root Git, group/capability exception, resident service or data copy. The temporary directory is removed with rmdir only, never recursive cleanup. Scans overlap the same short lease window. Signed proofs carry the exact consumption/startup digests, CRI runtime IDs and permits. Existing witness CAS verifies both signatures, full identical refs, protected config and all non-mutable refs unchanged, actual append-only evidence, and fresh current leases. It atomically binds accountLiveAnchor to the new signed generation; no-op clears only the exact challenge, retries cannot create another generation. Only main, gtm-mail and exactly the first vault creation may advance; new refs are restricted to exact existing signed retention reservations (see current development below), and no refs may be deleted. Later vault changes, generic anchor/permit bypass, replacement runtime, freeze, repair or provider handoff remain blocked; the original strict Pods use restartPolicy Never and fail closed. The bound same runtime may renew/read the original account after this signed advance. Ordinary reconfiguration or safe replacement/restart is not implemented. This short scan (at most 25 seconds each, 384 MiB per process) is a bounded initial-development path, not evidence that production-sized repositories meet the same SLA.

Git account mode now maps authenticated /api/vault GET and POST without SQLite. The user token, exact signed immutable account version/digest, verified email and active entitlement for creation are checked; the host obtains only the native Sync API key from the original independently decrypted, signed checkpoint and verifies the immutable credentials digest. A narrowly closed root-host action pins the exact running Sync task network namespace, checks the current permit and drops to UID/GID 1000 before the fixed private loopback vault HTTP POST; no external worker endpoint, generic proxy or user encryption key. The worker must replicate exact ciphertext; the coordinator then commits the existing full dual witness anchor and independently reads both exact anchored vault refs/contents before answering replicated=true. Identical retries return the same ciphertext; different ciphertext conflicts; stale, unanchored/divergent, unavailable or substituted state fails closed. The signed vault flag is immutable for this epoch. GET on the verified pre-writer account is 409 until running, 404 only on the exact anchored empty vault; no general tenant readiness, pairing, public sync routing or live account mutation conveyed. Native fixture includes real root-to-role private-read mount preflight, exact public vault retry/conflict/authorization and signed full anchor after genuine encrypted main/mail replication, same CRI IDs and permits; the envelope remains synthetic, not a client-key ceremony. Local fast account-admission 16/16, git-integrity 14/14, writer-fence 10/10, witness-api 9/9, recovery-witness 21/21, git-mail-writer 4/4, sync-startup-record 9 PASS/1 skipped, compileall and shell syntax verified. .NET compilation and native runs require exact-head CI. No permanent third copy, other service, paid resource, price or product requirement change. No acceptance gate claimed. All five remain open (50/50/50/25/25, 40%).


Exact prior head 21b0a71391c66b13a813205f96190aca3d3e7872 [CI 50510237703](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50510237703) completed **9/10 PASS**: all jobs except storage-controller-kind. Native job 155852699084 passed earlier native Kubernetes binding/admission fixtures, but the new early root-to-role private scan failed account_live_append_scan_failed, before account HTTP/native writer startup. This run did NOT confirm the prior strict Sync startup fix, actual running pair, public vault or E2EE sync. Local reproduction isolated the Linux namespace failure: after unshare, the inherited repository FD belongs to the parent mount namespace and bind from it is rejected with EINVAL. Opening the exact kernel-reported path component-by-component with O_NOFOLLOW inside the private clone and comparing device, inode, ownership and mode to the still-held original FD fixes the reproduced failure. Only the newly pinned directory FD is the kernel bind source; verify mount identity and nosuid,nodev,noexec/read-only flags, close both FDs, then run the existing scanner as UID/GID 1000 with groups/capabilities dropped. No traversal grant, root Git, recursive cleanup or data copy. Closed diagnostics distinguish native bind/remount/identity/IO and finite Git rejection codes, not raw stdout/stderr. Native CI must confirm this exact fix. Local nested user/mount namespace regression passed actual packed Git scan, exact retention create and repeat, and read-only re-scan with no leaked mount; only the one mapped UID was available locally, so actual root-to-1000 drop remains the native CI fixture's responsibility.

Development 2026-12-21 — first live pair logical retention: the trusted private coordinator now supports --confirm-live-retention, tied to the exact original consumed OPEN epoch, current generation/anchor, alias and hold ID. Reuses the existing witness reserve-retention signed ticket; only its exact reserved refs/gtmd/protected/retention-<holdId> at the existing signed main commit may be installed by both original root host actions after validating independently decrypted unchanged account, current permit, real CRI runtime and original mounts. Run only the closed create-only Git CAS as existing UID/GID 1000, on a private non-propagating writable bind of the pinned same repo, rejecting unsafe paths, symlinks, different/non-ancestor OID and symbolic ref. A repeat with identical root is idempotent; no overwrite, arbitrary Git ref creation or deletion. Original hosts sign installation receipts; a partial host ACK can resume the same retained ticket. A concurrent live review may refresh only the already reserved exact pending root ticket, never reserve another hold under its challenge. The subsequent ordinary live append challenge carries the bounded set of exact pending reserved ref/OIDs; full read-only dual scans and existing anchor CAS allow only these new refs and never removal or modification of protected refs. The same witness transaction invokes its existing record_anchor, starting the seven-day logical retention only after identical full signed manifests confirm the new root; lost ACK returns exact verified existing anchor and hold, canceled intention does not release a root; incident extension cannot shorten the hold. No public deletion/routing, purge authorization, independent physical retention, WORM claim, full selective quota enforcement or production readiness. No new service, permanent replica, paid resource or price change. Local: account-admission 18/18 (real signatures and watermarked CAS with partial install and lost-ACK fixture), git-integrity 15/15 (real packed Git and exact create/ref/symlink refusal), retention-protection 8/8, writer-fence 10/10, recovery-witness 21/21, witness-api 9/9, compileall PASS. Native early mount regression and full actual post-sync dual retention test are included but must pass exact-head CI. All five stage-2 gates remain open (50/50/50/25/25, 40%).

Exact head 853591a96f96ffe1b631e44b31ca9fc6081f9186 [CI 50898972393](https://github.com/tometchy/GettingThingsMarkdown/actions/runs/50898972393) completed **9/10 PASS**; native job 157114221394 failed at `native integrity scanner has no successful scan`. Actual UID/GID 1000 private RO full fsck + exact writable retention root CAS preflight, real HTTP/SMTP recovery and password rotation, native preparations/checkpoint, exact gated Pod UIDs, startup publication, atomic consumption and scoped permits, actual scheduler release, original running CRI task data/trust mount proof, strict startup and History HTTPS initialization all passed. Both Pods Running. Not yet reached: successful periodic scanner observation, actual native public vault, private real receiveencrypted sync, live append CAS and paired native hold. The next integrated batch probes each role's metrics from its own exact kind node network namespace, checks positive success timestamp AND info health, preserves isolation and emits closed per-role metrics/scan diagnostics. The earlier metrics timeout's precise cause is not yet proven; no disabled scanner, shortened assertion or opened metrics port. Exact-head new native CI required.

Development 2026-12-21 — **authenticated signed-generation logical history accounting** (exact-head native CI required). The existing Git meter now measures only the signed main and protected roots, checking that the live main is a descendant and that all signed protected roots and the observed root map remain stable. Independently enrolled Sync and History hosts measure the exact generation with the same closed role-UID private read-only mount guard and bounded Git/metadata resources; both sign the result with their original role identity, account/consumption/anchor/startup/permit/runtime bindings. The coordinator compares full signed measurements and rechecks the exact witness anchor; it neither changes the anchor nor creates storage. Public Git-only GET /api/storage/logical-history requires a verified authenticated account, returns the anchor generation/time, unique ciphertext blob bytes, blob/object count, representation and the existing plan quota; admissionEnforced=false. No unanchored live usage, hard quota, receipt reservation, purge, pricing change or new service. Development per-process request rate and concurrency bounds are not distributed production abuse control. Fast actual-Git tests cover protected roots, deduplication, newer unanchored main and rejection of divergence; signed coordinator tests reject mismatching measurements/identities and verify no generation change. Native fixture compares both authenticated endpoints with real exact Git roots after the dual hold; await actual CI.
