# Threat model

## Security posture

MNCS Fabric `0.2.0a18` is a bounded execution harness plus an experimental
TLS/mutual-certificate transport foundation. Required Fedora/Linux target execution
uses bubblewrap OS containment, but Fabric is not a hardened hostile-code or
root-resistant sandbox. Only run bundles consistent with the selected containment
mode and host-kernel trust assumptions.
The first direct Fedora-to-Fedora run is recorded as operator-controlled
development evidence; it is not independent assurance.

The public consumer facade accepts opaque provenance only. A consumer may lie
about its semantic workload identity; Fabric can bind the supplied reference
but cannot establish its truth. Public-contract drift is rejected by identity
validation rather than silently accepted.

Native bundle transfer adds bounded chunk flooding, partial-transfer
accumulation, cache exhaustion/corruption, archive substitution, and stale
capability observations to the threat surface. Transfer is typed, size-bounded,
sequenced, independently verified by the worker, and atomically published;
partial material is unavailable to execution. These controls protect package
integrity and protocol state, not execution isolation or worker honesty.

Logical bundle confinement verifies immutable content, stages a private work copy,
uses argv without a shell, and validates result paths. Required bubblewrap mode adds
Linux kernel namespaces, removes ambient home/state mounts, exposes only selected
read-only system/runtime trees, leaves the staged bundle writable for results, and
uses a separate network namespace for declared-offline jobs. This does not protect
against a compromised kernel, privileged host process, malicious worker, runtime
vulnerability, denial of service, or hardware side channels. Non-offline jobs retain
host network access. Compatibility mode is explicitly `compatibility-uncontained`;
its execution record says that filesystem enforcement is absent and network
enforcement is unknown. A required-mode worker fails closed if bubblewrap or a
supported worker-local Python runtime cannot be used.

Worker self-description adds an authenticated but worker-reported view of
capabilities, resources, and service references. Authentication binds the
report to an enrolled logical worker; it is not attestation or independent
observation. The controller keeps every description/resource snapshot as
immutable history and expires availability after a bounded lease.

`fleet.refresh` may request a new description from a rendezvous-only worker
over its existing mutually authenticated TLS session. The request is a fixed
protocol message, is authorized only while lifecycle membership is active, and
has a bounded per-worker timeout. Each refresh uses a unique request identity;
a late response to a timed-out request is discarded without satisfying a
later in-flight request. This path adds no listener and no shell or command
execution. An enrolled worker can still lie in its description, and the
controller's resulting Python/tool inventory remains a partial worker claim,
not attestation or proof that an executable works.

The management plane adds worker inventory, desired-state documents, typed
maintenance actions, and certification. These travel on the existing enrolled
mTLS protocol. Desired state is not a shell script: unknown action types and
arbitrary command strings are rejected. Privilege-bearing package and OS
updates are classified and skipped rather than executed with a sudo password
or an unrestricted root session. Receipts redact tokens and private-key
material. A malicious or mistaken desired-state document can cause skipped or
failed actions and bad operator conclusions; it cannot grant a general remote
shell. Worker-reported inventory remains unattested. Self-update stages a
versioned package in the worker interpreter and relies on an existing
supervisor to restart; the applying process is not instructed to kill itself.
Controller self-update is not auto-applied.

Worker capability observations add consumer-normalized model/runtime/tool/MCP/service
facts. Fabric binds them to exactly one registered worker, rejects unsupported or
oversized metadata, and retains history in its append-only ledger. Freshness and
worker liveness are evaluated separately: retained evidence cannot remain a current
availability claim after expiry or worker loss. Capability presence never grants
execution, workspace, filesystem, shell, SSH, MCP, or semantic routing authority.

### Privileged capability broker boundary

The additive `mncs-fabric.capability-broker.v0.1` contracts model privileged
worker control as an explicit intent boundary. Capability families and operation
argument shapes are allowlisted and identity-addressed; command strings,
caller-selected executables, shell fragments, interactive passwords, SSH, and
WinRM are not protocol values. Protected profiles require bounded leases for
destructive families, bind them to worker and experiment identities, and retain
grant/revoke/expiry/cleanup history. Request results are durably replayed by
exact request identity so a retry or broker restart does not repeat a completed
operation. Audit records are append-only and redact secret-shaped fields and
bounded output.

The Linux adapter resolves fixed absolute system tools and invokes them with
`shell=False`; path, service, sysctl, device, cgroup, and package inputs are
validated against fixed policy. The Windows adapter runs in a LocalSystem
service boundary and uses a named pipe with an explicit DACL for LocalSystem,
Administrators, and one configured worker SID. The existing worker-to-controller
capability messages use the enrolled mTLS transport and canonical envelope
validation. `worker-03` unrestricted mode is explicit operator policy, not a
hostname-derived exception, and it still receives structured operations only.
Unsupported adapter operations return `SKIPPED` rather than falling back to a
privileged shell. Requirements reconciliation probes state before mutation and
reports `UNKNOWN` when compliance cannot be established.

This boundary does not attest to host honesty, kernel state, package provenance,
service semantics, or experiment correctness. A root or LocalSystem compromise,
profile/ACL tampering, filesystem race outside the adapter's checks, package or
driver supply-chain compromise, and target-image integration defects remain
residual risks. Windows service installation and the deferred Linux
mount/namespace/user/container/driver/firewall/boot adapters require target-host
validation before production use.

Execution-target references bind consumer-provided authorization provenance to one
logical worker and factual admission requirements. Persistent target dispatch
re-evaluates current membership/revocation, same-OS-user authenticated consumer
presence, worker presence/availability, bounded liveness and capability freshness,
required capabilities, optional runtime/tool identity, and consumer context before
dispatch. It selects only that worker. Disconnection, stale/absent facts, revocation,
and post-admission loss never trigger local or alternative-worker fallback.

The local peer credential authenticates an operating-system user, not an application
or human policy principal. `client_identity` is a bounded caller label. The resulting
identity proves which local user and label submitted the exact bounded request, while
`consumer_authorization_identity` remains opaque provenance and never becomes
Fabric-established permission. Capability observations are non-attested facts
supplied by a same-user consumer or bounded probe; a dishonest observation can cause
bad admission but grants no shell or filesystem authority beyond the already supplied
bounded workload. Harness or another consumer must authorize the tool and accept the
result.

Passing admission is not a reservation or future-capacity guarantee. Loss during
bundle transfer or dispatch is retained as `TARGET_BECAME_UNAVAILABLE`. Deterministic
execution request identities and worker-ledger replay return known identical results
without re-execution, but Fabric is not a distributed transaction system and does not
turn an unobserved in-flight result into certainty. Target admission and execution
evidence bind the canonical target, authenticated client/request, session generation,
capability/runtime observations, context/provenance, bundle, job, record, and receipt.

Resource placement adds consumer context and dynamic capacity to the protocol.
Fabric rejects malformed or substituted placement requests and binds the
resource snapshot and admission decision into the dispatch/receipt reference.
It does not make a consumer's model-size or offload declaration true, and it
does not make a worker's free RAM, VRAM, driver, or runtime report truthful.
Accelerator discovery is separate from executable-kernel proof; the current
dependency-free probe reports NVIDIA discovery as UNKNOWN when `nvidia-smi`
or a real runtime probe is unavailable.

Runtime profiles add a second boundary: a machine GPU, an NVIDIA driver,
`nvidia-smi`, and the Python environment that launches Fabric are distinct
claims. The optional runtime probe is operator-controlled input. A real
synchronized kernel is required before its execution status is `PASS`, but
the resulting record is still not hardware attestation. Runtime-profile
replacement, driver changes, Python-environment drift, stale probe evidence,
Torch architecture incompatibility, Windows PID reuse, path/case collisions,
and launcher attempts to stop an unrelated process are explicitly considered.

The Linux/ARM preflight adds no discovery or trust shortcut. It requires an
explicit operator endpoint, strict known-host verification, and public-key-only
SSH. A host-key entry without a usable account/key mapping is an UNKNOWN
bootstrap result. An explicitly named OpenSSH alias may supply the configured
user, key, proxy, or agent path; the helper retains only bounded effective
endpoint facts and never stores private key or agent material. The native
Linux/ARM harness uses SSH only for source, certificate, trust, and worker
lifecycle bootstrap; candidate execution material remains on the Fabric
bundle-transfer path.

### Worker bootstrap and rendezvous boundary

The proposed [worker bootstrap, discovery, and lifecycle](docs/WORKER_BOOTSTRAP_DISCOVERY.md)
adds an installation/enrollment plane around the existing execution plane. It does not
make LAN presence, mDNS, a hostname, an IP address, an installer, or an enrollment
request authoritative. Discovery is advisory; durable worker trust still requires an
operator-approved cryptographic binding between logical worker identity and key
material.

The implemented opt-in topology adds worker-initiated persistent rendezvous to
the controller while retaining current explicit controller-to-worker endpoint mode.
Rendezvous must use mutual TLS after enrollment, bind the worker certificate to active
TrustStore state, preserve replay and bounded framing semantics, distinguish session
presence from durable membership, and expose loss/reconnect as operational evidence
rather than silently carrying old liveness or capability observations forward.

Pre-enrollment bootstrap cannot rely on an already enrolled worker certificate, so it
requires a separate narrow protocol and threat surface. Short-lived single-use
bootstrap authorization, controller identity pinning/verification, explicit operator
approval, bounded request shapes, replay state, rate/time/size limits, and local worker
private-key generation are required before this can be treated as a supported
commissioning path. The bootstrap service must never accept Fabric jobs, arbitrary
commands, or remote shell requests from an unenrolled peer.

The implemented commissioning path deliberately opens no pre-enrollment
listener. It transfers bounded identity-addressed enrollment material, join
requests, and public credentials through an operator-chosen protected file
channel. The worker private key is generated locally and never appears in those
documents, diagnostics, or service environment. The handoff channel's
confidentiality and destination remain operator responsibilities. A leaked
unexpired authorization can submit at most its bound single-use request; it
cannot obtain usable credentials without the matching private key, an explicit
approval, and a separate operator CA issuance step.

TrustStore remains an authorization ledger rather than a certificate authority.
Certificate issuance may use an external operator-managed CA or a separate bounded
provisioning helper, but CA private keys must never be embedded in worker installers,
registry records, enrollment tokens, diagnostics, or remote state.

Lifecycle revocation is the logical-identity tombstone in mixed rendezvous and
legacy-registry deployments. It masks the registry entry, closes live sessions,
blocks direct scheduling, and is enforced independently of transport trust
state. The controller also appends revocations to every configured controller
trust ledger for that identity; historical records are retained.

## Protected assets

- candidate and evaluator identities;
- artifact manifests and job plans;
- raw stdout, stderr, and result identities;
- node and environment observations;
- execution and cohort records; and
- the distinction between operator-controlled and independent evidence.

## Addressed threats

The current implementation detects or bounds:

- source-bundle mutation after manifest creation;
- missing or undeclared extra bundle files;
- symbolic-link path escapes in bundles and results;
- shell interpolation through job argv;
- unbounded execution time;
- unbounded captured stdout and stderr;
- missing declared result artifacts;
- record mutation after identity derivation;
- mixed candidate, evaluator, job, or manifest identities in a cohort; and
- divergent result-artifact identities across hosts.
- duplicate dispatch and conflicting replay in the durable local worker ledger;
- stale, changed-payload, wrong-worker, wrong-job, and unsupported-version protocol messages; and
- deterministic capability mismatch and local admission exhaustion.
- placement-request substitution, stale/unknown resource snapshots,
  unsupported precision, insufficient host/accelerator memory, and explicit
  no-fallback admission behavior;
- EA-NEXT-002 archive traversal, absolute/drive/UNC paths, Unicode/case
  collisions, duplicate members, special files, expansion limits, canonical
  manifest, entry, logical identity, and exact archive identity checks;
- local-service bundle requests that attempt to make the controller open a
  consumer-chosen pathname; the client instead transfers bounded verified chunks
  and dispatches by identities resolved only inside the controller-owned cache;
- TLS loopback encryption, CA validation, client-certificate requirement,
  certificate-fingerprint enrollment, logical identity binding, revocation,
  bounded frames, and truncated/oversized/canonical framing rejection; and
- remote worker loss and incomplete replicated responses as explicit `UNKNOWN`.
- wrong-worker capability substitution, stale/future capability observations,
  malformed names, nested/unbounded metadata, and false-current inventory after
  worker loss or a failed replacement scan;
- worker-description substitution, wrong-worker resource binding, stale
  descriptions, expired liveness, and scheduling from an exact retained
  observation;
- missing work items, exact duplicate collection results, and conflicting
  duplicate results with `UNKNOWN`/`FAIL` dominance; and
- scoped EA-NEXT-005 challenge identity, nonce/window copying into receipts,
  single-use replay consumption, and persisted replay-store linkage;
- capability request/result/profile/lease identity substitution, malformed
  structured arguments, shell metacharacter injection, unsafe broker paths,
  wrong-worker lease use, expired/revoked leases, duplicate privileged request
  replay, non-canonical local frames, unauthorized Unix peer UIDs, and Windows
  named-pipe ACL policy;

The optional protocol HMAC boundary detects message tampering and unknown or
revoked key IDs. It authenticates canonical contents only; it does not provide
transport encryption, peer enrollment, or independence. TLS protects bytes in
transit and authenticates the enrolled certificate peer; it does not make that
peer independent or honest.

## Residual threats

The current implementation does not prevent:

- a root or administrator replacing the worker, interpreter, kernel, or returned evidence;
- a malicious child process escaping the worker account's ordinary permissions;
- descendant processes surviving termination on every supported platform;
- network access, despite recording the declared network policy;
- timing manipulation or dishonest host facts;
- consumer lies about model/workspace sizes or sequential-offload support;
- resource exhaustion, VRAM/RAM changes between admission and execution,
  CUDA architecture/kernel incompatibility, and placement-observation
  substitution;
- authenticated malicious workers can lie about capabilities, resources,
  liveness, or service version; Fabric records the claim but cannot establish
  its truth;
- an authenticated consumer can normalize dishonest provider output before
  capability ingestion; the observation source and non-attestation boundary retain
  that limitation but cannot independently detect the lie;
- description/resource TOCTOU remains because observations are not locks or
  hardware reservations; and
- a consumer can lie about the meaning of a work-item or partition identity;
  Fabric only preserves the opaque reference;
- a controller selectively omitting unfavorable records;
- shared-operator collusion across every machine;
- compromise of GitHub, package distribution, or the development workstation; or
- inference of independence from machine count alone.

The current transport does not provide certificate issuance, automated key
rotation, hardware-backed identity, production listener supervision, or
cross-host liveness guarantees. Native bundle transfer is bounded and
experimental; it does not provide a general package registry or delivery
guarantee. The worker now has an
experimental bounded persistent mode, but this is not production supervision
or unlimited daemon operation. The physical run does not remove these
residual limitations.

Phase A of the lifecycle is implemented as controller-local append-only state.
Authenticated worker-initiated rendezvous, bounded reconnect/session handling,
worker observations, and controller-owned service dispatch are implemented and
covered by deterministic integration tests when explicitly configured. A protected
file-mediated commissioning and operator-CA issuance command is implemented, but no
online bootstrap, controller discovery, or physical systemd/reboot claim is made. The
foreground controller runtime owns
lifecycle and worker state independently of consumers; the embedded `FabricClient`
path remains a compatibility mode.

The experimental persistent-controller transport is local-only on POSIX. It uses
separate restrictive AF_UNIX consumer and operator sockets, peer-UID checks,
bounded canonical frames, request deadlines, service-ledger replay rejection,
and an exclusive controller-state lock. Socket parents and stale endpoints are
checked for symlink, ownership, type, and unsafe-permission conditions. The
operator socket is an explicit local administrative boundary, not an anonymous
LAN API; a same-account local compromise remains able to act as that operator.
Malformed, oversized, truncated, expired, replayed, or unauthorized requests
fail closed. The service ledger is separate from the lifecycle ledger so service
events cannot make lifecycle projections unreadable.

Phase A mitigations include hashed one-time enrollment tokens with atomic
consumption, bounded exact-field requests, immutable decision records, exact
public-key binding, durable active-identity rebind rejection, explicit fleet
revocation, session generation checks, and deterministic duplicate-session
`DUPLICATE_IDENTITY` state. Lifecycle diagnostics omit raw tokens and private key
material. Controller status/doctor does not expose a LAN administrative listener.
The consumer service boundary carries bounded dispatch only when the running
controller has a configured worker backend. Rendezvous is authenticated on its
separate worker-facing mTLS listener and is projected to consumers only while that
listener is running. Neither feature grants administrative authority to consumers.

Remaining service threats include controller daemon compromise, unauthorized local
clients, restart/reconnect storms, and state corruption/recovery. They remain
bounded by local filesystem permissions and ledger corruption diagnostics but are
not solved by this phase. Worker presence is never inferred from controller health
or consumer connection state.

These gaps must remain explicit `UNKNOWN` or limitations. They must not be rewritten as PASS.

## Remote transport requirements

A network worker must retain:

- mutual authentication and explicit node enrollment;
- replay-resistant job and response identifiers;
- encrypted transport;
- allowlisted controller identities;
- fixed protocol messages rather than remote shell strings;
- job admission limits and concurrency bounds;
- durable append-only local execution records;
- revocation and key rotation; and
- tests for stale, duplicate, reordered, truncated, and substituted messages.

Further bootstrap/rendezvous work must retain:

- discovery that is advisory only and cannot create TrustStore authority;
- cryptographic verification of the selected controller before durable worker trust;
- short-lived, single-use enrollment authorization with durable replay handling;
- explicit approval or equivalently explicit pre-bound operator authorization;
- local-only private-key generation and secret-redacted diagnostics;
- rejection of silent active-identity rebinding after reinstall or key replacement;
- deterministic handling of duplicate sessions claiming one logical worker identity;
- distinct durable membership, current session presence, liveness, capability freshness,
  and resource freshness;
- bounded rendezvous connection counts, handshakes, idle periods, reconnect behavior,
  and backpressure; and
- no fallback from failed Fabric connectivity to SSH, WinRM, shell, or anonymous
  execution.

The following explicit threats are modeled but not fully solved by this
iteration:

- network attacker: TLS prevents passive/plaintext transport observation when
  configured correctly; endpoint availability and operator trust remain
  UNKNOWN;
- stolen worker or controller certificate: revocation is operator-managed and
  must be propagated to every trust ledger; a stolen active certificate remains
  trusted until revocation;
- replayed valid TLS request: durable request identity and worker replay state
  prevent duplicate execution, but TLS itself provides no replay semantics;
- replayed valid MNCS challenge: the separate challenge replay ledger rejects a
  consumed challenge, but this remains bounded by the operator-controlled local
  store;
- persistent trust revocation: the worker reloads its append-only trust ledger
  before each request, so an operator-revoked controller certificate is
  rejected between requests; replacing the local trust state remains an
  operator trust assumption;
- authenticated malicious worker/controller: Fabric records observations and
  identity mismatches, but cannot make an authenticated peer truthful;
- connection exhaustion, oversized frame, slow sender, dropped connection, and
  bundle substitution: bounded time/frame checks and identity validation fail
  or remain `UNKNOWN`; they do not provide availability;
- DNS/address confusion: current client pins the enrolled certificate
  fingerprint and logical worker, but operators must configure the intended
  address and CA; and
- local root replacing certificate/trust state: out of scope for Fabric’s
  ordinary account controls and remains UNKNOWN.
- resource reservations: Fabric does not reserve VRAM or host RAM; concurrent
  accelerator workloads can invalidate an otherwise fresh admission.
- runtime proof can become stale when the worker interpreter, Torch/CUDA
  versions, driver, or GPU identity changes; Fabric does not install or manage
  those environments;
- Windows worker lifecycle state can be lost or become stale, although the
  launcher binds stop operations to a recorded process-start token; and
- `nvidia-smi` discovery and `torch.cuda.is_available()` are insufficient proof
  of executable CUDA kernels.
- consumer-declared sequential-offload support is not proof that the provider
  runtime can execute it;
- runtime-capability evidence can be substituted, become stale, or describe a
  different Torch/Accelerate environment unless its profile and environment
  identities are checked; and
- Windows jobs inherit bounded platform identity and toolchain variables.
  Fabric trusts the operator's system directories, Visual Studio installer
  and installed developer scripts. It runs a fixed local setup command with
  AutoRun disabled in the installation directory before applying job overrides.
  No job or bundle input enters that command. Only compiler, SDK and search
  paths and versions listed in windows_msvc.py cross this boundary. Job argv
  still executes directly. Discovery does not certify a worker capability.

For the proposed lifecycle specifically, additional modeled threats include:

- spoofed mDNS/DNS-SD advertisements selecting an attacker-controlled bootstrap
  endpoint before controller fingerprint verification;
- stolen, guessed, logged, or replayed enrollment authorization;
- an enrollment request racing the intended worker and consuming a one-time token;
- an operator approving misleading hostname/platform hints that are not attested facts;
- a cloned worker credential creating simultaneous authenticated presence;
- a reinstalled worker attempting to take over an existing logical identity with a new
  key;
- reconnect storms exhausting controller handshake/session capacity;
- a disconnected session leaving stale observations incorrectly visible as current;
- bootstrap/provisioning code accidentally gaining execution-plane command authority;
  and
- an installer or support bundle leaking worker, controller, token, or CA private
  material.

The design requires explicit mitigations and adversarial tests for these cases before
automated commissioning can be treated as more than experimental convenience.

The boundaries are intentionally separate: TLS protects transport; HMAC
authenticates a message; bundle verification protects package integrity;
receipts record execution observations; and reconciliation compares evidence.
Discovery locates candidates; enrollment authorizes an identity binding; neither makes
a worker honest or independent. None establishes independent custody, hardware
attestation, root-resistant evidence, MNCS/MNCDS conformance, or certification.

## Reporting

Report security vulnerabilities according to [SECURITY.md](SECURITY.md). Do not publish secrets, private node addresses, authentication keys, or unredacted exploit details in a public issue.

## Gen-10 embedded socket boundary

The trusted host grants one socket endpoint or connected descriptor. The
compiled MNCS handler receives bounded pages. Keep operator and consumer
activation units separate and do not expose operator operations on TCP.
A matching local UID does not distinguish applications owned by that UID.
The TCP provider requires mutual TLS, the configured CA and an exact peer
certificate pin. Obtain pins from current enrollment state. Close sessions
on revocation and reject duplicate identities before accepting work.

The transport checks lengths, phases, deadlines and channel identity. It
cannot establish canonical message identity, replay safety, durable completion
or application authorization. The host supervisor must enforce concurrency,
CPU and memory limits. Never retry a job solely because a frame timed out.
The qualification handler has no production authority. See
[the socket test boundary](docs/native-sockets.md).

## Native Linux controller

The service account owns both mode 0600 sockets. Its admin socket is an
operator capability. Client identity labels do not authenticate different
users sharing that account. Protect the parent directory and grant file.
Only locally provisioned CA chains and pinned certificates admit network
peers. A peer cannot select a different grant by changing its message.
Authorization changes outside the native registry require a new grant
snapshot and restart. Revoke inside the running controller first.

Requests are bounded, canonical and freshness checked. Service IDs and
worker nonces survive process death until expiry. Transactions reserve
dispatch before any network effect. A missing result after reservation
requires investigation and never authorizes automatic duplicate execution.
The journal protects against process failure, not an attacker controlling
the service account or restoring a stale database. Back up the WAL with the
database using SQLite backup. Bundle archive digests are checked on upload.
Workers must verify logical bundle contents before running them. Treat
worker reports as authenticated claims, not independent verification.

### Online authority and fleet operations

An operator may issue a bounded, single-use enrollment token over the admin
socket. The database retains its digest. Approval binds an explicit worker
identity to a canonical PEM public key. The Linux provider accepts that key
only after CA verification and a live proof of possession in mutual TLS.
The existing certificate pins take precedence. Revocation blocks new frames
and survives restart. Enrollment never issues a private key or signs a CSR.

The scheduler converts UTC instants using the policy's named timezone.
A scheduling decision records an assignment, not proof of execution.
Replica slots are admitted together. Each effect has its own reservation,
request identity and receipt. An interrupted dispatch remains uncertain.
A rollout snapshots local operator actions and sends them one worker at a
time. Socket callers cannot provide arbitrary package commands. A missing
maintenance acknowledgement stops the stage. Successful certification
and a fresh READY reply are required before advancing past a canary.

## Portable worker boundary

The native worker trusts a locally provisioned CA, peer role and exact controller leaf fingerprint. Canonical framed messages have bounded lifetimes and sizes. A pinned controller is trusted to authorize jobs. TLS protects transport replay. A job reservation binds a request identifier to its canonical scope before process creation. A matching completed request returns stored evidence. A collision or unfinished reservation refuses execution. This does not provide exactly-once delivery or a general persistent nonce ledger for management operations. Protect state against deletion and rollback. Do not run concurrent management writers for a shared state directory.

The host checks chunk sequence, archive and entry hashes, path locality, case collisions, sizes, manifest membership and file type before launching a script. ZIP expansion is bounded. Linux required mode uses Bubblewrap with isolated namespaces and read-only runtime mounts. Compatibility-uncontained runs with the service account's filesystem and network permissions. Only use it with trusted workloads. Declared offline does not establish network isolation in that mode. Timeouts and output bounds do not guarantee descendant cleanup, CPU quotas or disk quotas. A compromised service account can forge local evidence. Receipt hashes assert consistency only.

## Client leaf renewal extension

The operator may queue a bounded public leaf for the exact enabled,
approved membership. The consumer socket cannot publish or inspect it.
The worker requires a negotiated idle heartbeat, the local membership pin,
one canonical PEM certificate, its local CA and time validity, exclusive
client-auth usage, matching subject and public key, and increasing expiry.
Reordered or stale leaves cannot roll back the installed credential.
Publication proves queueing only. Confirm the reported fingerprint on
a fresh new session. A worker observation is not hardware attestation.
The account and its state volume remain trusted. Use a single writer
and a private directory. The previous certificate remains valid under
the CA until expiration or membership revocation. Renewal does not
recover a revoked or expired identity, change keys or delegate signing.
Continuous work can delay delivery. Unavailable storage or a broken
transport can delay reconnection. A fresh job racing the idle boundary
can see transient unavailability. No in-flight job is preempted for renewal.

### Generation installation

The admin socket can offer a detached release signature to one drained,
idle member on its current normal boot. Offers expire after five minutes.
The worker can report false telemetry or withhold the signature. Its
observation is evidence from the enrolled machine, not remote attestation.
The separate privileged Alpine installer must verify the producer signature
and actual staged bytes against a fixed local target before arming tryboot.
Boot and membership scope govern delivery. The offline signature itself
authorizes a release pair and must be treated as reusable for that pair.
Never place the producer key on a worker or in a controller message.

### Release transport

Authenticated delivery and a digest detect routing and transfer errors.
A malicious worker can falsify progress, replace its own download, delay a
trial or refuse service. The OS must use a fixed local release pair, bounded
no-follow copy, independent producer trust and private staging. A signature
authorizes that pair, not a shell, caller-selected filename or generic
archive service. The controller retains a copy of the release in its local
database. Replacement overwrites records in order. Unused tail records
can persist but are outside the committed cursor and never delivered. Never upload machine secrets. A new boot,
different member, stale link, undrained scheduler or live job stops delivery.
Test out-of-order, short, corrupted, resumed and wrong-member windows.
Boot observations alone do not constitute independent hardware attestation.

### Promotion

The operator can submit a detached promotion signature only over the admin
socket. The controller joins it to the enrolled, drained, idle trial, current
kernel boot ID and completed archive. Delivery expires after 90 seconds.
A release signature alone does not authorize the selector change. The OS
verifies a separate signed intent from the immutable trial root and checks
local health. The worker must never own the selector or a producer key.

An intent authorizes a specific built image with a unique release nonce.
It is reusable on the same image if copied. The controller scopes transport
to a boot. Local health gates and guarded recovery must work even when the
operator stops or a receiver misreports progress. Do not infer attestation
from a report or use a stale trial as a successful normal boot.

An unapproved trial that falls back before a promotion decision can be
retried twice by the running plan. Bind it to the same fallback, membership,
target and archive with a fresh boot scope. The operator must stop on
post-authorization rejection. The receiver must preserve an existing root
and verify its final digest before trying it again. Reuse staged records
only for the same member, target, byte count, digest and signature.

### Rotating slot identity and startup repair

Reusing a slot can make an old observation look like a new deployment.
Bind each step to the digest of a unique intent and require the expected
fallback and a new acknowledged boot. Reject a broken chain, repeated
identity and reuse of the active or fallback slot. A replayed package
must also fail the receiver's local source selector and firmware checks
before any retirement. The producer is trusted to construct these checks.
An operator plan alone grants no authority to erase a slot.

The worker can suppress startup repair by writing the volatile marker.
Treat it and recovery reports as availability signals, never independent
attestation or permission to promote. The local boot policy bounds resets
during a controller outage. Losing contact after a successful heartbeat
must not restart an active workload. These controls do not cover physical
media replacement or a compromised privileged receiver.

### Unattended release admission

The follower is a trusted local admin client. It uses a read-only-in-use
producer channel with fixed filenames and an independently configured
trust file. Only the trusted publisher should have write access. Verify
the detached offer, archive and approval before draining. Pin the worker,
enrollment, source, expected fallback, target, incoming intent and byte
digests. Persist consumed sources to prevent cycles. The clock and local
journal are trusted. No remote administration listener is added.

Claim and finish are admin-only. Claim checks the window and current boot,
rejects outstanding jobs and drains in the same database transaction.
An explicit operator drain, resume, quarantine or revocation invalidates
the claim. Finish cannot release an unrelated hold. Service failures can
delay an upgrade or leave a worker drained for review. A missed selector
receipt is never reconstructed from a later boot. These observations
are operational evidence, not independent attestation.

A measured offer binds the declared source and installed helper digest
to the promotion intent. Missing or unequal measurements stop approval.
These values are reported by the enrolled worker. They do not prove
source equivalence against a malicious builder or compromised worker.

### Display observation v1

An opted-in immutable Linux root supplies a fixed display digest. The
workspace can misreport progress. The agent checks process ancestry,
the boot receipt and advancing acknowledgements on its own monotonic
clock. Neither a frame number nor process RSS proves pixel correctness.
Only numeric counters and the validated image identity cross this
boundary. No screen contents, user input, new commands or listeners
are involved. The display user cannot write the trusted expectation.
The follower checks the signed image requirement before approval and
again on a separate normal boot. Older releases omit that requirement.

The optional root-display profile adds a numeric presentation count,
boot-relative first presentation time, input timing and a successful
isolated navigation check. The public /run/mncs-fabric-live marker is
provisioned separately from the private mailbox. Its timestamp indicates
a recent authenticated acknowledgement only. It confers no authority.

For display-bound offers, normal boot observation restarts on a stale
report, disconnect, failed health, changed boot, renderer, session or
regressing sequence. Require at least 25 seconds of fresh observations
and two further progress steps before releasing the claim. The local
busy marker reports a validated command in progress. It never satisfies
controller freshness or promotion and cannot confer a grant.
