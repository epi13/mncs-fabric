# Architecture

## Purpose

MNCS Fabric is the execution plane between a development control plane such as MNCS Forge and project-owned harnesses or evaluators. Its core responsibility is to preserve identity and evidence boundaries while moving a declared job onto one or more physical machines.

## Components

### Controller

`LocalController` maintains an in-process worker registry, deterministic
capability admission, immutable dispatch identities, and durable dispatch
history. `NetworkController` registers endpoint configuration with a typed
transport and can request an authenticated worker description. Worker-observed
capability and resource records replace the current scheduling observation
while prior records remain in the controller ledger. Liveness expires after a
bounded lease; remote worker loss is returned as `UNKNOWN` and never fabricated
into a result. It is an operator service, not a conformance authority.

### Worker

A worker verifies a job bundle and manifest, checks required capabilities, creates an isolated working copy, executes a fixed argv without a shell, captures bounded observations, and returns a self-identifying execution record.

The current alpha implements this behavior locally through `LocalWorker.handle`
and exposes an explicit `TLSWorkerServer` endpoint. The endpoint requires a
client certificate, verifies the enrolled controller fingerprint and logical
identity for every connection, and accepts one bounded canonical envelope per
connection. `serve_once()` preserves the original one-request behavior;
`serve_forever()` is an explicitly bounded persistent service with request,
idle, connection, and graceful-shutdown limits. It does not offer plaintext or
HMAC-only fallback.

### Public application boundary

`FabricService` is the stable boundary for node inspection, capability inspection, plan validation, local execution, record verification, collection, and reconciliation. The CLI delegates to it. Forge invokes the same bounded service contract through its declared Provider Protocol workflow; it does not import Fabric internals.

The persistent controller service treats `controller.status` and `fleet.list`
as last-known read models. They do not describe workers. `fleet.refresh` is
the explicit probe. Worker endpoints default to one concurrent connection, so
an implicit describe during inference can stall unrelated clients or mark a
busy worker unavailable. Fleet refresh therefore uses composable deadlines:
the 30s service-frame TTL is the control-plane answer bound, each worker has
its own probe deadline, and probes run concurrently. A slow worker is
classified `TIMEOUT` and retains last-known availability instead of expiring
the service request as `UNKNOWN`. Worker reachability, capability-inventory
freshness, and model inventory are distinct observations.

For workers available only through an authenticated rendezvous session,
`fleet.refresh` sends the existing typed `worker.describe.request` over that
session using the same service and per-worker deadline bounds. Active lifecycle
membership is checked before the request. A fresh response updates the live
session description and capability ledger; its worker-observed baseline is
limited to the reported Python runtime version and executable names. It does
not query provider models, services, or executable versions. The observation
retains the worker capture time, is explicitly partial and unattested, and an
old description cannot become current merely because the controller rereads
it. The background capability refresh also projects fresh descriptions from
active direct and rendezvous worker reports.

Running-service capabilities are advertised in `service_capabilities`, not
only the package version. A newer source talking to an older controller must
report `restart_required` instead of generic compatibility.

Scheduled work is a Fabric-owned queue plus operator availability policy.
Windows are permission, not a command. Commons may observe work but never
authorizes dispatch. Forge keeps evaluation semantics. Project agents such as
RAVEL and MNEL should express capability/resource needs and consume this
queue rather than building a second scheduler.

`mncs_fabric.api.FabricClient` is the consumer-facing distributed facade. It
composes local and registered mTLS workers, typed `RemoteWorkerConfig`, bundle
transfer, replication, reconciliation, Fabric-owned receipts, and optional
`ConsumerContext` provenance. Consumers do not construct
`NetworkController`, `TLSNetworkTransport`, or `TrustStore` for ordinary use;
those remain supported advanced interfaces. The identity-addressable
`mncs-fabric.public-contract.v0.1` descriptor reports the supported schemas and
features.

`resources.py` is the provider-neutral placement boundary. A `ResourceSnapshot`
is a time-varying identity-addressed observation, not part of the stable node
fingerprint. A `PlacementRequest` binds consumer resource intent without
importing MNEL, RAVEL, Torch, or Accelerate. The scheduler evaluates it against
a fresh snapshot and emits an identity-addressable admission with explicit
reasons. A provider runtime may attach an
`ExecutionPlacementObservation`; Fabric records and binds it but does not
attest to its truth. CPU, full accelerator, and sequential CPU offload are
placement modes, not implementations of model-layer movement.

`worker_state.py` owns bounded worker-description and worker-liveness profiles.
Descriptions are authenticated worker reports, not attestation.
`capabilities.py` owns the additive provider-neutral worker-capability observation.
`FabricClient` binds normalized observations to registered worker identities, retains
their history in the appropriate controller ledger, and evaluates freshness plus
worker liveness without converting a stale claim into current availability.
`collections.py` owns generic work-item and collection completeness; consumer
projects retain partition meaning and semantic aggregation.

`inventory.py`, `desired_state.py`, `management.py`, `providers.py`,
`maintenance.py`, `certify.py`, and `fleet_ops.py` own the management plane.
Inventory is a worker-observed companion to `worker-description.v0.2`. Desired
state is operator policy composed from reusable profiles. Providers execute
typed actions on the worker without a shell. Certification is
capability-aware and does not treat installer exit codes as success.
Management state is distinct from liveness; the scheduler and the worker both
refuse ordinary work while a node is draining, in maintenance, degraded, or
quarantined. See [Fleet management](docs/FLEET_MANAGEMENT.md).

`capability_broker.py` owns the additive `mncs-fabric.capability-broker.v0.1`
contracts for privileged worker control. A request names one capability family,
one enumerated operation, and one exact structured argument object; it never
contains a command string or caller-selected executable. Explicit worker
profiles select `unrestricted` mode for sacrificial `worker-03`, a protected
Linux broker for `worker-02`, or the Windows broker profile. Protected
destructive operations require bounded, worker- and experiment-bound leases.
The broker records append-only audit and replay-result ledgers and returns
`UNKNOWN` or `SKIPPED` when current state or an adapter is unavailable. Linux
uses fixed `shell=False` argv; Windows uses a LocalSystem named-pipe endpoint
with a worker-SID DACL. See [Capability broker](docs/CAPABILITY_BROKER.md).

`lifecycle.py` owns the additive `mncs-fabric.*.v0.1` commissioning contracts:
single-use enrollment authorization, bounded bootstrap request, immutable
approval/denial/expiry decision, fleet membership/revocation, and authenticated
session presence. It uses the existing append-only ledger and never changes the
meaning of `worker-registry.v0.1` or turns TrustStore into a CA. Membership,
presence, liveness, capability freshness, and resource freshness remain separate
claims; only a fresh enrolled authenticated session can report current
availability.

`commissioning.py` is the explicit operator file-handoff boundary for Fedora
commissioning. It creates identity-addressed, bounded enrollment material and
join/credential documents; generates and retains the worker private key only on
the worker; requires an approved lifecycle decision before an operator-held CA
can sign the CSR; and activates pinned credentials into protected worker state.
It opens no pre-enrollment network listener and does not turn TrustStore into a
CA. Approved lifecycle membership is projected into rendezvous authorization at
runtime, so ordinary clients can observe an authenticated commissioned worker
without receiving controller registry or trust configuration.

`controller_service.py` is a platform-neutral foreground service foundation.
It owns lifecycle state independently of a consumer process and exposes
status/doctor checks suitable for a thin systemd or Windows supervisor. Its
experimental local transport is a versioned, bounded AF_UNIX service with
separate consumer and operator sockets, a service ledger, replayed-request
rejection, restrictive path/peer checks, and an exclusive controller-state
owner lock. `FabricClient.connect()` reads the persistent controller without
loading controller ledgers into the consumer; `FabricAdminClient` is the
explicit operator surface. The embedded `FabricClient`/controller path remains
supported for tests and development. An explicitly configured controller-owned
worker backend enables bounded execution dispatch, capability ingestion, worker
observations, and authenticated worker-initiated rendezvous over the running
service boundary. Those instance-dependent operations are advertised only by the
live `service_features` projection; the static package contract does not claim
them. Windows local transport and general LAN administrative listeners remain
planned.

### Distributed capability and target separation

Fabric should support distributed agent harnesses without becoming an agent harness
itself. A consumer may need to place inference on one worker while the authoritative
workspace and tool execution remain on another host. Fabric therefore treats these
as separate consumer concepts rather than collapsing them into a single worker:

- **inference placement** identifies the worker/runtime selected to host model
  execution;
- **workspace authority** remains a consumer-owned reference to the host or service
  that owns mutable task state; and
- **tool execution target** identifies the enrolled worker or controller-local
  executor on which an explicitly authorized bounded tool operation runs.

Fabric may carry identity-addressed references and evidence for those targets, but it
does not decide their semantic relationship. A remote model receiving inference
placement does not thereby gain filesystem, SSH, shell, MCP, or workspace authority.
Any tool request must return to the consuming harness or other control plane, which
applies its own policy and then submits a separate bounded execution request if the
tool truly belongs on a remote worker.

`targets.py` implements the shared `ExecutionTargetReference` contract. It
binds an exact logical worker, the sole supported bounded-argv execution class,
factual required capabilities, optional runtime/tool capability identities,
consumer context and authorization identities, and bounded liveness/capability
freshness expectations. Current membership, authenticated presence, AVAILABLE
state, and `fallback_policy=NONE` are mandatory. The reference contains neither
argv nor tool-selection semantics. `FabricClient.execute_target()` uploads a
verified immutable bundle to the persistent controller, binds the same-OS-user
authenticated local peer and exact request, re-evaluates the current target facts,
and dispatches only through that worker's authenticated transport. The controller
persists identity-addressed admission and execution evidence. The authorization
identity remains consumer-provided provenance rather than Fabric-verified semantic
permission; Harness policy enforcement and result acceptance remain separate.

Target admission is observational, not a resource reservation. A worker can become
unavailable between the check and execution. Fabric reports that race as
`TARGET_BECAME_UNAVAILABLE` and does not schedule a substitute. Identical retry uses
the durable execution request identity and the worker replay ledger, returning the
known result as `DUPLICATE_IDEMPOTENT` when available.

The capability-observation API can advertise provider-neutral facts such as:

- installed model/runtime identities and declared runtime features;
- worker-local executable/tool capabilities;
- worker-local MCP endpoint identities;
- CPU, accelerator, memory, architecture, and resource observations; and
- bounded workspace or service references explicitly configured by the operator.

These observations are inputs to consumer routing, not semantic recommendations.
Fabric must not assert that one model is better for coding, that a particular MCP
should be called, or that a task should be decomposed. Model suitability, task DAGs,
reduction, verification, approval, and escalation remain consumer-owned.

Controller-hosted capabilities do not need to be replicated onto every worker merely
because inference runs remotely. A consumer may proxy a tool or MCP call through its
own control plane and send only the bounded result back on the next inference turn.
Conversely, worker-local tools may be invoked through an explicit Fabric execution
target when the resource is inherently attached to that worker. Both paths preserve
the distinction between inference authority and execution authority.

Shell access remains intentionally narrow. Fabric's execution primitive continues to
be fixed argv without an ambient shell. If a consumer introduces Bash or PowerShell
script execution, the script must be represented as an explicit bounded workload and
subject to consumer policy before Fabric receives it. Fabric must never fall back to
arbitrary SSH or interactive remote shell access when a target is unavailable.

### Protocol and durable state

`protocol.py` defines `mncs-fabric.protocol.v0.1` fixed envelopes. `transport.py`
adds bounded four-byte-length framing, canonical JSON validation, timeouts, and
TLS. `enrollment.py` provides an operator-managed append-only identity trust
ledger. `store.py` provides a Fabric-owned append-only JSONL ledger with
sequence and SHA-256 linkage, exclusive writer locking, bounded reads, `fsync`,
corruption detection, and explicit tail recovery. `controller.py` and
`worker.py` use the ledger to distinguish idempotent duplicate delivery from
conflicting replay.

The persistent controller keeps `lifecycle.jsonl` semantically scoped to
enrollment, membership, and presence records. Controller start/stop and local
service-request evidence is written to the separate
`controller-service.jsonl`. A client connection closing is not a worker
disconnect event; only the worker session owner may publish presence changes.

Detached execution uses a separate append-only `detached-execution.jsonl` ledger.
The consumer request ends after durable `QUEUED` acceptance; a controller-owned
thread records `RUNNING` and a terminal result independently of that socket. On
controller restart, unterminated work advances through `RETRYING` with a new attempt.
This is execution durability, not semantic task acceptance or Commons authority.

Transport timeouts have distinct scopes. Connection establishment, TLS handshake,
worker description refresh, control messages, and listener idle periods use short
operator bounds. Persistent `fleet.refresh` never borrows the service-frame TTL
as the worker probe budget; it derives an operation deadline from the remaining
request TTL, then a per-worker deadline from that remainder. Only a validated `dispatch.request` widens its response deadline,
using the declared job `timeout_seconds` plus a small bounded protocol overhead.
The job executor retains its own deadline and emits an execution record terminated
with `TIMEOUT`; failure to receive any complete result by the network deadline is
instead `TRANSPORT_TIMEOUT`. Framing uses one monotonic total deadline, so partial
bytes cannot keep a socket alive indefinitely.

Fabric does not interpret Commons records or invoke Commons tools. A consumer such
as MNCS Harness may place a model through Fabric, execute a controller-owned
Commons operation under its own policy, and submit the next model turn through
Fabric. Fabric carries the invocation and opaque consumer provenance while remaining
neutral about the tool meaning, authorization, and truth of translated evidence.

### Family receipt adapter

`receipts.py` produces the current experimental MNCS typed execution receipt as a companion observation. It maps only facts present in a Fabric execution record and emits UNKNOWN or `not-asserted` for sandboxing, network isolation, custody, independence, attestation, correctness, and conformance. See [docs/FAMILY_COMPATIBILITY.md](docs/FAMILY_COMPATIBILITY.md).

`challenges.py` is an additive EA-NEXT-005 compatibility boundary. A
controller may carry a verifier-scoped challenge through dispatch; the worker
copies only its nonce/window observations into the receipt, and the controller
consumes the challenge once in a separate durable local replay ledger. Fabric
protocol request replay and MNCS freshness replay are deliberately distinct.

### Execution-bundle compatibility

`bundles.py` verifies the current MNCS EA-NEXT-002 ZIP shape without extracting
untrusted content. It keeps the raw logical bundle identity distinct from the
exact `sha256:` archive identity and binds receipts through a companion record.
`bundle_transfer.py` adds bounded Fabric-native offer/chunk/commit transfer.
Workers independently verify the archive, materialize only verified regular
members, and atomically publish an immutable cache entry. SSH remains an
operator bootstrap channel for source, trust, and worker startup; it is no
longer required to stage candidate execution material in the native-transfer
path.

The local persistent-service boundary uses the same identity separation and a
bounded offer/chunk/commit sequence before dispatch. The controller publishes a
verified archive into its own cache and resolves only an identity reference during
execution. A consumer-supplied filesystem path is not accepted as a service
execution reference, so Harness and Control do not need controller state-directory
knowledge or shared path authority.

The bounded Linux operator harness in `scripts/two_host_fedora_test.py` stages the
exact source, trust material, and verified execution material over SSH, then
uses direct Fabric mTLS for the request. SSH is not a candidate execution
path, and the harness requires explicit host/key arguments.

`scripts/linux_worker_preflight.py` and
`scripts/raspberry_pi_native_bundle_test.py` reuse this Linux path for ARM
workers. The Raspberry Pi configuration is explicit and local-only; a known
host key without a configured account/key mapping is recorded as `UNKNOWN`,
not converted into a worker claim. The current ARM preflight evidence is
therefore bootstrap evidence only and does not establish a commissioned Pi.

### Artifact store

Artifacts are addressed by ordered SHA-256 manifests. Manifest verification rejects missing, altered, symbolic-link, and undeclared extra files. Workers execute a copy of the verified bundle rather than the source bundle.

### Reconciler

The reconciler verifies execution-record identities and requires agreement on job, candidate, evaluator, and artifact identities. A cohort fails when declared result artifacts disagree. A cohort remains `UNKNOWN` when any execution is incomplete or unsupported.

Resource admission is time-of-check/time-of-use bounded: the snapshot used for
a decision is retained in the result, but Fabric does not reserve VRAM or
guarantee that resources remain available at launch. Dynamic resource
quantities are operational evidence, not correctness or assurance.

The bounded two-host harness uses SSH only for exact-revision bootstrap and
material staging. It launches a narrow worker process and performs the actual
request over direct Fabric TLS. The sanitized result in
`development-evidence/` is operator-controlled development evidence; it does
not elevate a receipt, bundle, or physical host count into assurance.

## Data flow

1. A generator or operator creates a candidate bundle.
2. Fabric creates an ordered artifact manifest.
3. A job plan binds the candidate, evaluator, artifact manifest, argv, resource limits, capabilities, and expected result paths.
4. A worker verifies the inputs before launch.
5. The command runs in a temporary working copy with bounded output and time.
6. Fabric identifies declared result artifacts and emits a raw execution record.
7. The reconciler compares records without rewriting their observations.
8. Separate project evaluators or MNCS/MNCDS validators consume the resulting evidence.

For a consumer-owned distributed agent session, an additional control loop may occur
outside Fabric: the consumer places inference on one worker, receives a tool request,
applies policy, optionally submits a separate bounded execution request to the
controller or another worker, and returns the bounded result on a later inference
turn. Fabric records each admitted execution independently and does not merge those
steps into semantic agent authority.

## Status ordering

- `FAIL`: a declared check contradicted the artifact, execution, or cohort requirements.
- `UNKNOWN`: execution could not establish the declared result, including timeout, unavailable capability, output limit, launch failure, or cancellation.
- `PASS`: every implemented declared check passed.
- `CANCELLED` is a termination reason, never an outcome: a cancelled execution reports outcome `UNKNOWN`. Cancellation is operational, not semantic; higher layers decide what it means.

## Forge boundary

Forge owns verification orchestration, admission policy, workflow, and continuous verification. Fabric owns the worker fleet and bounded execution beneath it. The direction is Forge → Fabric execution request → bounded execution → observation → Forge (today via the `FabricExecutionFacts` translation shape; a Fabric-backed Forge runner remains future work, not a second workflow engine inside Fabric).

Concretely: placement envelopes arrive in the request and Fabric evaluates fit against observed worker snapshots — it never invents resource policy. Reconciliation rolls up execution-record agreement; it never decides whether a test or obligation is satisfied. Cooperative cancellation is available at the execution boundary (`execute_local(..., cancel_event=...)`, mirrored by `FabricService.execute_local`): a set event terminates the child process tree, reports `CANCELLED`/`UNKNOWN`, and never converts to FAIL. Cancellation requested before spawn cancels without spawning; late cancellation after completion is a no-op; repeated cancellation is idempotent.

Known limitation (pressure): cancellation propagation stops at dispatch. The worker protocol has no cancel message, so a cancellation raised above the worker (queue/service/Forge adapter) cannot reach an already-dispatched remote execution except through its timeout. Adding protocol-level cancellation is future work owned jointly with the Forge runner integration.

Across a cohort, `FAIL` dominates `UNKNOWN`, and `UNKNOWN` dominates `PASS`.

## Current non-goals

- Kubernetes or general-purpose cluster orchestration;
- arbitrary remote shell access;
- granting a remote inference worker ambient authority over another host's workspace;
- semantic model selection, task decomposition, agent planning, reduction, or escalation;
- independent certification;
- protected holdout custody;
- network or kernel sandboxing;
- hardware attestation;
- a distributed RAVEL mechanism; and
- public semantic ownership for MNEL/RAVEL workloads or collection aggregation; and
- production multi-host commissioning and reboot/reconnect evidence across supported OSes;
- online certificate provisioning, mDNS/DNS-SD discovery, and non-Fedora installer packaging; and
- arbitrary remote shell, ambient SSH/WinRM, or consumer-owned controller state.

## In-band client leaf renewal

For approved online enrollments, a local operator can publish one public
PEM leaf via worker.leaf.publish on the admin socket. The durable offer
is scoped to the member and worker. worker.leaf.status returns the queued
PEM digest, current job phase and authenticated worker observation.
The existing issuer remains a separate local authority. No signing keys,
CSRs or issuer endpoints travel over the worker connection.

A Linux rendezvous worker opts in with RenewalMember set to its approval
identity. It reports an additive mncs-fabric.leaf.v1 description. Only an
idle heartbeat with no other command can receive the matching leaf.
Worker TLS verification precedes the agent reducer's activation decision.
A synced same-volume replacement and normal reconnect reload the key pair
in the same process. An execution response alone never triggers rotation.
Old descriptions and direct workers do not negotiate this extension.

### Optional generation observation and handoff

Opted-in Linux session workers report os_generation in their description.
Use worker.generation.status SOCKET WORKER to inspect the boot and slot.
After draining, worker.generation.authorize SOCKET WORKER MEMBER BOOT TARGET
reads a detached signature of at most 1024 bytes from stdin. A heartbeat
without an execution command can deliver it to the fixed volatile mailbox.
The OS owns installation and rollback. Confirm the trial and return boots
with fresh observations before resuming scheduling. A handoff alone proves
neither a successful installation nor a successful boot.

### Complete release stream

worker.release.upload SOCKET WORKER MEMBER BOOT TARGET FILE takes the
detached signature on stdin. The operator socket persists sequential 30 KiB
records for one boot-bound archive per worker, capped at 256 MiB. Repeating
the same upload resumes at the next committed record. After the final
record, a drained receiver requests up to eight records per authenticated
heartbeat. Each partial file resumes at the preceding complete window.
The worker verifies the whole archive digest and publishes the signature
to its volatile mailbox. It never extracts an archive. The OS must verify
the producer signature on a private copy before decompression.

Only normal Linux session boots explicitly configured with ReceiveRelease,
ObserveGeneration, a pinned membership and a fixed InstallTarget can opt in.
The window expires one hour after begin. A replacement boot requires a
fresh administrative decision. The receiver needs space for a full archive
plus independent installer staging. Keep device credentials outside images.

### Successive generation trials

The native operator command worker.release.rollout SOCKET WORKER MEMBER PLAN
reads a local mncs-fabric.rollout.v1 document. Supply worker, membership_id,
start and releases. Each entry pins target, file, archive, signature,
signature_digest, approval, approval_digest and expect. Digests are prefixed
SHA-256 identities. Paths are local to the operator, never sent as commands.
Allowed expectations are promote and a final rollback. Keep the operator
running with the worker drained through all normal and trial boots.

Event 15 in the worker policy advances through digest handoff, trial,
25 seconds of observed display readiness, signed authorization, local
check and selector receipt. A selector receipt alone cannot advance to
the next upload. Require a different normal boot and session on the
candidate. The rollback test requires the prior slot on a new boot
without a successful selector receipt. Unexpected transitions stop the
plan. The operator outputs one JSON record per milestone.

### Rotating Alpine generations

Opt-in Cycle workers record the current boot ID in a volatile mailbox
after the first authenticated heartbeat acknowledgement for the session.
The marker survives worker restarts within that boot. The observation
reports the hash of the exact embedded promotion intent as release_id,
the protected fallback slot, acknowledgement and local recovery receipts.
A slot name alone cannot identify a release after rotation.

The operator accepts mncs-fabric.cycle.v1 with start_id, fallback and
a chain of source_id and release_id values in addition to the existing
rollout fields. Native event 17 excludes both protected slots. Preflight
requires a distinct identity for every step. Live observations must
agree with the source, target, fallback and boot transitions before
the plan can progress. The original rollout format still forbids reuse.
The worker has no new privileged command. Only the independently signed
Alpine receiver can retire the fixed third slot or restart the board.

### Continuous release follower

The Linux controller companion runs worker.release.follow SOCKET WORKER
MEMBER CHANNEL TRUST under a per-worker flock and a private working
directory. Every twenty seconds it looks up CHANNEL/<current intent hash
in lowercase hex>/offer.json. Each immutable directory is one transition.
Publish with a same-filesystem rename after all files are ready. The
operator supplies the channel, enrollment and allowed signers out of band.
The follower never requests a signing key.

Sign offer.json verbatim in namespace mncs-fabric-follow-v1. Fields are
schema_version (mncs-fabric.follow.v1), worker, membership_id, start,
fallback, target, source_id, release_id, archive, signature_digest,
approval_digest, opens and closes. Use integer UTC epoch seconds in a
half-open admission window. Include offer.json.sig, release.gz,
release.gz.sig, intent and intent.sig. The five identities use sha256:
plus lowercase hex and cover old intent, new intent, archive, archive
signature and intent signature respectively. Only promotions are followed.

Native worker event 18 controls admission and continuation. Admin routes
41 and 42 atomically claim a fresh idle worker and restore scheduling
only for the owning offer after an acknowledged normal boot. A manual
mode change cancels ownership. The journal persists the upload tuple,
trial, approval, selector, deadline and retry count. A restart reuses
the controller cursor and observes the same trial. Successful offers
become done-<source>.json. Keep published files immutable through finish.
A rollback, deadline or missing evidence requires review. Stop the unit
before manual reconciliation. A closed window prevents new starts and
does not interrupt an admitted transition.

Publish an already signed directory with the native operator binary.

```
worker.release.publish WORKER MEMBER SOURCE_ID STAGING CHANNEL TRUST
```

Use absolute paths and the full sha256: source ID. Supply just the six
files described above. The publisher verifies all three signatures and
their bindings, rejects expired windows and occupied destinations, and
renames the staging directory into the channel. Keep staging on the same
filesystem. Keep signer material outside both directories.

Install the operator binary as ~/.local/share/mncs-fabric/release-follower
and the supplied mncs-release-follow@.service in ~/.config/systemd/user.
Create ~/.local/state/mncs-fabric/follow-WORKER with mode 0700 and
~/.config/mncs-fabric/follower-WORKER.env with mode 0600. Set MEMBER
to the pinned enrollment decision, CHANNEL to the absolute directory
and TRUST to the absolute allowed-signers file. Enable the instance with
systemctl --user enable --now mncs-release-follow@WORKER.service.
Check user service persistence across logout on the controller host.
Only one instance should manage a given enrollment. Keep the controller
and follower updated together. A controller without claim support will
refuse admission.

Measured Pi builds include both source_digest and reconnect_digest in
the signed offer and the last two lines of the signed promotion intent.
The Linux worker reports the packaged source identity and hashes the
installed recovery executable. Check both on the trial and normal boot.
Older offers without either field retain the original behavior.

With /etc/mncs-display.sha256 provisioned, a generation can include
a mncs-fabric.display.v1 observation. The optional signed display_image
offer field pins the display archive in the intent. The follower waits
for a matching healthy display. The worker separately checks its local
expectation before forwarding an approval. A frozen heartbeat, changed
renderer or excessive resident set disqualifies the observation.
Linux CPU counters use USER_HZ. RSS sums include shared pages, and the
sum of process high water marks is not a simultaneous peak.
