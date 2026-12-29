# Native Fabric socket qualification

The Python migration tools and interoperability tests are preserved at the
[maintenance snapshot](https://github.com/epi13/mncs-fabric/tree/6c5c7a6957015d2679f5d2e52ef0d572d9aa1d0f).
To run the maintenance commands below from a separate checkout, use
`git worktree add --detach ../fabric-compat 6c5c7a6957015d2679f5d2e52ef0d572d9aa1d0f`
and enter that directory. This keeps the retired Python service separate
from the native build.

Fabric's `socket_step` drives framed reads and writes using the
[embedded socket provider](https://github.com/epi13/mncs-compiler/blob/main/docs/embedded-sockets.md).
The worker channel admits one byte through 2,097,152 bytes.
The local service channel admits one byte through 4,194,304 bytes.
The application must still validate canonical envelopes, peer membership,
expiry, request and response identities, replay protection and operation permissions.

From the Fabric checkout with adjacent compiler, VM and platform sources:

```sh
python3 ../mncs-compiler/tools/build_socket.py \
  --vm ../mncs-vm/target/release/mncs-vm \
  --target mncs:0.2:function:mncs.fabric.socket.v1::socket_step \
  --output /tmp/fabric-request --check \
  ../mncs-platform/src/platform/net_transport.mncs src/fabric/socket.mncs
```

To repeat the live check, use the installed controller environment and the
`maintenance/admin-fleet-reads` checkout. Pass `--worker ID` once per target.
The check requires all selected workers to be enrolled, available and advertise
Python in both read surfaces. It sends only a standalone offline platform probe.
The client checks the actual node, job identity, executed disposition and result.
An unavailable target or a mismatched receipt fails the check.

```sh
python scripts/qualify_native_socket.py --executable /tmp/fabric-request --worker ID
```

## Persistent native controller

Build from adjacent checkouts on Linux with the compiler's Gen-10 stage 3,
release VM, C11, OpenSSL, SQLite 3.45+, GLib 2.68+ and json-c development packages.

```sh
python3 ../mncs-compiler/tools/build_actor.py \
  --vm ../mncs-vm/target/release/mncs-vm \
  --policy mncs:0.2:function:mncs.fabric.socket.v1::socket_step \
  --reducer mncs:0.2:function:mncs.fabric.service.v1::transition \
  --schema deploy/native/service.sql --output /tmp/native-controller \
  ../mncs-platform/src/platform/net_transport.mncs \
  src/fabric/socket.mncs src/fabric/service.mncs
```

The resulting ELF embeds the MNCS socket policy and state reducer, a C11
Linux provider and SQLite views and triggers for protocol and storage.
There is no Python controller process. The consumer and admin sockets
serve fleet reads, inventory snapshots, drain, quarantine, resume, revoke,
bundle upload, dispatch, replica groups and execution queries. The controller
actively refreshes stale resource descriptions on both TLS transports.

### Operating the fleet

Ollama is optional for general workers. Installing its CLI does not select
an inference profile. Only the explicitly assigned mncs-inference-worker
and mncs-mnel-worker profiles require the inference checks. Older agents
can report failed Ollama and model discovery checks when the endpoint is
offline. The native controller records OPTIONAL_OLLAMA_OFFLINE for that
specific case and still checks the other layers, evidence identities,
expected version and READY status. The original certification is unchanged.

* Use the admin socket for enrollment.create, submit, pending, inspect,
  approve, deny, expire and list. Deliver the single-use token privately.
  The worker needs an existing client certificate from the configured CA.
  Submit its canonical SubjectPublicKeyInfo PEM as the enrollment public key.
  Approval activates the key immediately. A certificate pinned in the original
  grants file keeps its configured identity. Revoke blocks subsequent traffic.
* Execution requests accept a placement request, runtime observations,
  consumer context and challenge. The controller filters eligible slots by
  freshness, capabilities, worker binding, available host memory and backend.
  Workers re-evaluate the exact request with live resources before execution.
  The controller checks the returned admission identity. Request 1–64 replicas
  using an idempotency key. One transaction reserves all distinct worker slots
  or refuses the group. Status and result address the parent work ID. An
  individual failure cannot become a successful group result.
* Use schedule.enqueue, list, pause, resume, policy and tick for campaigns.
  Supply availability_policy in the private grants file or pass policy to
  tick. Missing worker windows hold work. Weekdays refer to local time in the
  policy timezone. Priority sorts ascending. A tick durably assigns queued
  items. As in the previous service, the caller supplies execution inputs
  separately. An assignment does not run a command.
* fleet.rollout defaults to a plan. An explicit apply starts one durable run.
  Poll fleet.rollout with resume=true to read progress. The optional rollout
  object on each configured worker accepts update_class, actions, profiles
  and an expected version. Actions use the worker's validated maintenance
  format. The controller snapshots them before sending anything. Empty actions
  mean certification and readiness checks only. Configure actions locally
  before requesting an update. The first failed canary always stops the run.
  Check the worker directly after a lost maintenance acknowledgement. The
  controller will not repeat an uncertain mutation.

From the maintenance checkout run scripts/qualify_native_replicas.py with
one --worker argument per available worker. The test checks a rollout plan,
refusal of an oversized replica group, distinct execution receipts, placement
admission and idempotent retrieval. Use scripts/verify_native_service.py
for disposable enrollment, scheduling, rollout and crash tests.

### Upgrade from the Python service

Freeze submissions, drain pending work and preserve the original state.
Run these commands from the maintenance checkout in its existing environment.
The scripts create new files exclusively. Never overwrite a native database.

```sh
umask 077
s=$HOME/.local/state/mncs-fabric
PYTHONPATH=tests python scripts/verify_native_service.py /tmp/native-controller
python scripts/export_native_grants.py "$s/native-grants.json"
python scripts/archive_native_history.py "$s" "$s/history-staging.sqlite"
```

Stop the old service and check that the detached ledger still matches the
reported size. If it changed, restart the old service and repeat the export
to fresh paths. Install the successful snapshot as native.sqlite once.
Keep the grant file private. It references certificate files, never key bytes.
Install the ELF as ~/.local/share/mncs-fabric/native-controller (0700) and
deploy/native/native.conf as the user service drop-in
mncs-fabric-controller.service.d/90-native.conf. Reload the user daemon,
start mncs-fabric-controller.service and verify both sockets and all expected
members before admitting work. Subsequent reinstalls reuse native.sqlite
and the grants. A restart resumes uncommitted transfers and marks interrupted
dispatches FAILED with UNKNOWN in their reason. Investigate these at the
worker before retrying. To roll back, freeze work, reconcile native-only
jobs and revocations, stop the unit, remove the drop-in, reload and start
the prior unit. The old service cannot read native state.

## Installing the compatibility client

Use full Git history and uv. First run `git -C ../mncs-control-mcp fetch origin main`.
The installer reads deploy/installed-control.rev from the fetched origin/main commit,
requires a reachable transport with residency support, and compares the packaged
MNCS policy with the native source before installation. Local edits do not select
a transport. Retain the previous wheel and follow Control docs/residency.md for
independent qualification and rollback before restarting a live tunnel. From this checkout run
`deploy/native/install-client.sh --control` to install the pinned transport,
launcher and client in an existing sibling Control environment. Set
MNCS_CONTROL_ROOT for a different checkout. For other consumers pass the
virtual environment Python executable as the single argument, or use
`--user` for user Python. Installations use archived sources and survive
branch switches. An editable link to native main cannot supply FabricClient.

The native controller advertises compatibility with client 0.2.0a31.
The service status exposes only supported operations and the 131072-byte
output ceiling. Control checks the advertised capabilities and bounds
the plan before calculating the job identity.

### Recovery and native pytest

Use the Linux reactor from mncs-compiler 889154d or a descendant containing
its transaction recovery change. With the installed compatibility Python,
run `python deploy/native/check-recovery.py /absolute/path/to/native-controller`
before installing a new actor. This limits WAL writes in a disposable child,
checks the nonzero exit and verifies the same database after restart.
The systemd drop-in spaces automatic retries by 15 seconds. Inspect the
journal for the extended SQLite result and OS errno. Investigate recurring
storage errors on the host. Keep the database and WAL together and use
SQLite's online backup API. Boot clears transient links, preserves generation
floors and leaves interrupted executions uncertain. Never retry those blindly.

The pinned Control client stages a reserved root file named
`_mncs_pytest.py` for native pytest jobs. Keep that name free. The manifest
and archive cover the runner and the tests. Pass relative test paths as
arguments and ensure pytest is installed in the worker's configured Python.
Verify the returned worker, EXECUTED disposition, exit status and test output.
