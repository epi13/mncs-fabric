# Native Fabric socket qualification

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
release VM, C11, OpenSSL, SQLite 3.45+ and json-c development packages.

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
bundle upload, single-worker submission, dispatch and execution queries.
Direct TLS descriptions refresh in the background. Reverse sessions use
worker heartbeats. Fleet refresh reads the latest observation. Advanced
placement, multi-replica requests, online enrollment, rollout and scheduled
campaigns remain outside this profile. Unsupported requests fail closed.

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
