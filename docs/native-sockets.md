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

This exercises the compiled Unix client against the resident controller. The
native socket-activated responder is separately tested with disposable peers.
A production daemon cutover still requires the native application to implement
the service and worker envelopes, durable enrollment and replay state,
bundle handling, rendezvous session management and execution recovery.
Do not point the production units at the transport test handler.
