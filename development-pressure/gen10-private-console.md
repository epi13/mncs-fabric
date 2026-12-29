# Native run-app and private Windows console

Fabric needs an authenticated path from a manifest-bound Gen-10 application
to a fresh Windows console. The foreground application must not receive
process authority, handles to another console or desktop-wide keyboard input.

The installed Control adapter accepts Python, pytest or Cargo. Portable
worker 0.3.0-native.1 checks for @python and a verified .py entry in
deploy/native/worker/execute.go. It captures output and does not attach
a console. The MNCS agent reducer cannot choose a different executable
through that host interface. A compiler inventory entry alone cannot
authorize a launch.

The Gen-10 bootstrap uses the archived Language process_runtime provider.
Its non-Linux start path returns Unsupported. The compiler terminal provider
at a4bebb2 requires existing console handles. The private console allocation
and input injection in console_modes_and_packets exist only in a host test.
The runtime module exposes acquire, dimensions, read, write, flush and
release. None creates a console for a separate guest.

Required upstream capabilities

* Control and Fabric need a distinct negotiated native application operation.
  Bind the authorized worker, verified descriptor and transitive inputs,
  compiler digest, grant profile, deadline and output bounds before launch.
  Preserve the existing reservation and recovery rules. Refuse unsupported
  profiles before transfer. An unobserved result remains unknown.
* Platform and Compiler need a private Windows process and console provider
  exposed to MNCS. Own a bounded process tree, dedicated console handles,
  input acknowledgement, fresh screen rows and restoration evidence.
  Only the provider may choose the executable and handles.
* For qualification follow mncs-write tests/fixtures/foreground.json.
  Capture output, compare the independent file bytes and console modes
  and bind these observations to the authenticated job record. Exercise
  denial, timeout, partial delivery, stale frames and abnormal exit.

The portable packet entry and the synthetic console tests are useful
intermediate checks. Neither establishes a live Windows session.

## Provider progress

Platform 138a214 now emits the fixed Win64 qualification runner in MNCS.
Fabric apps/check-console.json validates its binary observation against
the foreground policy. This covers the fixture only. The deployed transport
still needs native operation negotiation and authenticated result binding.
