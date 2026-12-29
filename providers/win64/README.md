# Win64 foreground worker operation

This is a single-job executable for an authenticated supervisor. It is
not a network listener. It does not parse commands, select a worker,
accept caller grants, run a script or verify an enrollment.

## Build

Use a trusted Gen-10 compiler and a clean Platform checkout containing
ec7c48e21993bf2d62ef5d67399f9e1fe07e6582. From Fabric on a host with
sibling checkouts, preserve binary stdout.

```sh
mncs-gen10 run-app providers/win64/build.json --no-cache \
  --library ../mncs-platform/providers/win64 --library ../mncs-stdlib/library \
  --step-budget 100000000 > foreground.exe
```

The local x64 PE build produced 12,288 bytes with SHA-256
5e6c0dcdaef2d5ff178cc7d3f0c3d631e2d4e00bda17aa6db9a5ed57d9cb0eca.
This is a build observation, not an authorized deployment pin. Require
independent Windows qualification before advertising support.

## Supervisor contract

* Use a separate negotiated foreground.request / foreground.result pair
  with worker command 8. The generic dispatch command remains 5. The
  supervisor authenticates the binding, checks route before transfer,
  verifies every staged entry and durably reserves the exact job once.
  Invoke foreground.command with mode 1, capacity 964 and the actual
  reservation result. Only return value 8 may start this executable.
  An uncommitted prior reservation cannot be replayed.
* Run the operator-pinned image by absolute path with zero arguments.
  Start in a private, operator-owned job root containing the verified
  foreground inventory at apps/job.json and its declared paths. Create
  an empty scratch directory. Exclude links and reparse points. Verify
  the compiler at the parent directory's mncs-gen10.exe. It must have
  the terminal grant and the Windows file sync fix from Compiler d4e700e.
  Use an ASCII path short enough for the 480-byte absolute path buffer.
  Keep the compiler, image and all search paths outside guest control.
* Use a clean environment with no credentials. Provide a synchronous
  stdout pipe through the startup handles and no other inheritable
  resources. Enforce the original deadline on the outer process tree.
  The image makes the result pipe noninheritable before launching the
  editor, owns the child in a kill-on-close job, and uses a new private
  console. It generates the fixed initial note and drives the pinned
  foreground sequence. No global keyboard input is used.
* Drain stdout as bytes to EOF. Require provider exit zero, no timeout
  or truncation, and exactly 964 bytes. The first 952 are the Platform
  observation and the last 12 are an independent reopen of the saved
  note. Do not transcode through a UTF-8 capture. Failures return the
  Platform stage or 80–95 for pipe, file or screen checks. Discard
  partial output even if the child exited zero.
* Use foreground.frame_ok for consistency. The authenticated result must
  bind both byte ranges and the actual provider outcome to the reserved
  job and lease. Require foreground.accepted before reporting success.
  A standalone observation never authenticates its source.

## Local replay

The earlier Windows observations predate this worker image. For a
positive framing regression, append the independently saved note to
the 952-byte record and run the checker in explicit frame mode.

```sh
{ cat tests/fixtures/win-console/saved.bin; printf 'Hello world!'; } |
  mncs-gen10 run-app apps/check-console.json --library ../mncs-stdlib/library \
    --step-budget 20000000 -- frame
```

A truncated frame, a different note or sync-failed.bin must fail.
The deployed 0.3.0-native.1 supervisor lacks the command 8 host branch,
binary capture and authenticated result binding. Editing the numeric
agent reducer alone cannot change its launch behavior. The installed
Control adapter must also expose run-app before a remote job is possible.
