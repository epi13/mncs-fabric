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

## One-job command-8 supervisor

Build the supervisor with the same library arguments as the worker and
use supervisor.json instead of build.json. This produces a different
operator-pinned executable. It embeds the console worker and adds a
request gate and binary result header. It has no network listener or
ambient authority to enroll a peer.

The authenticated broker must validate the transport envelope, job,
lease, expiry, provider and runtime pins, current peer and staged input
hashes using foreground_wire.bound and foreground_wire.worker. The
controller must commit foreground_wire.reserve in its durable transaction
before sending the request. Persist an uncertain outcome on connection
loss after dispatch. Never use a supplied job ID to select a directory.

Use one new protected parent per job. Keep the supervisor executable
outside the bundle. The parent holds a verified mncs-gen10.exe and an
admitted.bin generated independently from the approved local binding.
The working directory is one level below the parent and has the layout
described above. Reject links, reparse points and aliases. The editor
must have access only to its own scratch grant. Do not copy the incoming
packet to admitted.bin. The binding and staging decisions must come from
trusted state independent of stdin.

Start the supervisor with synchronous anonymous input and output pipes
and no other inherited resources. Write the 168-byte request in one
operation and close all input writers. Drain the output to EOF under the
job deadline. Before any console work the gate requires an exact request
and EOF, compares all 168 bytes with admitted.bin, enforces the positive
remaining lease of at most 1,200 seconds and creates claimed.bin with
CREATE_NEW. The claim is flushed before process creation. Retain it on
failure. A claim supplements the durable worker reservation and cannot
replace it. Stages 101–109 concern input, 110–114 the independent grant,
115–121 the lifetime and claim, and 122–123 completion time.

The pipe between the worker and supervisor is represented by the same
964 bytes in the combined image. The supervisor returns exactly 1,024
bytes on success. Require exit zero, exact EOF and no truncation. The
broker must authenticate the result and independently bind process status,
job identity and worker to the receipt. Apply foreground_wire.commit only
in the result transaction. Never promote raw stdout to a signed receipt.

### Binary layout

All integers below are unsigned little endian. The common header has the
four ASCII bytes MNCS, version 1, command 8, direction 1 (request) or 2
(result), one zero byte, the 32-byte job digest, the 8-byte lease and the
8-byte Unix timestamp in seconds. The request uses expiry and the result
uses completion time.

| Offset | Request | Result |
| --- | --- | --- |
| 56 | 32-byte inventory digest | 4 zero bytes |
| 60 | within inventory | 952-byte console record |
| 88 | 32-byte compiler digest | within record |
| 120 | 32-byte provider digest | within record |
| 152 | 8-byte file count | within record |
| 160 | 8-byte decoded size | within record |
| 1012 | outside request | 12 independently reread bytes |

The outer transport still requires authenticated framing. An installed
script-only worker cannot consume this image through its generic job
path. Do not advertise private_v1 until the active broker and supervisor
are qualified together on Windows.

Run the image layout tests independently of the portable suites.

```sh
mncs-gen10 test providers/win64/supervisor_tests.mncs --library providers/win64 \
  --library ../mncs-platform/providers/win64 --library ../mncs-stdlib/library \
  --library ../mncs-test/native --step-budget 100000000 --format json
```
