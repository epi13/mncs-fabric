# Native worker service

The worker is a compiled MNCS decision function linked to a Go standard-library host. The MNCS source in `src/fabric/agent.mncs` selects frame, transfer, command, replay, management, admission, session and completion transitions. The host owns TLS, JSON protocol translation, manifest checks, OS inventory, files, process execution and receipt assembly. This is a mixed implementation. The worker service uses no Python Fabric package.

## Build

Use sibling checkouts of mncs-compiler and mncs-vm with the verified Gen-10 stage3 compiler and release VM, Python 3 for build tooling, and Go 1.22 or later. Run `bash deploy/native/build-worker.sh` from the Fabric checkout. Override the compiler checkout with MNCS_COMPILER_ROOT and the VM executable with MNCS_VM. The script generates code in a temporary module, runs host tests and emits four static binaries under dist/worker. Rename the Windows artifact with an .exe extension. Compare SHA-256 after transfer. Keep the active executable outside the writable job directory.

## Migration of an enrolled endpoint

Retain the current enrollment, private keys, old ledger and rollback service definition. Wait for active jobs to finish. Use one private JSON config per endpoint, with absolute paths on the worker. For example, a reverse connection uses the following settings.

```json
{
  "Worker": "enrolled-worker-id",
  "Controller": "enrolled-controller-id",
  "Address": "controller.example.org:7444",
  "Direct": false,
  "CA": "/var/lib/fabric/tls/ca.pem",
  "Cert": "/var/lib/fabric/tls/worker.pem",
  "Key": "/var/lib/fabric/tls/worker.key",
  "Pin": "sha256:<64 lowercase hex digits of the trusted controller leaf DER digest>",
  "State": "/var/lib/fabric/state/native",
  "Python": "/usr/bin/python3",
  "Containment": "required"
}
```

Direct listeners use Direct true, a local bind address, the enrolled server certificate and the controller client certificate pin. Get the pin from the operator's trusted grant. Never copy keys between machines. Give the service user a private writable State directory, including under systemd ProtectHome. Preserve existing filesystem restrictions and service identity.

Run the executable with the config path as its only argument. On systemd use a persistent unit drop-in clearing ExecStart before setting the new command. For OpenRC replace the start wrapper and retain command_user. On FreeBSD keep the rc daemon supervisor, user and restart limits. On Windows change both scheduled actions, set their working directories, and point the health trigger at the direct task with duplicate instances ignored. Back up the original task definitions first. Confirm the new service version, the node executable digest and a targeted receipt before proceeding. To roll back, drain work, stop the native service and restore the saved definition. Never resubmit indeterminate work as a new request without reconciliation.

## Supported scope

This release implements existing-enrollment direct and rendezvous services, bounded content-addressed ZIP transfer, CPU placement, empty-profile readiness checks, management status and basic state changes. It executes offline plans using @python and a manifest-bound script in the bundle root, with empty environment overrides and result paths, and up to 128 KiB of retained output. The configured interpreter is probed for version and used for Python jobs. Ollama is optional. No shell or arbitrary command endpoint is provided.

It does not implement fresh enrollment, GPU placement, external runtime observations, explicit challenges, custom certification profiles, maintenance actions, arbitrary executable plans or result-file collection. Unsupported commands can close the session and produce an indeterminate controller result. Treat the native record as a new format. The experimental receipt is separately hashed. The legacy Python ledger is retained and is not imported. Use the controller's existing request history when migrating. Storage for reservations, results and bundles requires operator monitoring.

## Gen-10 on Windows

Install the pinned CLI as the scheduled-task user with the compiler's
`bootstrap/gen10/install-windows.ps1`. Restart both direct and reverse
workers after installation. The Windows worker checks for
`%LOCALAPPDATA%\MNCS-Gen10\bin\mncs-gen10.exe` at startup. If installed,
the fleet advertises `tool:mncs-gen10`, and the worker adds the dedicated
bin directory ahead of the Windows system directories for child processes.
It passes MNCS_LIBRARY_PATH, MNCS_STDLIB_ROOT and MNCS_TEST_ROOT explicitly.
The application cache is private to each job. No complete user PATH or
service credentials are inherited. The compiler remains optional.

An offline Python-script job can use shutil.which("mncs-gen10") and run
the command by name. For native tests supply both --library arguments
using MNCS_LIBRARY_PATH and the native subdirectory of MNCS_TEST_ROOT.

## Gen-10 on Linux and FreeBSD

Use the compiler's `bootstrap/gen10/build-unix.sh` and install the verified
target package as described in its README. Restart the worker after initial
installation. The service checks /usr/local/lib/mncs-gen10 first and only
checks ~/.local/lib/mncs-gen10 when compatibility-uncontained is configured.
A complete installation has an executable bin/mncs-gen10, mncs-stdlib/library
and mncs-test/native. System placement keeps the toolchain inside the
existing read-only /usr mount. No home directory is added to Bubblewrap.

Jobs can require `tool:mncs-gen10` alongside `python`. Inside an offline
script, invoke mncs-gen10 by name with --library arguments for
MNCS_LIBRARY_PATH and the native subdirectory of MNCS_TEST_ROOT. The
worker sets MNCS_STDLIB_ROOT and a job-private application cache.
Absent installations keep the original minimal PATH and advertise no
Gen-10 capability. The capability indicates tool discovery. Verify the
returned test classification, fallback flag and artifact hash before
treating a run as qualified.

## Staged Gen-10 application execution

The MNCS entry [run-app.json](../apps/run-app.json) runs one staged
application with the Linux Gen-10 process provider. It is a local executor
for a trusted worker to invoke **after** bundle verification and reservation.
It does not authenticate a peer, issue a Fabric receipt or update the deployed
Windows agent. Do not advertise a remote run-app capability based on this
entry alone.

Use a private job directory as the working directory. Stage a trusted
descriptor as `apps/job.json`, with sources and libraries at the paths
declared by that descriptor. Only use operator-approved inputs and a
trusted PATH containing mncs-gen10. The runtime resolves source paths,
so descriptor contents and the complete dependency closure need approval.
The process grant does not sandbox compiler reads. Never use an uploaded
launcher or an executable search directory writable by a job.

From the Fabric checkout with a sibling Stdlib, the following exercises
the no-grant profile. The guest checks that the option-looking argument
arrives after the compiler's argument separator and echoes stdin.

```sh
fabric=$PWD
cd tests/fixtures/run-app
printf 'native batch\n' | mncs-gen10 run-app "$fabric/apps/run-app.json" \
  --library "$fabric/../mncs-stdlib/library" --no-cache \
  --grant-process compiler=mncs-gen10 --step-budget 20000000 -- batch --grant-fs
```

The worker selects `batch` or `scratch`. The latter requires a fresh,
operator-created, non-symlink directory named `scratch` in the job root.
It grants only that directory as fs_root. Either profile accepts zero or
one guest argument and at most 1,024 bytes of stdin. The inner application
gets 128 million steps, a five-minute process deadline, no compiler cache
and 1,024 bytes per output stream. The process deadline excludes startup
of the outer launcher. A timeout returns 124, truncated output returns 125
and an incomplete exit observation returns 126. Preserve the child status
and both streams on ordinary completion. Do not retry uncertain jobs.

### Foreground qualification

[Console policy](../src/fabric/console.mncs) describes the mncs-write
foreground fixture. Only a private screen and input buffer owned by the
provider are eligible. The provider must issue the lease, report both
original console modes and the actual initial note, then submit fresh
title and status rows with sequential IDs, elapsed milliseconds and the
cumulative number of confirmed key writes. Send each decision once to
that private input buffer. Any write failure terminates the attempt.
Check both modes on the original handles after exit, read the complete
note independently and close the lease even on failure. A guest cannot
supply its own observations. The MNCS tests exercise synthetic observations
only. The Windows qualification path below checks captured observations.

### Win64 observation admission

Platform revision 138a214 provides a fixed process and private console
runner under providers/win64. Follow its trust and staging requirements.
The 952-byte observation comes from the provider outside guest scratch.
After checking origin and runner exit, check its internal consistency with

```sh
mncs-gen10 run-app apps/check-console.json --library ../mncs-stdlib/library \
  --step-budget 20000000 < evidence.bin
```

The first paint starts the interactive clock. Cold startup is checked
separately. The checker requires initial and final bytes, fresh ordered
frames, raw input and VT output, full key counts, restored modes and
zero child status. PASS is local consistency evidence only. A controller
must independently authenticate the worker, job, provider and inputs.
The installed script worker cannot dispatch this profile. Keep it disabled
until a native operation is negotiated and verified end to end.

### Observed Windows qualification on 2026-12-28

The private 80×24 console on Collamore02 ran mncs-write a07101b.
The first run reached 12/12 Modified but failed at the file sync barrier.
Platform 138a214 captured stage 51. Compiler d4e700e corrected the Windows
handle access for file synchronization. Both editor barriers stayed in place.

With Platform eafda05 and the corrected isolated runtime, the first frame
showed 0/11 Saved. Ctrl+E, ! and Ctrl+S produced 12/12 Saved in 656 ms.
Ctrl+Q exited in 234 ms. The child and provider both exited zero.
Input and output modes went from 503/3 to 424/7 and back to 503/3.
The independent read of note.txt matched the Linux result, exactly
12 bytes with SHA-256 c0535e4be2b79ffd93291305436bf889314e4a3faec05ecffcbb7df31ad9e51a.
The two history files matched the initial and saved bytes.

Replay the checker above with each captured record from
[the fixture directory](../tests/fixtures/win-console). Expect exit 1 for
sync-failed.bin and exit 0 for saved.bin. Both records came from isolated
pinned SSH qualification. Neither carries a Fabric job identity. No service
or installed compiler was replaced.

### Native admission for the private foreground operation

[Foreground policy](../src/fabric/foreground.mncs) implements the decisions
for a single fixed mncs-write operation. It is not an advertised capability
of worker 0.3.0-native.1. There is no fallback to a script or a shared TTY.

1. The controller pins the inventory bytes and the exact file and byte
   counts. It must validate the fixed launch profile and bind those pins,
   collamore02-windows, provider and compiler digests, a unique lease and
   the absolute expiry to the authenticated job identity. Digests are 32
   raw bytes. Times are seconds on the same trusted clock.
2. Supply the current enrolled peer and the reservation phase looked up by
   that exact authenticated job identity. Never decode authority flags from
   guest data. Only a fresh explicitly advertised private_v1 provider with
   matching binaries can receive a new transfer. The outer bounds are 64
   regular files, 1 MiB decoded and 1,200 seconds. Inventory pins may be
   tighter. A prior uncommitted reservation remains indeterminate. A
   committed one permits result lookup only.
3. Stage in a new private root. Reject links, path aliases, extra entries,
   traversal and digest mismatches. The winning atomic reservation alone
   may request launch. Recheck the peer and staging observations immediately
   before launching the fixed provider. Enforce the remaining deadline on
   the entire job and retain the reservation through cancellation.
4. Authenticate the receipt including its job, worker, lease, completion
   time, provider status, observation and complete independently read note.
   Run accepted against the original binding before publishing success.
   An observation replayed through check-console alone has no such authority.

The policy depends on trusted transport, staging and reservation observations.
The current Control adapter rejects run-app before transfer and the deployed
worker only accepts a verified Python entry. Neither is modified by this
policy. Both need to negotiate the operation before enabling dispatch.

### Dedicated Windows worker effect

[Build and invocation contract](../providers/win64/README.md) describes
the MNCS-generated Win64 executor for negotiated command 8. It uses a
binary result pipe. This operation requires a supervisor that calls
foreground.command after reservation and binds the result to the job.
It is not enabled by the presence of the Gen-10 compiler alone.
