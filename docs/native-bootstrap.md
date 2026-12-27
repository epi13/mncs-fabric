# Gen-10 Native MNCS Fabric Bootstrap and Operation

`mncs-fabric` is implemented in pure MNCS (`src/fabric/*.mncs`, `tests/native/*.mncs`, and retained pure-MNCS decision modules under `mncs/*.mncs`) with zero maintained host-language source files.

## Native Modules

- `src/fabric/worker.mncs` (`mncs.fabric.worker.v1`) — deterministic worker/membership identity derivation (`mncs.std.sha256.v1` + `mncs.std.hex.v1`), enrollment authorization & request lattice (`Revoked > Expired > Consumed > Active`), strict management-state transition table with certification gating, availability windows (including empty always-open and midnight-wrapping windows), and differentiated heterogeneous worker capability profiles grounded in `mncs.platform.contract.v1`.
- `src/fabric/placement.mncs` (`mncs.fabric.placement.v1`) — capability-aware placement and scheduling (never by machine name), strict refusal of unknown/malformed observations and untrusted `ConsumerDeclared` provenance, native vs. emulated mode separation, preference ranking, and bounded replica admission (`1 <= replicas <= 64`).
- `src/fabric/artifact.mncs` (`mncs.fabric.artifact.v1`) — direct `MNCSVM01` bytecode header validation, canonical SHA-256 content-addressed digest verification, interrupted transfer detection, duplicate delivery deduplication, and Rights & Provenance authority scope non-expansion.
- `src/fabric/lifecycle.mncs` (`mncs.fabric.lifecycle.v1`) — distributed workload lifecycle, dispatch hold precedence (`AuthorityHold > PausedHold > NoEligibleHold`), bounded exponential reconnect backoff, effect-safe retry (never blindly retrying non-idempotent external effects), stale-generation delayed result rejection, and self-identifying `ExecutionReceipt` validation.
- `src/fabric/orchestrator.mncs` (`mncs.fabric.orchestrator.v1`) — end-to-end native distributed execution pipeline composing `mncs-fabric`, `mncs-environment` (`mncs.environment.claims.v1`), `mncs-platform` (`mncs.platform.provider.v1`), `mncs-vm` (`mncs.vm.types.v1`, `mncs.vm.authority.v1`), and `mncs-stdlib`, plus native CLI command parsing and the standalone `fabric_dispatch_and_execute` entry point.

## Standalone Bootstrap & Measurements

- **VM artifact**: `sha256:f6ee0ee4dd4bd15a04dd3f431a98a3e547d5c988c9d378ed25d352a3f5b3ba86` (4.651 s compile via Gen-10 `stage3.elf`).
- **Transitional standalone ELF** (`mncs.fabric.orchestrator.v1::fabric_dispatch_and_execute` via Gen-10 → transitional C11 → `gcc -O2`, 2.676 s):
  - Footprint: **43,064 bytes** (~42.1 KiB)
  - Peak RSS: **2,128 KiB** (~2.1 MiB)
  - Local orchestration latency: **0.68 ms/call** (**1,476.7 calls/s**)
- **Live distributed execution on `mncs-alpine`** (capability-scheduled via `["os:linux", "arch:x86_64", "libc:musl", "tool:gcc", "python"]` through live `epi13-local-harness` controller):
  - Worker selected by capability: `collamore02-alpine`
  - Disposition: `EXECUTED` / `PASS`
  - Execution record: `sha256:12ae402ea15e7c27af99df68dbb60192bde9257788accfda92ea5b954ada9c6b`
  - Bundle identity: `756aa134292a7ca7e41ce9ce8b11b081948ee74e165e5a55fdd2d7baab52fa3a`
  - End-to-end remote latency (bundle upload + dispatch + Alpine musl build/run + receipt): **12,933.3 ms**

## Bootstrap Boundary

Ordinary MNCS bytecode compilation and `MNCSVM01` execution require no external C toolchain. Standalone native executable emission currently retains `mncs-compiler`'s transitional C11/GCC target while the compiler campaign advances direct machine-code emission.

## Native socket I/O

See [native socket qualification](native-sockets.md) to build and exercise the
Linux C11 socket client and socket-activated MNCS handlers.
