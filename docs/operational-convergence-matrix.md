# Gen-10 Operational Native Convergence — Dependency Inventory & Parity Matrix

## 1. Operational Dependency Inventory (Running Ecosystem)

Inspected live system state on 2026-12-27:

| Component | Live Location / PID | Current Runtime | Operational Role | Status |
| :--- | :--- | :--- | :--- | :--- |
| `mncs-fabric-controller.service` | `~/.local/share/mncs-fabric/venv` (PID 4567, `:7444`) | Python 3.14 (`0.2.0a31`) | Persistent mTLS/Unix-socket rendezvous & bundle transport daemon | Active transport boundary (preserved for continuity; awaiting native MNCS socket/TLS capability) |
| `mncs-commons.service` | `~/.local/share/mncs-commons/venv` (PID 4566) | Python 3.14 | Persistent Commons store service | Active external service |
| `mncs-fabric-worker-native` | Pure MNCS (`mncs.fabric.worker_runtime.v1`) | Standalone ELF (704,960 B, 3,748 KiB RSS) | Embedded pure-MNCS `mncs-vm` `MNCSVM01` execution + live Platform/Forge/Env enforcement | **Operationally qualified** on Fedora x86_64, `collamore02-alpine` (musl x86_64), and `worker-04` (FreeBSD amd64) under `PATH=/nonexistent` |
| `mncs-fabric-controller-native` | Pure MNCS (`mncs.fabric.controller.v1`) | Pure MNCS `0.19` | Stateful multi-worker registration, capability-aware placement, receipt validation, cancellation, restart recovery | **Operationally verified** via `controller_service_tests.mncs` |
| `mncs-fabric` / `mncs-forge` / `mncs-env` | `~/.local/bin/mncs-*` | Legacy Python shims | Installed host CLI wrappers | Legacy installed shims (not required for native `MNCSVM01` bytecode execution) |

## 2. Historical Functionality Coverage Matrix (6 Converted Repositories)

| Repository | Historical Capability | Authoritative Native Module(s) | Verification | Operational Status |
| :--- | :--- | :--- | :--- | :--- |
| `mncs-vm` | Bytecode decode, execution, debugging, capability mediation | `src/vm/{loader,engine,debug,authority,session,cli}.mncs` | 6 suites, 16/16 PASS | **Live** — embedded directly in `mncs-fabric-worker-native` executing `MNCSVM01` bytecode |
| `mncs-platform` | Target contracts, observation classification, clock/memory/identity, VM binding | `src/platform/{contract,identity,clock,observation,provider}.mncs` | 4 suites, 6/6 PASS | **Live** — consumes real `/proc/meminfo`, `sysconf`, and clock observations on Fedora/Alpine/FreeBSD |
| `mncs-stdlib` | SHA-256, hex formatting, checked arithmetic, JSON emission, manifest checks | `library/std/{sha256,hex,checked_arith,json_emit,manifest}.mncs` | 4 suites, 6/6 PASS | **Live** — foundational dependency of all 5 downstream native repos |
| `mncs-environment` | Session lifecycle, workspace selection, Rights & Provenance preflight, ambience | `src/env/{session,workspace,claims,ambience,orchestrator}.mncs` | 4 suites, 7/7 PASS | **Live** — `preflight_effect` enforced directly in native Fabric/Forge execution path |
| `mncs-forge` | Dominance lattice (`FAIL>UNKNOWN>PASS`), artifact inspection, boundary admission, isolation | `src/forge/{obligation,artifact,admission,orchestrator}.mncs` + `native/forge/*.mncs` | 4 suites, 6/6 PASS | **Live** — enforced directly in `mncs-fabric-worker-native` prior to VM execution |
| `mncs-fabric` | Worker enrollment/mgmt/windows, capability placement, `MNCSVM01` artifact verification, stateful controller, worker runtime, receipts, recovery | `src/fabric/{worker,placement,artifact,lifecycle,orchestrator,controller,worker_runtime}.mncs` + `mncs/*.mncs` | 6 suites, 10/10 PASS | **Live** — `MNCSVM01` bytecode executed on Fedora x86_64, Alpine musl x86_64, FreeBSD amd64 |

## 3. Genuine External Blocker Preventing Full Daemon Replacement

Retiring the running Python `mncs-fabric-controller.service` daemon (`pid 4567`) and replacing its Unix-socket/mTLS network transport with a 100% pure-MNCS resident daemon is currently blocked by **missing native OS I/O & networking primitives in `mncs-language` / `mncs-compiler` / `mncs-platform`**:

- **Missing surface**: MNCS `0.19` and `mncs_c11_backend.py` compile pure functions into single-invocation binary-wire executables (`prog <input.bin> -> stdout JSON`) and do not yet expose native TCP/TLS socket, Unix domain socket, file persistence, or event-loop (`poll`/`epoll`) capability bindings.
- **Responsible architectural surface**: `mncs-language` (effect contracts for transport & durable storage), `mncs-compiler` (native codegen / C11 runtime bindings for those effects, plus raising the `decl.mncs:2617` 16-field/16-param parser bound), and `mncs-platform` (host OS capability providers).
- **Operational continuity**: Per Section 9, the live `0.2.0a31` controller service was **not** disrupted or uninstalled while these native transport capabilities are being added.
