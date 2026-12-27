# FreeBSD worker commissioning

This procedure covers a trusted, dedicated FreeBSD 15.2 amd64 host with a wired interface. The Python adapter implements the current Fabric transport and ledger. Keep policy, enrollment, bundle validation, execution and receipts in Fabric. The host supervisor owns only process lifetime. Retire the adapter when the native worker implements the same protocol, trust checks and receipt semantics.

## Prepare the host

Use the base system with Clang and OpenSSH. Verify the host key out of band, then test a second public-key SSH session before disabling password and keyboard-interactive authentication. Keep local recovery access. Enable ntpd with startup synchronization, syslogd and periodic security reports. Reserve the wired MAC on the DHCP server. Check recovery after power loss in firmware.

Install the controller-compatible Python and SQLite binding together. On the tested release use `pkg install python314 py314-sqlite3`. Run `pkg audit -F` and review the findings. Verify `python3.14 -c 'import ssl, sqlite3, resource'`, `openssl version` and `cc --version`. Create the service account once with `pw useradd mncsworker -m -s /usr/sbin/nologin -w no`. Keep it out of wheel.

Install the exact authenticated controller wheel in a root-owned location. Verify its SHA-256 against the controller artifact identity. Give the service account traversal permission on all parent directories. Use mode 0700 and service ownership for the separate state directory. Exercise `python3.14 -m mncs_fabric node inspect --label "$worker_id"` with PYTHONPATH pointing to the wheel. Check the actual interpreter, platform and tool observations.

## Enroll and supervise

Follow [the lifecycle protocol](WORKER_BOOTSTRAP_DISCOVERY.md). Create worker-bound, short-lived material on the controller, transfer it privately, then run worker join as the service account. Return only the protected join document. Verify the CSR subject, public key identity and authorization before approving it on the admin socket. Schedule offline issuance only when the controller is idle. Restore the controller even on issuance failure and check the previous fleet. Keep the CA key on the controller and the worker key on the worker. Activate the pinned credential document as the same service user in the same state directory.

Use a root-owned FreeBSD rc.d service requiring NETWORKING and LOGIN. Use daemon with a root-owned supervisor PID file (-P), restart delay (-R), logging (-S), and service-user execution (-u). Pass the validated worker rendezvous arguments explicitly, using absolute paths. Never source a worker-writable environment file as root. Enable the service with sysrc and check the supervised process UID. A running supervisor alone does not prove authenticated presence.

The tested adapter uses compatibility-uncontained. Only admit trusted inputs. Declared offline execution does not enforce network isolation. Do not send secrets, untrusted jobs, or work requiring Linux containment. A dedicated account does not isolate worker credentials from jobs running as that account.

## Verify and recover

Check controller availability and fresh observation identities. Compare em0 or the actual wired interface with ifconfig, memory with sysctl hw.physmem and swapinfo, and storage with zpool status. The Linux-oriented probes may leave addresses, link speed and available memory unknown. Never substitute total memory for available memory. Keep jobs with unsatisfied resource predicates ineligible.

Dispatch a bounded, digest-checked fixture requiring the intended OS and architecture. Verify worker identity, EXECUTED disposition, exit status, expected output, manifest and receipt linkage. Repeat after an unplugged-console reboot and after a link interruption exceeding the lease. Confirm loss and return independently. Inspect service logs and certificate validity if reconnection fails. Preserve identity and ledgers during repair. Revoke and reenroll on key loss. Do not edit membership records manually.
