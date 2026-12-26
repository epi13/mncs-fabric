"""Small, explicit worker-side containment provider boundary.

Bubblewrap is the first Linux/Fedora provider.  Compatibility execution remains
available only when it is selected explicitly; it never reports OS containment.
"""

from __future__ import annotations

import os
import shutil
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from .auth import Ed25519Keyring
from .errors import FabricError
from .native_artifact import (
    MAX_NATIVE_ARTIFACT_BYTES,
    verify_native_artifact,
)

CONTAINMENT_MODES = frozenset({"required", "compatibility-uncontained"})

_BLOCKED_NATIVE_ENV_KEYS = frozenset(
    {
        "HOME",
        "USERPROFILE",
        "TMPDIR",
        "GCONV_PATH",
        "LOCPATH",
        "HOSTALIASES",
        "LOCALDOMAIN",
        "RES_OPTIONS",
        "MALLOC_CHECK_",
        "GETCONF_DIR",
    }
)


class ContainmentUnavailable(RuntimeError):
    """Raised when required OS containment cannot be constructed."""


@dataclass(frozen=True)
class ContainmentLaunch:
    argv: list[str]
    cwd: Path
    environment: dict[str, str]
    provider: str
    filesystem_enforcement: str
    network_enforcement: str
    limitations: tuple[str, ...]
    executable_kind: str = "python"
    verified_artifact_identity: str | None = None
    verified_signer_key_id: str | None = None
    rlimits_applied: bool = False


def _resolve_contained_native_executable(executable_arg: str, *, workdir: Path, root: Path) -> tuple[Path, Path]:
    """Resolve and validate a staged native executable strictly inside workdir without symlink escape."""
    if not isinstance(executable_arg, str) or not executable_arg or "\x00" in executable_arg:
        raise ContainmentUnavailable("native executable path is invalid")
    candidate = Path(executable_arg)
    if not candidate.is_absolute() or ".." in candidate.parts:
        raise ContainmentUnavailable(
            "native executable path must be an absolute path inside the staged bundle without traversal"
        )
    rel_parts: tuple[str, ...] | None = None
    for base in (root, Path(workdir)):
        try:
            rel_parts = candidate.relative_to(base).parts
            break
        except ValueError:
            continue
    if not rel_parts:
        raise ContainmentUnavailable("native executable path escapes the staged bundle workspace")
    cursor = root
    for part in rel_parts:
        if part in {"", ".", ".."}:
            raise ContainmentUnavailable("native executable path contains unsafe components")
        cursor = cursor / part
        if cursor.is_symlink():
            raise ContainmentUnavailable("native executable path must not traverse symbolic links")
    try:
        st = os.lstat(cursor)
    except OSError as exc:
        raise ContainmentUnavailable(f"staged native executable is missing: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise ContainmentUnavailable("staged native executable must be a regular non-symlink file")
    if not os.access(cursor, os.X_OK):
        raise ContainmentUnavailable("staged native executable is not marked executable")
    resolved = cursor.resolve(strict=True)
    try:
        relative = resolved.relative_to(root)
    except ValueError as exc:
        raise ContainmentUnavailable("staged native executable escapes the staged bundle") from exc
    return resolved, relative


def _contained_prlimit_path() -> str | None:
    for candidate in (Path("/usr/bin/prlimit"), Path("/bin/prlimit")):
        if candidate.is_file() and os.access(candidate, os.X_OK):
            return str(candidate)
    return None


class BubblewrapProvider:
    """Construct a no-shell bubblewrap invocation around one staged bundle."""

    name = "bubblewrap"

    def __init__(self, executable: str | None = None) -> None:
        self.executable = executable or shutil.which("bwrap")

    @property
    def available(self) -> bool:
        return (
            os.name == "posix"
            and sys.platform.startswith("linux")
            and bool(self.executable)
            and Path(str(self.executable)).is_file()
            and os.access(str(self.executable), os.X_OK)
        )

    def user_namespace_available(self) -> bool:
        """True when this process can create a Bubblewrap user namespace."""

        if not self.available or self.executable is None:
            return False
        try:
            completed = subprocess.run(
                [
                    self.executable,
                    "--die-with-parent",
                    "--unshare-user",
                    "--unshare-pid",
                    # The namespace starts from an empty root filesystem, so
                    # the probe binary must be bind-mounted to exist at all.
                    "--ro-bind",
                    "/",
                    "/",
                    "/bin/true",
                ],
                check=False,
                capture_output=True,
                timeout=2,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        return completed.returncode == 0

    def _base_command(
        self,
        *,
        root: Path,
        network_policy: str,
    ) -> list[str]:
        assert self.executable is not None
        command = [
            self.executable,
            "--die-with-parent",
            "--new-session",
            "--unshare-user",
            "--unshare-pid",
            "--unshare-ipc",
            "--unshare-uts",
            "--unshare-cgroup-try",
            "--proc",
            "/proc",
            "--dev",
            "/dev",
            "--tmpfs",
            "/tmp",
            "--dir",
            "/work",
            "--bind",
            str(root),
            "/work",
        ]
        if network_policy == "DECLARED_OFFLINE":
            command.append("--unshare-net")
        else:
            # Preserve ordinary host-network behavior without exposing all of
            # /etc.  These are the resolver and public trust roots commonly
            # required by network clients on Fedora and Debian-family workers.
            command.extend(("--dir", "/etc"))
            for network_file in (
                Path("/etc/hosts"),
                Path("/etc/nsswitch.conf"),
                Path("/etc/resolv.conf"),
            ):
                if network_file.exists():
                    command.extend(("--ro-bind", str(network_file), str(network_file)))
            for trust_root in (Path("/etc/pki"), Path("/etc/ssl")):
                if trust_root.exists():
                    command.extend(("--ro-bind", str(trust_root), str(trust_root)))

        for system_root in (Path("/usr"), Path("/lib"), Path("/lib64"), Path("/bin")):
            if system_root.exists():
                command.extend(("--ro-bind", str(system_root), str(system_root)))
        return command

    def launch(
        self,
        argv: Sequence[str],
        *,
        workdir: Path,
        cwd: Path,
        environment: Mapping[str, str],
        network_policy: str,
        native_artifact: Mapping[str, Any] | None = None,
        artifact_keyring: Ed25519Keyring | None = None,
        host_abi: Mapping[str, Any] | None = None,
        strict_libc: bool = False,
    ) -> ContainmentLaunch:
        if not self.available or self.executable is None:
            raise ContainmentUnavailable(
                "required bubblewrap containment is unavailable on this worker"
            )
        if not self.user_namespace_available():
            raise ContainmentUnavailable(
                "required bubblewrap user namespace is unavailable "
                "(nested sandbox or kernel userns restriction)"
            )
        if not argv:
            raise ContainmentUnavailable("contained execution requires a non-empty argv")

        root = workdir.resolve(strict=True)
        current = cwd.resolve(strict=True)
        try:
            relative_cwd = current.relative_to(root)
        except ValueError as exc:
            raise ContainmentUnavailable("contained working directory escapes the staged bundle") from exc

        is_python_runtime = (
            native_artifact is None
            and isinstance(argv[0], str)
            and Path(argv[0]).resolve() == Path(sys.executable).resolve()
        )
        if is_python_runtime:
            command = self._base_command(root=root, network_policy=network_policy)
            runtime_root = Path(sys.prefix).resolve()
            if runtime_root != Path("/usr") and Path("/usr") not in runtime_root.parents:
                command.extend(("--dir", "/runtime", "--ro-bind", str(runtime_root), "/runtime"))
                runtime_python = Path("/runtime/bin") / Path(sys.executable).name
                if not (runtime_root / "bin" / Path(sys.executable).name).exists():
                    runtime_python = Path("/usr/bin") / Path(sys.executable).name
            else:
                runtime_python = Path(sys.executable).resolve()

            contained_environment = {
                key: value
                for key, value in environment.items()
                if key not in {"HOME", "USERPROFILE"}
            }
            contained_environment.update(
                {
                    "PATH": "/runtime/bin:/usr/bin:/bin",
                    "PYTHONNOUSERSITE": "1",
                    "TMPDIR": "/tmp",
                }
            )
            command.append("--clearenv")
            for key, value in sorted(contained_environment.items()):
                command.extend(("--setenv", key, value))
            command.extend(("--chdir", str(Path("/work") / relative_cwd)))
            command.append(str(runtime_python))
            command.extend(argv[1:])
            return ContainmentLaunch(
                argv=command,
                cwd=Path("/"),
                environment={},
                provider=self.name,
                filesystem_enforcement="BUBBLEWRAP_BUNDLE_ONLY",
                network_enforcement=(
                    "BUBBLEWRAP_NETWORK_NAMESPACE" if network_policy == "DECLARED_OFFLINE" else "HOST_NETWORK"
                ),
                limitations=(
                    "Bubblewrap isolation is host-kernel enforced but is not hardware-backed attestation.",
                    "The staged bundle is writable during execution so declared result files can be produced.",
                ),
                executable_kind="python",
            )

        # Native executable admission: strictly fail closed unless the binary is
        # a regular, non-symlink executable inside /work AND passes Ed25519
        # signature, SHA-256 digest, size-cap, ELF, and target-ABI verification.
        if native_artifact is None or artifact_keyring is None:
            raise ContainmentUnavailable(
                "bubblewrap containment admits only the worker-local Python runtime "
                "or a cryptographically verified staged native executable"
            )

        resolved_exec, relative_exec = _resolve_contained_native_executable(
            argv[0], workdir=workdir, root=root
        )
        try:
            verified = verify_native_artifact(
                resolved_exec,
                native_artifact,
                artifact_keyring,
                host_abi=host_abi,
                require_signature=True,
                check_abi=True,
                strict_libc=strict_libc,
                root=root,
            )
        except (FabricError, ValueError, OSError) as exc:
            raise ContainmentUnavailable(f"native artifact verification failed: {exc}") from exc

        if relative_exec.as_posix() != verified.relative_entrypoint:
            raise ContainmentUnavailable(
                f"staged native executable {relative_exec.as_posix()!r} does not match "
                f"signed entrypoint {verified.relative_entrypoint!r}"
            )

        contained_executable = Path("/work") / relative_exec
        command = self._base_command(root=root, network_policy=network_policy)
        # Re-bind the verified native executable read-only inside /work so the
        # contained process cannot tamper with its own binary image.
        command.extend(("--ro-bind", str(resolved_exec), str(contained_executable)))

        contained_environment = {
            key: value
            for key, value in environment.items()
            if key not in _BLOCKED_NATIVE_ENV_KEYS and not key.startswith("LD_")
        }
        contained_environment.update(
            {
                "PATH": "/usr/bin:/bin",
                "TMPDIR": "/tmp",
            }
        )
        command.append("--clearenv")
        for key, value in sorted(contained_environment.items()):
            command.extend(("--setenv", key, value))
        command.extend(("--chdir", str(Path("/work") / relative_cwd)))

        prlimit = _contained_prlimit_path()
        rlimits_applied = False
        limitations = [
            "Bubblewrap isolation is host-kernel enforced but is not hardware-backed attestation.",
            "The staged bundle is writable during execution so declared result files can be produced; the verified native binary itself is bind-mounted read-only.",
        ]
        if prlimit is not None:
            res = verified.resource_envelope
            fsize_cap = min(
                MAX_NATIVE_ARTIFACT_BYTES,
                max(int(res["max_output_bytes"]), 1024 * 1024),
            )
            command.extend(
                (
                    prlimit,
                    f"--cpu={int(res['max_cpu_seconds'])}",
                    f"--nofile={int(res['max_open_files'])}",
                    f"--as={int(res['max_memory_bytes'])}",
                    f"--fsize={fsize_cap}",
                    "--",
                )
            )
            rlimits_applied = True
        else:
            raise ContainmentUnavailable(
                "native execution requires prlimit to enforce the signed resource envelope"
            )

        command.append(str(contained_executable))
        command.extend(argv[1:])
        return ContainmentLaunch(
            argv=command,
            cwd=Path("/"),
            environment={},
            provider=self.name,
            filesystem_enforcement="BUBBLEWRAP_BUNDLE_ONLY",
            network_enforcement=(
                "BUBBLEWRAP_NETWORK_NAMESPACE" if network_policy == "DECLARED_OFFLINE" else "HOST_NETWORK"
            ),
            limitations=tuple(limitations),
            executable_kind="native",
            verified_artifact_identity=verified.artifact_identity,
            verified_signer_key_id=verified.signer_key_id,
            rlimits_applied=rlimits_applied,
        )


def prepare_launch(
    argv: Sequence[str],
    *,
    workdir: Path,
    cwd: Path,
    environment: Mapping[str, str],
    network_policy: str,
    mode: str,
    provider: BubblewrapProvider | None = None,
    native_artifact: Mapping[str, Any] | None = None,
    artifact_keyring: Ed25519Keyring | None = None,
    host_abi: Mapping[str, Any] | None = None,
    strict_libc: bool = False,
) -> ContainmentLaunch:
    """Return the exact process invocation and truthful enforcement facts."""

    if mode not in CONTAINMENT_MODES:
        raise ValueError(f"unsupported containment mode: {mode}")
    if native_artifact is not None and mode != "required":
        raise ContainmentUnavailable("native execution requires containment")
    if mode == "required":
        return (provider or BubblewrapProvider()).launch(
            argv,
            workdir=workdir,
            cwd=cwd,
            environment=environment,
            network_policy=network_policy,
            native_artifact=native_artifact,
            artifact_keyring=artifact_keyring,
            host_abi=host_abi,
            strict_libc=strict_libc,
        )
    executable_kind = "native" if native_artifact is not None else "python"
    return ContainmentLaunch(
        argv=list(argv),
        cwd=cwd,
        environment=dict(environment),
        provider="none",
        filesystem_enforcement="COMPATIBILITY_UNCONTAINED",
        network_enforcement="UNKNOWN",
        limitations=(
            "Compatibility execution is bounded but not an operating-system sandbox.",
            "The worker service account retains its ambient filesystem and network authority.",
        ),
        executable_kind=executable_kind,
        verified_artifact_identity=(
            str(native_artifact["artifact_identity"])
            if isinstance(native_artifact, Mapping) and isinstance(native_artifact.get("artifact_identity"), str)
            else None
        ),
    )
