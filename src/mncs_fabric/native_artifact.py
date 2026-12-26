"""Compact authenticated native execution artifacts for MNCS Fabric.

A native execution artifact binds exact executable bytes (for example, a
self-contained C11/ELF binary compiled from MNCS) to:
- a content-addressed SHA-256 digest and bounded byte size,
- a declared target ABI identity (OS, architecture, libc, linking mode),
- a declared runtime dependency closure,
- a bounded resource envelope (memory, CPU, open files, output, timeout), and
- an Ed25519 signature verified via ``mncs_fabric.auth.Ed25519Keyring``.

All cryptographic, structural, size, and ABI checks fail closed BEFORE any
native artifact is staged or admitted for execution.
"""

from __future__ import annotations

import hashlib
import json
import math
import os
import platform
import re
import stat
import struct
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Sequence

from .auth import ED25519_ALGORITHM, Ed25519Keyring, Ed25519PublicKeyRecord, Ed25519Signer
from .bundles import MAX_FILE_BYTES
from .canonical import is_sha256_identity, sha256_identity
from .capability_resolution import classify_arch, classify_os
from .errors import IntegrityError, ProtocolError, ValidationError
from .models import safe_relative_path
from .node import utc_now
from .package_artifact import MAX_ARTIFACT_BYTES, file_digest
from .platform_probe import probe_libc

NATIVE_ARTIFACT_SCHEMA = "mncs-fabric.native-artifact.v0.1"
NATIVE_SIGNATURE_DOMAIN = "mncs-fabric.native-artifact.v0.1"
NATIVE_CLAIM_BOUNDARY = (
    "content-addressed Ed25519-authenticated native execution artifact; "
    "signature binds declared signer and artifact metadata, not hardware "
    "attestation or semantic correctness"
)

MAX_NATIVE_EXECUTABLE_BYTES = MAX_FILE_BYTES  # 8 MiB single executable cap
MAX_NATIVE_ARTIFACT_BYTES = MAX_ARTIFACT_BYTES  # 32 MiB staged artifact cap
MAX_MEMORY_BYTES_MIN = 1 * 1024 * 1024
MAX_MEMORY_BYTES_MAX = 64 * 1024 * 1024 * 1024
MAX_CPU_SECONDS_MIN = 1
MAX_CPU_SECONDS_MAX = 86400
MAX_OPEN_FILES_MIN = 16
MAX_OPEN_FILES_MAX = 4096
MAX_OUTPUT_BYTES_MIN = 1
MAX_OUTPUT_BYTES_MAX = 64 * 1024 * 1024
MAX_DEPENDENCIES = 128

ALLOWED_NATIVE_FORMATS = frozenset({"elf-executable", "macho-executable", "pe-executable"})
ALLOWED_NATIVE_OS = frozenset({"linux", "windows", "macos"})
ALLOWED_NATIVE_ARCH = frozenset({"x86_64", "aarch64", "riscv64", "x86", "arm32"})
ALLOWED_NATIVE_LIBC = frozenset({"gnu", "musl", "wasi-c", "win-crt", "none"})
ALLOWED_LINKING = frozenset({"static", "dynamic"})

_ARTIFACT_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/-]{0,127}$")

_ELF_MACHINE_TO_ARCH = {
    3: "x86",
    40: "arm32",
    62: "x86_64",
    183: "aarch64",
    243: "riscv64",
}
_ET_EXEC = 2
_ET_DYN = 3
_PT_INTERP = 3


@dataclass(frozen=True)
class VerifiedNativeArtifact:
    """Result of full fail-closed verification of a signed native artifact."""

    envelope: dict[str, Any]
    signer_key_id: str
    executable_path: Path
    relative_entrypoint: str
    digest: str
    size_bytes: int
    target_abi: dict[str, Any]
    resource_envelope: dict[str, Any]

    @property
    def artifact_identity(self) -> str:
        return str(self.envelope["artifact_identity"])

    @property
    def abi_identity(self) -> str:
        return str(self.target_abi["abi_identity"])


def _bounded_text(value: object, field: str, maximum: int = 256) -> str:
    if not isinstance(value, str) or not value or len(value) > maximum or "\x00" in value:
        raise ValidationError(f"{field} must be bounded non-empty text")
    return value


def _positive_int(value: object, field: str, minimum: int, maximum: int) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or not minimum <= value <= maximum:
        raise ValidationError(f"{field} must be an integer between {minimum} and {maximum}")
    return value


def _check_regular_no_symlink(path: Path, *, root: Path | None = None) -> os.stat_result:
    candidate = Path(path)
    if root is not None:
        resolved_root = Path(root).resolve(strict=True)
        try:
            rel = candidate.relative_to(resolved_root)
        except ValueError:
            try:
                rel = candidate.resolve(strict=True).relative_to(resolved_root)
            except (OSError, ValueError) as exc:
                raise IntegrityError(f"native artifact path escapes staging root: {candidate}") from exc
        cursor = resolved_root
        for part in rel.parts:
            cursor = cursor / part
            if cursor.is_symlink():
                raise IntegrityError(f"symbolic link component is forbidden in native artifact path: {cursor}")
    try:
        st = os.lstat(candidate)
    except OSError as exc:
        raise IntegrityError(f"native artifact file is unavailable: {exc}") from exc
    if stat.S_ISLNK(st.st_mode) or not stat.S_ISREG(st.st_mode):
        raise IntegrityError("native artifact must be a regular non-symlink file")
    return st


def inspect_elf_binary(data: bytes) -> dict[str, Any]:
    """Parse bounded ELF header and PT_INTERP metadata without executing bytes."""
    if not isinstance(data, (bytes, bytearray)) or len(data) < 52 or data[:4] != b"\x7fELF":
        raise IntegrityError("native artifact does not have a valid ELF header")
    ei_class = data[4]
    ei_data = data[5]
    if ei_class not in (1, 2):
        raise IntegrityError(f"unsupported ELF class: {ei_class}")
    if ei_data not in (1, 2):
        raise IntegrityError(f"unsupported ELF endianness: {ei_data}")
    endian = "<" if ei_data == 1 else ">"
    if ei_class == 2:
        if len(data) < 64:
            raise IntegrityError("truncated 64-bit ELF header")
        e_type, e_machine = struct.unpack_from(endian + "HH", data, 16)
        e_phoff, = struct.unpack_from(endian + "Q", data, 32)
        e_phentsize, e_phnum = struct.unpack_from(endian + "HH", data, 54)
    else:
        e_type, e_machine = struct.unpack_from(endian + "HH", data, 16)
        e_phoff, = struct.unpack_from(endian + "I", data, 28)
        e_phentsize, e_phnum = struct.unpack_from(endian + "HH", data, 42)

    if e_type not in (_ET_EXEC, _ET_DYN):
        raise IntegrityError(f"ELF binary is not an executable or PIE image (e_type={e_type})")
    arch = _ELF_MACHINE_TO_ARCH.get(e_machine)
    if arch is None:
        raise IntegrityError(f"unsupported ELF machine architecture: {e_machine}")

    interpreter: str | None = None
    if e_phoff and e_phentsize and e_phnum:
        if e_phnum > 512 or e_phentsize < (56 if ei_class == 2 else 32):
            raise IntegrityError("ELF program header table is malformed or out of bounds")
        table_end = e_phoff + e_phentsize * e_phnum
        if table_end > len(data):
            raise IntegrityError("ELF program header table extends past end of file")
        for idx in range(e_phnum):
            off = e_phoff + idx * e_phentsize
            if ei_class == 2:
                p_type, _p_flags, p_offset, _vaddr, _paddr, p_filesz = struct.unpack_from(
                    endian + "IIQQQQ", data, off
                )
            else:
                p_type, p_offset, _vaddr, _paddr, p_filesz = struct.unpack_from(
                    endian + "IIIII", data, off
                )
            if p_type == _PT_INTERP:
                if p_filesz == 0 or p_filesz > 512 or p_offset + p_filesz > len(data):
                    raise IntegrityError("ELF PT_INTERP header is malformed")
                raw_interp = data[p_offset : p_offset + p_filesz].split(b"\x00", 1)[0]
                interpreter = raw_interp.decode("utf-8", errors="replace")
                break

    linking = "dynamic" if interpreter is not None else "static"
    detected_libc = "none"
    if interpreter is not None:
        lowered = interpreter.lower()
        if "musl" in lowered:
            detected_libc = "musl"
        elif "ld-linux" in lowered or "ld.so" in lowered:
            detected_libc = "gnu"
        else:
            detected_libc = "unknown"
    return {
        "bits": 64 if ei_class == 2 else 32,
        "endian": "little" if ei_data == 1 else "big",
        "elf_type": "ET_EXEC" if e_type == _ET_EXEC else "ET_DYN",
        "arch": arch,
        "linking": linking,
        "interpreter": interpreter,
        "detected_libc": detected_libc,
    }


def detect_host_abi() -> dict[str, str]:
    """Return the worker-observed host ABI classification."""
    os_name = classify_os(platform.system().lower())
    arch = classify_arch(platform.machine().lower())
    libc_info = probe_libc()
    libc = str(libc_info.get("libc", "unknown"))
    return {"os": os_name, "arch": arch, "libc": libc}


def build_target_abi(
    *,
    os_name: str,
    arch: str,
    libc: str,
    linking: str = "dynamic",
) -> dict[str, Any]:
    if os_name not in ALLOWED_NATIVE_OS:
        raise ValidationError(f"unsupported target_abi os: {os_name!r}")
    if arch not in ALLOWED_NATIVE_ARCH:
        raise ValidationError(f"unsupported target_abi arch: {arch!r}")
    if libc not in ALLOWED_NATIVE_LIBC:
        raise ValidationError(f"unsupported target_abi libc: {libc!r}")
    if linking not in ALLOWED_LINKING:
        raise ValidationError(f"unsupported target_abi linking: {linking!r}")
    core = {
        "os": os_name,
        "arch": arch,
        "libc": libc,
        "linking": linking,
    }
    return {**core, "abi_identity": sha256_identity(core)}


def validate_target_abi(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError("target_abi must be a JSON object")
    required = {"os", "arch", "libc", "linking", "abi_identity"}
    if set(value) != required:
        raise ValidationError("target_abi fields are invalid")
    rebuilt = build_target_abi(
        os_name=value["os"],
        arch=value["arch"],
        libc=value["libc"],
        linking=value["linking"],
    )
    if value["abi_identity"] != rebuilt["abi_identity"]:
        raise ValidationError("target_abi abi_identity does not match declared ABI fields")
    return rebuilt


def check_target_abi_compatibility(
    target_abi: Mapping[str, Any],
    host_abi: Mapping[str, Any] | None = None,
    *,
    strict_libc: bool = False,
) -> None:
    """Fail closed if a native artifact's target ABI is incompatible with the host."""
    checked = validate_target_abi(dict(target_abi))
    observed = dict(host_abi) if host_abi is not None else detect_host_abi()
    host_os = str(observed.get("os", "unknown"))
    host_arch = str(observed.get("arch", "unknown"))
    host_libc = str(observed.get("libc", "unknown"))

    if host_os == "unknown" or checked["os"] != host_os:
        raise ValidationError(
            f"target ABI OS mismatch: artifact requires {checked['os']!r}, host is {host_os!r}"
        )
    if host_arch == "unknown" or checked["arch"] != host_arch:
        raise ValidationError(
            f"target ABI architecture mismatch: artifact requires {checked['arch']!r}, host is {host_arch!r}"
        )
    if checked["linking"] == "dynamic" or strict_libc:
        if host_libc == "unknown" or checked["libc"] != host_libc:
            raise ValidationError(
                f"target ABI libc mismatch: artifact requires {checked['libc']!r} ({checked['linking']}), "
                f"host has {host_libc!r}"
            )
    else:
        # Static Linux binaries (e.g., musl-static or freestanding) carry no
        # host dynamic linker dependency. Non-Linux platforms still require
        # matching libc or explicit 'none'.
        if checked["os"] == "linux":
            if checked["libc"] not in {"musl", "gnu", "none"}:
                raise ValidationError(
                    f"target ABI libc {checked['libc']!r} is incompatible with static Linux execution"
                )
        elif checked["libc"] not in {host_libc, "none"}:
            raise ValidationError(
                f"target ABI libc mismatch: artifact requires {checked['libc']!r}, host has {host_libc!r}"
            )


def build_dependency_closure(
    *,
    runtime_dependencies: Sequence[str] = (),
    requires_mncs_vm: bool = False,
    compiler_backend: str | None = None,
) -> dict[str, Any]:
    if not isinstance(requires_mncs_vm, bool):
        raise ValidationError("requires_mncs_vm must be a boolean")
    if isinstance(runtime_dependencies, (str, bytes)) or not isinstance(runtime_dependencies, Sequence):
        raise ValidationError("runtime_dependencies must be a sequence of strings")
    if len(runtime_dependencies) > MAX_DEPENDENCIES:
        raise ValidationError(f"runtime_dependencies exceeds bound of {MAX_DEPENDENCIES}")
    deps = sorted({_bounded_text(item, "runtime_dependencies[]", 256) for item in runtime_dependencies})
    if len(deps) != len(runtime_dependencies):
        raise ValidationError("runtime_dependencies must not contain duplicates")
    backend: str | None = None
    if compiler_backend is not None:
        backend = _bounded_text(compiler_backend, "compiler_backend", 128)
    core = {
        "runtime_dependencies": deps,
        "requires_mncs_vm": requires_mncs_vm,
        "compiler_backend": backend,
    }
    return {**core, "closure_identity": sha256_identity(core)}


def validate_dependency_closure(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError("dependency_closure must be a JSON object")
    required = {"runtime_dependencies", "requires_mncs_vm", "compiler_backend", "closure_identity"}
    if set(value) != required:
        raise ValidationError("dependency_closure fields are invalid")
    deps = value["runtime_dependencies"]
    if not isinstance(deps, list):
        raise ValidationError("runtime_dependencies must be a JSON array")
    rebuilt = build_dependency_closure(
        runtime_dependencies=deps,
        requires_mncs_vm=value["requires_mncs_vm"],
        compiler_backend=value["compiler_backend"],
    )
    if deps != rebuilt["runtime_dependencies"]:
        raise ValidationError("runtime_dependencies must be sorted")
    if value["closure_identity"] != rebuilt["closure_identity"]:
        raise ValidationError("dependency_closure closure_identity does not verify")
    return rebuilt


def build_resource_envelope(
    *,
    max_memory_bytes: int = 128 * 1024 * 1024,
    max_cpu_seconds: int = 30,
    max_open_files: int = 64,
    max_output_bytes: int = 1024 * 1024,
    timeout_seconds: float = 30.0,
) -> dict[str, Any]:
    if (
        not isinstance(timeout_seconds, (int, float))
        or isinstance(timeout_seconds, bool)
        or not math.isfinite(float(timeout_seconds))
        or not 0.05 <= float(timeout_seconds) <= 86400.0
    ):
        raise ValidationError("resource_envelope.timeout_seconds must be finite and between 0.05 and 86400")
    return {
        "max_memory_bytes": _positive_int(
            max_memory_bytes, "resource_envelope.max_memory_bytes", MAX_MEMORY_BYTES_MIN, MAX_MEMORY_BYTES_MAX
        ),
        "max_cpu_seconds": _positive_int(
            max_cpu_seconds, "resource_envelope.max_cpu_seconds", MAX_CPU_SECONDS_MIN, MAX_CPU_SECONDS_MAX
        ),
        "max_open_files": _positive_int(
            max_open_files, "resource_envelope.max_open_files", MAX_OPEN_FILES_MIN, MAX_OPEN_FILES_MAX
        ),
        "max_output_bytes": _positive_int(
            max_output_bytes, "resource_envelope.max_output_bytes", MAX_OUTPUT_BYTES_MIN, MAX_OUTPUT_BYTES_MAX
        ),
        "timeout_seconds": float(timeout_seconds),
    }


def validate_resource_envelope(value: object) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise ValidationError("resource_envelope must be a JSON object")
    required = {
        "max_memory_bytes",
        "max_cpu_seconds",
        "max_open_files",
        "max_output_bytes",
        "timeout_seconds",
    }
    if set(value) != required:
        raise ValidationError("resource_envelope fields are invalid")
    return build_resource_envelope(
        max_memory_bytes=value["max_memory_bytes"],
        max_cpu_seconds=value["max_cpu_seconds"],
        max_open_files=value["max_open_files"],
        max_output_bytes=value["max_output_bytes"],
        timeout_seconds=value["timeout_seconds"],
    )


def _unsigned_payload(envelope: Mapping[str, Any]) -> dict[str, Any]:
    return {
        key: value
        for key, value in envelope.items()
        if key not in {"artifact_identity", "signature"}
    }


def _signed_payload(envelope: Mapping[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in envelope.items() if key != "signature"}


def _verify_elf_matches_abi(data: bytes, target_abi: Mapping[str, Any]) -> dict[str, Any]:
    info = inspect_elf_binary(data)
    if target_abi["os"] != "linux":
        raise IntegrityError("elf-executable format requires target_abi.os == 'linux'")
    if info["arch"] != target_abi["arch"]:
        raise IntegrityError(
            f"ELF machine architecture {info['arch']!r} does not match declared target_abi.arch {target_abi['arch']!r}"
        )
    if info["linking"] != target_abi["linking"]:
        raise IntegrityError(
            f"ELF linking mode {info['linking']!r} does not match declared target_abi.linking {target_abi['linking']!r}"
        )
    if info["linking"] == "dynamic" and info["detected_libc"] in {"gnu", "musl"}:
        if info["detected_libc"] != target_abi["libc"]:
            raise IntegrityError(
                f"ELF interpreter libc {info['detected_libc']!r} does not match declared target_abi.libc {target_abi['libc']!r}"
            )
    return info


def describe_native_artifact(
    path: Path,
    *,
    artifact_name: str,
    entrypoint: str | None = None,
    artifact_format: str = "elf-executable",
    target_abi: Mapping[str, Any] | None = None,
    dependency_closure: Mapping[str, Any] | None = None,
    resource_envelope: Mapping[str, Any] | None = None,
    source_identity: str | None = None,
) -> dict[str, Any]:
    """Build an unsigned content-addressed native execution artifact envelope."""
    artifact_path = Path(path)
    st = _check_regular_no_symlink(artifact_path)
    size = st.st_size
    if not 1 <= size <= MAX_NATIVE_EXECUTABLE_BYTES:
        raise ValidationError(
            f"native executable size {size} exceeds bounded cap of {MAX_NATIVE_EXECUTABLE_BYTES} bytes"
        )
    if not isinstance(artifact_name, str) or not _ARTIFACT_NAME_RE.fullmatch(artifact_name):
        raise ValidationError("artifact_name contains unsupported characters or is out of bounds")
    if artifact_format not in ALLOWED_NATIVE_FORMATS:
        raise ValidationError(f"unsupported native artifact_format: {artifact_format!r}")
    normalized_entry = safe_relative_path(
        entrypoint if entrypoint is not None else artifact_path.name,
        "entrypoint",
    )
    if source_identity is not None and not is_sha256_identity(source_identity):
        raise ValidationError("source_identity must be null or a lowercase sha256 identity")

    raw_bytes = artifact_path.read_bytes()
    if len(raw_bytes) != size:
        raise IntegrityError("native artifact file size changed while reading")
    digest = "sha256:" + hashlib.sha256(raw_bytes).hexdigest()

    if target_abi is None:
        if artifact_format == "elf-executable":
            elf = inspect_elf_binary(raw_bytes)
            detected_host = detect_host_abi()
            inferred_libc = (
                elf["detected_libc"]
                if elf["detected_libc"] in ALLOWED_NATIVE_LIBC
                else (detected_host["libc"] if detected_host["libc"] in ALLOWED_NATIVE_LIBC else "none")
            )
            checked_abi = build_target_abi(
                os_name="linux",
                arch=elf["arch"],
                libc=inferred_libc,
                linking=elf["linking"],
            )
        else:
            detected_host = detect_host_abi()
            checked_abi = build_target_abi(
                os_name=detected_host["os"],
                arch=detected_host["arch"],
                libc=detected_host["libc"] if detected_host["libc"] in ALLOWED_NATIVE_LIBC else "none",
                linking="dynamic",
            )
    else:
        checked_abi = validate_target_abi(dict(target_abi))
        if artifact_format == "elf-executable":
            _verify_elf_matches_abi(raw_bytes, checked_abi)

    checked_closure = (
        validate_dependency_closure(dict(dependency_closure))
        if dependency_closure is not None
        else build_dependency_closure()
    )
    checked_resources = (
        validate_resource_envelope(dict(resource_envelope))
        if resource_envelope is not None
        else build_resource_envelope()
    )

    unsigned = {
        "schema_version": NATIVE_ARTIFACT_SCHEMA,
        "artifact_name": artifact_name,
        "artifact_format": artifact_format,
        "entrypoint": normalized_entry,
        "digest": digest,
        "size_bytes": size,
        "target_abi": checked_abi,
        "dependency_closure": checked_closure,
        "resource_envelope": checked_resources,
        "source_identity": source_identity,
        "created_at": utc_now(),
        "claim_boundary": NATIVE_CLAIM_BOUNDARY,
    }
    return {
        **unsigned,
        "artifact_identity": sha256_identity(unsigned),
        "signature": None,
    }


def validate_native_artifact(
    value: object,
    *,
    require_signature: bool = True,
) -> dict[str, Any]:
    """Validate schema, size caps, sub-identities, and optional signature shape."""
    if not isinstance(value, dict) or value.get("schema_version") != NATIVE_ARTIFACT_SCHEMA:
        raise ValidationError(f"unsupported native artifact schema; expected {NATIVE_ARTIFACT_SCHEMA}")
    required = {
        "schema_version",
        "artifact_name",
        "artifact_format",
        "entrypoint",
        "digest",
        "size_bytes",
        "target_abi",
        "dependency_closure",
        "resource_envelope",
        "source_identity",
        "created_at",
        "claim_boundary",
        "artifact_identity",
        "signature",
    }
    if set(value) != required:
        raise ValidationError("native artifact fields do not match schema")
    if not isinstance(value["artifact_name"], str) or not _ARTIFACT_NAME_RE.fullmatch(value["artifact_name"]):
        raise ValidationError("native artifact_name is invalid")
    if value["artifact_format"] not in ALLOWED_NATIVE_FORMATS:
        raise ValidationError("native artifact_format is unsupported")
    normalized_entry = safe_relative_path(value["entrypoint"], "entrypoint")
    if normalized_entry != value["entrypoint"]:
        raise ValidationError("native artifact entrypoint must be normalized")
    if not is_sha256_identity(value["digest"]):
        raise ValidationError("native artifact digest must be a lowercase sha256 identity")
    _positive_int(value["size_bytes"], "size_bytes", 1, MAX_NATIVE_EXECUTABLE_BYTES)
    target_abi = validate_target_abi(value["target_abi"])
    dependency_closure = validate_dependency_closure(value["dependency_closure"])
    resource_envelope = validate_resource_envelope(value["resource_envelope"])
    if value["source_identity"] is not None and not is_sha256_identity(value["source_identity"]):
        raise ValidationError("native artifact source_identity must be null or a lowercase sha256 identity")
    _bounded_text(value["created_at"], "created_at", 64)
    if value["claim_boundary"] != NATIVE_CLAIM_BOUNDARY:
        raise ValidationError("native artifact claim_boundary is invalid")

    expected_identity = sha256_identity(_unsigned_payload(value))
    if value["artifact_identity"] != expected_identity:
        raise IntegrityError("native artifact_identity does not verify")

    signature = value["signature"]
    if signature is None:
        if require_signature:
            raise ProtocolError("native execution artifact is unsigned; Ed25519 signature is required")
    else:
        if not isinstance(signature, dict) or set(signature) != {
            "algorithm",
            "key_id",
            "signed_identity",
            "signature",
        }:
            raise ProtocolError("native artifact signature block is malformed")
        if signature["algorithm"] != ED25519_ALGORITHM:
            raise ProtocolError(f"unsupported native artifact signature algorithm: {signature['algorithm']!r}")
        _bounded_text(signature["key_id"], "signature.key_id", 256)
        if signature["signed_identity"] != value["artifact_identity"]:
            raise IntegrityError("native artifact signature.signed_identity does not match artifact_identity")
        _bounded_text(signature["signature"], "signature.signature", 256)

    result = dict(value)
    result["target_abi"] = target_abi
    result["dependency_closure"] = dependency_closure
    result["resource_envelope"] = resource_envelope
    return result


def sign_native_artifact(
    envelope: Mapping[str, Any],
    signer: Ed25519Signer,
) -> dict[str, Any]:
    """Attach an Ed25519 signature to a validated native execution artifact envelope."""
    if not isinstance(signer, Ed25519Signer):
        raise ProtocolError("sign_native_artifact requires an Ed25519Signer")
    checked = validate_native_artifact(dict(envelope), require_signature=False)
    signed_payload = _signed_payload(checked)
    sig_b64 = signer.sign_canonical(signed_payload, domain=NATIVE_SIGNATURE_DOMAIN)
    result = dict(checked)
    result["signature"] = {
        "algorithm": ED25519_ALGORITHM,
        "key_id": signer.key_id,
        "signed_identity": checked["artifact_identity"],
        "signature": sig_b64,
    }
    return result


def package_native_artifact(
    path: Path,
    *,
    signer: Ed25519Signer,
    artifact_name: str,
    entrypoint: str | None = None,
    artifact_format: str = "elf-executable",
    target_abi: Mapping[str, Any] | None = None,
    dependency_closure: Mapping[str, Any] | None = None,
    resource_envelope: Mapping[str, Any] | None = None,
    source_identity: str | None = None,
) -> dict[str, Any]:
    """Describe and sign a compact native execution artifact in one step."""
    unsigned = describe_native_artifact(
        path,
        artifact_name=artifact_name,
        entrypoint=entrypoint,
        artifact_format=artifact_format,
        target_abi=target_abi,
        dependency_closure=dependency_closure,
        resource_envelope=resource_envelope,
        source_identity=source_identity,
    )
    return sign_native_artifact(unsigned, signer)


def verify_native_artifact_signature(
    envelope: Mapping[str, Any],
    keyring: Ed25519Keyring,
    *,
    require_signature: bool = True,
) -> tuple[dict[str, Any], Ed25519PublicKeyRecord | None]:
    """Verify envelope schema, content identity, and Ed25519 signature."""
    if not isinstance(keyring, Ed25519Keyring):
        raise ProtocolError("native artifact verification requires an Ed25519Keyring")
    checked = validate_native_artifact(dict(envelope), require_signature=require_signature)
    signature = checked["signature"]
    if signature is None:
        return checked, None
    key_record = keyring.verify_canonical(
        signature["key_id"],
        _signed_payload(checked),
        signature["signature"],
        domain=NATIVE_SIGNATURE_DOMAIN,
    )
    return checked, key_record


def verify_native_artifact(
    path: Path,
    envelope: Mapping[str, Any],
    keyring: Ed25519Keyring,
    *,
    host_abi: Mapping[str, Any] | None = None,
    require_signature: bool = True,
    check_abi: bool = True,
    strict_libc: bool = False,
    root: Path | None = None,
) -> VerifiedNativeArtifact:
    """Strictly verify signature, size bounds, content digest, ELF header, and ABI.

    Signature verification executes BEFORE any binary bytes are trusted or staged.
    """
    checked, key_record = verify_native_artifact_signature(
        envelope,
        keyring,
        require_signature=require_signature,
    )
    if require_signature and key_record is None:
        raise ProtocolError("native execution artifact signature is required")

    executable = Path(path)
    st = _check_regular_no_symlink(executable, root=root)
    if st.st_size != checked["size_bytes"] or not 1 <= st.st_size <= MAX_NATIVE_EXECUTABLE_BYTES:
        raise IntegrityError(
            f"native artifact file size {st.st_size} does not match verified envelope size {checked['size_bytes']}"
        )

    observed_digest = file_digest(executable)
    if observed_digest != checked["digest"]:
        raise IntegrityError("native artifact SHA-256 digest does not match verified envelope")

    if checked["artifact_format"] == "elf-executable":
        raw_bytes = executable.read_bytes()
        if len(raw_bytes) != checked["size_bytes"] or "sha256:" + hashlib.sha256(raw_bytes).hexdigest() != checked["digest"]:
            raise IntegrityError("native artifact bytes changed during verification")
        _verify_elf_matches_abi(raw_bytes, checked["target_abi"])

    if check_abi:
        check_target_abi_compatibility(checked["target_abi"], host_abi=host_abi, strict_libc=strict_libc)

    return VerifiedNativeArtifact(
        envelope=checked,
        signer_key_id=key_record.key_id if key_record is not None else "",
        executable_path=executable.resolve(strict=True),
        relative_entrypoint=checked["entrypoint"],
        digest=checked["digest"],
        size_bytes=checked["size_bytes"],
        target_abi=checked["target_abi"],
        resource_envelope=checked["resource_envelope"],
    )


def _directory_total_bytes(directory: Path) -> int:
    total = 0
    if not directory.is_dir():
        return 0
    for current, _dirs, filenames in os.walk(directory, followlinks=False):
        current_path = Path(current)
        for name in filenames:
            candidate = current_path / name
            if not candidate.is_symlink() and candidate.is_file():
                total += candidate.stat().st_size
    return total


def stage_native_artifact(
    source_binary: Path,
    envelope: Mapping[str, Any],
    destination_root: Path,
    keyring: Ed25519Keyring,
    *,
    host_abi: Mapping[str, Any] | None = None,
    strict_libc: bool = False,
    write_descriptor: bool = False,
) -> VerifiedNativeArtifact:
    """Verify Ed25519 signature, digest, caps, and ABI BEFORE staging into a bundle workspace."""
    verified = verify_native_artifact(
        source_binary,
        envelope,
        keyring,
        host_abi=host_abi,
        require_signature=True,
        check_abi=True,
        strict_libc=strict_libc,
    )
    dest_root = Path(destination_root)
    existing_bytes = _directory_total_bytes(dest_root)
    if existing_bytes + verified.size_bytes > MAX_NATIVE_ARTIFACT_BYTES:
        raise ValidationError(
            f"staging native artifact exceeds bounded total artifact cap of {MAX_NATIVE_ARTIFACT_BYTES} bytes"
        )
    dest_root.mkdir(parents=True, exist_ok=True)
    resolved_root = dest_root.resolve(strict=True)
    target = resolved_root / verified.relative_entrypoint
    target.parent.mkdir(parents=True, exist_ok=True)
    # Re-verify no symlink was introduced along the target path.
    cursor = resolved_root
    for part in Path(verified.relative_entrypoint).parts:
        cursor = cursor / part
        if cursor.exists() and cursor.is_symlink():
            raise IntegrityError(f"refusing to stage native artifact through symbolic link: {cursor}")

    raw_bytes = verified.executable_path.read_bytes()
    if len(raw_bytes) != verified.size_bytes or "sha256:" + hashlib.sha256(raw_bytes).hexdigest() != verified.digest:
        raise IntegrityError("source native artifact bytes changed before staging")

    temporary = target.with_name(target.name + ".part")
    temporary.write_bytes(raw_bytes)
    try:
        if file_digest(temporary) != verified.digest:
            raise IntegrityError("staged native artifact digest mismatch")
        os.chmod(temporary, 0o755)
        temporary.replace(target)
    except Exception:
        temporary.unlink(missing_ok=True)
        raise

    if write_descriptor:
        descriptor_path = resolved_root / "native-artifact.json"
        descriptor_path.write_text(
            json.dumps(verified.envelope, indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )

    return VerifiedNativeArtifact(
        envelope=verified.envelope,
        signer_key_id=verified.signer_key_id,
        executable_path=target.resolve(strict=True),
        relative_entrypoint=verified.relative_entrypoint,
        digest=verified.digest,
        size_bytes=verified.size_bytes,
        target_abi=verified.target_abi,
        resource_envelope=verified.resource_envelope,
    )
