from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import tempfile
import unittest
from pathlib import Path

from mncs_fabric.artifacts import build_manifest
from mncs_fabric.auth import (
    Ed25519Keyring,
    Ed25519PublicKeyRecord,
    Ed25519Signer,
    ed25519_key_id,
)
from mncs_fabric.bundles import MAX_FILE_BYTES
from mncs_fabric.containment import BubblewrapProvider, ContainmentUnavailable
from mncs_fabric.errors import IntegrityError, ProtocolError, ValidationError
from mncs_fabric.executor import execute_local
from mncs_fabric.models import validate_job_plan
from mncs_fabric.native_artifact import (
    MAX_NATIVE_ARTIFACT_BYTES,
    MAX_NATIVE_EXECUTABLE_BYTES,
    NATIVE_ARTIFACT_SCHEMA,
    build_dependency_closure,
    build_resource_envelope,
    build_target_abi,
    check_target_abi_compatibility,
    describe_native_artifact,
    detect_host_abi,
    inspect_elf_binary,
    package_native_artifact,
    sign_native_artifact,
    stage_native_artifact,
    validate_native_artifact,
    verify_native_artifact,
)
from mncs_fabric.package_artifact import MAX_ARTIFACT_BYTES
from mncs_fabric.receipts import build_execution_receipt, verify_execution_receipt


def _find_c_compiler() -> str | None:
    for name in ("cc", "gcc", "clang"):
        found = shutil.which(name)
        if found:
            return found
    return None


def _compile_c11(source: str, output_path: Path) -> Path:
    cc = _find_c_compiler()
    if cc is None:
        raise unittest.SkipTest("no C11 compiler (cc/gcc/clang) is installed")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    c_path = output_path.with_suffix(".c")
    c_path.write_text(source, encoding="utf-8")
    try:
        subprocess.run(
            [cc, "-std=c11", "-O2", "-s", "-Wall", "-Wextra", "-Werror", str(c_path), "-o", str(output_path)],
            check=True,
            capture_output=True,
            text=True,
            timeout=20,
        )
    finally:
        c_path.unlink(missing_ok=True)
    return output_path


def _native_plan(
    manifest_identity: str,
    entrypoint: str,
    *,
    args: list[str] | None = None,
    timeout: float = 5.0,
    limit: int = 8192,
    result_paths: list[str] | None = None,
    environment: dict[str, str] | None = None,
    network_policy: str = "DECLARED_OFFLINE",
) -> dict[str, object]:
    return {
        "schema_version": "mncs-fabric.job-plan.v0.1",
        "job_id": "test:native-job",
        "candidate_identity": "sha256:" + "c" * 64,
        "evaluator_identity": None,
        "artifact_manifest_identity": manifest_identity,
        "argv": [f"@native:{entrypoint}", *(args or [])],
        "working_directory": ".",
        "timeout_seconds": timeout,
        "output_limit_bytes": limit,
        "environment": environment or {},
        "required_capabilities": [],
        "result_paths": result_paths or [],
        "network_policy": network_policy,
    }


class Ed25519AuthTests(unittest.TestCase):
    def test_sign_verify_and_fail_closed_key_states(self) -> None:
        signer = Ed25519Signer.generate()
        other = Ed25519Signer.generate()
        self.assertEqual(signer.key_id, ed25519_key_id(signer.public_key_bytes))

        payload = {"kind": "native", "value": 42}
        sig = signer.sign_canonical(payload, domain="mncs.test.v1")
        keyring = Ed25519Keyring([signer.public_record()])
        verified = keyring.verify_canonical(signer.key_id, payload, sig, domain="mncs.test.v1")
        self.assertEqual(verified.key_id, signer.key_id)

        # Wrong domain fails closed.
        with self.assertRaises(ProtocolError):
            keyring.verify_canonical(signer.key_id, payload, sig, domain="mncs.other.v1")
        # Tampered payload fails closed.
        with self.assertRaises(ProtocolError):
            keyring.verify_canonical(signer.key_id, {"kind": "native", "value": 43}, sig, domain="mncs.test.v1")
        # Unknown signer fails closed.
        with self.assertRaises(ProtocolError):
            keyring.verify_canonical(other.key_id, payload, other.sign_canonical(payload, domain="mncs.test.v1"), domain="mncs.test.v1")
        # Wrong public key bound to same key_id fails closed.
        wrong_ring = Ed25519Keyring(
            {signer.key_id: Ed25519PublicKeyRecord(key_id=signer.key_id, public_key=other.public_key_bytes)}
        )
        with self.assertRaises(ProtocolError):
            wrong_ring.verify_canonical(signer.key_id, payload, sig, domain="mncs.test.v1")
        # Revoked and inactive keys fail closed.
        revoked_ring = Ed25519Keyring([signer.public_record(revoked=True)])
        with self.assertRaises(ProtocolError):
            revoked_ring.verify_canonical(signer.key_id, payload, sig, domain="mncs.test.v1")
        inactive_ring = Ed25519Keyring([signer.public_record(active=False)])
        with self.assertRaises(ProtocolError):
            inactive_ring.verify_canonical(signer.key_id, payload, sig, domain="mncs.test.v1")
        # Malformed / truncated signature fails closed.
        with self.assertRaises(ProtocolError):
            keyring.verify_canonical(signer.key_id, payload, "not-valid-base64!!!", domain="mncs.test.v1")
        with self.assertRaises(ProtocolError):
            keyring.verify_canonical(signer.key_id, payload, "AAAA", domain="mncs.test.v1")

    def test_base64_and_raw_seed_round_trip(self) -> None:
        seed = bytes(range(32))
        signer_a = Ed25519Signer.from_raw_seed(seed)
        signer_b = Ed25519Signer.from_raw_seed(seed)
        self.assertEqual(signer_a.key_id, signer_b.key_id)
        record = Ed25519PublicKeyRecord.from_base64(signer_a.public_key_b64)
        self.assertEqual(record.key_id, signer_a.key_id)
        ring = Ed25519Keyring([record])
        sig = signer_b.sign_bytes(b"compact-native-payload")
        ring.verify_bytes(signer_a.key_id, b"compact-native-payload", sig)


class NativeArtifactEnvelopeTests(unittest.TestCase):
    def test_schema_caps_match_existing_fabric_bounds(self) -> None:
        self.assertEqual(MAX_NATIVE_EXECUTABLE_BYTES, MAX_FILE_BYTES)
        self.assertEqual(MAX_NATIVE_ARTIFACT_BYTES, MAX_ARTIFACT_BYTES)
        schema_path = Path(__file__).parents[1] / "schemas" / "native-artifact-v0.1.schema.json"
        schema = json.loads(schema_path.read_text(encoding="utf-8"))
        self.assertEqual(schema["title"], NATIVE_ARTIFACT_SCHEMA)
        self.assertEqual(schema["properties"]["size_bytes"]["maximum"], MAX_FILE_BYTES)

    def test_job_plan_accepts_normalized_native_and_rejects_traversal(self) -> None:
        manifest_id = "sha256:" + "b" * 64
        valid = validate_job_plan(_native_plan(manifest_id, "bin/app"))
        self.assertEqual(valid["argv"][0], "@native:bin/app")
        for bad in ("@native:", "@native:../escape", "@native:/bin/sh", "@native:./app", "@native:bin/../app"):
            plan = _native_plan(manifest_id, "bin/app")
            plan["argv"] = [bad]
            with self.assertRaises(ValidationError, msg=f"expected rejection for {bad}"):
                validate_job_plan(plan)

    @unittest.skipUnless(_find_c_compiler(), "C11 compiler unavailable")
    def test_sign_verify_and_negative_rejection_matrix(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            exe = _compile_c11(
                '#include <stdio.h>\nint main(void){ puts("mncs-native-ok"); return 0; }\n',
                root / "bin" / "hello_mncs",
            )
            # Compact native C11 ELF should be tiny (~11-30 KiB)
            self.assertLess(exe.stat().st_size, 128 * 1024)
            elf = inspect_elf_binary(exe.read_bytes())
            self.assertEqual(elf["arch"], detect_host_abi()["arch"])

            signer = Ed25519Signer.generate()
            other_signer = Ed25519Signer.generate()
            keyring = Ed25519Keyring([signer.public_record()])

            unsigned = describe_native_artifact(
                exe,
                artifact_name="hello-mncs",
                entrypoint="bin/hello_mncs",
                dependency_closure=build_dependency_closure(
                    runtime_dependencies=["libc.so.6"] if elf["linking"] == "dynamic" else [],
                    requires_mncs_vm=False,
                    compiler_backend="mncs-c11-0.1",
                ),
                resource_envelope=build_resource_envelope(
                    max_memory_bytes=64 * 1024 * 1024,
                    max_cpu_seconds=5,
                    max_open_files=64,
                    max_output_bytes=8192,
                    timeout_seconds=5.0,
                ),
                source_identity="sha256:" + "1" * 64,
            )

            # 1. Unsigned artifact MUST be rejected when signature is required (default).
            with self.assertRaises(ProtocolError):
                validate_native_artifact(unsigned)
            with self.assertRaises(ProtocolError):
                verify_native_artifact(exe, unsigned, keyring)

            signed = sign_native_artifact(unsigned, signer)
            verified = verify_native_artifact(exe, signed, keyring)
            self.assertEqual(verified.signer_key_id, signer.key_id)
            self.assertEqual(verified.size_bytes, exe.stat().st_size)
            self.assertEqual(verified.relative_entrypoint, "bin/hello_mncs")

            # 2. Schema keys match JSON schema file.
            schema = json.loads(
                (Path(__file__).parents[1] / "schemas" / "native-artifact-v0.1.schema.json").read_text(encoding="utf-8")
            )
            self.assertEqual(set(signed), set(schema["required"]))

            # 3. Unknown signer / wrong public key rejected.
            unknown_signed = sign_native_artifact(unsigned, other_signer)
            with self.assertRaises(ProtocolError):
                verify_native_artifact(exe, unknown_signed, keyring)
            wrong_pub_ring = Ed25519Keyring(
                {signer.key_id: Ed25519PublicKeyRecord(key_id=signer.key_id, public_key=other_signer.public_key_bytes)}
            )
            with self.assertRaises(ProtocolError):
                verify_native_artifact(exe, signed, wrong_pub_ring)

            # 4. Tampered envelope metadata rejected.
            tampered_env = dict(signed)
            tampered_env["artifact_name"] = "evil-mncs"
            with self.assertRaises(IntegrityError):
                verify_native_artifact(exe, tampered_env, keyring)

            # 5. Target ABI mismatches rejected (arch, os, libc).
            host = detect_host_abi()
            wrong_arch = "aarch64" if host["arch"] != "aarch64" else "x86_64"
            with self.assertRaises(ValidationError):
                verify_native_artifact(exe, signed, keyring, host_abi={"os": host["os"], "arch": wrong_arch, "libc": host["libc"]})
            with self.assertRaises(ValidationError):
                verify_native_artifact(exe, signed, keyring, host_abi={"os": "macos", "arch": host["arch"], "libc": host["libc"]})
            if signed["target_abi"]["linking"] == "dynamic":
                wrong_libc = "musl" if host["libc"] != "musl" else "gnu"
                with self.assertRaises(ValidationError):
                    verify_native_artifact(exe, signed, keyring, host_abi={"os": host["os"], "arch": host["arch"], "libc": wrong_libc})

            # 6. Static musl compatibility vs dynamic incompatibility check.
            static_musl = build_target_abi(os_name="linux", arch="x86_64", libc="musl", linking="static")
            check_target_abi_compatibility(static_musl, host_abi={"os": "linux", "arch": "x86_64", "libc": "gnu"})
            dynamic_musl = build_target_abi(os_name="linux", arch="x86_64", libc="musl", linking="dynamic")
            with self.assertRaises(ValidationError):
                check_target_abi_compatibility(dynamic_musl, host_abi={"os": "linux", "arch": "x86_64", "libc": "gnu"})

            # 7. Tampered binary bytes rejected BEFORE staging; destination remains untouched.
            stage_dest = root / "staged_bad"
            tampered_bin = root / "tampered_bin"
            original_bytes = exe.read_bytes()
            tampered_bin.write_bytes(original_bytes[:-1] + bytes([original_bytes[-1] ^ 0xFF]))
            with self.assertRaises(IntegrityError):
                stage_native_artifact(tampered_bin, signed, stage_dest, keyring)
            self.assertFalse(stage_dest.exists())

            # 8. Non-ELF script masquerading as elf-executable rejected.
            fake_script = root / "fake.sh"
            fake_script.write_text("#!/bin/sh\necho hi\n", encoding="utf-8")
            with self.assertRaises(IntegrityError):
                describe_native_artifact(fake_script, artifact_name="fake-script", artifact_format="elf-executable")

            # 9. Valid staging succeeds and sets executable bit.
            stage_ok = root / "staged_ok"
            staged = stage_native_artifact(exe, signed, stage_ok, keyring, write_descriptor=True)
            self.assertTrue(staged.executable_path.is_file())
            self.assertTrue(os.access(staged.executable_path, os.X_OK))
            self.assertTrue((stage_ok / "native-artifact.json").is_file())

    def test_oversized_native_artifact_rejected_against_caps(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            oversized = root / "too_big.elf"
            with oversized.open("wb") as handle:
                handle.truncate(MAX_FILE_BYTES + 1)
            with self.assertRaises(ValidationError):
                describe_native_artifact(oversized, artifact_name="oversized-bin")

            # Envelope claiming size > MAX_FILE_BYTES is also rejected by validator.
            signer = Ed25519Signer.generate()
            fake_env = {
                "schema_version": NATIVE_ARTIFACT_SCHEMA,
                "artifact_name": "oversized",
                "artifact_format": "elf-executable",
                "entrypoint": "bin/oversized",
                "digest": "sha256:" + "a" * 64,
                "size_bytes": MAX_FILE_BYTES + 1,
                "target_abi": build_target_abi(os_name="linux", arch="x86_64", libc="gnu", linking="dynamic"),
                "dependency_closure": build_dependency_closure(),
                "resource_envelope": build_resource_envelope(),
                "source_identity": None,
                "created_at": "2026-12-26T00:00:00Z",
                "claim_boundary": "content-addressed Ed25519-authenticated native execution artifact; signature binds declared signer and artifact metadata, not hardware attestation or semantic correctness",
                "artifact_identity": "sha256:" + "b" * 64,
                "signature": {
                    "algorithm": "ed25519",
                    "key_id": signer.key_id,
                    "signed_identity": "sha256:" + "b" * 64,
                    "signature": "A" * 86 + "==",
                },
            }
            with self.assertRaises(ValidationError):
                validate_native_artifact(fake_env)

            # Staging fails closed if existing workspace + binary > MAX_ARTIFACT_BYTES (32 MiB).
            if _find_c_compiler():
                exe = _compile_c11("int main(void){return 0;}\n", root / "tiny")
                signed = package_native_artifact(exe, signer=signer, artifact_name="tiny", entrypoint="tiny")
                ring = Ed25519Keyring([signer.public_record()])
                full_stage = root / "full_stage"
                full_stage.mkdir()
                with (full_stage / "filler.bin").open("wb") as handle:
                    handle.truncate(MAX_ARTIFACT_BYTES)
                with self.assertRaises(ValidationError):
                    stage_native_artifact(exe, signed, full_stage, ring)


@unittest.skipUnless(_find_c_compiler(), "C11 compiler unavailable")
class BubblewrapNativeExecutionTests(unittest.TestCase):
    _PROBE_C11 = r"""
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>

static unsigned int rotr32(unsigned int x, unsigned int n) {
    n &= 31u;
    return n == 0u ? x : (x >> n) | (x << (32u - n));
}

int main(int argc, char **argv) {
    unsigned int acc = 0x12345678u;
    for (int i = 0; i < 64; ++i) {
        acc = rotr32(acc ^ (unsigned int)(i * 2654435761u), 7u) + (unsigned int)i;
    }
    printf("rotr_digest=%08x\n", acc);

    if (argc >= 3) {
        const char *outside_path = argv[1];
        int port = atoi(argv[2]);

        FILE *fr = fopen(outside_path, "r");
        printf("outside_read=%s\n", fr ? "True" : "False");
        if (fr) fclose(fr);

        FILE *fw = fopen(outside_path, "w");
        printf("outside_write=%s\n", fw ? "True" : "False");
        if (fw) fclose(fw);

        int fd = socket(AF_INET, SOCK_STREAM, 0);
        int connected = 0;
        if (fd >= 0) {
            struct sockaddr_in addr;
            memset(&addr, 0, sizeof(addr));
            addr.sin_family = AF_INET;
            addr.sin_port = htons((unsigned short)port);
            inet_pton(AF_INET, "127.0.0.1", &addr.sin_addr);
            if (connect(fd, (struct sockaddr *)&addr, sizeof(addr)) == 0) {
                connected = 1;
            }
            close(fd);
        }
        printf("network=%s\n", connected ? "True" : "False");
    }

    FILE *self_w = fopen("/work/bin/mncs_probe", "ab");
    printf("self_write=%s\n", self_w ? "True" : "False");
    if (self_w) fclose(self_w);

    const char *ld_preload = getenv("LD_PRELOAD");
    printf("ld_preload=%s\n", ld_preload ? ld_preload : "ABSENT");

    FILE *res = fopen("result.json", "wb");
    if (!res) return 2;
    fprintf(res, "{\"rotr_digest\":\"%08x\"}\n", acc);
    fclose(res);
    return 0;
}
"""

    def _build_signed_bundle(self, root: Path, c_source: str, entrypoint: str = "bin/mncs_probe"):
        bundle = root / "bundle"
        bundle.mkdir(parents=True, exist_ok=True)
        exe = _compile_c11(c_source, bundle / entrypoint)
        signer = Ed25519Signer.generate()
        keyring = Ed25519Keyring([signer.public_record()])
        signed = package_native_artifact(
            exe,
            signer=signer,
            artifact_name="mncs-probe",
            entrypoint=entrypoint,
            dependency_closure=build_dependency_closure(
                requires_mncs_vm=False,
                compiler_backend="mncs-c11-0.1",
            ),
            resource_envelope=build_resource_envelope(
                max_memory_bytes=64 * 1024 * 1024,
                max_cpu_seconds=5,
                max_open_files=64,
                max_output_bytes=8192,
                timeout_seconds=5.0,
            ),
        )
        manifest = build_manifest(bundle)
        return bundle, exe, manifest, signed, signer, keyring

    @unittest.skipUnless(shutil.which("bwrap"), "bubblewrap is not installed")
    def test_native_launch_plan_requires_resource_limits(self) -> None:
        from unittest.mock import patch
        with tempfile.TemporaryDirectory() as td:
            bundle, exe, _, signed, _, keyring = self._build_signed_bundle(
                Path(td), self._PROBE_C11
            )
            provider = BubblewrapProvider()
            # Only construct argv. This check does not execute the sandbox.
            with patch.object(BubblewrapProvider, "user_namespace_available", return_value=True):
                kwargs = dict(workdir=bundle, cwd=bundle, environment={},
                              network_policy="DECLARED_OFFLINE", native_artifact=signed,
                              artifact_keyring=keyring)
                with patch("mncs_fabric.containment._contained_prlimit_path", return_value=None):
                    with self.assertRaisesRegex(ContainmentUnavailable, "requires prlimit"):
                        provider.launch([str(exe)], **kwargs)
                with patch("mncs_fabric.containment._contained_prlimit_path", return_value="/usr/bin/prlimit"):
                    plan = provider.launch([str(exe)], **kwargs)
                    self.assertTrue(plan.rlimits_applied)
                    self.assertIn("/usr/bin/prlimit", plan.argv)

    def test_signed_native_requires_containment_and_exact_plan(self) -> None:
        with tempfile.TemporaryDirectory() as td:
            bundle, _, manifest, signed, _, keyring = self._build_signed_bundle(
                Path(td), self._PROBE_C11
            )
            for mode, executable in [
                ("compatibility-uncontained", "@native:bin/mncs_probe"),
                ("required", "@python"),
                ("required", "@native:bin/wrong"),
            ]:
                plan = _native_plan(manifest["manifest_identity"], "bin/mncs_probe")
                plan["argv"][0] = executable
                result = execute_local(
                    plan, bundle, manifest, "test-node", results_dir=Path(td) / "out",
                    containment_mode=mode, native_artifact=signed, artifact_keyring=keyring,
                )
                self.assertEqual(result["termination_reason"], "INTEGRITY_FAILURE", result)

    @unittest.skipUnless(shutil.which("bwrap"), "bubblewrap is not installed")
    def test_bubblewrap_executes_verified_native_binary_with_full_isolation_and_byte_identical_output(self) -> None:
        provider = BubblewrapProvider()
        if not provider.user_namespace_available():
            self.skipTest("bubblewrap user namespaces are unavailable in this environment")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bundle, exe, manifest, signed, signer, keyring = self._build_signed_bundle(root, self._PROBE_C11)

            # Establish direct local canonical output baseline (pure compute + result.json).
            direct_dir = root / "direct"
            direct_dir.mkdir()
            direct = subprocess.run([str(exe)], cwd=direct_dir, capture_output=True, check=True)
            direct_result_bytes = (direct_dir / "result.json").read_bytes()

            outside = root / "outside_secret.txt"
            outside.write_text("top-secret", encoding="utf-8")

            listener = socket.socket()
            self.addCleanup(listener.close)
            listener.bind(("127.0.0.1", 0))
            listener.listen(1)
            port = listener.getsockname()[1]

            # 1. Pure compute run under Bubblewrap: verify byte-identical stdout & result file.
            results_dir_pure = root / "out_pure"
            pure_plan = _native_plan(
                manifest["manifest_identity"],
                "bin/mncs_probe",
                result_paths=["result.json"],
            )
            pure_record = execute_local(
                pure_plan,
                bundle,
                manifest,
                "test-node",
                results_dir=results_dir_pure,
                containment_mode="required",
                containment_provider=provider,
                native_artifact=signed,
                artifact_keyring=keyring,
            )
            self.assertEqual(pure_record["outcome"], "PASS", pure_record.get("detail"))
            self.assertEqual(pure_record["termination_reason"], "COMPLETED")
            self.assertEqual(pure_record["exit_code"], 0)
            self.assertEqual(
                pure_record["stdout"]["captured_utf8"].encode("utf-8"),
                direct.stdout,
            )
            self.assertEqual(
                (results_dir_pure / "result.json").read_bytes(),
                direct_result_bytes,
            )

            # Verify companion MNCS execution receipt verifies cleanly.
            receipt = build_execution_receipt(
                pure_record,
                runner_identity="mncs-fabric-native-test",
                runner_version="0.2.0a31",
            )
            self.assertIsNotNone(receipt)
            self.assertEqual(verify_execution_receipt(receipt)["outcome"], "PASS")

            # 2. Isolation probe run under Bubblewrap: filesystem, offline net, ro binary, LD_PRELOAD stripped.
            probe_plan = _native_plan(
                manifest["manifest_identity"],
                "bin/mncs_probe",
                args=[str(outside), str(port)],
                result_paths=["result.json"],
                environment={"LD_PRELOAD": "/tmp/evil.so"},
                network_policy="DECLARED_OFFLINE",
            )
            probe_record = execute_local(
                probe_plan,
                bundle,
                manifest,
                "test-node",
                containment_mode="required",
                containment_provider=provider,
                native_artifact=signed,
                artifact_keyring=keyring,
            )
            self.assertEqual(probe_record["outcome"], "PASS", probe_record.get("detail"))
            out_text = probe_record["stdout"]["captured_utf8"]
            self.assertIn("outside_read=False", out_text)
            self.assertIn("outside_write=False", out_text)
            self.assertIn("network=False", out_text)
            self.assertIn("self_write=False", out_text)
            self.assertIn("ld_preload=ABSENT", out_text)
            self.assertEqual(outside.read_text(encoding="utf-8"), "top-secret")

            obs = probe_record["policy_observations"]
            self.assertEqual(obs["containment_provider"], "bubblewrap")
            self.assertEqual(obs["filesystem_enforcement"], "BUBBLEWRAP_BUNDLE_ONLY")
            self.assertEqual(obs["network_enforcement"], "BUBBLEWRAP_NETWORK_NAMESPACE")
            self.assertEqual(obs["executable_kind"], "native")
            self.assertEqual(obs["native_artifact_identity"], signed["artifact_identity"])
            self.assertEqual(obs["native_artifact_signer_key_id"], signer.key_id)
            self.assertEqual(obs["native_artifact_abi_identity"], signed["target_abi"]["abi_identity"])
            if shutil.which("prlimit"):
                self.assertTrue(obs["rlimits_applied"])

    @unittest.skipUnless(shutil.which("bwrap"), "bubblewrap is not installed")
    def test_bubblewrap_rejects_unverified_symlink_traversal_and_tampered_binaries(self) -> None:
        provider = BubblewrapProvider()
        if not provider.user_namespace_available():
            self.skipTest("bubblewrap user namespaces are unavailable in this environment")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bundle, exe, manifest, signed, signer, keyring = self._build_signed_bundle(
                root,
                'int main(void){ return 0; }\n',
            )

            # 1. Direct BubblewrapProvider.launch rejects unverified arbitrary host binary.
            with self.assertRaises(ContainmentUnavailable):
                provider.launch(
                    ["/bin/true"],
                    workdir=bundle,
                    cwd=bundle,
                    environment={},
                    network_policy="DECLARED_OFFLINE",
                )

            # 2. Staged native binary WITHOUT artifact/keyring is rejected fail-closed.
            with self.assertRaises(ContainmentUnavailable):
                provider.launch(
                    [str(exe)],
                    workdir=bundle,
                    cwd=bundle,
                    environment={},
                    network_policy="DECLARED_OFFLINE",
                )

            # 3. Path traversal / non-staged binary is rejected even WITH valid signature.
            outside_copy = root / "outside_copy"
            shutil.copy2(exe, outside_copy)
            with self.assertRaises(ContainmentUnavailable):
                provider.launch(
                    [str(outside_copy)],
                    workdir=bundle,
                    cwd=bundle,
                    environment={},
                    network_policy="DECLARED_OFFLINE",
                    native_artifact=signed,
                    artifact_keyring=keyring,
                )
            with self.assertRaises(ContainmentUnavailable):
                provider.launch(
                    [str(bundle / "bin" / ".." / ".." / "outside_copy")],
                    workdir=bundle,
                    cwd=bundle,
                    environment={},
                    network_policy="DECLARED_OFFLINE",
                    native_artifact=signed,
                    artifact_keyring=keyring,
                )

            # 4. Symlink inside /work pointing to valid binary (or outside) is rejected.
            sym = bundle / "bin" / "sym_probe"
            sym.symlink_to(exe)
            with self.assertRaises(ContainmentUnavailable):
                provider.launch(
                    [str(sym)],
                    workdir=bundle,
                    cwd=bundle,
                    environment={},
                    network_policy="DECLARED_OFFLINE",
                    native_artifact=signed,
                    artifact_keyring=keyring,
                )
            sym.unlink()

            # 5. Non-executable staged file is rejected by BubblewrapProvider.launch.
            os.chmod(exe, 0o644)
            with self.assertRaises(ContainmentUnavailable):
                provider.launch(
                    [str(exe)],
                    workdir=bundle,
                    cwd=bundle,
                    environment={},
                    network_policy="DECLARED_OFFLINE",
                    native_artifact=signed,
                    artifact_keyring=keyring,
                )
            os.chmod(exe, 0o755)

            # 6. execute_local rejects @native: without signature/keyring BEFORE staging.
            plan = _native_plan(manifest["manifest_identity"], "bin/mncs_probe")
            rec_missing_sig = execute_local(
                plan,
                bundle,
                manifest,
                "test-node",
                containment_mode="required",
                containment_provider=provider,
            )
            self.assertEqual(rec_missing_sig["outcome"], "FAIL")
            self.assertEqual(rec_missing_sig["termination_reason"], "INTEGRITY_FAILURE")

            # 7. execute_local rejects wrong key / revoked key / ABI mismatch BEFORE staging.
            wrong_ring = Ed25519Keyring([Ed25519Signer.generate().public_record()])
            rec_wrong_key = execute_local(
                plan,
                bundle,
                manifest,
                "test-node",
                containment_mode="required",
                containment_provider=provider,
                native_artifact=signed,
                artifact_keyring=wrong_ring,
            )
            self.assertEqual(rec_wrong_key["outcome"], "FAIL")
            self.assertEqual(rec_wrong_key["termination_reason"], "INTEGRITY_FAILURE")

            rec_bad_abi = execute_local(
                plan,
                bundle,
                manifest,
                "test-node",
                containment_mode="required",
                containment_provider=provider,
                native_artifact=signed,
                artifact_keyring=keyring,
                host_abi={"os": "linux", "arch": "riscv64", "libc": "musl"},
            )
            self.assertEqual(rec_bad_abi["outcome"], "FAIL")
            self.assertEqual(rec_bad_abi["termination_reason"], "INTEGRITY_FAILURE")

            # 8. Attacker tampers with binary AND rebuilds manifest, but cannot forge Ed25519 signature.
            raw = exe.read_bytes()
            exe.write_bytes(raw[:-1] + bytes([raw[-1] ^ 0x01]))
            tampered_manifest = build_manifest(bundle)
            tampered_plan = _native_plan(tampered_manifest["manifest_identity"], "bin/mncs_probe")
            rec_tampered = execute_local(
                tampered_plan,
                bundle,
                tampered_manifest,
                "test-node",
                containment_mode="required",
                containment_provider=provider,
                native_artifact=signed,
                artifact_keyring=keyring,
            )
            self.assertEqual(rec_tampered["outcome"], "FAIL")
            self.assertEqual(rec_tampered["termination_reason"], "INTEGRITY_FAILURE")

    @unittest.skipUnless(shutil.which("bwrap"), "bubblewrap is not installed")
    def test_bubblewrap_native_enforces_timeout_and_output_limits(self) -> None:
        provider = BubblewrapProvider()
        if not provider.user_namespace_available():
            self.skipTest("bubblewrap user namespaces are unavailable in this environment")

        with tempfile.TemporaryDirectory() as td:
            root = Path(td)
            bundle, _exe, manifest, signed, _signer, keyring = self._build_signed_bundle(
                root,
                '#include <unistd.h>\nint main(void){ sleep(5); return 0; }\n',
                entrypoint="bin/sleeper",
            )
            plan = _native_plan(manifest["manifest_identity"], "bin/sleeper", timeout=0.15)
            record = execute_local(
                plan,
                bundle,
                manifest,
                "test-node",
                containment_mode="required",
                containment_provider=provider,
                native_artifact=signed,
                artifact_keyring=keyring,
            )
            self.assertEqual(record["outcome"], "UNKNOWN")
            self.assertEqual(record["termination_reason"], "TIMEOUT")
