from __future__ import annotations

import os
import shutil
import socket
import ssl
import subprocess
import tempfile
import threading
import time
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from mncs_fabric.artifacts import build_manifest
from mncs_fabric.bundles import build_bundle_archive
from mncs_fabric.contracts import ConsumerContext
from mncs_fabric.enrollment import TrustStore, certificate_fingerprint
from mncs_fabric.errors import ProtocolError, TransportTimeoutError
from mncs_fabric.models import validate_job_plan
from mncs_fabric.api import FabricAdminClient, FabricClient
from mncs_fabric.controller_service import ControllerConfig, ControllerService
from mncs_fabric.lifecycle import LifecycleStore
from mncs_fabric.rendezvous import RendezvousCoordinator, RendezvousSession
from mncs_fabric.protocol import make_envelope
from mncs_fabric.canonical import sha256_identity
from mncs_fabric.targets import ExecutionTargetReference
from mncs_fabric.transport import TLSRendezvousServer, TLSRendezvousWorker
from mncs_fabric.worker import LocalWorker



def _certificates(root: Path) -> dict[str, Path]:
    openssl = shutil.which("openssl")
    assert openssl
    ca_key, ca_cert = root / "ca.key", root / "ca.pem"
    subprocess.run([openssl, "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(ca_key), "-out", str(ca_cert), "-subj", "/CN=Fabric test CA", "-days", "1", "-addext", "basicConstraints=critical,CA:TRUE", "-addext", "keyUsage=critical,keyCertSign,cRLSign"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    result: dict[str, Path] = {"ca": ca_cert, "ca_key": ca_key}
    for name in ("server", "client"):
        key, csr, cert = root / f"{name}.key", root / f"{name}.csr", root / f"{name}.pem"
        subprocess.run([openssl, "req", "-new", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(csr), "-subj", f"/CN=Fabric {name}"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        subprocess.run([openssl, "x509", "-req", "-in", str(csr), "-CA", str(ca_cert), "-CAkey", str(ca_key), "-CAcreateserial", "-out", str(cert), "-days", "1", "-sha256"], check=True, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        result[name] = cert
        result[f"{name}_key"] = key
    return result


class RendezvousTests(unittest.TestCase):
    def test_late_rendezvous_response_cannot_complete_a_new_command(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            worker_root = root / "worker"
            worker_root.mkdir()
            worker = LocalWorker(
                "rendezvous-timeout-fixture",
                worker_root,
                root / "worker.jsonl",
            )
            description = worker.description()
            session = RendezvousSession(
                SimpleNamespace(command_timeout=1.0),
                worker.worker_id,
                "session-timeout-fixture",
                1,
                "sha256:" + "a" * 64,
                description,
            )

            def envelope(message_type: str, request_id: str) -> dict[str, object]:
                created = datetime.now(timezone.utc)
                expires = created + timedelta(minutes=1)
                created_text = created.isoformat().replace("+00:00", "Z")
                expires_text = expires.isoformat().replace("+00:00", "Z")
                if message_type == "worker.describe.request":
                    payload = {
                        "description_request_identity": sha256_identity(
                            {"request_id": request_id}
                        )
                    }
                else:
                    payload = {"description": description}
                return make_envelope(
                    message_type,
                    controller_id="controller-timeout-fixture",
                    worker_id=worker.worker_id,
                    request_id=request_id,
                    job_id="worker-description",
                    nonce="nonce-" + request_id + "-fixture",
                    payload=payload,
                    created_at=created_text,
                    expires_at=expires_text,
                )

            with self.assertRaises(TransportTimeoutError):
                session.submit(
                    envelope("worker.describe.request", "timed-out-description"),
                    timeout=0.01,
                )

            outcome: dict[str, object] = {}

            def submit_next() -> None:
                try:
                    outcome["response"] = session.submit(
                        envelope("worker.describe.request", "current-description"),
                        timeout=1.0,
                    )
                except BaseException as exc:
                    outcome["error"] = exc

            pending_thread = threading.Thread(target=submit_next, daemon=True)
            pending_thread.start()
            deadline = time.monotonic() + 1.0
            while session._pending is None and time.monotonic() < deadline:
                time.sleep(0.005)
            self.assertEqual(
                session._pending[0]["request_id"], "current-description"
            )

            # Queue timeout must leave the inventory owner and request intact.
            with self.assertRaises(TransportTimeoutError):
                session.submit(envelope("worker.describe.request", "queued-read"), timeout=0.01)
            self.assertEqual(session._pending[0]["request_id"], "current-description")
            session.complete(
                envelope("worker.describe.result", "timed-out-description")
            )
            self.assertEqual(
                session._pending[0]["request_id"], "current-description"
            )
            current_response = envelope(
                "worker.describe.result", "current-description"
            )
            session.complete(current_response)
            pending_thread.join(timeout=1)
            self.assertFalse(pending_thread.is_alive())
            self.assertNotIn("error", outcome)
            self.assertEqual(outcome["response"], current_response)

    def test_description_refresh_uses_a_new_request_identity_each_time(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            worker_root = root / "worker"
            worker_root.mkdir()
            worker = LocalWorker(
                "rendezvous-description-fixture",
                worker_root,
                root / "worker.jsonl",
            )
            membership = {
                worker.worker_id: {
                    "worker_id": worker.worker_id,
                    "membership_status": "ENROLLED",
                }
            }
            coordinator = RendezvousCoordinator(
                "controller-description-fixture",
                root / "rendezvous.jsonl",
                known_workers={},
                membership_provider=lambda: membership,
            )
            opening = {
                "request_id": "open-description-fixture",
                "payload": {"description": worker.description()},
            }
            coordinator.open(
                worker.worker_id, "sha256:" + "a" * 64, opening
            )

            with patch(
                "mncs_fabric.controller.NetworkController.describe_via",
                side_effect=[worker.description(), worker.description()],
            ) as describe:
                coordinator.refresh_description(
                    worker.worker_id, timeout_seconds=1.0
                )
                coordinator.refresh_description(
                    worker.worker_id, timeout_seconds=1.0
                )

            request_ids = [
                call.kwargs["request_id"] for call in describe.call_args_list
            ]
            self.assertEqual(len(request_ids), 2)
            self.assertNotEqual(request_ids[0], request_ids[1])

    def test_description_refresh_refuses_revoked_membership(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            worker_root = root / "worker"
            worker_root.mkdir()
            worker = LocalWorker(
                "rendezvous-revoked-description-fixture",
                worker_root,
                root / "worker.jsonl",
            )
            membership = {
                worker.worker_id: {
                    "worker_id": worker.worker_id,
                    "membership_status": "ENROLLED",
                }
            }
            coordinator = RendezvousCoordinator(
                "controller-revoked-description-fixture",
                root / "rendezvous.jsonl",
                known_workers={},
                membership_provider=lambda: membership,
            )
            opening = {
                "request_id": "open-revoked-description-fixture",
                "payload": {"description": worker.description()},
            }
            accepted = coordinator.open(
                worker.worker_id, "sha256:" + "a" * 64, opening
            )
            membership[worker.worker_id] = {
                "worker_id": worker.worker_id,
                "membership_status": "REVOKED",
            }

            with self.assertRaisesRegex(ProtocolError, "membership is not active"):
                coordinator.refresh_description(
                    worker.worker_id, timeout_seconds=1.0
                )
            session_id = accepted["payload"]["session_id"]
            self.assertTrue(coordinator.sessions[session_id].closed)

    @unittest.skipUnless(os.name == "posix", "persistent consumer transport is POSIX-only")
    def test_approved_enrollment_automatically_authorizes_rendezvous_membership(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cert = _certificates(root)
            public_key = subprocess.run(
                ["openssl", "x509", "-in", str(cert["client"]), "-pubkey", "-noout"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            lifecycle = LifecycleStore(root / "lifecycle.jsonl")
            authorization = lifecycle.create_authorization(expected_worker_identity="worker-auto")
            request = lifecycle.build_request(
                worker_identity="worker-auto",
                public_key_pem=public_key,
                hostname_hint="worker-dhcp-a",
                operating_system="linux",
                architecture="x86_64",
                authorization_id=str(authorization["authorization_id"]),
            )
            submitted = lifecycle.submit_request(request, str(authorization["token"]))
            lifecycle.approve_request(str(submitted["request_id"]))

            controller_trust_path = root / "controller-trust.jsonl"
            worker_trust_path = root / "worker-trust.jsonl"
            controller_fp = certificate_fingerprint(
                ssl.PEM_cert_to_DER_cert(cert["server"].read_text(encoding="ascii"))
            )
            worker_fp = certificate_fingerprint(
                ssl.PEM_cert_to_DER_cert(cert["client"].read_text(encoding="ascii"))
            )
            TrustStore(controller_trust_path).enroll("worker", "worker-auto", worker_fp)
            TrustStore(worker_trust_path).enroll(
                "controller", "controller-auto", controller_fp
            )
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                port = int(probe.getsockname()[1])
            config = ControllerConfig(
                "controller-auto",
                lifecycle.path,
                socket_path=root / "consumer.sock",
                admin_socket_path=root / "admin.sock",
                service_log=root / "service.jsonl",
                worker_state_path=root / "worker-state.jsonl",
                rendezvous_host="127.0.0.1",
                rendezvous_port=port,
                rendezvous_ca=cert["ca"],
                rendezvous_certificate=cert["server"],
                rendezvous_key=cert["server_key"],
                rendezvous_trust_state=controller_trust_path,
            )
            service = ControllerService(config)
            service_thread = threading.Thread(
                target=service.run, kwargs={"max_seconds": 8}, daemon=True
            )
            service_thread.start()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not service.rendezvous_ready:
                time.sleep(0.02)
            (root / "bundles").mkdir()
            def endpoint() -> TLSRendezvousWorker:
                worker = LocalWorker(
                    "worker-auto", root / "bundles", root / "worker.jsonl"
                )
                return TLSRendezvousWorker(
                    worker,
                    "127.0.0.1",
                    port,
                    ca_file=cert["ca"],
                    client_cert=cert["client"],
                    client_key=cert["client_key"],
                    controller_id="controller-auto",
                    worker_id="worker-auto",
                    trust_store=TrustStore(worker_trust_path),
                    heartbeat_seconds=0.5,
                    timeout=2,
                )

            worker_thread = threading.Thread(
                target=endpoint().run, kwargs={"max_seconds": 1.5}, daemon=True
            )
            worker_thread.start()
            consumer = FabricClient.connect(config.socket_path_value)
            deadline = time.monotonic() + 3
            workers: list[dict[str, object]] = []
            while time.monotonic() < deadline:
                workers = consumer.workers()
                if workers and workers[0].get("availability") == "AVAILABLE":
                    break
                time.sleep(0.05)
            self.assertEqual(workers[0]["worker_id"], "worker-auto")
            self.assertEqual(workers[0]["source"], "approved-enrollment")
            self.assertTrue(service.worker_backend_enabled)
            first_generation = int(workers[0]["session_generation"])
            worker_thread.join(timeout=5)

            disconnected_deadline = time.monotonic() + 3
            while time.monotonic() < disconnected_deadline:
                workers = consumer.workers()
                if workers and workers[0].get("availability") != "AVAILABLE":
                    break
                time.sleep(0.05)
            self.assertNotEqual(workers[0]["availability"], "AVAILABLE")

            restarted_thread = threading.Thread(
                target=endpoint().run, kwargs={"max_seconds": 1.5}, daemon=True
            )
            restarted_thread.start()
            reconnect_deadline = time.monotonic() + 3
            while time.monotonic() < reconnect_deadline:
                workers = consumer.workers()
                if (
                    workers
                    and workers[0].get("availability") == "AVAILABLE"
                    and int(workers[0].get("session_generation", 0)) > first_generation
                ):
                    break
                time.sleep(0.05)
            self.assertEqual(workers[0]["availability"], "AVAILABLE")
            self.assertGreater(int(workers[0]["session_generation"]), first_generation)
            self.assertEqual(workers[0]["source"], "approved-enrollment")
            consumer.close()
            restarted_thread.join(timeout=5)
            service.request_stop()
            service_thread.join(timeout=5)

    @unittest.skipUnless(os.name == "posix", "persistent consumer transport is POSIX-only")
    def test_persistent_substrate_target_restart_retry_and_revoke(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cert = _certificates(root)
            source = root / "worker-root"
            source.mkdir()
            (source / "task.py").write_text("print('rendezvous-target')\n", encoding="utf-8")
            manifest = build_manifest(source)
            plan = validate_job_plan({
                "schema_version": "mncs-fabric.job-plan.v0.1",
                "job_id": "rendezvous:target",
                "candidate_identity": manifest["manifest_identity"],
                "evaluator_identity": None,
                "artifact_manifest_identity": manifest["manifest_identity"],
                "argv": ["@python", "task.py"],
                "working_directory": ".",
                "timeout_seconds": 5,
                "output_limit_bytes": 4096,
                "environment": {},
                "required_capabilities": ["python"],
                "result_paths": [],
                "network_policy": "DECLARED_OFFLINE",
            })
            archive = root / "rendezvous-target.zip"
            build_bundle_archive(source, archive)
            worker = LocalWorker(
                "worker-service-rendezvous",
                source,
                root / "worker.jsonl",
                bundle_cache_root=root / "worker-bundle-cache",
            )
            controller_trust_path = root / "controller-trust.jsonl"
            worker_trust_path = root / "worker-trust.jsonl"
            controller_trust = TrustStore(controller_trust_path)
            worker_trust = TrustStore(worker_trust_path)
            controller_fp = certificate_fingerprint(ssl.PEM_cert_to_DER_cert(cert["server"].read_text(encoding="ascii")))
            worker_fp = certificate_fingerprint(ssl.PEM_cert_to_DER_cert(cert["client"].read_text(encoding="ascii")))
            controller_trust.enroll("worker", worker.worker_id, worker_fp)
            worker_trust.enroll("controller", "controller-service-rendezvous", controller_fp)
            lifecycle = LifecycleStore(root / "lifecycle.jsonl")
            authorization = lifecycle.create_authorization(
                expected_worker_identity=worker.worker_id
            )
            public_key = subprocess.run(
                ["openssl", "x509", "-in", str(cert["client"]), "-pubkey", "-noout"],
                check=True,
                capture_output=True,
                text=True,
            ).stdout
            enrollment = lifecycle.build_request(
                worker_identity=worker.worker_id,
                public_key_pem=public_key,
                hostname_hint="worker-dhcp-a",
                operating_system="linux",
                architecture="x86_64",
                authorization_id=str(authorization["authorization_id"]),
            )
            lifecycle.submit_request(enrollment, str(authorization["token"]))
            lifecycle.approve_request(str(enrollment["request_id"]))
            with socket.socket() as probe:
                probe.bind(("127.0.0.1", 0))
                rendezvous_port = int(probe.getsockname()[1])
            config = ControllerConfig("controller-service-rendezvous", root / "lifecycle.jsonl", socket_path=root / "consumer.sock", admin_socket_path=root / "admin.sock", service_log=root / "service.jsonl", worker_state_path=root / "worker-state.jsonl", rendezvous_host="127.0.0.1", rendezvous_port=rendezvous_port, rendezvous_ca=cert["ca"], rendezvous_certificate=cert["server"], rendezvous_key=cert["server_key"], rendezvous_trust_state=controller_trust_path, heartbeat_seconds=0.5)
            service = ControllerService(config)
            service_thread = threading.Thread(target=service.run, kwargs={"max_seconds": 25}, daemon=True)
            service_thread.start()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not service.rendezvous_ready:
                time.sleep(0.02)
            self.assertTrue(service.rendezvous_ready)
            client = TLSRendezvousWorker(worker, "127.0.0.1", rendezvous_port, ca_file=cert["ca"], client_cert=cert["client"], client_key=cert["client_key"], controller_id="controller-service-rendezvous", worker_id=worker.worker_id, trust_store=worker_trust, heartbeat_seconds=0.5, timeout=2)
            worker_thread = threading.Thread(target=client.run, kwargs={"max_seconds": 24}, daemon=True)
            worker_thread.start()
            consumer = FabricClient.connect(
                config.socket_path_value, client_identity="test-consumer", timeout=15
            )
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline:
                status = consumer.controller_status()
                if status["fleet"]["workers"] and status["fleet"]["workers"][0].get("availability") == "AVAILABLE":
                    break
                time.sleep(0.05)
            self.assertTrue(status["service_features"]["worker_rendezvous"], client.last_error)
            self.assertTrue(status["service_features"]["target_aware_execution"])
            self.assertTrue(status["service_features"]["rendezvous_membership_projection"])
            diagnostic = f"client={client.last_error}; server={service._rendezvous_server.last_error if service._rendezvous_server is not None else None}"
            self.assertTrue(status["fleet"]["workers"], diagnostic)
            self.assertEqual(status["fleet"]["workers"][0]["worker_id"], worker.worker_id)
            self.assertEqual(consumer.fleet()[0]["availability"], "AVAILABLE")
            refreshed_workers = consumer.refresh_workers()
            self.assertEqual(
                refreshed_workers[0]["refresh"],
                "PASS",
                {
                    "refreshed_workers": refreshed_workers,
                    "worker_error": client.last_error,
                    "server_error": (
                        service._rendezvous_server.last_error
                        if service._rendezvous_server is not None
                        else None
                    ),
                },
            )
            capability_inventory = consumer.capability_inventory(worker.worker_id)
            self.assertEqual(capability_inventory["status"], "CURRENT")
            refreshed_observation = capability_inventory["observation"]
            self.assertEqual(
                refreshed_observation["observation_class"], "worker-observed"
            )
            self.assertIn(
                "Partial worker-description inventory",
                refreshed_observation["status_reason"],
            )
            admin_for_capabilities = FabricAdminClient.connect(config.admin_socket_path_value)
            try:
                observation = admin_for_capabilities.ingest_capability_observation(
                    worker.worker_id,
                    [{"kind": "runtime", "namespace": "system", "name": "python"}],
                    observation_class="operator-asserted",
                )
            finally:
                admin_for_capabilities.close()
            self.assertEqual(observation["observation_class"], "operator-asserted")
            context = ConsumerContext(
                source_project="rendezvous-integration",
                consumer_workload_identity="sha256:" + "d" * 64,
            )
            runtime_identity = status["fleet"]["workers"][0]["description"]["runtime_profile"]["runtime_profile_identity"]
            target = ExecutionTargetReference(
                worker_identity=worker.worker_id,
                required_capabilities=("python",),
                runtime_identity=runtime_identity,
                consumer_context_identity=context.context_identity,
                consumer_authorization_identity="sha256:" + "e" * 64,
            )
            result = consumer.execute_target(
                target,
                plan,
                manifest,
                consumer_context=context,
                consumer_authorization_identity="sha256:" + "e" * 64,
                execution_bundle_archive=archive,
            )
            self.assertEqual(observation["worker_identity"], worker.worker_id)
            self.assertEqual(
                result["disposition"],
                "EXECUTED",
                {
                    "result": result,
                    "worker_error": client.last_error,
                    "server_error": service._rendezvous_server.last_error if service._rendezvous_server is not None else None,
                },
            )
            self.assertEqual(result["target_admission"]["session_id"], status["fleet"]["workers"][0]["session_id"])
            self.assertEqual(result["target_execution_evidence"]["worker_identity"], worker.worker_id)
            first_generation = int(result["target_admission"]["session_generation"])
            client.request_stop()
            worker_thread.join(timeout=3)
            unavailable_deadline = time.monotonic() + 3
            while time.monotonic() < unavailable_deadline:
                state = consumer.fleet_status(worker.worker_id)
                if state["availability"] != "AVAILABLE":
                    break
                time.sleep(0.05)
            self.assertNotEqual(state["availability"], "AVAILABLE")

            restarted = TLSRendezvousWorker(worker, "127.0.0.1", rendezvous_port, ca_file=cert["ca"], client_cert=cert["client"], client_key=cert["client_key"], controller_id="controller-service-rendezvous", worker_id=worker.worker_id, trust_store=worker_trust, heartbeat_seconds=0.5, timeout=2)
            restarted_thread = threading.Thread(target=restarted.run, kwargs={"max_seconds": 12}, daemon=True)
            restarted_thread.start()
            reconnect_deadline = time.monotonic() + 3
            while time.monotonic() < reconnect_deadline:
                state = consumer.fleet_status(worker.worker_id)
                if state["availability"] == "AVAILABLE" and int(state["session_generation"]) > first_generation:
                    break
                time.sleep(0.05)
            self.assertEqual(state["availability"], "AVAILABLE")
            self.assertGreater(int(state["session_generation"]), first_generation)
            duplicate = consumer.execute_target(
                target,
                plan,
                manifest,
                consumer_context=context,
                consumer_authorization_identity="sha256:" + "e" * 64,
                execution_bundle_archive=archive,
            )
            self.assertEqual(duplicate["disposition"], "DUPLICATE_IDEMPOTENT")
            self.assertEqual(duplicate["worker_identity"], worker.worker_id)
            self.assertGreater(
                duplicate["target_admission"]["session_generation"],
                duplicate["target_execution_evidence"]["session_generation"],
            )
            self.assertEqual(
                duplicate["target_execution_evidence_identity"],
                result["target_execution_evidence_identity"],
            )
            self.assertEqual(
                duplicate["target_execution_evidence"]["session_generation"],
                first_generation,
            )

            admin = FabricAdminClient.connect(config.admin_socket_path_value)
            try:
                admin.revoke_worker(worker.worker_id, reason="substrate acceptance")
            finally:
                admin.close()
            execution_count = len(worker.ledger.records(record_type="execution.record"))
            revoked = consumer.execute_target(
                target,
                plan,
                manifest,
                consumer_context=context,
                consumer_authorization_identity="sha256:" + "e" * 64,
                execution_bundle_archive=archive,
                request_id="sha256:" + "f" * 64,
            )
            self.assertEqual(revoked["disposition"], "DENIED")
            self.assertEqual(revoked["reason"], "TARGET_REVOKED")
            self.assertEqual(len(worker.ledger.records(record_type="execution.record")), execution_count)
            restarted.request_stop()
            restarted_thread.join(timeout=3)
            denied_reconnect = TLSRendezvousWorker(worker, "127.0.0.1", rendezvous_port, ca_file=cert["ca"], client_cert=cert["client"], client_key=cert["client_key"], controller_id="controller-service-rendezvous", worker_id=worker.worker_id, trust_store=worker_trust, heartbeat_seconds=0.5, timeout=1).run(max_seconds=1)
            self.assertEqual(denied_reconnect["outcome"], "UNKNOWN")
            self.assertEqual(consumer.fleet_status(worker.worker_id)["membership_status"], "REVOKED")
            consumer.close()
            service.request_stop()
            service_thread.join(timeout=5)
            self.assertFalse(worker_thread.is_alive())
            self.assertFalse(restarted_thread.is_alive())
            self.assertIsNone(config.worker_registry_path_value)

    def test_worker_dials_controller_heartbeats_and_executes(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            cert = _certificates(root)
            source = root / "worker-root"
            source.mkdir()
            (source / "task.py").write_text("print('rendezvous-ok')\n", encoding="utf-8")
            manifest = build_manifest(source)
            plan = validate_job_plan({
                "schema_version": "mncs-fabric.job-plan.v0.1", "job_id": "rendezvous:job",
                "candidate_identity": manifest["manifest_identity"], "evaluator_identity": None,
                "artifact_manifest_identity": manifest["manifest_identity"], "argv": ["@python", "task.py"],
                "working_directory": ".", "timeout_seconds": 5, "output_limit_bytes": 4096,
                "environment": {}, "required_capabilities": ["python"], "result_paths": [],
                "network_policy": "DECLARED_OFFLINE",
            })
            controller_trust = TrustStore(root / "controller-trust.jsonl")
            worker_trust = TrustStore(root / "worker-trust.jsonl")
            controller_fp = certificate_fingerprint(ssl.PEM_cert_to_DER_cert(cert["server"].read_text(encoding="ascii")))
            worker_fp = certificate_fingerprint(ssl.PEM_cert_to_DER_cert(cert["client"].read_text(encoding="ascii")))
            controller_trust.enroll("worker", "worker-rendezvous", worker_fp)
            worker_trust.enroll("controller", "controller-rendezvous", controller_fp)
            worker = LocalWorker("worker-rendezvous", source, root / "worker.jsonl")
            coordinator = RendezvousCoordinator("controller-rendezvous", root / "rendezvous.jsonl", known_workers={"worker-rendezvous": {"concurrency_limit": 1}}, heartbeat_seconds=0.5, command_timeout=10)
            server = TLSRendezvousServer("127.0.0.1", 0, ca_file=cert["ca"], server_cert=cert["server"], server_key=cert["server_key"], controller_id="controller-rendezvous", trust_store=controller_trust, on_open=coordinator.open, on_message=coordinator.message, on_close=coordinator.close, timeout=2)
            port = server.bind()
            server_thread = threading.Thread(target=server.serve_forever, daemon=True)
            server_thread.start()
            client = TLSRendezvousWorker(worker, "127.0.0.1", port, ca_file=cert["ca"], client_cert=cert["client"], client_key=cert["client_key"], controller_id="controller-rendezvous", worker_id="worker-rendezvous", trust_store=worker_trust, heartbeat_seconds=0.5, timeout=2)
            worker_thread = threading.Thread(target=client.run, kwargs={"max_seconds": 3}, daemon=True)
            worker_thread.start()
            deadline = time.monotonic() + 3
            while time.monotonic() < deadline and not coordinator.states()[0].get("available"):
                time.sleep(0.05)
            self.assertEqual(coordinator.states()[0]["availability"], "AVAILABLE")
            results = coordinator.dispatch(plan, manifest, worker_id="worker-rendezvous")
            self.assertEqual(results[0]["disposition"], "EXECUTED")
            self.assertEqual(results[0]["record"]["outcome"], "PASS")
            scheduled = coordinator.dispatch(plan, manifest, request_id="scheduler-rendezvous-job")
            self.assertEqual(scheduled[0]["disposition"], "EXECUTED")
            self.assertEqual(scheduled[0]["worker_identity"], "worker-rendezvous")
            worker_thread.join(timeout=5)
            server.close()
            server_thread.join(timeout=2)
            self.assertFalse(worker_thread.is_alive())
            self.assertEqual(coordinator.states()[0]["availability"], "UNAVAILABLE")
            self.assertTrue((root / "rendezvous.jsonl").read_text(encoding="utf-8"))

    def test_duplicate_identity_and_disconnect_are_not_available(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "worker-root"
            source.mkdir()
            worker = LocalWorker("worker", source, root / "worker.jsonl")
            coordinator = RendezvousCoordinator("controller", root / "rendezvous.jsonl", known_workers={"worker": {}}, heartbeat_seconds=1)
            opening = {"request_id": "open", "payload": {"description": worker.description()}}
            accepted = coordinator.open("worker", "sha256:" + "a" * 64, opening)
            with self.assertRaises(ProtocolError):
                coordinator.open("worker", "sha256:" + "a" * 64, opening)
            coordinator.close(accepted["payload"]["session_id"])
            reconnected = coordinator.open("worker", "sha256:" + "a" * 64, opening)
            self.assertEqual(reconnected["payload"]["generation"], 2)
            coordinator.close(reconnected["payload"]["session_id"])
            self.assertEqual(coordinator.states()[0]["availability"], "UNAVAILABLE")

    def test_revoked_lifecycle_tombstone_overrides_registry_and_live_session(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "worker-root"
            source.mkdir()
            (source / "task.py").write_text("print('must-not-run')\n", encoding="utf-8")
            manifest = build_manifest(source)
            plan = validate_job_plan({
                "schema_version": "mncs-fabric.job-plan.v0.1",
                "job_id": "revoked:must-not-run",
                "candidate_identity": manifest["manifest_identity"],
                "evaluator_identity": None,
                "artifact_manifest_identity": manifest["manifest_identity"],
                "argv": ["@python", "task.py"],
                "working_directory": ".",
                "timeout_seconds": 5,
                "output_limit_bytes": 4096,
                "environment": {},
                "required_capabilities": ["python"],
                "result_paths": [],
                "network_policy": "DECLARED_OFFLINE",
            })
            worker = LocalWorker("worker", source, root / "worker.jsonl")
            membership = {
                "worker": {
                    "worker_id": "worker",
                    "membership_status": "ENROLLED",
                    "source": "approved-enrollment",
                }
            }
            coordinator = RendezvousCoordinator(
                "controller",
                root / "rendezvous.jsonl",
                known_workers={"worker": {"source": "registry"}},
                membership_provider=lambda: membership,
                heartbeat_seconds=1,
            )
            opening = {"request_id": "open", "payload": {"description": worker.description()}}
            accepted = coordinator.open("worker", "sha256:" + "a" * 64, opening)
            self.assertEqual(coordinator.states()[0]["availability"], "AVAILABLE")

            membership["worker"] = {
                **membership["worker"],
                "membership_status": "REVOKED",
            }
            closed = coordinator.revoke_worker("worker")
            self.assertEqual(closed, [accepted["payload"]["session_id"]])
            state = coordinator.states()[0]
            self.assertEqual(state["membership_status"], "REVOKED")
            self.assertEqual(state["availability"], "UNAVAILABLE")
            with self.assertRaisesRegex(ProtocolError, "membership is not active"):
                coordinator.open("worker", "sha256:" + "a" * 64, opening)
            with self.assertRaisesRegex(ProtocolError, "membership is not active"):
                coordinator.dispatch(plan, manifest, worker_id="worker")
            self.assertEqual(worker.ledger.records(record_type="execution.record"), [])
            events = [
                entry["record"]["event"]
                for entry in coordinator.ledger.records(record_type="worker.rendezvous")
            ]
            self.assertIn("revoked", events)

    def test_controller_revocation_closes_session_and_revokes_transport_trust(self) -> None:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            lifecycle = LifecycleStore(root / "lifecycle.jsonl")
            authorization = lifecycle.create_authorization(expected_worker_identity="worker")
            request = lifecycle.build_request(
                worker_identity="worker",
                public_key_pem="-----BEGIN PUBLIC KEY-----\nMDEyMzQ1Njc4OWFiY2RlZg==\n-----END PUBLIC KEY-----\n",
                hostname_hint="worker.local",
                operating_system="linux",
                architecture="x86_64",
                authorization_id=str(authorization["authorization_id"]),
            )
            lifecycle.submit_request(request, str(authorization["token"]))
            lifecycle.approve_request(str(request["request_id"]))
            trust_path = root / "controller-trust.jsonl"
            TrustStore(trust_path).enroll("worker", "worker", "sha256:" + "a" * 64)
            config = ControllerConfig(
                "controller",
                lifecycle.path,
                worker_state_path=root / "worker-state.jsonl",
                rendezvous_host="127.0.0.1",
                rendezvous_port=7444,
                rendezvous_ca=root / "ca.pem",
                rendezvous_certificate=root / "controller.pem",
                rendezvous_key=root / "controller.key",
                rendezvous_trust_state=trust_path,
            )
            service = ControllerService(config)
            self.assertIsNotNone(service._rendezvous)
            source = root / "worker-root"
            source.mkdir()
            worker = LocalWorker("worker", source, root / "worker.jsonl")
            opening = {"request_id": "open", "payload": {"description": worker.description()}}
            service._rendezvous.open("worker", "sha256:" + "a" * 64, opening)  # type: ignore[union-attr]

            revoked = service._revoke_worker("worker", "operator test")
            self.assertEqual(revoked["membership_status"], "REVOKED")
            self.assertEqual(len(revoked["closed_rendezvous_sessions"]), 1)
            self.assertFalse(TrustStore(trust_path).lookup("worker", "worker")["active"])
            self.assertEqual(service._worker_backend_status()[0][0]["availability"], "UNAVAILABLE")
            with self.assertRaisesRegex(ProtocolError, "membership is not active"):
                service._rendezvous.open("worker", "sha256:" + "a" * 64, opening)  # type: ignore[union-attr]


if __name__ == "__main__":
    unittest.main()
