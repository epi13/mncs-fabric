"""Run the real client and worker against an isolated native controller."""

from pathlib import Path
import tempfile, json, os, ssl, socket, threading, sys, time, subprocess
from test_rendezvous import _certificates
from mncs_fabric import FabricClient
from mncs_fabric.api import FabricAdminClient
from mncs_fabric.enrollment import TrustStore, certificate_fingerprint
from mncs_fabric.worker import LocalWorker
from mncs_fabric.transport import TLSRendezvousWorker
from mncs_fabric.artifacts import build_manifest
from mncs_fabric.bundles import build_bundle_archive
from mncs_fabric.models import validate_job_plan
from mncs_fabric.errors import ProtocolError
from mncs_fabric.canonical import attach_identity
from datetime import datetime, timezone, timedelta

os.umask(0o077)
exe = Path(sys.argv[1]).resolve()
with tempfile.TemporaryDirectory() as folder:
    d = Path(folder)
    cert = _certificates(d)

    def pin(name):
        return certificate_fingerprint(ssl.PEM_cert_to_DER_cert(cert[name].read_text()))

    with socket.socket() as tmp:
        tmp.bind(("127.0.0.1", 0))
        port = tmp.getsockname()[1]
    controller = "fixture-controller"
    worker = "fixture-worker"
    cfg = dict(
        controller=controller,
        workers=[],
        address="127.0.0.1",
        port=port,
        ca=str(cert["ca"]),
        cert=str(cert["server"]),
        key=str(cert["server_key"]),
    )
    (d / "config").write_text(json.dumps(cfg))
    trust = TrustStore(d / "trust")
    trust.enroll("controller", controller, pin("server"))
    src = d / "src"
    src.mkdir()
    (src / "probe.py").write_text("print('qualified')")
    manifest = build_manifest(src)
    archive = d / "pkg.zip"
    build_bundle_archive(src, archive)
    plan = validate_job_plan(
        dict(
            schema_version="mncs-fabric.job-plan.v0.1",
            job_id="fixture-job",
            candidate_identity=manifest["manifest_identity"],
            evaluator_identity=None,
            artifact_manifest_identity=manifest["manifest_identity"],
            argv=["@python", "probe.py"],
            working_directory=".",
            timeout_seconds=10,
            output_limit_bytes=4096,
            environment={},
            required_capabilities=["python"],
            result_paths=[],
            network_policy="DECLARED_OFFLINE",
        )
    )
    w = LocalWorker(worker, src, d / "worker.jsonl", bundle_cache_root=d / "cache")
    c = FabricClient.connect(d / "controller.sock", timeout=20)
    a = FabricAdminClient.connect(d / "controller-admin.sock")

    def start():
        global proc
        proc = subprocess.Popen([exe, d, "config"])
        for _ in range(100):
            if proc.poll() is not None:
                raise RuntimeError("native start failed")
            try:
                if isinstance(a.fleet(), list):
                    return
            except OSError:
                pass
            time.sleep(0.05)
        raise RuntimeError("socket readiness timeout")

    def dial():
        client = TLSRendezvousWorker(
            w,
            "127.0.0.1",
            port,
            ca_file=cert["ca"],
            client_cert=cert["client"],
            client_key=cert["client_key"],
            controller_id=controller,
            worker_id=worker,
            trust_store=trust,
            timeout=5,
        )
        t = threading.Thread(target=client.run, kwargs={"max_seconds": 70}, daemon=True)
        t.start()
        for _ in range(100):
            if a.fleet()[0]["available"]:
                return client
            if client.last_error:
                raise RuntimeError(client.last_error)
            time.sleep(0.1)
        raise RuntimeError("worker did not connect")

    def stop():
        proc.kill()
        proc.wait()

    def denied(call):
        try:
            call()
        except (ProtocolError, OSError):
            return
        raise AssertionError("request should be refused")

    try:
        start()
        now = datetime.now(timezone.utc)
        req = attach_identity(
            dict(
                schema_version="mncs-fabric.service-request.v0.1",
                client_identity="fixture",
                operation="fleet.list",
                arguments={},
                created_at=now.isoformat(),
                expires_at=(now + timedelta(seconds=40)).isoformat(),
            ),
            "request_id",
        )
        c._service_transport.request_envelope(req)
        denied(lambda: c._service_transport.request_envelope(req))
        denied(
            lambda: c._service_transport.request("worker.revoke", {"worker_id": worker})
        )
        from mncs_fabric.lifecycle import LifecycleStore
        from mncs_fabric.resources import PlacementRequest

        pub = subprocess.check_output(
            ["openssl", "pkey", "-in", cert["client_key"], "-pubout"], text=True
        )
        denied(lambda: c._service_transport.request("enrollment.create", {}))
        grant = a.create_enrollment_authorization(expected_worker_identity=worker)
        assert "token" not in a.enrollment_authorizations()[0]
        join = LifecycleStore.build_request(
            worker_identity=worker,
            public_key_pem=pub,
            hostname_hint="host",
            operating_system="Linux",
            architecture="x86_64",
            authorization_id=grant["authorization_id"],
        )
        denied(lambda: a.submit_enrollment(join, "a" * 64))
        assert a.submit_enrollment(join, grant["token"])["status"] == "PENDING"
        denied(lambda: a.submit_enrollment(join, grant["token"]))
        assert a.enrollment_pending()[0]["request_id"] == join["request_id"]
        approval = a.approve_enrollment(join["request_id"])
        assert approval["decision"] == "APPROVED"
        assert a.enrollment_request(join["request_id"])["status"] == "APPROVED"
        print("verified online enrollment", flush=True)
        client = dial()
        task = c.enqueue_scheduled_work(
            idempotency_key="campaign", required_capabilities=["python"]
        )
        assert c.scheduled_work()["queued"][0]["work_id"] == task["work_id"]
        c.pause_schedule()
        assert not c.tick_schedule()["dispatched"]
        c.resume_schedule()
        policy = dict(
            schema_version="mncs-fabric.availability-policy.v0.1",
            timezone="America/Anchorage",
            paused=False,
            workers={
                worker: dict(windows=[dict(days=["mon"], start="23:00", end="02:00")])
            },
        )
        assert (
            c.tick_schedule(policy=policy, now="2026-12-29T08:30:00Z")["dispatched"][0][
                "worker_id"
            ]
            == worker
        )
        assert not c.scheduled_work()["queued"]
        print("verified scheduled work", flush=True)
        from mncs_fabric.rollout import validate_rollout
        from mncs_fabric.providers import plan_action_from_change

        verify = plan_action_from_change(
            dict(
                kind="tool",
                name="python",
                update_class="B",
                desired="present",
                actual="present",
                authorization="none",
                detail="fixture verify",
            )
        )
        stop()
        cfg["workers"] = [
            dict(
                name=worker,
                member=approval["decision_id"],
                rollout=dict(actions=[verify], update_class="B"),
            )
        ]
        (d / "config").write_text(json.dumps(cfg))
        start()
        client = dial()
        denied(lambda: a.rollout_fleet(apply=True, update_class="A"))

        assert validate_rollout(a.rollout_fleet(update_class="B"))["state"] == "PLANNED"
        assert a.rollout_fleet(apply=True, update_class="B")["state"] == "IN_PROGRESS"
        for _ in range(120):
            rollout = validate_rollout(a._request("fleet.rollout", {"resume": True}))
            if rollout["state"] != "IN_PROGRESS":
                break
            time.sleep(0.25)
        print("rollout", rollout["state"], rollout["results"], flush=True)
        assert rollout["state"] == "COMPLETED"

        # Simulate older agents with additional tool health layers. A failed
        # optional runtime must not hide failures on unrelated tools.
        from unittest.mock import patch
        from mncs_fabric.certify import certify_inventory

        def legacy_certification(*args, **kwargs):
            report = certify_inventory(*args, **kwargs)
            report.pop("certification_identity")
            for layer in report["layers"]:
                if layer["name"] in {"ollama", "model_discovery"}:
                    layer.update(status="FAIL", applicable=True, detail="offline")
            report["layers"].append(
                dict(
                    name="extra_tool",
                    status=tool_status,
                    applicable=True,
                    detail="fixture",
                )
            )
            report.update(disposition="FAILED", failing_layer="ollama")
            return attach_identity(report, "certification_identity")

        with patch("mncs_fabric.worker.certify_inventory", legacy_certification):
            for tool_status, expected in [("PASS", "COMPLETED"), ("FAIL", "STOPPED")]:
                legacy = a.rollout_fleet(apply=True, update_class="B")
                for _ in range(120):
                    if legacy["state"] != "IN_PROGRESS":
                        break
                    time.sleep(0.25)
                    legacy = validate_rollout(
                        a._request("fleet.rollout", {"resume": True})
                    )
                assert legacy["state"] == expected, legacy
                if tool_status == "PASS":
                    assert (
                        legacy["results"][0]["diagnostic"] == "OPTIONAL_OLLAMA_OFFLINE"
                    )
        print("verified optional runtime and unrelated failure isolation", flush=True)
        denied(lambda: c.execute(plan, manifest, replicas=2))
        # Do not reopen a consumed authorization, including after a restart.
        denied(lambda: a.approve_enrollment(join["request_id"]))
        assert not a.enrollment_pending()
        assert a.enrollment_authorizations()[0]["status"] == "CONSUMED"
        denied(lambda: c._service_transport.request("fleet.rollout", {"apply": True}))
        denied(
            lambda: c.execute(
                plan,
                manifest,
                placement=PlacementRequest(
                    execution_device="cpu", minimum_host_memory_bytes=2**60
                ),
            )
        )
        assert not c.executions()

        assert not a.drain_worker(worker)["available"]
        assert a.resume_worker(worker)["available"]
        print("verified reverse TLS and replay", flush=True)
        (result,) = c.execute(
            plan,
            manifest,
            worker_id=worker,
            execution_bundle_archive=archive,
            placement=PlacementRequest(
                execution_device="cpu",
                required_capabilities=("python",),
                resource_max_age_seconds=600,
            ),
        )
        assert result["record"]["outcome"] == "PASS", result.get("reason")
        assert result["worker_identity"] == worker
        jid = c.executions()[0]["work_id"]
        print("verified reverse transfer and synchronous execution", flush=True)

        (preinstalled,) = c.execute(plan, manifest, worker_id=worker)
        assert preinstalled["record"]["outcome"] == "PASS"

        def submit(key):
            return c.submit_execution(
                plan,
                manifest,
                worker_id=worker,
                execution_bundle_archive=archive,
                idempotency_key=key,
            )

        queued = submit("queued")
        stop()
        start()
        assert (
            c.execution_result(jid)["result"]["results"][0]["job_identity"]
            == plan["job_identity"]
        )
        denied(lambda: c._service_transport.request_envelope(req))
        assert c.execution_status(queued["work_id"])["state"] == "QUEUED"
        client = dial()
        for _ in range(140):
            if c.execution_status(queued["work_id"])["state"] == "COMPLETED":
                break
            time.sleep(0.1)
        assert submit("queued")["state"] == "COMPLETED"
        print(
            "verified durable completed result, queued recovery and deduplication",
            flush=True,
        )
        # Kill the controller after the worker executes, before its reply.
        handled = threading.Event()
        release = threading.Event()
        original = w.handle
        attempts = []

        def intercept(message):
            reply = original(message)
            if message["message_type"] == "dispatch.request":
                attempts.append(message["request_id"])
                handled.set()
                release.wait(15)
            return reply

        w.handle = intercept
        interrupted = submit("in-doubt")
        assert handled.wait(15)
        stop()
        release.set()
        start()
        uncertain = c.execution_status(interrupted["work_id"])
        assert uncertain["state"] == "FAILED" and "UNKNOWN" in uncertain["reason"], (
            uncertain
        )
        client = dial()
        assert submit("in-doubt")["state"] == "FAILED"
        time.sleep(3)
        assert len(attempts) == 1
        print("verified interrupted dispatch never retried", flush=True)
        a.revoke_worker(worker, reason="fixture revocation")
        stop()
        start()
        assert a.fleet()[0]["membership_status"] == "REVOKED"
        assert not a.fleet()[0]["available"]
    finally:
        if proc.poll() is None:
            stop()
