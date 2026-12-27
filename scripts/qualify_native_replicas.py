"""Qualify one atomic replica group on every eligible worker."""

import argparse, json, tempfile, time
from pathlib import Path
from mncs_fabric.api import FabricAdminClient, FabricClient
from mncs_fabric.models import validate_job_plan
from mncs_fabric.artifacts import build_manifest
from mncs_fabric.bundles import build_bundle_archive
from mncs_fabric.resources import PlacementRequest
from mncs_fabric.rollout import validate_rollout
from mncs_fabric.errors import ProtocolError

parser = argparse.ArgumentParser()
parser.add_argument(
    "--state", type=Path, default=Path.home() / ".local/state/mncs-fabric"
)
parser.add_argument("--worker", action="append", required=True)
args = parser.parse_args()
c = FabricClient.connect(args.state / "controller.sock", timeout=90)
a = FabricAdminClient.connect(args.state / "controller-admin.sock")
targets = set(args.worker)
assert {r["worker_id"] for r in a.fleet() if r["available"]} == targets
dry = validate_rollout(a.rollout_fleet(canary_count=1))
assert dry["state"] == "PLANNED" and set(dry["canaries"] + dry["remainder"]) == targets
print("verified rollout plan", len(targets), flush=True)
with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp) / "input"
    root.mkdir()
    (root / "check.py").write_text(
        "import platform,struct\nassert struct.unpack('>I',bytes([0,0,1,0]))==(256,)\nprint(platform.system(),platform.machine())\n"
    )
    manifest = build_manifest(root)
    archive = Path(tmp) / "probe.zip"
    build_bundle_archive(root, archive)
    identity = manifest["manifest_identity"]
    plan = validate_job_plan(
        dict(
            schema_version="mncs-fabric.job-plan.v0.1",
            job_id=f"native-group-{time.time_ns()}",
            candidate_identity=identity,
            evaluator_identity=None,
            artifact_manifest_identity=identity,
            argv=["@python", "check.py"],
            working_directory=".",
            timeout_seconds=90,
            output_limit_bytes=4096,
            environment={},
            required_capabilities=["python"],
            result_paths=[],
            network_policy="DECLARED_OFFLINE",
        )
    )
    options = dict(
        placement=PlacementRequest(
            execution_device="cpu",
            required_capabilities=("python",),
            resource_max_age_seconds=300,
        ),
        execution_bundle_archive=archive,
    )
    try:
        c.execute(plan, manifest, replicas=len(targets) + 1, **options)
    except ProtocolError:
        pass
    else:
        raise AssertionError("partial placement accepted")
    print("verified atomic refusal", plan["job_identity"], flush=True)
    results = c.execute(
        plan, manifest, replicas=len(targets), request_id=plan["job_id"], **options
    )
    assert len(results) == len(targets)
    assert {r["worker_identity"] for r in results} == targets
    for r in results:
        ext = r["receipt"]["extensions"]
        assert (
            r["job_identity"] == plan["job_identity"] and r["disposition"] == "EXECUTED"
        )
        assert (
            ext["mncs-fabric:node-label"] == r["worker_identity"]
            and ext["mncs-fabric:execution-outcome"] == "PASS"
        )
        assert r["placement_admission"]["disposition"] == "PASS"
        print(r["worker_identity"], r["record_identity"], "PASS", flush=True)
    assert (
        c.execute(
            plan, manifest, replicas=len(targets), request_id=plan["job_id"], **options
        )
        == results
    )
    print("replica retry returned identical results")
