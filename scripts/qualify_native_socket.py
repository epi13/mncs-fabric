"""Live qualification using the embedded socket executable and enrolled workers."""
import argparse
import json
from pathlib import Path
import subprocess
import tempfile
import time

from mncs_fabric import FabricClient
from mncs_fabric.api import FabricAdminClient
from mncs_fabric.artifacts import build_manifest
from mncs_fabric.bundles import build_bundle_archive
from mncs_fabric.canonical import canonical_json_bytes
from mncs_fabric.errors import ProtocolError
from mncs_fabric.models import validate_job_plan
from mncs_fabric.service_transport import ServiceClientTransport, _validate_request, _validate_response


class NativeTransport(ServiceClientTransport):
    def __init__(self, executable, path, *, admin=False):
        super().__init__(path, client_identity="native-socket-qualification",
                         admin=admin, timeout=20 if admin else 90)
        self.executable = executable

    def request_envelope(self, request, *, timeout=None):
        data = canonical_json_bytes(_validate_request(request))
        wait = self.timeout if timeout is None else timeout
        raw = subprocess.check_output(
            [self.executable, self.socket_path, str(int(wait * 1000))],
            input=data, timeout=wait + 2,
        )
        message = json.loads(raw)
        if canonical_json_bytes(message) != raw:
            raise ProtocolError("noncanonical response")
        response = _validate_response(message, request["request_id"])
        if response["disposition"] != "PASS":
            raise ProtocolError(str(response.get("error"))[:250])
        return response["payload"]


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--executable", required=True, type=Path)
    parser.add_argument("--state", type=Path, default=Path.home()/".local/state/mncs-fabric")
    parser.add_argument("--worker", action="append", required=True)
    args = parser.parse_args()
    executable = args.executable.resolve(strict=True)
    admin = FabricAdminClient(NativeTransport(executable, args.state/"controller-admin.sock", admin=True))
    client = FabricClient.connect(args.state/"controller.sock")
    client._service_transport = NativeTransport(executable, args.state/"controller.sock")
    targets = set(args.worker)
    for rows in (admin.fleet(), client.fleet()):
        eligible = {r["worker_id"] for r in rows if r.get("membership_status") == "ENROLLED"
                    and r.get("availability") == "AVAILABLE" and "python" in r.get("capabilities", [])}
        if targets - eligible:
            raise SystemExit(f"Not ready: {sorted(targets - eligible)}")
    failed = []
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)/"input"
        root.mkdir()
        (root/"probe.py").write_text(
            "import platform, struct, sys\n"
            "if struct.unpack('>I', bytes([0,0,1,0])) != (256,): raise SystemExit(1)\n"
            "print(platform.system(), platform.machine(), sys.version.split()[0])\n"
        )
        archive = Path(tmp)/"probe.zip"
        manifest = build_manifest(root)
        build_bundle_archive(root, archive)
        identity = manifest["manifest_identity"]
        for worker in sorted(targets):
            plan = validate_job_plan(dict(
                schema_version="mncs-fabric.job-plan.v0.1", job_id=f"socket-check:{time.time_ns()}",
                candidate_identity=identity, evaluator_identity=None, artifact_manifest_identity=identity,
                argv=["@python", "probe.py"], working_directory=".", timeout_seconds=60,
                output_limit_bytes=4096, environment={}, required_capabilities=["python"],
                result_paths=[], network_policy="DECLARED_OFFLINE",
            ))
            try:
                result, = client.execute(plan, manifest, worker_id=worker, execution_bundle_archive=archive)
                ext = (result.get("receipt") or {}).get("extensions", {})
                actual = ext.get("mncs-fabric:node-label")
                outcome = ext.get("mncs-fabric:execution-outcome")
                passed = (result.get("disposition") == "EXECUTED" and actual == worker
                          and result.get("job_identity") == plan["job_identity"] and outcome == "PASS")
                print(json.dumps(dict(worker=worker, actual=actual, job=plan["job_identity"],
                                      outcome=outcome, passed=passed, reason=result.get("reason"))), flush=True)
                if not passed:
                    failed.append(worker)
            except (OSError, ProtocolError, subprocess.SubprocessError) as exc:
                print(worker, str(exc)[:250], flush=True)
                failed.append(worker)
    if failed:
        raise SystemExit(f"Failed: {failed}")


if __name__ == "__main__":
    main()
