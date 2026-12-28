"""Linux integration check. Run with the compatibility client and a built actor."""
import json
from pathlib import Path
import resource
import signal
import sqlite3
import subprocess
import sys
import tempfile

from mncs_fabric import FabricClient


def start(root):
    proc = subprocess.Popen(
        [str(Path(sys.argv[1]).resolve()), root, "grants.json"],
        stderr=subprocess.PIPE, text=True, restore_signals=False,
    )
    assert "native actor ready" in proc.stderr.readline()
    return proc


def status(root):
    client = FabricClient.connect(root / "controller.sock", client_identity="recovery-test", timeout=4)
    try:
        return client.controller_status()
    finally:
        client.close()


with tempfile.TemporaryDirectory() as folder:
    root = Path(folder)
    grants = root / "grants.json"
    grants.write_text(json.dumps({"controller": "test-controller", "workers": []}))
    grants.chmod(0o600)
    signal.signal(signal.SIGXFSZ, signal.SIG_IGN)
    actor = start(root)
    try:
        assert status(root)
        # Block WAL extension in this disposable actor only.
        resource.prlimit(actor.pid, resource.RLIMIT_FSIZE, (1, 1))
        try:
            status(root)
        except Exception:
            pass
        code = actor.wait(timeout=6)
        log = actor.stderr.read()
        assert code == 1 and "disk I/O error" in log and "durable recovery" in log, log
        print(log.strip())
    finally:
        actor.terminate()
        actor.wait()
    actor = start(root)
    try:
        assert status(root)
        with sqlite3.connect(root / "native.sqlite") as db:
            assert db.execute("PRAGMA integrity_check").fetchone() == ("ok",)
        print("PASS recovered with the same database")
    finally:
        actor.terminate()
        actor.wait()
