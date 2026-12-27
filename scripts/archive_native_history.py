"""Capture terminal detached work through the old service before cutover."""

import json, os, sqlite3, sys
from pathlib import Path
from mncs_fabric.api import FabricClient
from mncs_fabric.store import FabricLedger

os.umask(0o077)
state = Path(sys.argv[1])
client = FabricClient.connect(state / "controller.sock", timeout=30)
ledger = state / "detached-execution.jsonl"
size = ledger.stat().st_size
keys = {}
for entry in FabricLedger(ledger).iter_records(record_type="detached.execution"):
    r = entry.get("record", entry)
    if r["state"] == "QUEUED":
        keys[r["work_id"]] = (r["client_identity"], r["idempotency_key"])
dbfile = Path(sys.argv[2])
dbfile.touch(exist_ok=False)
with sqlite3.connect(dbfile) as db:
    db.execute(
        "CREATE TABLE archive(id TEXT PRIMARY KEY, origin TEXT, token TEXT, public TEXT)"
    )
    for i, (wid, key) in enumerate(keys.items()):
        r = client.execution_result(wid)
        if r["state"] not in ("FAILED", "COMPLETED") or r["work_id"] != wid:
            raise ValueError("unfinished work " + wid)
        db.execute("INSERT INTO archive VALUES(?,?,?,?)", (wid, *key, json.dumps(r)))
        if i % 100 == 0:
            print(i, flush=True)
    if ledger.stat().st_size != size:
        raise ValueError("ledger changed")
print("archived", len(keys), "ledger bytes", size)
