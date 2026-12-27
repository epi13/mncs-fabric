"""One-time operator migration. Export only enrolled identities, pins and file references."""

from pathlib import Path
import os, json, sys
from mncs_fabric.enrollment import TrustStore
from mncs_fabric.api import FabricAdminClient

state = Path.home() / ".local/state/mncs-fabric"
registry = json.loads((state / "workers.json").read_text())
live = FabricAdminClient.connect(state / "controller-admin.sock").fleet()
direct = {x["worker_id"]: x for x in registry["workers"]}
env = {
    k: v.strip('"')
    for k, v in (
        l.split("=", 1)
        for l in (Path.home() / ".config/mncs-fabric/controller.env")
        .read_text()
        .splitlines()
        if "=" in l
    )
}


def setting(key):
    return env["MNCS_FABRIC_RENDEZVOUS_" + key]


trust = TrustStore(Path(setting("TRUST_STATE")))
workers = []
for row in live:
    if row.get("membership_status") != "ENROLLED":
        continue
    name = row["worker_id"]
    p = dict(
        name=name,
        member=row["membership_id"],
        generation=row.get("session_generation") or 0,
    )
    record = trust.lookup("worker", name)
    if record and record["active"]:
        trust.authorize("worker", name, record["certificate_fingerprint"])
        p["pin"] = record["certificate_fingerprint"].removeprefix("sha256:")
    if name in direct:
        x = direct[name]
        t = TrustStore(Path(x["trust_state"]))
        f = t.lookup("worker", name)["certificate_fingerprint"]
        t.authorize("worker", name, f)
        p.update(
            address=x["host"],
            port=x["port"],
            ca=x["ca_file"],
            cert=x["client_certificate"],
            key=x["client_key"],
            direct_pin=f.removeprefix("sha256:"),
        )
    if not ("pin" in p or "direct_pin" in p):
        raise ValueError("missing pin for " + name)
    workers.append(p)
    print(name, "reverse" if "pin" in p else "", "direct" if name in direct else "")
cfg = dict(
    controller=registry["controller_id"],
    address=setting("HOST"),
    port=int(setting("PORT")),
    ca=setting("CA"),
    cert=setting("CERTIFICATE"),
    key=setting("KEY"),
    workers=workers,
)
if "--direct-only" in sys.argv:
    cfg["workers"] = [
        {k: v for k, v in w.items() if k != "pin"} for w in workers if "direct_pin" in w
    ]
os.umask(0o077)
with open(sys.argv[1], "x") as f:
    json.dump(cfg, f)
