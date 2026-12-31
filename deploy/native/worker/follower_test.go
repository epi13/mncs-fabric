package main

import (
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
	"time"
)

func TestFollowAdmission(t *testing.T) {
	s := id([]byte("previous"))
	p := obj{"source_id": s, "start": "A", "fallback": "C", "target": "B", "opens": json.Number("100"), "closes": json.Number("200")}
	r := obj{"mode": "ACTIVE"}
	o := obj{"release_id": s, "slot": "A", "fallback": "C", "target": "B", "trial": false, "online": true, "handoff": "", "hdmi": "enabled", "receiver": releaseSchema, "promotion": promotionSchema}
	if !admission(p, r, o, 100) || admission(p, r, o, 99) || admission(p, r, o, 200) {
		t.Fatal("window")
	}
	for k, v := range (obj{"release_id": "old", "slot": "B", "fallback": "A", "target": "C", "trial": true, "online": false, "handoff": "busy", "hdmi": "disabled"}) {
		old := o[k]
		o[k] = v
		if admission(p, r, o, 101) {
			t.Fatal(k)
		}
		o[k] = old
	}
	r["mode"] = "DRAINED"
	if admission(p, r, o, 102) {
		t.Fatal("manual hold")
	}
	if validID("sha256:../") || validID("sha256:"+string(make([]byte, 64))) {
		t.Fatal("path")
	}
}
func TestFollowerCheckpoint(t *testing.T) {
	cwd, e := os.Getwd()
	must(e)
	defer os.Chdir(cwd)
	must(os.Chdir(t.TempDir()))
	j := progress{SourceID: id([]byte("start")), Claim: id([]byte("plan")), Phase: 5, Selector: true, Trial: "trial", Deadline: 123, Session: 4}
	j.checkpoint("selector", obj{"session_generation": 4})
	k := pending()
	if !k.Selector || k.Phase != 5 || k.Deadline != 123 || num(k.Last["session_generation"]) != 4 {
		t.Fatal("lost phase")
	}
	k.checkpoint("retry", obj{"session_generation": 5})
	if v := pending(); v.Attempt != 1 || v.Phase != 0 || v.Selector || v.Trial != "" || num(v.Source["session_generation"]) != 5 {
		t.Fatal("retry")
	}
}
func TestMaintenanceActor(t *testing.T) {
	actor, sql := os.Getenv("MNCS_TEST_ACTOR"), os.Getenv("MNCS_TEST_SQLITE")
	if actor == "" || sql == "" {
		t.Skip("requires isolated actor and SQLite CLI")
	}
	dir := t.TempDir()
	must(os.WriteFile(filepath.Join(dir, "grants.json"), []byte(`{"controller":"test","workers":[]}`), 0600))
	c := exec.Command(actor, dir, "grants.json")
	c.Stderr = os.Stderr
	must(c.Start())
	defer func() { c.Process.Kill(); c.Wait() }()
	socket := filepath.Join(dir, "controller-admin.sock")
	for i := 0; i < 100; i++ {
		if _, e := os.Stat(socket); e == nil {
			break
		}
		time.Sleep(50 * time.Millisecond)
	}
	run := func(query string) {
		if b, e := exec.Command(sql, filepath.Join(dir, "native.sqlite"), ".timeout 5000", query).CombinedOutput(); e != nil {
			t.Fatalf("%v %s", e, b)
		}
	}
	run(`INSERT INTO nodes(id,member,enabled,link,seen,description) VALUES('guest','enrolled',1,1,unixepoch(),'{"os_generation":{"boot":"source","release_id":"first","target":"B","trial":false,"online":true,"handoff":"","stage":40,"hdmi":"enabled"}}');
 INSERT INTO jobs(id,origin,dedup,binding,worker,args,phase,created,expires) VALUES('job','origin','dedup','binding','guest','{}',5,unixepoch(),unixepoch()+600);`)
	a := obj{"worker_id": "guest", "membership_id": "enrolled", "source_id": "first", "target": "B", "release_id": id([]byte("next")), "archive": id([]byte("archive")), "claim": id([]byte("offer")), "boot": "source", "opens": 1, "closes": time.Now().Unix() + 300}
	claim := func(want uint64) {
		t.Helper()
		if num(operatorRPC(socket, "worker.release.claim", a)["claimed"]) != want {
			t.Fatal("claim", want)
		}
	}
	claim(0)
	run("UPDATE jobs SET phase=6;")
	a["membership_id"] = "different"
	claim(0)
	a["membership_id"] = "enrolled"
	claim(1)
	claim(0)
	if num(operatorRPC(socket, "worker.release.finish", a)["released"]) != 0 {
		t.Fatal("premature resume")
	}
	operatorRPC(socket, "worker.drain", obj{"worker_id": "guest", "reason": "operator"})
	if operatorRPC(socket, "worker.generation.status", obj{"worker_id": "guest"})["release_claim"] != nil {
		t.Fatal("stale owner")
	}
	claim(0)
	operatorRPC(socket, "worker.resume", obj{"worker_id": "guest", "reason": "test"})
	claim(1)
	run("UPDATE nodes SET description=json_set(description,'$.os_generation.release_id','" + str(a["release_id"]) + "','$.os_generation.archive','" + str(a["archive"]) + "','$.os_generation.boot','next');")
	a["boot"] = "next"
	if num(operatorRPC(socket, "worker.release.finish", a)["released"]) != 1 {
		t.Fatal("finish")
	}
	if num(operatorRPC(socket, "worker.release.finish", a)["released"]) != 0 {
		t.Fatal("duplicate")
	}
}
