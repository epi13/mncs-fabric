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

func TestSignedPublication(t *testing.T) {
	if _, e := os.Stat("/usr/bin/ssh-keygen"); e != nil {
		t.Skip("requires ssh-keygen")
	}
	dir := t.TempDir()
	key := filepath.Join(dir, "test")
	run := func(args ...string) {
		t.Helper()
		if b, e := exec.Command("/usr/bin/ssh-keygen", args...).CombinedOutput(); e != nil {
			t.Fatalf("%v %s", e, b)
		}
	}
	run("-q", "-t", "ed25519", "-N", "", "-f", key)
	trust := filepath.Join(dir, "trust")
	must(os.WriteFile(trust, append([]byte("mncs-release-producer "), read(key+".pub")...), 0600))
	stage := filepath.Join(dir, "incoming")
	must(os.Mkdir(stage, 0700))
	sign := func(name, ns string, b []byte) {
		path := filepath.Join(stage, name)
		must(os.WriteFile(path, b, 0600))
		run("-Y", "sign", "-f", key, "-n", ns, path)
	}
	sign("release.gz", "mncs-alpine-A-to-B", []byte("archive"))
	sign("intent", "mncs-alpine-promotion-v1", []byte("intent"))
	src := id([]byte("start"))
	p := obj{"schema_version": feedSchema, "worker": "guest", "membership_id": "test", "start": "A", "fallback": "C", "target": "B", "source_id": src, "release_id": id([]byte("intent")), "archive": id([]byte("archive")), "signature_digest": id(read(filepath.Join(stage, "release.gz.sig"))), "approval_digest": id(read(filepath.Join(stage, "intent.sig"))), "opens": 1, "closes": time.Now().Unix() + 3600}
	sign("offer.json", "mncs-fabric-follow-v1", encode(p))
	args := []string{"worker.release.publish", "guest", "test", src, stage, dir, trust}
	reject(t, func() { offer(stage, trust, "guest", "another", src) })
	reject(t, func() { offer(stage, trust, "guest", "test", id([]byte("other"))) })
	must(os.WriteFile(filepath.Join(stage, "release.gz"), []byte("bad"), 0600))
	reject(t, func() { publishOffer(args) })
	must(os.WriteFile(filepath.Join(stage, "release.gz"), []byte("archive"), 0600))
	publishOffer(args)
	dest := filepath.Join(dir, raw(src))
	must(os.WriteFile(filepath.Join(dest, "offer.json"), append(encode(p), 10), 0600))
	reject(t, func() { offer(dest, trust, "guest", "test", src) })
}

func TestMeasuredBuild(t *testing.T) {
	s, h := id([]byte("source")), id([]byte("helper"))
	p := obj{"release_id": s, "source_digest": s, "reconnect_digest": h}
	o := obj{"release_id": s, "source_digest": s, "reconnect_digest": h, "online": true}
	if !connectedGeneration(o, p, false) {
		t.Fatal("matching build rejected")
	}
	for _, k := range []string{"source_digest", "reconnect_digest"} {
		old := o[k]
		delete(o, k)
		if connectedGeneration(o, p, false) {
			t.Fatal("missing", k)
		}
		o[k] = id([]byte("wrong"))
		if connectedGeneration(o, p, false) {
			t.Fatal("mismatch", k)
		}
		o[k] = old
	}
	delete(p, "source_digest")
	if measuredBuild(o, p) {
		t.Fatal("partial binding")
	}
	if !measuredBuild(o, obj{}) {
		t.Fatal("legacy")
	}
}

func TestDisplayContinuity(t *testing.T) {
	var c progressClock
	at := time.Now()
	if c.advance("a", 10, 2, at) || c.advance("a", 10, 2, at.Add(time.Second)) || !c.advance("a", 10, 3, at.Add(10*time.Second)) || c.advance("a", 10, 3, at.Add(29*time.Second)) || c.advance("b", 10, 4, at.Add(30*time.Second)) || c.advance("b", 11, 5, at.Add(31*time.Second)) {
		t.Fatal("stale display")
	}
	p := obj{"display_image": id([]byte("app"))}
	m := obj{"schema_version": displaySchema, "image": p["display_image"], "healthy": true}
	if !displayOK(obj{"display": m}, p) || displayOK(obj{}, p) || displayOK(obj{"display": m}, obj{"display_image": id([]byte("other"))}) {
		t.Fatal("wrong binding")
	}
	m["healthy"] = false
	if displayOK(obj{"display": m}, p) || mncsStep(21, 1, 1, 1, 1, 1) != 1 || mncsStep(21, 1, 1, 1, 100, 99) != 0 || mncsStep(21, 1, 0, 1, 1, 1) != 0 {
		t.Fatal("unhealthy")
	}
}

func TestIndependentNormalWindow(t *testing.T) {
	var n normalWindow
	now := time.Now()
	checkAt := func(tick int, boot string, gen, pid, seq uint64, want bool) {
		t.Helper()
		if n.observe(boot, gen, pid, seq, now.Add(time.Duration(tick)*time.Second)) != want {
			t.Fatalf("window at %d", tick)
		}
	}
	checkAt(0, "b", 7, 20, 3, false)
	checkAt(25, "b", 7, 20, 3, false)
	checkAt(26, "b", 7, 20, 4, false)
	checkAt(27, "b", 7, 20, 5, true)
	checkAt(28, "b", 8, 20, 6, false)
	checkAt(53, "b", 8, 21, 8, false)
	checkAt(78, "b", 8, 21, 1, false)
	checkAt(102, "b", 8, 21, 4, false)
	checkAt(103, "b", 8, 21, 5, true)
	checkAt(104, "c", 9, 21, 6, false)
}
