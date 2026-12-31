package main

// Controller-side bindings only. The signer publishes a single immutable
// outgoing edge per release. No pathname or command comes from an offer.
import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"time"
)

const feedSchema = "mncs-fabric.follow.v1"

type progress struct {
	Claim, SourceID, Trial, Event string
	Source, Last                  obj
	Phase, Session, Attempt       uint64
	Deadline                      int64
	Selector                      bool
}

func syncDirectory(path string) {
	f, e := os.Open(path)
	must(e)
	defer f.Close()
	must(f.Sync())
}
func (j *progress) checkpoint(event string, r obj) {
	if event == "retry" {
		j.Source = r
		j.Attempt++
		j.Phase = 0
		j.Session = 0
		j.Deadline = 0
		j.Trial = ""
		j.Selector = false
	}
	j.Event, j.Last = event, r
	writeReleaseFile(".", "pending.json", encode(j))
	syncDirectory(".")
}
func pending() *progress {
	b, e := os.ReadFile("pending.json")
	if os.IsNotExist(e) {
		return nil
	}
	must(e)
	j := new(progress)
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.UseNumber()
	must(dec.Decode(j))
	check(validID(j.Claim) && validID(j.SourceID))
	return j
}
func validID(s string) bool {
	if len(s) != 71 || s[:7] != "sha256:" {
		return false
	}
	b, e := hex.DecodeString(s[7:])
	return e == nil && hex.EncodeToString(b) == s[7:]
}
func regular(path string, limit int64) {
	info, e := os.Lstat(path)
	must(e)
	check(info.Mode().IsRegular() && info.Size() > 0 && info.Size() <= limit)
}
func verifyFile(trust, ns, sig string, data io.Reader) {
	c := exec.Command("/usr/bin/ssh-keygen", "-Y", "verify", "-f", trust, "-I", "mncs-release-producer", "-n", ns, "-s", sig)
	c.Stdin = data
	must(c.Run())
}
func offer(dir, trust, worker, member, source string) (obj, string) {
	info, e := os.Lstat(dir)
	must(e)
	check(info.IsDir())
	path := filepath.Join(dir, "offer.json")
	regular(path, 8192)
	regular(path+".sig", 1024)
	data := read(path)
	verifyFile(trust, "mncs-fabric-follow-v1", path+".sig", bytes.NewReader(data))
	check(json.Valid(data))
	p := parse(data)
	check(p["schema_version"] == feedSchema && p["worker"] == worker && p["membership_id"] == member && p["source_id"] == source)
	for _, key := range []string{"source_id", "release_id", "archive", "signature_digest", "approval_digest"} {
		check(validID(str(p[key])))
	}
	check(num(p["opens"]) < num(p["closes"]) && num(p["closes"]) <= 253402300799)
	plan := obj{"schema_version": "mncs-fabric.cycle.v1", "start": p["start"], "start_id": source, "fallback": p["fallback"]}
	check(cyclePlan(plan, []any{p}))
	p["expect"] = "promote"
	p["file"] = filepath.Join(dir, "release.gz")
	p["signature"] = filepath.Join(dir, "release.gz.sig")
	p["approval"] = filepath.Join(dir, "intent.sig")
	return p, id(data)
}
func measuredBuild(o, p obj) bool {
	src, ok := p["source_digest"].(string)
	helper, ok2 := p["reconnect_digest"].(string)
	return mncsStep(19, bit(p["source_digest"] != nil), bit(p["reconnect_digest"] != nil), 1,
		bit(ok && validID(src) && o["source_digest"] == src),
		bit(ok2 && validID(helper) && o["reconnect_digest"] == helper)) == 1
}
func verifyContent(p obj, trust string) {
	for _, key := range []string{"signature", "approval"} {
		path := str(p[key])
		regular(path, 1024)
		check(id(read(path)) == p[key+"_digest"])
	}
	path := str(p["file"])
	regular(path, 268435456)
	f, e := os.Open(path)
	must(e)
	defer f.Close()
	check(fileDigest(f) == p["archive"])
	_, e = f.Seek(0, 0)
	must(e)
	verifyFile(trust, "mncs-alpine-"+str(p["start"])+"-to-"+str(p["target"]), str(p["signature"]), f)
	intent := filepath.Join(filepath.Dir(path), "intent")
	regular(intent, 1024)
	b := read(intent)
	check(id(b) == p["release_id"] && measuredBuild(p, p))
	if p["source_digest"] != nil {
		suffix := "\nsource=" + str(p["source_digest"]) + "\nreconnect=" + str(p["reconnect_digest"]) + "\n"
		check(bytes.HasSuffix(b, []byte(suffix)))
	}
	if v, ok := p["display_image"]; ok {
		check(validID(str(v)) && bytes.Contains(b, []byte("\ndisplay="+str(v)+"\nsource=")))
	}
	verifyFile(trust, "mncs-alpine-promotion-v1", str(p["approval"]), bytes.NewReader(b))
}
func admission(p, r, o obj, now uint64) bool {
	return r["mode"] == "ACTIVE" && r["release_claim"] == nil && o["online"] == true && o["trial"] == false && o["handoff"] == "" &&
		o["slot"] == p["start"] && o["release_id"] == p["source_id"] && o["fallback"] == p["fallback"] && o["target"] == p["target"] &&
		o["hdmi"] == "enabled" && o["receiver"] == releaseSchema && o["promotion"] == promotionSchema &&
		now >= num(p["opens"]) && mncsStep(18, 0, 1, 1, now, num(p["closes"])) == 1
}
func tick(args []string) string {
	socket, worker, member, feed, trust := args[1], args[2], args[3], args[4], args[5]
	r := operatorRPC(socket, "worker.generation.status", obj{"worker_id": worker})
	check(r["worker_id"] == worker && r["membership_id"] == member)
	o, ok := r["observation"].(obj)
	now := uint64(time.Now().Unix())
	if !ok || num(r["observed_at"]) > now || now-num(r["observed_at"]) > 15 {
		return "waiting-for-contact"
	}
	check(o["membership_id"] == member && o["schema_version"] == generationSchema && len(str(o["boot"])) == 36 &&
		o["backing"] == "/var/lib/mncs-alpine/"+str(o["slot"])+"/root.img" && num(o["stage"]) == 40)
	j := pending()
	source := str(o["release_id"])
	if j != nil {
		source = j.SourceID
	}
	check(validID(source))
	dir := filepath.Join(feed, raw(source))
	if _, e := os.Lstat(dir); os.IsNotExist(e) && j == nil {
		return "watching"
	}
	p, claim := offer(dir, trust, worker, member, source)
	done := "done-" + raw(source) + ".json"
	if j == nil {
		if _, e := os.Lstat(done); !os.IsNotExist(e) {
			return "already-consumed"
		}
		if _, e := os.Lstat("done-" + raw(p["release_id"]) + ".json"); !os.IsNotExist(e) {
			return "replay"
		}
	}
	if j == nil || (j.Event == "pending" && r["mode"] == "ACTIVE") {
		if !admission(p, r, o, now) {
			return "waiting-for-window-or-worker"
		}
		verifyContent(p, trust)
		j = &progress{Claim: claim, SourceID: source, Source: r}
		j.checkpoint("pending", r)
		a := obj{"worker_id": worker, "membership_id": member, "claim": claim, "boot": o["boot"]}
		for _, k := range []string{"source_id", "release_id", "target", "archive", "opens", "closes"} {
			a[k] = p[k]
		}
		if num(operatorRPC(socket, "worker.release.claim", a)["claimed"]) != 1 {
			return "waiting-for-idle"
		}
		j.checkpoint("claimed", r)
		recordBoot("claimed", r)
		return "claimed"
	}
	check(j.Claim == claim)
	kind := uint64(0)
	if r["mode"] == "DRAINED" && r["release_claim"] == claim {
		kind = 2
	}
	if r["mode"] == "ACTIVE" && r["release_claim"] == nil {
		kind = 1
	}
	phase := uint64(1)
	if j.Phase > 0 {
		phase = 2
	}
	if j.Event == "promoted" {
		phase = 3
	}
	if j.Event == "rollback" || j.Event == "blocked" {
		return "operator-review"
	}
	action := mncsStep(18, phase, kind, 1, 0, 0)
	switch action {
	case 2:
		check(o["boot"] == j.Source["observation"].(obj)["boot"] && o["release_id"] == source && o["trial"] == false && o["online"] == true && o["target"] == p["target"])
		if j.Deadline == 0 {
			j.Deadline = time.Now().Add(time.Hour).Unix()
			j.checkpoint("uploading", r)
		}
		check(time.Now().Unix() < j.Deadline)
		recordBoot("source", r)
		if o["handoff"] == "" {
			sig := read(str(p["signature"]))
			check(id(sig) == p["signature_digest"])
			uploadFile(socket, worker, member, str(o["boot"]), str(p["target"]), str(p["file"]), sig, str(p["archive"]))
		}
		j.Phase = 1
		j.Deadline = time.Now().Add(35 * time.Minute).Unix()
		j.checkpoint("observing", r)
		fallthrough
	case 3:
		if time.Now().Unix() >= j.Deadline {
			j.checkpoint("blocked", r)
			return "operator-review"
		}
		followRelease(socket, worker, member, p, j.Source, j.Attempt, j)
		return j.Event
	case 4, 5:
		check(measuredBuild(o, p) && displayOK(o, p))
		check(o["boot"] == j.Last["observation"].(obj)["boot"] && o["online"] == true && o["trial"] == false && o["release_id"] == p["release_id"] && o["archive"] == p["archive"] && o["hdmi"] == "enabled")
		if action == 4 {
			result := operatorRPC(socket, "worker.release.finish", obj{"worker_id": worker, "membership_id": member, "claim": claim, "boot": o["boot"]})
			check(num(result["released"]) == 1)
		}
		must(os.Rename("pending.json", done))
		syncDirectory(".")
		recordBoot("completed", r)
		return "completed"
	}
	return "operator-hold"
}
func safeTick(args []string) (status string) {
	defer func() {
		if v := recover(); v != nil {
			status = fmt.Sprintf("deferred (%T)", v)
		}
	}()
	return tick(args)
}
func followChannel(args []string) {
	check(len(args) == 6 && filepath.IsAbs(args[4]) && filepath.IsAbs(args[5]))
	last := ""
	for {
		status := safeTick(args)
		if status != last {
			fmt.Println(string(encode(obj{"follower": status, "at": time.Now().Unix()})))
			last = status
		}
		if status == "claimed" || status == "retry" || status == "promoted" {
			continue
		}
		time.Sleep(20 * time.Second)
	}
}

// Publish only a complete, already signed directory. Neither the producer
// key nor a new path supplied in the document is needed by this command.
func publishOffer(args []string) {
	check(len(args) == 7)
	worker, member, source, dir, channel, trust := args[1], args[2], args[3], args[4], args[5], args[6]
	check(validID(source) && filepath.IsAbs(dir) && filepath.IsAbs(channel) && filepath.IsAbs(trust))
	p, claim := offer(dir, trust, worker, member, source)
	check(num(p["closes"]) > uint64(time.Now().Unix()))
	verifyContent(p, trust)
	expected := map[string]bool{"offer.json": true, "offer.json.sig": true, "release.gz": true, "release.gz.sig": true, "intent": true, "intent.sig": true}
	entries, e := os.ReadDir(dir)
	must(e)
	check(len(entries) == len(expected))
	for _, item := range entries {
		check(expected[item.Name()])
		f, e := os.Open(filepath.Join(dir, item.Name()))
		must(e)
		must(f.Sync())
		must(f.Close())
	}
	dest := filepath.Join(channel, raw(source))
	_, e = os.Lstat(dest)
	check(os.IsNotExist(e))
	syncDirectory(dir)
	must(os.Rename(dir, dest))
	syncDirectory(channel)
	fmt.Println(string(encode(obj{"published": claim, "source": source, "release": p["release_id"], "opens": p["opens"], "closes": p["closes"]})))
}
