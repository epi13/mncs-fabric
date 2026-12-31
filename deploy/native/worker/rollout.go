package main

// Bind observations and producer files to the native succession reducer.
// Only the operator client reads the plan. No worker receives a path.
import (
	"fmt"
	"os"
	"strings"
	"time"
)

const promotionSchema = "mncs-fabric.promotion.v1"

var approved string

func promotionBound(p, cur obj) bool {
	return len(p) == 6 && cur != nil && p["schema_version"] == promotionSchema &&
		p["membership_id"] == cur["membership_id"] && p["boot"] == cur["boot"] &&
		p["slot"] == cur["slot"] && p["archive"] == cur["archive"] &&
		cur["stage"] == 40 && cur["hdmi"] == "enabled" && cur["archive"] != ""
}
func receivePromotion(raw any, phase uint64) {
	if !cfg.ReceivePromotion || approved != "" || raw == nil {
		return
	}
	p, ok := raw.(obj)
	if !ok {
		return
	}
	cur := generationObservation()
	sig, ok := p["signature"].(string)
	if expected := observationText("/etc/mncs-display.sha256"); expected != "" && !displayOK(cur, obj{"display_image": expected}) {
		return
	}
	valid := ok && promotionBound(p, cur) && strings.HasPrefix(sig, "-----BEGIN SSH SIGNATURE-----\n") && strings.HasSuffix(sig, "-----END SSH SIGNATURE-----\n")
	if mncsStep(14, phase, bit(valid), 1, uint64(len(sig)), bit(cur["trial"] == true)) != 1 {
		return
	}
	writeReleaseFile(mailbox, "approval", []byte(sig))
	approved = id([]byte(sig))
}

func recordBoot(label string, r obj) {
	fmt.Println(string(encode(obj{"event": label, "status": r})))
}
func observed(socket, worker, member string) (obj, obj) {
	r := operatorRPC(socket, "worker.generation.status", obj{"worker_id": worker})
	check(r["worker_id"] == worker && r["membership_id"] == member && r["mode"] == "DRAINED")
	o, ok := r["observation"].(obj)
	age := time.Now().Unix() - int64(num(r["observed_at"]))
	if !ok || age < 0 || age > 15 {
		return r, nil
	}
	check(o["membership_id"] == member && o["schema_version"] == generationSchema &&
		len(str(o["boot"])) == 36 && o["backing"] == "/var/lib/mncs-alpine/"+str(o["slot"])+"/root.img" && num(o["stage"]) == 40)
	return r, o
}

// A plan is finite. Pin all content before accepting its first transition.
func runRollout(args []string) {
	check(len(args) == 5)
	socket, worker, member := args[1], args[2], args[3]
	plan := parse(read(args[4]))
	check(plan["worker"] == worker && plan["membership_id"] == member)
	steps := plan["releases"].([]any)
	check(len(steps) > 0 && len(steps) <= 16)
	slot := str(plan["start"])
	cyclic := cyclePlan(plan, steps)
	check(cyclic || plan["schema_version"] == "mncs-fabric.rollout.v1")
	fallback := plan["fallback"]
	seen := map[string]bool{slot: true}
	for i, v := range steps {
		s := v.(obj)
		target := str(s["target"])
		check((cyclic || !seen[target]) && (s["expect"] == "promote" || (s["expect"] == "rollback" && i == len(steps)-1)))
		seen[target] = true
		f, e := os.Open(str(s["file"]))
		must(e)
		check(fileDigest(f) == s["archive"])
		must(f.Close())
		for _, k := range []string{"signature", "approval"} {
			b := read(str(s[k]))
			check(len(b) > 0 && len(b) <= 1024 && id(b) == s[k+"_digest"])
		}
	}
	for _, v := range steps {
		step := v.(obj)
		for attempt := uint64(0); ; attempt++ {
			source, o := observed(socket, worker, member)
			if cyclic {
				check(connectedGeneration(o, step, true) && o["fallback"] == fallback)
			}
			check(o != nil && o["slot"] == slot && o["trial"] == false && o["target"] == step["target"] && o["hdmi"] == "enabled" && o["handoff"] == "")
			recordBoot("source", source)
			sig := read(str(step["signature"]))
			check(id(sig) == step["signature_digest"])
			uploadFile(socket, worker, member, str(o["boot"]), str(step["target"]), str(step["file"]), sig, str(step["archive"]))
			if !followRelease(socket, worker, member, step, source, attempt, nil) {
				break
			}
		}
		fallback = slot
		slot = str(step["target"])
	}
}

func followRelease(socket, worker, member string, s, source obj, attempt uint64, journal *progress) bool {
	start := source["observation"].(obj)
	phase := uint64(1)
	deadline := time.Now().Add(35 * time.Minute)
	var trial string
	var stable time.Time
	var normal normalWindow
	var trialSession uint64
	var passed bool
	if journal != nil {
		phase, trial, trialSession, passed = journal.Phase, journal.Trial, journal.Session, journal.Selector
		deadline = time.Unix(journal.Deadline, 0)
	}
	record := func(label string, r obj) {
		if journal != nil {
			journal.Phase, journal.Trial, journal.Session, journal.Selector = phase, trial, trialSession, passed
			journal.checkpoint(label, r)
		}
		recordBoot(label, r)
	}
	for time.Now().Before(deadline) {
		time.Sleep(3 * time.Second)
		r, o := observed(socket, worker, member)
		if o == nil {
			stable = time.Time{}
			normal = normalWindow{}
			continue
		}
		if journal != nil {
			check(r["release_claim"] == journal.Claim)
		}
		boot := str(o["boot"])
		if s["release_id"] != nil {
			if o["online"] != true {
				stable = time.Time{}
				normal = normalWindow{}
				continue
			}
			if o["slot"] == s["target"] {
				check(connectedGeneration(o, s, false) && o["fallback"] == start["slot"])
			} else {
				check(connectedGeneration(o, s, true))
			}
		}
		gen := num(r["session_generation"])
		if boot == start["boot"] {
			if phase == 1 && o["handoff"] != "" {
				phase = mncsStep(15, phase, 1, bit(o["archive"] == s["archive"] && o["handoff"] == s["signature_digest"]), 0, 0)
				check(phase == 2)
				record("delivered", r)
			}
			continue
		}
		if o["trial"] == true {
			check(o["slot"] == s["target"] && o["archive"] == s["archive"] && o["promotion"] == promotionSchema)
			if phase == 2 {
				phase = mncsStep(15, phase, 2, bit(gen > num(source["session_generation"])), 0, 0)
				check(phase == 3)
				trial = boot
				trialSession = gen
				record("trial", r)
			}
			check(boot == trial)
			if phase == 3 {
				if !displayOK(o, s) || o["hdmi"] != "enabled" || gen != trialSession {
					stable = time.Time{}
					normal = normalWindow{}
					trialSession = gen
					continue
				}
				if stable.IsZero() {
					stable = time.Now()
				}
				if mncsStep(15, phase, 2, 1, uint64(time.Since(stable)/time.Second), 0) != 4 {
					continue
				}
				sig := read(str(s["approval"]))
				check(id(sig) == s["approval_digest"])
				reply := operatorRPC(socket, "worker.release.approve", obj{"schema_version": promotionSchema, "worker_id": worker, "membership_id": member, "slot": s["target"], "boot": trial, "archive": s["archive"], "signature": string(sig)})
				check(reply["boot"] == trial && reply["approval"] == s["approval_digest"])
				phase = 4
				record("authorized", r)
			}
			if phase == 4 && o["checked"] == s["target"] {
				phase = mncsStep(15, phase, 2, bit(o["approval"] == s["approval_digest"]), 0, 1)
				check(phase == 5)
				record("checked", r)
			}
			if phase == 5 && !passed && o["promoted"] == s["target"] {
				passed = true
				record("selector", r)
			}
			continue
		}
		if o["trial"] == false && o["slot"] == start["slot"] && o["archive"] == s["archive"] && o["handoff"] == "" && gen > num(source["session_generation"]) && mncsStep(16, phase, 4, bit(o["target"] == s["target"]), attempt, bit(passed)) == 1 {
			if o["hdmi"] != "enabled" {
				continue
			}
			record("retry", r)
			return true
		}
		check(phase == 5 && boot != trial && gen > trialSession && o["trial"] == false && o["handoff"] == "")
		if o["hdmi"] != "enabled" || (o["slot"] == s["target"] && !displayOK(o, s)) {
			normal = normalWindow{}
			continue
		}
		if o["slot"] == start["slot"] {
			check(mncsStep(15, phase, 4, bit(!passed), 0, 0) == 7)
			record("rollback", r)
			check(s["expect"] == "rollback")
			return false
		}
		if _, required := s["display_image"]; required {
			d := o["display"].(obj)
			if !normal.observe(boot, gen, num(d["screen"]), num(d["frames"]), time.Now()) {
				continue
			}
		}
		check(mncsStep(15, phase, 3, bit(o["slot"] == s["target"] && o["archive"] == s["archive"]), 0, bit(passed)) == 6)
		record("promoted", r)
		check(s["expect"] == "promote")
		return false
	}
	panic("rollout observation deadline")
}

type normalWindow struct {
	boot                  string
	gen, pid, first, last uint64
	since                 time.Time
}

func (v *normalWindow) observe(boot string, gen, pid, seq uint64, now time.Time) bool {
	if v.boot != boot || v.gen != gen || v.pid != pid || seq < v.last || v.since.IsZero() {
		*v = normalWindow{boot, gen, pid, seq, seq, now}
		return false
	}
	v.last = seq
	return mncsStep(22, 5, 1, bit(pid > 1 && gen > 0 && !now.Before(v.since)), uint64(now.Sub(v.since)/time.Second), seq-v.first) == 1
}
