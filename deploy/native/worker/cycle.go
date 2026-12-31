package main

import (
	"os"
	"time"
)

var lastPulse time.Time

// Only a validated heartbeat acknowledgement reaches this binding.
// The volatile marker suppresses startup repair even during long jobs.
var acknowledged bool

// A validated command owns this synchronous session until the reply.
// Do not present that gap as a network failure or forge a heartbeat.
func noteCommand() {
	if cfg.Cycle {
		const path = "/run/mncs-fabric-live"
		if _, e := os.Stat(path); e == nil {
			if os.WriteFile(path, []byte("2\n"), 0644) == nil {
				lastPulse = time.Time{}
			}
		}
	}
}
func noteConnection() {
	if cfg.Cycle && time.Since(lastPulse) >= 6*time.Second {
		if _, err := os.Stat("/run/mncs-fabric-live"); err == nil {
			if os.WriteFile("/run/mncs-fabric-live", []byte("1\n"), 0644) == nil {
				lastPulse = time.Now()
			}
		}
	}
	if !cfg.Cycle || acknowledged {
		return
	}
	boot := observationText("/proc/sys/kernel/random/boot_id")
	if len(boot) != 36 {
		return
	}
	writeReleaseFile(mailbox, "online", []byte(boot+"\n"))
	acknowledged = true
}

func reportCycle(o obj) {
	intent, err := os.ReadFile("/etc/mncs-promotion.intent")
	if err != nil || len(intent) == 0 || len(intent) > 1024 {
		return
	}
	o["release_id"] = id(intent)
	// These files belong to the immutable Linux root. Report separately
	// from the signed intent so the follower can compare both observations.
	if src := observationText("/etc/mncs-source.sha256"); validID(src) {
		if helper, err := os.ReadFile("/opt/g/reconnect"); err == nil && len(helper) == 2048 {
			o["source_digest"] = src
			o["reconnect_digest"] = id(helper)
		}
	}
	o["fallback"] = observationText("/etc/mncs-fallback")
	o["repair_boot"] = observationText("/run/mncs-repair")
	o["reboot_from"] = observationText("/var/lib/mncs-reboot-from")
	o["outage_boot"] = observationText("/var/lib/mncs-outage")
	o["online"] = acknowledged
}

func cyclePlan(plan obj, steps []any) bool {
	if plan["schema_version"] != "mncs-fabric.cycle.v1" {
		return false
	}
	active, previous := str(plan["start"]), str(plan["fallback"])
	release := str(plan["start_id"])
	seen := map[string]bool{release: true}
	for _, v := range steps {
		s := v.(obj)
		target, next := str(s["target"]), str(s["release_id"])
		// The package also binds this transition to the signed source firmware.
		ok := len(next) == 71 && len(release) == 71 && !seen[next] && s["source_id"] == release && active != previous
		if mncsStep(17, bit(active == target), bit(previous == target), bit(ok), 0, 0) != 1 {
			return false
		}
		seen[next] = true
		previous, active, release = active, target, next
	}
	return true
}
func connectedGeneration(o obj, step obj, source bool) bool {
	online := bit(o["online"] == true)
	if step["release_id"] == nil {
		return mncsStep(20, 0, online, 1, 0, 0) == 1
	}
	if source {
		return mncsStep(20, 1, online, 1, bit(o["release_id"] == step["source_id"]),
			bit(o["fallback"] == step["target"])) == 1
	}
	return mncsStep(20, 2, online, 1, bit(o["release_id"] == step["release_id"]),
		bit(measuredBuild(o, step))) == 1
}
