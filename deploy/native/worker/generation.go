package main

// Linux observation and mailbox binding. The unprivileged worker never
// mounts media, invokes an updater, selects a path from a message or reboots.
import (
	"bytes"
	"encoding/json"
	"os"
	"runtime"
	"strings"
)

const generationSchema = "mncs-fabric.generation.v1"
const mailbox = "/run/mg"

var handed string

func observationText(name string) string {
	b, err := os.ReadFile(name)
	if err != nil || len(b) > 4096 {
		return ""
	}
	return strings.TrimSpace(string(b))
}
func generationObservation() obj {
	if runtime.GOOS != "linux" || cfg.Direct || !cfg.ObserveGeneration || cfg.RenewalMember == "" {
		return nil
	}
	boot := observationText("/proc/sys/kernel/random/boot_id")
	slot := observationText("/etc/mncs-generation")
	backing := observationText("/sys/block/loop0/loop/backing_file")
	cmd := strings.Fields(observationText("/proc/cmdline"))
	var trial, selected bool
	for _, flag := range cmd {
		trial = trial || flag == "mncs_trial"
		selected = selected || flag == "mncs_generation="+slot
	}
	var init struct {
		Boot  string
		Stage int
	}
	if json.Unmarshal([]byte(observationText("/run/mncs-init.json")), &init) != nil || init.Boot != boot || len(boot) != 36 || slot == "" || !selected || backing != "/var/lib/mncs-alpine/"+slot+"/root.img" {
		return nil
	}
	ob := obj{"schema_version": generationSchema, "membership_id": cfg.RenewalMember,
		"boot": boot, "slot": slot, "backing": backing, "trial": trial, "stage": init.Stage,
		"target": cfg.InstallTarget, "handoff": handed, "hdmi": observationText("/sys/class/drm/card0-HDMI-A-1/enabled")}
	if cfg.Cycle {
		reportCycle(ob)
		if validID(observationText("/etc/mncs-display.sha256")) {
			ob["display"] = displayObservation(boot)
		}
	}
	if cfg.ReceivePromotion {
		ob["promotion"] = promotionSchema
		ob["approval"] = approved
		ob["checked"] = observationText("/run/mncs-checked")
		ob["promoted"] = observationText("/run/mncs-promoted")
	}
	if cfg.ReceiveRelease {
		ob["receiver"] = releaseSchema
		ob["archive"], ob["next"] = streamProgress(releaseDir)
	}
	return ob
}
func stageAuthorization(raw any, phase uint64) {
	if raw == nil || handed != "" {
		return
	}
	v, ok := raw.(obj)
	current := generationObservation()
	if !ok || len(v) != 5 || current == nil {
		return
	}
	sig, ok := v["signature"].(string)
	bound := ok && v["schema_version"] == generationSchema && v["membership_id"] == cfg.RenewalMember &&
		v["boot"] == current["boot"] && v["target"] == cfg.InstallTarget && cfg.InstallTarget != "" &&
		current["stage"] == 40 && current["slot"] != cfg.InstallTarget && strings.HasPrefix(sig, "-----BEGIN SSH SIGNATURE-----\n") && strings.HasSuffix(sig, "-----END SSH SIGNATURE-----\n")
	if mncsStep(12, phase, bit(bound), 1, uint64(len(sig)), bit(current["trial"] == true)) != 1 {
		return
	}
	f, err := os.CreateTemp(mailbox, "pending-")
	if err != nil {
		return
	}
	defer os.Remove(f.Name())
	_, err = bytes.NewBufferString(sig).WriteTo(f)
	if closeErr := f.Close(); err != nil || closeErr != nil {
		return
	}
	if os.Rename(f.Name(), mailbox+"/signature") == nil {
		handed = id([]byte(sig))
	}
}
