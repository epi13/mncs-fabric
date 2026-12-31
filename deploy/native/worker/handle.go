package main

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"time"
)

var node obj
var pythonID string
var gen10Root string

func initHost() {
	self, e := os.Executable()
	must(e)
	tools := obj{}
	for _, k := range []string{"go", "gcc", "clang", "git", "cmake", "make", "bwrap", "nvidia-smi", "ollama", "mncs"} {
		if p, e := exec.LookPath(k); e == nil {
			tools[k] = p
		}
	}
	if runtime.GOOS == "windows" {
		gen10Root = windowsGen10(os.Getenv("LOCALAPPDATA"))
		if gen10Root != "" {
			tools["mncs-gen10"] = filepath.Join(gen10Root, "bin", "mncs-gen10.exe")
		}
	} else {
		gen10Root = unixGen10("/usr/local/lib/mncs-gen10", os.Getenv("HOME"), cfg.Containment == "required")
		if gen10Root != "" {
			tools["mncs-gen10"] = filepath.Join(gen10Root, "bin", "mncs-gen10")
		}
	}
	arch := runtime.GOARCH
	if arch == "amd64" {
		arch = "x86_64"
	}
	node = obj{"machine_label": cfg.Worker, "os": runtime.GOOS, "architecture": arch, "cpu_count": runtime.NumCPU(), "tools": tools, "native_worker_identity": id(read(self)), "go_version": runtime.Version(), "containment": cfg.Containment}
	if cfg.Python != "" {
		v, e := exec.Command(cfg.Python, "-I", "--version").CombinedOutput()
		must(e)
		pythonID = id(read(cfg.Python))
		node["python_version"] = strings.TrimSpace(strings.TrimPrefix(string(v), "Python "))
		node["python_executable"] = cfg.Python
		node["python_identity"] = pythonID
	}
	if runtime.GOOS != "windows" {
		if b, e := exec.Command("/usr/bin/uname", "-r").Output(); e == nil {
			node["os_release"] = strings.TrimSpace(string(b))
		}
	}
	node["node_fingerprint"] = digest(node)
	signed(node, "record_id")
}
func memory() uint64 {
	var n uint64
	if b, e := os.ReadFile("/proc/meminfo"); e == nil {
		for _, s := range strings.Split(string(b), "\n") {
			if _, e := fmt.Sscanf(s, "MemAvailable: %d kB", &n); e == nil {
				return n * 1024
			}
		}
	}
	return 0
}
func describe() obj {
	snap := obj{"worker_identity": cfg.Worker, "captured_at": stamp(time.Now()), "architecture": node["architecture"], "accelerators": []any{}}
	if n := memory(); n > 0 {
		snap["host_memory_available_bytes"] = n
	}
	desc := obj{"worker_identity": cfg.Worker, "worker_service_version": version, "node": node, "resource_snapshot": signed(snap, "resource_snapshot_identity")}
	if credential != nil {
		desc["leaf"] = credential
	}
	if gen := generationObservation(); gen != nil {
		desc["os_generation"] = gen
	}
	return signed(desc, "description_identity")
}

var commands = map[string]uint64{"worker.describe.request": 1, "bundle.offer": 2, "bundle.chunk": 3, "bundle.commit": 4, "dispatch.request": 5, "worker.certify.request": 6, "worker.management.request": 7}

func handle(v obj) obj {
	p := v["payload"].(obj)
	rid, job := str(v["request_id"]), str(v["job_id"])
	k := mncsStep(2, mode, commands[str(v["message_type"])], 1, 0, 0)
	var out obj
	var kind string
	switch k {
	case 1:
		kind = "worker.describe.result"
		out = obj{"description": describe()}
	case 2, 3, 4:
		kind = "bundle.response"
		out = bundle(k, p)
	case 5:
		kind = "execution.result"
		out = execute(rid, job, p)
	case 6:
		kind = "worker.certify.result"
		profiles := p["profiles"].([]any)
		inv := signed(obj{"worker_identity": cfg.Worker, "node": node, "fabric": obj{"worker_version": version}, "observed_at": stamp(time.Now())}, "inventory_identity")
		status := "NOT_CERTIFIED"
		self, e := os.Executable()
		must(e)
		if len(profiles) == 0 && id(read(self)) == node["native_worker_identity"] && mncsStep(1, 1, 0, 1, 0, 1) == 0 && (cfg.Python == "" || exec.Command(cfg.Python, "-I", "--version").Run() == nil) {
			status = "CERTIFIED"
		}
		out = obj{"inventory": inv, "certification": signed(obj{"worker_identity": cfg.Worker, "profiles": profiles, "disposition": status, "inventory_identity": inv["inventory_identity"]}, "certification_identity")}
	case 7:
		kind = "worker.management.result"
		action := map[string]uint64{"status": 1, "drain": 2, "resume": 3, "quarantine": 4}[str(p["command"])]
		next := mncsStep(7, mode, action, 1, 0, 0)
		check(next != 0)
		if next != mode {
			save(path("mode"), []byte{byte(next)})
			mode = next
		}
		out = obj{"state": signed(obj{"worker_identity": cfg.Worker, "state": []string{"", "READY", "MAINTENANCE", "QUARANTINED"}[mode]}, "management_state_identity")}
	default:
		panic("refused command")
	}
	return envelope(kind, rid, job, out)
}
