package main

import (
	"bytes"
	"context"
	"crypto/sha256"
	"fmt"
	"hash"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type budget struct {
	sync.Mutex
	left   int
	cancel context.CancelFunc
}
type capture struct {
	b     *budget
	buf   bytes.Buffer
	total int
	h     hash.Hash
}

func (c *capture) Write(p []byte) (int, error) {
	c.b.Lock()
	defer c.b.Unlock()
	c.total += len(p)
	c.h.Write(p)
	n := min(c.b.left, len(p))
	c.buf.Write(p[:n])
	c.b.left -= n
	if n < len(p) {
		c.b.cancel()
	}
	return len(p), nil
}
func (c *capture) report() obj {
	return obj{"captured_utf8": strings.ToValidUTF8(c.buf.String(), "�"), "bytes": c.total, "sha256": fmt.Sprintf("sha256:%x", c.h.Sum(nil)), "truncated": c.total != c.buf.Len()}
}
func capabilities(a any) {
	for _, k := range a.([]any) {
		check(k == "tool:mncs-gen10" && gen10Root != "" || k == "python" && cfg.Python != "" || k == "os."+runtimeOS() || k == "arch."+str(node["architecture"]))
	}
}
func runtimeOS() string { return str(node["os"]) }
func execute(rid, job string, p obj) obj {
	check(verified(p, "request_identity"))
	for _, k := range []string{"runtime_observation", "runtime_capability_observation", "consumer_context", "execution_challenge"} {
		check(p[k] == nil)
	}
	plan, m, ref := p["job_plan"].(obj), p["artifact_manifest"].(obj), p["execution_bundle"].(obj)
	check(job == plan["job_id"] && verified(plan, "job_identity") && verified(m, "manifest_identity") && plan["artifact_manifest_identity"] == m["manifest_identity"])
	timeout, limit := num(plan["timeout_seconds"]), num(plan["output_limit_bytes"])
	key := path(raw(id([]byte(rid))))
	binding := str(p["request_identity"])
	phase := uint64(0)
	if b, e := os.ReadFile(key); e == nil {
		check(string(b) == binding)
		phase = 1
		if _, e = os.Stat(key + ".result"); e == nil {
			phase = 2
		}
	} else {
		check(os.IsNotExist(e))
	}
	a := mncsStep(6, phase, mode, 1, timeout, limit)
	check(a != 0)
	if a == 2 {
		return parse(read(key + ".result"))
	}
	check(plan["network_policy"] == "DECLARED_OFFLINE" && plan["working_directory"] == "." && len(plan["environment"].(obj)) == 0 && len(plan["result_paths"].([]any)) == 0 && limit <= 128<<10)
	capabilities(plan["required_capabilities"])
	out := obj{"execution_bundle": ref}
	if p["placement_request"] != nil {
		q := p["placement_request"].(obj)
		capabilities(q["required_capabilities"])
		var minMem uint64
		if q["minimum_host_memory_bytes"] != nil {
			minMem = num(q["minimum_host_memory_bytes"])
		}
		check(mncsStep(8, 0, num(q["resource_max_age_seconds"]), bit(verified(q, "placement_request_identity") && q["execution_device"] == "cpu" && q["accelerator_backend"] == nil && q["minimum_accelerator_working_bytes"] == nil), memory(), minMem) == 1)
		out["placement_admission"] = signed(obj{"worker_identity": cfg.Worker, "placement_request_identity": q["placement_request_identity"], "disposition": "PASS", "admission_mode": "cpu", "resource_snapshot": describe()["resource_snapshot"]}, "decision_identity")
	}
	dir, e := os.MkdirTemp(cfg.State, "work-")
	must(e)
	defer os.RemoveAll(dir)
	files := unpack(read(archive(ref)), ref, dir)
	entries := m["files"].([]any)
	check(len(files) == len(entries))
	seen := map[string]bool{}
	for _, x := range entries {
		v := x.(obj)
		name := str(v["path"])
		b, ok := files[name]
		check(ok && !seen[name] && id(b) == v["sha256"] && uint64(len(b)) == num(v["size"]))
		seen[name] = true
	}
	argv := plan["argv"].([]any)
	var args []string
	for _, item := range argv {
		args = append(args, str(item))
	}
	check(len(args) >= 2 && args[0] == "@python" && cfg.Python != "" && strings.HasSuffix(args[1], ".py") && !strings.HasPrefix(args[1], "-") && seen[args[1]] && id(read(cfg.Python)) == pythonID)
	args[0] = cfg.Python
	env := []string{"LANG=C.UTF-8", "PYTHONDONTWRITEBYTECODE=1", "HOME=" + dir, "TMPDIR=" + dir}
	if runtimeOS() == "windows" {
		env = append(env, windowsEnvironment(os.Getenv("SystemRoot"), gen10Root, dir)...)
	} else {
		env = append(env, unixEnvironment(gen10Root, dir, cfg.Containment == "required")...)
	}
	if cfg.Containment == "required" {
		b, e := exec.LookPath("bwrap")
		must(e)
		pre := []string{b, "--unshare-all", "--die-with-parent", "--new-session", "--ro-bind", "/usr", "/usr"}
		for _, s := range []string{"/bin", "/lib", "/lib64"} {
			if _, e := os.Stat(s); e == nil {
				pre = append(pre, "--ro-bind", s, s)
			}
		}
		pre = append(pre, "--proc", "/proc", "--dev", "/dev", "--tmpfs", "/tmp", "--bind", dir, "/work", "--chdir", "/work", "--setenv", "HOME", "/work", "--setenv", "TMPDIR", "/tmp", "--")
		args = append(pre, args...)
	}
	f, e := os.OpenFile(key, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
	must(e)
	defer f.Close()
	_, e = f.WriteString(binding)
	must(e)
	must(f.Sync())
	must(f.Close())
	if runtimeOS() != "windows" {
		d, e := os.Open(cfg.State)
		must(e)
		defer d.Close()
		must(d.Sync())
	}
	start := time.Now()
	ctx, cancel := context.WithTimeout(context.Background(), time.Duration(timeout)*time.Second)
	defer cancel()
	budget := &budget{left: int(limit), cancel: cancel}
	stdout, stderr := &capture{b: budget, h: sha256.New()}, &capture{b: budget, h: sha256.New()}
	cmd := exec.CommandContext(ctx, args[0], args[1:]...)
	cmd.Dir = dir
	cmd.Env = env
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	cmd.WaitDelay = time.Second
	err := cmd.Run()
	end := time.Now()
	code := -1
	if cmd.ProcessState != nil {
		code = cmd.ProcessState.ExitCode()
	}
	outcome := []string{"", "PASS", "FAIL", "ERROR"}[mncsStep(10, bit(ctx.Err() != nil), bit(err != nil), 1, uint64(stdout.total+stderr.total), limit)]
	rec := signed(obj{"schema_version": "mncs-fabric.native-execution.v1", "worker_identity": cfg.Worker, "node": node, "job_identity": plan["job_identity"], "artifact_manifest_identity": m["manifest_identity"], "argv": argv, "resolved_executable": filepath.Base(cfg.Python), "resolved_executable_identity": pythonID, "started_at": stamp(start), "ended_at": stamp(end), "timeout_seconds": timeout, "output_limit_bytes": limit, "containment": cfg.Containment, "exit_code": code, "outcome": outcome, "stdout": stdout.report(), "stderr": stderr.report()}, "record_id")
	out["record"] = rec
	out["result_identity"] = rec["record_id"]
	receipt := receiptFor(rec, ref, plan, out, start, end, stdout, stderr)
	receipt["receipt_identity"] = raw(digest(receipt))
	out["receipt"] = receipt
	save(key+".result", encode(out))
	return out
}
