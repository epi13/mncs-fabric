package main

import "time"

func receiptFor(rec, ref, plan, out obj, start, end time.Time, stdout, stderr *capture) obj {
	limit := num(plan["output_limit_bytes"])
	hit := uint64(stdout.total+stderr.total) > limit
	category := "completed"
	status := rec["outcome"]
	var observed any
	if hit {
		category = "output-limit"
		status = "UNKNOWN"
	} else if status == "FAIL" {
		category = "nonzero-exit"
	} else if status == "ERROR" {
		status = "UNKNOWN"
		category = "unknown"
		if end.Sub(start) >= time.Duration(num(plan["timeout_seconds"]))*time.Second {
			category = "timeout"
			observed = plan["timeout_seconds"]
		}
	}
	stream := func(c *capture) obj {
		return obj{"complete_sha256": raw(c.report()["sha256"]), "retained_sha256": nil, "total_bytes": c.total, "retained_bytes": c.buf.Len(), "truncated": c.total != c.buf.Len(), "limit_bytes": limit, "limit_hit": c.total != c.buf.Len()}
	}
	bounds := obj{}
	for _, k := range []string{"conformance", "correctness", "security", "sandbox", "independence", "protected_custody", "promotion"} {
		bounds[k] = "not-asserted"
	}
	runner := "mncs-fabric-worker-" + cfg.Worker
	duration := float64(end.Sub(start).Microseconds()) / 1e6
	var placement any
	if a, ok := out["placement_admission"].(obj); ok {
		placement = signed(obj{"schema_version": "mncs-fabric.placement-reference.v0.1", "admission_decision_identity": a["decision_identity"], "admission_mode": "cpu", "placement_observation_identity": nil, "placement_request_identity": a["placement_request_identity"], "resource_snapshot_identity": a["resource_snapshot"].(obj)["resource_snapshot_identity"]}, "reference_identity")
	}
	return obj{"schema_version": "0.1-experimental", "record_type": "mncs-execution-receipt", "record_id": "fabric-execution-" + raw(rec["record_id"]),
		"subject":                  obj{"family": "MNCS", "kind": "development-record", "canonical_sha256": raw(plan["candidate_identity"]), "candidate_id": "candidate-" + raw(plan["candidate_identity"]), "record_id": "fabric-job-" + raw(plan["job_identity"])},
		"bundle":                   obj{"test_bundle_identity": ref["bundle_identity"], "harness_identity": raw(rec["resolved_executable_identity"]), "input_snapshot_identity": nil},
		"runner":                   obj{"runner_identity": runner, "runner_version": version, "executable_identity": raw(rec["resolved_executable_identity"]), "runtime_identity": "runtime-" + raw(rec["resolved_executable_identity"]), "command_identity": raw(digest(plan["argv"]))},
		"environment":              obj{"environment_identity": "environment-" + raw(node["record_id"])},
		"policy":                   obj{"execution_policy_identity": raw(digest(plan)), "placement_policy_identity": nil, "requested_limits": []obj{{"resource": "timeout", "unit": "seconds", "value": plan["timeout_seconds"]}}, "result_semantics": "Process exit and bounded output only."},
		"challenge":                obj{"nonce": "fabric-" + nonce(), "issued_at": stamp(start), "expires_at": stamp(start.Add(time.Duration(num(plan["timeout_seconds"])+3600) * time.Second))},
		"request":                  obj{"status": "accepted", "observed_at": stamp(start)},
		"lifecycle":                obj{"started_at": stamp(start), "ended_at": stamp(end), "duration_seconds": duration, "termination_category": category},
		"process":                  obj{"exit_code": rec["exit_code"], "signal": nil, "harness_status": status, "result_identity": nil},
		"termination_observations": obj{"timeout_seconds": observed, "resource_name": nil}, "streams": obj{"stdout": stream(stdout), "stderr": stream(stderr)},
		"aggregate_output": obj{"total_bytes": stdout.total + stderr.total, "retained_bytes": stdout.buf.Len() + stderr.buf.Len(), "limit_bytes": limit, "limit_hit": hit},
		"artifacts":        []any{}, "resources": []obj{{"metric": "wall-duration", "value": duration, "unit": "seconds", "source_identity": runner, "phase": "whole-execution"}},
		"enforcement": obj{"command_binding": "enforced", "environment_binding": "unknown", "filesystem_restriction": "unknown", "network_restriction": "unknown", "process_restriction": "unknown", "resource_limits": "unknown", "test_bundle_integrity": "enforced", "result_integrity": "unknown"},
		"placement":   obj{"execution_placement_reference": placement}, "claim_boundary": bounds,
		"extensions": obj{"mncs-fabric:node-label": cfg.Worker, "mncs-fabric:execution-outcome": status, "mncs-fabric:execution-record-identity": rec["record_id"], "mncs-fabric:archive-identity": ref["archive_identity"]}}
}
