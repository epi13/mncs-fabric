package main

import "testing"

func TestSlotProtectionAndDistinctIncarnations(t *testing.T) {
	a, b, c, d := id([]byte("first")), id([]byte("second")), id([]byte("third")), id([]byte("fourth"))
	plan := obj{"schema_version": "mncs-fabric.cycle.v1", "start": "A", "fallback": "Z", "start_id": a}
	steps := []any{obj{"source_id": a, "release_id": b, "target": "B"}, obj{"source_id": b, "release_id": c, "target": "C"}, obj{"source_id": c, "release_id": d, "target": "A"}}
	if !cyclePlan(plan, steps) {
		t.Fatal("could not recycle third slot")
	}
	for _, bad := range []obj{
		{"source_id": c, "release_id": d, "target": "B"},
		{"source_id": c, "release_id": d, "target": "C"},
		{"source_id": c, "release_id": a, "target": "A"},
		{"source_id": a, "release_id": d, "target": "A"},
	} {
		if cyclePlan(plan, []any{steps[0], steps[1], bad}) {
			t.Fatal("reused protected slot or identity")
		}
	}
	o := obj{"release_id": a, "online": true, "fallback": "C"}
	s := steps[2].(obj)
	if connectedGeneration(o, s, false) {
		t.Fatal("old incarnation")
	}
	o["release_id"] = d
	if !connectedGeneration(o, s, false) {
		t.Fatal("new incarnation")
	}
	o["online"] = false
	if connectedGeneration(o, s, false) {
		t.Fatal("session without an ack")
	}
}
