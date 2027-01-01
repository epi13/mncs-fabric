package main

import "testing"

func TestGraphicsCounters(t *testing.T) {
	raw := "42 9 14 25 3 11 4096 412 12000000 25000 34000 58000 5 22 31 47 10 16"
	m := obj{}
	addGraphics(m, 42, 9, raw, "44 500 8192", 501)
	if m["consumer_write_bytes"] != uint64(8192) || m["scroll_frames"] != uint64(412) || m["render_p95_ms"] != uint64(16) || m["input_p95_ms"] != uint64(25) || m["healthy"] != nil {
		t.Fatal(m)
	}
	for _, s := range []string{raw + " 1", raw[3:], raw[:len(raw)-2] + "-1", ""} {
		m = obj{}
		addGraphics(m, 42, 9, s, "44 500 8192", 530)
		if len(m) != 0 {
			t.Fatal(m)
		}
	}
	m = obj{}
	addGraphics(m, 41, 9, raw, "", 500)
	addGraphics(m, 42, 8, raw, "", 500)
	if len(m) != 0 {
		t.Fatal("stale receipt")
	}
}
