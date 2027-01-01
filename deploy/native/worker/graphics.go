package main

import (
	"strconv"
	"strings"
	"time"
)

// Supplemental, untrusted samples. These fields must never authorize
// promotion, dispatch or a device operation.
func counters(raw string, n int) []uint64 {
	f := strings.Fields(raw)
	if len(f) != n {
		return nil
	}
	values := make([]uint64, n)
	for i, s := range f {
		v, e := strconv.ParseUint(s, 10, 63)
		if e != nil || strconv.FormatUint(v, 10) != s {
			return nil
		}
		values[i] = v
	}
	return values
}
func addGraphics(m obj, screen, inputs uint64, raw, io string, now uint64) {
	if v := counters(io, 3); v != nil && v[0] > 1 && now >= v[1] && now-v[1] < 26 {
		m["consumer_pid"] = v[0]
		m["consumer_io_at"] = v[1]
		m["consumer_write_bytes"] = v[2]
	}
	v := counters(raw, 18)
	if v == nil || v[0] != screen || v[1] != inputs || v[2] > v[3] || v[7] > 2400 || v[8] > 60000000 || v[9] > v[10] || v[10] > v[11] || v[12] > v[7] || v[13] > v[14] || v[14] > v[15] {
		return
	}
	for i, key := range []string{"input_p50_ms", "input_p95_ms", "prepare_ms", "input_render_ms", "desktop_write_bytes"} {
		m[key] = v[i+2]
	}
	if v[7] == 0 || v[8] == 0 {
		return
	}
	for i, key := range []string{"scroll_frames", "scroll_us", "interval_p50_us", "interval_p95_us", "interval_max_us", "over_33ms", "scroll_p50_ms", "scroll_p95_ms", "scroll_max_ms", "compose_p95_ms", "render_p95_ms"} {
		m[key] = v[i+7]
	}
}
func graphicsObservation(m obj, screen, inputs uint64) {
	addGraphics(m, screen, inputs, observationText("/run/mncs-graphics"), observationText("/run/mncs-rolling-io"), uint64(time.Now().Unix()))
}
