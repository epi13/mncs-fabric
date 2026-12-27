package main

import (
	"bytes"
	"os"
	"testing"
)

func reject(t *testing.T, f func()) {
	t.Helper()
	defer func() {
		if recover() == nil {
			t.Error("accepted unsafe input")
		}
	}()
	f()
}
func TestRefusals(t *testing.T) {
	for _, s := range []string{"../escape", "a/../b", "/abs", "a\\b", "c:attack", "a.", "."} {
		reject(t, func() { local(s) })
	}
	for _, v := range [][6]uint64{{1, 1, 0, 1, 2097153, 1}, {2, 2, 5, 1, 0, 0}, {2, 1, 8, 1, 0, 0}, {3, 0, 1, 1, 1, 32769}, {4, 1, 0, 1, 1, 1}, {5, 2, 2, 1, 1, 2}, {6, 1, 1, 1, 1, 1}, {8, 1, 2, 1, 1, 2}, {9, 1, 2, 1, 0, 0}} {
		if mncsStep(v[0], v[1], v[2], v[3], v[4], v[5]) != 0 {
			t.Fatal(v)
		}
	}
}
func TestBinding(t *testing.T) {
	cfg.State = t.TempDir()
	v := envelope("dispatch.request", "request", "job", obj{})
	validate(v)
	v["job_id"] = "rebound"
	reject(t, func() { validate(v) })
	b := []byte("durable")
	save(path("test"), b)
	f, e := os.Stat(path("test"))
	if e != nil || f.Mode().Perm() != 0600 || !bytes.Equal(b, read(path("test"))) {
		t.Fatal("state publication")
	}
}
