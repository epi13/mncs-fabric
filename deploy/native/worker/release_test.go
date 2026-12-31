package main

import (
	"bytes"
	"encoding/base64"
	"os"
	"testing"
)

func TestReleaseResumeAndIntegrity(t *testing.T) {
	dir, box := t.TempDir(), t.TempDir()
	old := handed
	handed = ""
	defer func() { handed = old }()
	cur := obj{"boot": "one", "stage": 40, "membership_id": "member", "slot": "fallback", "target": "candidate", "trial": false}
	data := bytes.Repeat([]byte{7}, windowBytes+37)
	sig := "-----BEGIN SSH SIGNATURE-----\nopaque\n-----END SSH SIGNATURE-----\n"
	offer := func(seq int, b []byte) obj {
		return parse(encode(obj{"schema_version": releaseSchema, "boot": "one", "target": "candidate", "membership_id": "member", "archive": id(data), "signature": sig, "total": len(data), "seq": seq, "data": base64.StdEncoding.EncodeToString(b)}))
	}
	sendPart := func(v obj) bool { return writeWindow(dir, box, v, 2, cur) }
	first, last := offer(0, data[:windowBytes]), offer(8, data[windowBytes:])
	if sendPart(last) || sendPart(offer(0, data[:40])) {
		t.Fatal("gap or short window")
	}
	for _, k := range []string{"membership_id", "boot", "target", "schema_version"} {
		bad := offer(0, data[:windowBytes])
		bad[k] = "other"
		if sendPart(bad) {
			t.Fatal(k)
		}
	}
	cur["trial"] = true
	if sendPart(first) {
		t.Fatal("trial")
	}
	cur["trial"] = false
	if !sendPart(first) || sendPart(first) {
		t.Fatal("replay")
	}
	if _, e := os.Stat(box + "/signature"); !os.IsNotExist(e) {
		t.Fatal("early publish")
	}
	f, e := os.OpenFile(dir+"/payload", os.O_APPEND|os.O_WRONLY, 0)
	must(e)
	_, e = f.Write([]byte("torn"))
	must(e)
	must(f.Close())
	if h, n := streamProgress(dir); h != id(data) || n != 8 {
		t.Fatal("resume")
	}
	if sendPart(offer(8, make([]byte, 37))) || handed != "" {
		t.Fatal("digest mismatch")
	}
	if !sendPart(first) || !sendPart(last) || handed != id([]byte(sig)) || !bytes.Equal(read(dir+"/payload"), data) || string(read(box+"/signature")) != sig {
		t.Fatal("handoff")
	}
}

func TestPromotionBinding(t *testing.T) {
	cur := obj{"membership_id": "member", "boot": "trial", "slot": "candidate", "archive": "archive", "hdmi": "enabled", "stage": 40}
	p := obj{"membership_id": "member", "boot": "trial", "slot": "candidate", "archive": "archive", "signature": "opaque", "schema_version": promotionSchema}
	if !promotionBound(p, cur) {
		t.Fatal("denied bound trial")
	}
	for _, k := range []string{"membership_id", "boot", "slot", "archive", "schema_version"} {
		old := p[k]
		p[k] = "other"
		if promotionBound(p, cur) {
			t.Fatal(k)
		}
		p[k] = old
	}
	cur["hdmi"] = "disabled"
	if promotionBound(p, cur) {
		t.Fatal("missing display")
	}
}
