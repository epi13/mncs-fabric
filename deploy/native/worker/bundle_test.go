package main

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"testing"
)

func TestBundleBinding(t *testing.T) {
	cfg.State = t.TempDir()
	var buf bytes.Buffer
	z := zip.NewWriter(&buf)
	script := []byte("print(42)")
	m := obj{"entries": []obj{{"path": "check.py", "identity": raw(id(script)), "size_bytes": len(script), "mode": "0644"}}}
	m["bundle_identity"] = raw(digest(m))
	for _, k := range []string{"check.py", "manifest.json"} {
		f, e := z.Create(k)
		must(e)
		b := script
		if k == "manifest.json" {
			b = encode(m)
		}
		_, e = f.Write(b)
		must(e)
	}
	must(z.Close())
	p := parse(encode(obj{"transfer_id": "test", "transfer_schema": "mncs-fabric.bundle-transfer.v0.1", "archive_identity": id(buf.Bytes()), "bundle_identity": m["bundle_identity"], "chunk_bytes": 32768, "chunk_count": 1, "total_bytes": buf.Len()}))
	if bundle(2, p)["status"] != "TRANSFER_REQUIRED" {
		t.Fatal("cache")
	}
	chunk := func(i int) obj {
		q := parse(encode(p))
		q["sequence"] = parse(encode(obj{"i": i}))["i"]
		q["data"] = base64.StdEncoding.EncodeToString(buf.Bytes())
		return q
	}
	reject(t, func() { bundle(4, p) })
	reject(t, func() { bundle(3, chunk(1)) })
	bundle(3, chunk(0))
	reject(t, func() { bundle(3, chunk(0)) })
	bundle(4, p)
	if bundle(2, p)["status"] != "ALREADY_PRESENT" {
		t.Fatal("cache miss")
	}
	p["bundle_identity"] = raw(id(nil))
	reject(t, func() { bundle(2, p) })
	reject(t, func() { unpack([]byte("corrupt"), p, "") })
}
