package main

import (
	"archive/zip"
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"io"
	"os"
	"path/filepath"
	"strings"
)

func path(k string) string { return filepath.Join(cfg.State, k) }
func save(name string, data []byte) {
	f, e := os.CreateTemp(cfg.State, "pending")
	must(e)
	defer os.Remove(f.Name())
	defer f.Close()
	_, e = f.Write(data)
	must(e)
	must(f.Sync())
	must(f.Close())
	must(os.Rename(f.Name(), name))
}
func archive(p obj) string {
	a := raw(p["archive_identity"])
	b, e := hex.DecodeString(a)
	must(e)
	check(len(b) == 32 && p["archive_identity"] == "sha256:"+a)
	return path(a + ".zip")
}
func local(s string) string {
	check(filepath.IsLocal(s) && filepath.ToSlash(filepath.Clean(s)) == s && !strings.ContainsAny(s, "\\:") && s != ".")
	for _, part := range strings.Split(s, "/") {
		check(strings.TrimRight(part, " .") == part)
	}
	return filepath.FromSlash(s)
}
func unpack(data []byte, p obj, dir string) map[string][]byte {
	check(id(data) == p["archive_identity"])
	z, e := zip.NewReader(bytes.NewReader(data), int64(len(data)))
	must(e)
	check(len(z.File) <= 4097)
	files := map[string][]byte{}
	seen := map[string]bool{}
	left := int64(64 << 20)
	for _, f := range z.File {
		k := strings.ToLower(f.Name)
		check(!seen[k] && f.Mode().IsRegular())
		seen[k] = true
		local(f.Name)
		r, e := f.Open()
		must(e)
		b, e := io.ReadAll(io.LimitReader(r, left+1))
		r.Close()
		must(e)
		left -= int64(len(b))
		check(left >= 0)
		files[f.Name] = b
	}
	m := parse(files["manifest.json"])
	delete(files, "manifest.json")
	check(m["bundle_identity"] == p["bundle_identity"])
	delete(m, "bundle_identity")
	check(raw(digest(m)) == p["bundle_identity"])
	entries := m["entries"].([]any)
	check(len(entries) == len(files))
	used := map[string]bool{}
	for _, v := range entries {
		a := v.(obj)
		s := str(a["path"])
		b, ok := files[s]
		check(ok && !used[s] && num(a["size_bytes"]) == uint64(len(b)) && raw(id(b)) == a["identity"])
		used[s] = true
		perm := os.FileMode(0600)
		if a["mode"] == "0755" {
			perm = 0700
		} else {
			check(a["mode"] == "0644")
		}
		if dir != "" {
			dst := filepath.Join(dir, local(s))
			must(os.MkdirAll(filepath.Dir(dst), 0700))
			must(os.WriteFile(dst, b, perm))
		}
	}
	return files
}

var transfer struct {
	key  string
	seq  uint64
	data []byte
}

func bundle(k uint64, p obj) obj {
	name := archive(p)
	total, block, count := num(p["total_bytes"]), num(p["chunk_bytes"]), num(p["chunk_count"])
	seq, data := p["sequence"], p["data"]
	delete(p, "sequence")
	delete(p, "data")
	key := digest(p)
	out := obj{"transfer_id": str(p["transfer_id"])}
	switch k {
	case 2:
		_, e := os.Stat(name)
		a := mncsStep(3, bit(e == nil), count, bit(p["transfer_schema"] == "mncs-fabric.bundle-transfer.v0.1"), total, block)
		check(a != 0 && (total+block-1)/block == count)
		if a == 2 {
			unpack(read(name), p, "")
			out["status"] = "ALREADY_PRESENT"
		} else {
			transfer.key = key
			transfer.seq = 0
			transfer.data = nil
			out["status"] = "TRANSFER_REQUIRED"
		}
	case 3:
		b, e := base64.StdEncoding.Strict().DecodeString(str(data))
		must(e)
		check(mncsStep(4, transfer.seq, num(seq), bit(key == transfer.key), uint64(len(b)), min(block, total-uint64(len(transfer.data)))) == 1)
		transfer.seq++
		transfer.data = append(transfer.data, b...)
		out["status"] = "ACCEPTED"
	case 4:
		check(mncsStep(5, transfer.seq, count, bit(key == transfer.key), uint64(len(transfer.data)), total) == 1)
		unpack(transfer.data, p, "")
		save(name, transfer.data)
		transfer.key = ""
		transfer.data = nil
		out["status"] = "COMMITTED"
	}
	return out
}
