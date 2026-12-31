package main

// File and frame bindings for the MNCS release reducers. No archive
// extraction, producer keys, mount operations or reboot authority here.
import (
	"crypto/sha256"
	"encoding/base64"
	"fmt"
	"io"
	"os"
	"strings"
)

const releaseSchema = "mncs-fabric.release.v1"
const releaseDir = "/var/lib/mncs-stream"
const recordBytes = 30720
const windowBytes = 8 * recordBytes

func fileDigest(f *os.File) string {
	_, e := f.Seek(0, 0)
	must(e)
	h := sha256.New()
	_, e = io.Copy(h, f)
	must(e)
	return fmt.Sprintf("sha256:%x", h.Sum(nil))
}

// Admin uploads are restartable using the same file and boot tuple.
func uploadRelease(args []string) {
	check(len(args) == 7)
	socket, worker, member, boot, target, path := args[1], args[2], args[3], args[4], args[5], args[6]
	sig, e := io.ReadAll(io.LimitReader(os.Stdin, 1025))
	must(e)
	check(len(sig) > 0 && len(sig) <= 1024)
	uploadFile(socket, worker, member, boot, target, path, sig, "")
}
func uploadFile(socket, worker, member, boot, target, path string, sig []byte, expected string) {
	f, e := os.Open(path)
	must(e)
	defer f.Close()
	info, e := f.Stat()
	must(e)
	size := info.Size()
	check(info.Mode().IsRegular() && size > 0 && size <= 268435456)
	archive := fileDigest(f)
	check(expected == "" || archive == expected)
	reply := operatorRPC(socket, "worker.release.begin", obj{"worker_id": worker, "membership_id": member, "boot": boot, "target": target, "schema_version": releaseSchema, "archive": archive, "total": size, "signature": string(sig)})
	seq := num(reply["next_sequence"])
	buf := make([]byte, recordBytes)
	for seq*recordBytes < uint64(size) {
		n, e := f.ReadAt(buf, int64(seq*recordBytes))
		if e != io.EOF {
			must(e)
		}
		check(n > 0)
		reply = operatorRPC(socket, "worker.release.chunk", obj{"worker_id": worker, "boot": boot, "archive": archive, "seq": seq, "data": base64.StdEncoding.EncodeToString(buf[:n])})
		seq++
		check(num(reply["next_sequence"]) == seq)
		if seq%512 == 0 {
			fmt.Fprintln(os.Stderr, "records", seq)
		}
	}
	check(fileDigest(f) == archive)
	fmt.Println(string(encode(obj{"archive": archive, "bytes": size, "records": seq, "signature": id(sig)})))
}

func streamProgress(dir string) (string, uint64) {
	archive := observationText(dir + "/identity")
	fi, e := os.Lstat(dir + "/payload")
	if len(archive) != 71 || e != nil || !fi.Mode().IsRegular() || fi.Size() > 268435456 {
		return "", 0
	}
	// Re-fetch the last window if interrupted before signature handoff.
	n := fi.Size() / windowBytes
	if fi.Size() > 0 && fi.Size()%windowBytes == 0 && observationText(dir+"/total") == fmt.Sprint(fi.Size()) {
		n--
	}
	return archive, uint64(n) * 8
}

func receiveRelease(raw any, phase uint64) bool {
	if !cfg.ReceiveRelease || handed != "" || raw == nil {
		return false
	}
	return writeWindow(releaseDir, mailbox, raw, phase, generationObservation())
}
func writeWindow(dir, box string, raw any, phase uint64, cur obj) bool {
	v, ok := raw.(obj)
	if !ok || len(v) != 9 || cur == nil || cur["trial"] != false || cur["stage"] != 40 || cur["target"] == "" ||
		v["schema_version"] != releaseSchema || v["membership_id"] != cur["membership_id"] ||
		v["boot"] != cur["boot"] || v["target"] != cur["target"] || cur["slot"] == cur["target"] {
		return false
	}
	archive := str(v["archive"])
	sig := str(v["signature"])
	if len(archive) != 71 || !strings.HasPrefix(archive, "sha256:") || len(sig) > 1024 || !strings.HasPrefix(sig, "-----BEGIN SSH SIGNATURE-----\n") || !strings.HasSuffix(sig, "-----END SSH SIGNATURE-----\n") {
		return false
	}
	total, seq := num(v["total"]), num(v["seq"])
	old, next := streamProgress(dir)
	if old != archive {
		next = 0
	}
	if seq != next || seq > 8738 {
		return false
	}
	offset := seq * recordBytes
	data, e := base64.StdEncoding.Strict().DecodeString(str(v["data"]))
	if mncsStep(13, phase, total-offset, bit(e == nil && offset < total), uint64(len(data)), total) != 1 {
		return false
	}
	path := dir + "/payload"
	if offset == 0 {
		writeReleaseFile(dir, "payload", nil)
		writeReleaseFile(dir, "identity", []byte(archive))
		writeReleaseFile(dir, "total", []byte(fmt.Sprint(total)))
	}
	f, e := os.OpenFile(path, os.O_RDWR, 0600)
	must(e)
	defer f.Close()
	must(f.Truncate(int64(offset)))
	_, e = f.WriteAt(data, int64(offset))
	must(e)
	if offset+uint64(len(data)) < total {
		return true
	}
	must(f.Sync())
	if fileDigest(f) != archive {
		must(f.Truncate(0))
		return false
	}
	writeReleaseFile(box, "signature", []byte(sig))
	handed = id([]byte(sig))
	return true
}
func writeReleaseFile(dir, name string, b []byte) {
	f, e := os.CreateTemp(dir, "recv-")
	must(e)
	defer os.Remove(f.Name())
	_, e = f.Write(b)
	if e == nil {
		e = f.Sync()
	}
	ce := f.Close()
	must(e)
	must(ce)
	must(os.Rename(f.Name(), dir+"/"+name))
}
