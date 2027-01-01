// Portable effect binding for the Gen-10 worker state machine.
package main

import (
	"bytes"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type obj = map[string]any
type config struct {
	Worker, Controller, Address, CA, Cert, Key, Pin, State, Python, Containment string
	RenewalMember                                                               string
	ObserveGeneration                                                           bool
	ReceivePromotion                                                            bool
	Cycle                                                                       bool
	ReceiveRelease                                                              bool
	InstallTarget                                                               string
	Direct                                                                      bool
}

var cfg config
var mode uint64 = 1

const version = "0.3.0-native.1"
const protocol = "mncs-fabric.protocol.v0.1"
const maxFrame = 2097152

func check(ok bool) {
	if !ok {
		panic("invalid or unsupported input")
	}
}
func must(e error) {
	if e != nil {
		panic(e)
	}
}
func read(path string) []byte { b, e := os.ReadFile(path); must(e); return b }
func str(v any) string {
	s, ok := v.(string)
	check(ok && len(s) > 0 && !strings.ContainsRune(s, 0))
	return s
}
func num(v any) uint64 { n, e := v.(json.Number).Int64(); must(e); check(n >= 0); return uint64(n) }
func bit(x bool) uint64 {
	if x {
		return 1
	}
	return 0
}
func encode(v any) []byte {
	var b bytes.Buffer
	e := json.NewEncoder(&b)
	e.SetEscapeHTML(false)
	must(e.Encode(v))
	return bytes.TrimSuffix(b.Bytes(), []byte{10})
}
func parse(data []byte) obj {
	var v obj
	d := json.NewDecoder(bytes.NewReader(data))
	d.UseNumber()
	must(d.Decode(&v))
	check(v != nil)
	return v
}
func id(b []byte) string         { return fmt.Sprintf("sha256:%x", sha256.Sum256(b)) }
func digest(v any) string        { return id(encode(v)) }
func raw(v any) string           { return strings.TrimPrefix(str(v), "sha256:") }
func signed(v obj, k string) obj { v[k] = digest(v); return v }
func verified(v obj, k string) bool {
	old := v[k]
	delete(v, k)
	actual := digest(v)
	v[k] = old
	return old == actual
}
func nonce() string {
	var b [24]byte
	_, e := rand.Read(b[:])
	must(e)
	return hex.EncodeToString(b[:])
}
func stamp(t time.Time) string { return t.UTC().Format("2006-01-02T15:04:05.000000Z") }
func envelope(kind, rid, job string, p obj) obj {
	now := time.Now()
	return signed(obj{"protocol_version": protocol, "controller_id": cfg.Controller, "worker_id": cfg.Worker, "message_type": kind, "request_id": rid, "job_id": job, "nonce": nonce(), "created_at": stamp(now), "expires_at": stamp(now.Add(2 * time.Minute)), "payload": p}, "message_id")
}
func validate(v obj) {
	check(len(v) == 11 && v["protocol_version"] == protocol && v["worker_id"] == cfg.Worker && v["controller_id"] == cfg.Controller && verified(v, "message_id"))
	start, e := time.Parse(time.RFC3339Nano, str(v["created_at"]))
	must(e)
	end, e := time.Parse(time.RFC3339Nano, str(v["expires_at"]))
	must(e)
	check(end.After(start) && end.Sub(start) <= 120*time.Second && time.Now().Before(end) && time.Until(start) < 30*time.Second)
	check(len(str(v["request_id"])) <= 256 && len(str(v["nonce"])) >= 16)
	check(v["payload"].(obj) != nil)
}
func receive(c net.Conn) obj {
	must(c.SetReadDeadline(time.Now().Add(30 * time.Second)))
	var n uint32
	must(binary.Read(c, binary.BigEndian, &n))
	check(mncsStep(1, 1, 0, 1, uint64(n), 30000) == 1)
	b := make([]byte, n)
	_, e := io.ReadFull(c, b)
	must(e)
	v := parse(b)
	check(bytes.Equal(encode(v), b))
	validate(v)
	return v
}
func send(c net.Conn, v obj) {
	must(c.SetWriteDeadline(time.Now().Add(30 * time.Second)))
	b := encode(v)
	check(mncsStep(1, 2, 0, 1, uint64(len(b)), 30000) == 2)
	must(binary.Write(c, binary.BigEndian, uint32(len(b))))
	n, e := c.Write(b)
	must(e)
	check(n == len(b))
}
func trust() *tls.Config {
	roots := x509.NewCertPool()
	check(roots.AppendCertsFromPEM(read(cfg.CA)))
	key, e := tls.LoadX509KeyPair(cfg.Cert, cfg.Key)
	must(e)
	purpose := x509.ExtKeyUsageServerAuth
	t := &tls.Config{Certificates: []tls.Certificate{key}, MinVersion: tls.VersionTLS12, RootCAs: roots, ClientCAs: roots}
	if cfg.Direct {
		purpose = x509.ExtKeyUsageClientAuth
		t.ClientAuth = tls.RequireAndVerifyClientCert
	} else {
		// Identity is a pinned certificate, not a DNS name. Verify the chain and
		// server usage explicitly as well as the exact leaf fingerprint below.
		t.InsecureSkipVerify = true
	}
	t.VerifyConnection = func(s tls.ConnectionState) error {
		if len(s.PeerCertificates) == 0 || id(s.PeerCertificates[0].Raw) != cfg.Pin {
			return errors.New("untrusted peer")
		}
		chain := x509.NewCertPool()
		for _, x := range s.PeerCertificates[1:] {
			chain.AddCert(x)
		}
		_, err := s.PeerCertificates[0].Verify(x509.VerifyOptions{Roots: roots, Intermediates: chain, KeyUsages: []x509.ExtKeyUsage{purpose}})
		return err
	}
	return t
}
func session(c *tls.Conn, t *tls.Config) {
	defer c.Close()
	defer func() {
		if r := recover(); r != nil {
			fmt.Fprintf(os.Stderr, "worker session ended: %T\n", r)
		}
	}()
	must(c.SetDeadline(time.Now().Add(8 * time.Second)))
	must(c.Handshake())
	if cfg.Direct {
		send(c, handle(receive(c)))
		return
	}
	phase := mncsStep(9, 0, 0, 1, 0, 0)
	check(phase == 1)
	send(c, envelope("worker.session.open", "open", "worker-session", obj{"description": describe()}))
	ack := receive(c)
	check(ack["message_type"] == "worker.session.accept" && ack["request_id"] == "open")
	info := ack["payload"].(obj)
	sid := str(info["session_id"])
	gen := num(info["generation"])
	phase = mncsStep(9, phase, 1, 1, 0, 0)
	for phase == 2 {
		send(c, envelope("worker.heartbeat", fmt.Sprint("heartbeat-", gen), "worker-session", obj{"description": describe()}))
		ack = receive(c)
		a := ack["payload"].(obj)
		check(ack["message_type"] == "worker.heartbeat.ack" && a["session_id"] == sid && num(a["generation"]) == gen)
		noteConnection()
		if a["command"] == nil {
			receivePromotion(a["promotion"], phase)
			if receiveRelease(a["release"], phase) {
				continue
			}
			if !cfg.ReceiveRelease {
				stageAuthorization(a["installation"], phase)
			}
			if replaceLeaf(a["leaf"], phase, t) {
				return
			}
			phase = mncsStep(9, phase, 3, 1, 0, 0)
			time.Sleep(2 * time.Second)
			continue
		}
		phase = mncsStep(9, phase, 2, 1, 0, 0)
		check(phase == 3)
		cmd := a["command"].(obj)
		validate(cmd)
		noteCommand()
		send(c, handle(cmd))
		ack = receive(c)
		a = ack["payload"].(obj)
		check(ack["message_type"] == "worker.heartbeat.ack" && a["session_id"] == sid && num(a["generation"]) == gen && a["command"] == nil)
		phase = mncsStep(9, phase, 3, 1, 0, 0)
	}
}
func main() {
	if len(os.Args) > 2 {
		leafRPC(os.Args[1:])
		return
	}
	if len(os.Args) != 2 {
		panic("expected private configuration path")
	}
	must(json.Unmarshal(read(os.Args[1]), &cfg))
	check(cfg.Worker != "" && cfg.Controller != "" && len(cfg.Pin) == 71 && filepath.IsAbs(cfg.State) && (cfg.Python == "" || filepath.IsAbs(cfg.Python)))
	check(cfg.Containment == "required" || cfg.Containment == "compatibility-uncontained")
	must(os.MkdirAll(cfg.State, 0700))
	f, e := os.Lstat(cfg.State)
	must(e)
	check(f.IsDir())
	state := filepath.Join(cfg.State, "mode")
	if b, e := os.ReadFile(state); e == nil {
		check(len(b) == 1 && b[0] >= 1 && b[0] <= 3)
		mode = uint64(b[0])
	} else {
		check(os.IsNotExist(e))
	}
	initHost()
	t := trust()
	if cfg.Direct {
		l, e := net.Listen("tcp", cfg.Address)
		must(e)
		defer l.Close()
		for {
			c, e := l.Accept()
			must(e)
			session(tls.Server(c, t), t)
		}
	}
	for {
		c, e := net.DialTimeout("tcp", cfg.Address, 8*time.Second)
		if e == nil {
			leafObservation(t)
			session(tls.Client(c, t), t)
			if cfg.RenewalMember != "" {
				t = trust()
			}
		}
		time.Sleep(3 * time.Second)
	}
}
