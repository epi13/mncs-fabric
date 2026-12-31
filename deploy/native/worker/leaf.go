package main

// Binding for the platform TLS, file and clock effects. No certificate
// supplied by a peer selects the trust roots, key path or service identity.
import (
	"bytes"
	"crypto/tls"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"runtime"
)

const leafSchema = "mncs-fabric.leaf.v1"

var credential obj

func leafObservation(t *tls.Config) {
	if cfg.RenewalMember == "" {
		return
	}
	check(!cfg.Direct && runtime.GOOS == "linux" && filepath.IsAbs(cfg.Cert))
	rawDER := t.Certificates[0].Certificate[0]
	leaf, e := x509.ParseCertificate(rawDER)
	must(e)
	credential = obj{"schema_version": leafSchema, "membership_id": cfg.RenewalMember,
		"fingerprint": id(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: rawDER})),
		"expires":     leaf.NotAfter.Unix(), "pid": os.Getpid()}
}

// The rendezvous loop is serial. A command result must be acknowledged
// before the next idle heartbeat can reach this binding.
func replaceLeaf(v any, phase uint64, t *tls.Config) bool {
	offer, ok := v.(obj)
	if !ok || len(offer) != 3 || cfg.RenewalMember == "" || offer["schema_version"] != leafSchema || offer["membership_id"] != cfg.RenewalMember {
		return false
	}
	body, ok := offer["certificate"].(string)
	if !ok || len(body) > 8192 {
		return false
	}
	b, rest := pem.Decode([]byte(body))
	if b == nil || b.Type != "CERTIFICATE" || len(b.Headers) != 0 || len(rest) != 0 || string(pem.EncodeToMemory(b)) != body {
		return false
	}
	next, err := x509.ParseCertificate(b.Bytes)
	if err != nil {
		return false
	}
	old, err := x509.ParseCertificate(t.Certificates[0].Certificate[0])
	if err != nil {
		return false
	}
	_, err = next.Verify(x509.VerifyOptions{Roots: t.RootCAs, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}})
	profile := next.BasicConstraintsValid && !next.IsCA && next.KeyUsage == x509.KeyUsageDigitalSignature &&
		len(next.ExtKeyUsage) == 1 && next.ExtKeyUsage[0] == x509.ExtKeyUsageClientAuth && len(next.UnknownExtKeyUsage) == 0
	bound := err == nil && bytes.Equal(next.RawSubject, old.RawSubject) && bytes.Equal(next.RawSubjectPublicKeyInfo, old.RawSubjectPublicKeyInfo)
	if mncsStep(11, phase, bit(profile), bit(bound), uint64(old.NotAfter.Unix()), uint64(next.NotAfter.Unix())) != 1 {
		return false
	}
	// save syncs the private temporary file and performs a same-volume rename.
	// Confirm the key pair before publishing. A failed write leaves the old path.
	if _, err = tls.X509KeyPair([]byte(body), read(cfg.Key)); err != nil {
		return false
	}
	dir, err := os.Open(filepath.Dir(cfg.Cert))
	must(err)
	defer dir.Close()
	save(cfg.Cert, []byte(body))
	must(dir.Sync())
	return true
}
