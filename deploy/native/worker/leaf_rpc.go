package main

// A bounded local service frame adapter for the operator's Unix socket.
// This process only reads public PEM. It cannot sign a certificate.
import (
	"crypto/x509"
	"encoding/binary"
	"encoding/pem"
	"fmt"
	"io"
	"net"
	"os"
	"time"
)

func leafRPC(args []string) {
	if args[0] == "worker.release.publish" {
		publishOffer(args)
		return
	}
	if args[0] == "worker.release.follow" {
		followChannel(args)
		return
	}
	if args[0] == "worker.release.rollout" {
		runRollout(args)
		return
	}
	if args[0] == "worker.release.upload" {
		uploadRelease(args)
		return
	}
	check(len(args) == 3 || len(args) == 4 || len(args) == 6)
	op, socket, worker := args[0], args[1], args[2]
	a := obj{"worker_id": worker}
	switch op {
	case "worker.leaf.publish":
		check(len(args) == 4)
		data, e := io.ReadAll(io.LimitReader(os.Stdin, 8193))
		must(e)
		check(len(data) <= 8192)
		b, rest := pem.Decode(data)
		check(b != nil && b.Type == "CERTIFICATE" && len(b.Headers) == 0 && len(rest) == 0)
		_, e = x509.ParseCertificate(b.Bytes)
		must(e)
		a["schema_version"] = leafSchema
		a["membership_id"] = args[3]
		a["certificate"] = string(pem.EncodeToMemory(b))
	case "worker.generation.authorize":
		check(len(args) == 6)
		data, e := io.ReadAll(io.LimitReader(os.Stdin, 1025))
		must(e)
		check(len(data) > 0 && len(data) <= 1024)
		a["schema_version"] = generationSchema
		a["membership_id"] = args[3]
		a["boot"] = args[4]
		a["target"] = args[5]
		a["signature"] = string(data)
	case "worker.leaf.status", "worker.generation.status":
		check(len(args) == 3)
	case "execution.list":
		check(len(args) == 3 && worker == "all")
		a = obj{"limit": 1000}
	default:
		panic("unknown operation")
	}
	fmt.Println(string(encode(operatorRPC(socket, op, a))))
}
func operatorRPC(socket, op string, a obj) obj {
	now := time.Now()
	req := signed(obj{"schema_version": "mncs-fabric.service-request.v0.1", "client_identity": "fabric-leaf", "operation": op, "arguments": a, "created_at": stamp(now), "expires_at": stamp(now.Add(30 * time.Second))}, "request_id")
	c, e := net.DialTimeout("unix", socket, 5*time.Second)
	must(e)
	defer c.Close()
	must(c.SetDeadline(now.Add(15 * time.Second)))
	send(c, req)
	var size uint32
	must(binary.Read(c, binary.BigEndian, &size))
	check(size > 0 && size <= 4194304)
	data := make([]byte, size)
	_, e = io.ReadFull(c, data)
	must(e)
	res := parse(data)
	check(res["schema_version"] == "mncs-fabric.service-response.v0.1" && res["request_id"] == req["request_id"] && verified(res, "response_id"))
	check(res["disposition"] == "PASS")
	return res["payload"].(obj)
}
