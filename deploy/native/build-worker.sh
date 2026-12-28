#!/usr/bin/env bash
# Generate verified worker policy out of tree. No interpreter in the resulting service.
set -euo pipefail
root=$(cd "$(dirname "$0")/../.." && pwd)
compiler=${MNCS_COMPILER_ROOT:-$root/../mncs-compiler}
vm=${MNCS_VM:-$root/../mncs-vm/target/release/mncs-vm}
out=${1:-$root/dist/worker}
mkdir -p "$out"
out=$(cd "$out" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
cp "$root"/deploy/native/worker/*.go "$tmp/"
python3 "$compiler/tools/emit_go.py" --vm "$vm" --target mncs:0.2:function:mncs.fabric.agent.v1::step --output "$tmp/policy.go" "$root/src/fabric/agent.mncs"
cd "$tmp"
export CGO_ENABLED=0 GO111MODULE=on GOWORK=off
printf "module mncs.local/fabric/worker\n\ngo 1.22\n" >go.mod
go test .
for target in linux-amd64 linux-arm64 freebsd-amd64 windows-amd64; do
    GOOS=${target%-*} GOARCH=${target#*-} go build -buildvcs=false -trimpath -ldflags '-s -w' -o "$out/$target" .
done
