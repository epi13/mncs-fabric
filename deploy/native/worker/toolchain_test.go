package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWorkerPath(t *testing.T) {
	local := t.TempDir()
	if windowsGen10(local) != "" || windowsGen10("relative") != "" {
		t.Fatal("advertised absent CLI")
	}
	root := filepath.Join(local, "MNCS-Gen10")
	bin := filepath.Join(root, "bin")
	must(os.MkdirAll(bin, 0700))
	must(os.WriteFile(filepath.Join(bin, "mncs-gen10.exe"), []byte("fixture"), 0600))
	if windowsGen10(local) != root {
		t.Fatal("toolchain not found")
	}
	t.Setenv("PATH", "inherited-private-directory")
	env := strings.Join(windowsEnvironment(local, root, t.TempDir()), "\n")
	if !strings.Contains(env, "\nPATH="+bin+";"+filepath.Join(local, "System32")+";"+local) || strings.Contains(env, "inherited-private-directory") || !strings.Contains(env, "MNCS_LIBRARY_PATH="+filepath.Join(root, "mncs-stdlib", "library")) {
		t.Fatal(env)
	}
	if strings.Contains(strings.Join(windowsEnvironment(local, "", t.TempDir()), "\n"), "MNCS_") {
		t.Fatal("unexpected toolchain")
	}
}
