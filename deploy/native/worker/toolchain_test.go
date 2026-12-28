package main

import (
	"os"
	"path/filepath"
	"runtime"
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

func TestUnixToolchainVisibility(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("requires Unix execute permissions")
	}
	home := t.TempDir()
	system := filepath.Join(home, "system")
	personal := filepath.Join(home, ".local", "lib", "mncs-gen10")
	for _, root := range []string{personal, system} {
		for _, dir := range []string{"bin", "mncs-stdlib/library", "mncs-test/native"} {
			must(os.MkdirAll(filepath.Join(root, dir), 0755))
		}
		cli := filepath.Join(root, "bin", "mncs-gen10")
		must(os.WriteFile(cli, []byte("fixture"), 0644))
		if unixGen10(system, home, true) != "" {
			t.Fatal("advertised inaccessible compiler")
		}
		must(os.Chmod(cli, 0755))
		if unixGen10(system, home, false) != root {
			t.Fatal("wrong installation precedence")
		}
	}
	if unixGen10(system, home, true) != system {
		t.Fatal("system compiler missing")
	}
	env := strings.Join(unixEnvironment("/usr/local/lib/mncs-gen10", home, true), "\n")
	if strings.Contains(env, home) || !strings.Contains(env, "PATH=/usr/local/lib/mncs-gen10/bin:/usr/bin:/bin") || !strings.Contains(env, "=/work/.mncs-cache") {
		t.Fatal(env)
	}
	if got := unixEnvironment("", home, false); len(got) != 1 || got[0] != "PATH=/usr/bin:/bin" {
		t.Fatal(got)
	}
}
