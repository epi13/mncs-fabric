package main

import (
	"os"
	"path/filepath"
	"strings"
)

// Only the operator-installed toolchain and Windows system binaries belong
// on the job search path. Never forward the service environment wholesale.
func windowsGen10(local string) string {
	if !filepath.IsAbs(local) || strings.Contains(local, ";") {
		return ""
	}
	root := filepath.Join(local, "MNCS-Gen10")
	info, err := os.Stat(filepath.Join(root, "bin", "mncs-gen10.exe"))
	if err != nil || !info.Mode().IsRegular() {
		return ""
	}
	return root
}

func windowsEnvironment(system, root, dir string) []string {
	check(filepath.IsAbs(system) && !strings.Contains(system, ";"))
	path := filepath.Join(system, "System32") + ";" + system
	env := []string{"SystemRoot=" + system, "TEMP=" + dir, "TMP=" + dir, "PATHEXT=.EXE;.COM", "NoDefaultCurrentDirectoryInExePath=1"}
	if root != "" {
		path = filepath.Join(root, "bin") + ";" + path
		stdlib := filepath.Join(root, "mncs-stdlib")
		env = append(env, "MNCS_STDLIB_ROOT="+stdlib, "MNCS_LIBRARY_PATH="+filepath.Join(stdlib, "library"), "MNCS_TEST_ROOT="+filepath.Join(root, "mncs-test"), "MNCS_NATIVE_APPLICATION_CACHE_DIR="+filepath.Join(dir, ".mncs-cache"))
	}
	return append(env, "PATH="+path)
}
