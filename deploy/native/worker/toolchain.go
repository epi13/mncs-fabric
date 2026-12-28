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

// Required containment mounts /usr read-only. Never expose a service
// account's home directory to make a host-only compiler visible.
func unixGen10(system, home string, contained bool) string {
	roots := []string{system}
	if !contained && filepath.IsAbs(home) {
		roots = append(roots, filepath.Join(home, ".local", "lib", "mncs-gen10"))
	}
	for _, root := range roots {
		if !filepath.IsAbs(root) || strings.Contains(root, ":") {
			continue
		}
		info, err := os.Stat(filepath.Join(root, "bin", "mncs-gen10"))
		if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0111 == 0 {
			continue
		}
		lib, e := os.Stat(filepath.Join(root, "mncs-stdlib", "library"))
		tests, t := os.Stat(filepath.Join(root, "mncs-test", "native"))
		if e == nil && t == nil && lib.IsDir() && tests.IsDir() {
			return root
		}
	}
	return ""
}

func unixEnvironment(root, dir string, contained bool) []string {
	const base = "/usr/bin:/bin"
	if root == "" {
		return []string{"PATH=" + base}
	}
	if contained {
		dir = "/work"
	}
	return []string{
		"PATH=" + filepath.Join(root, "bin") + ":" + base,
		"MNCS_LIBRARY_PATH=" + filepath.Join(root, "mncs-stdlib", "library"),
		"MNCS_STDLIB_ROOT=" + filepath.Join(root, "mncs-stdlib"),
		"MNCS_TEST_ROOT=" + filepath.Join(root, "mncs-test"),
		"MNCS_NATIVE_APPLICATION_CACHE_DIR=" + filepath.Join(dir, ".mncs-cache"),
	}
}
