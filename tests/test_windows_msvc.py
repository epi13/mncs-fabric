import os
from pathlib import Path
import subprocess
import tempfile
import unittest
from unittest.mock import patch

from mncs_fabric import windows_msvc as msvc
from mncs_fabric.executor import _minimal_environment


class WindowsToolchainTests(unittest.TestCase):
    def test_allowlist(self):
        data = ("Path=A=B\r\nlib=L\r\nInclude=I\r\nVCToolsInstallDir=T\r\n"
                "WindowsSdkDir=S\r\nCL=/bad\r\nSECRET=private\r\n")
        self.assertEqual(msvc._parse(data.encode("utf-16le")), {
            "PATH": "A=B", "LIB": "L", "INCLUDE": "I",
            "VCTOOLSINSTALLDIR": "T", "WINDOWSSDKDIR": "S",
        })
        with self.assertRaises(ValueError):
            msvc._parse("PATH=partial".encode("utf-16le"))

    def test_missing_tools(self):
        with tempfile.TemporaryDirectory() as tmp:
            exe = Path(tmp) / "vswhere.exe"
            self.assertEqual(msvc._discover(exe, Path("cmd.exe"), "x64"), {})
            exe.touch()
            with patch.object(subprocess, "check_output", return_value=b""):
                self.assertEqual(msvc._discover(exe, Path("cmd.exe"), "x64"), {})

    def test_setup_is_local_and_bounded(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp) / "Build Tools & More"
            tools = base / "Common7" / "Tools"
            tools.mkdir(parents=True)
            (tools / "VsDevCmd.bat").touch()
            exe = Path(tmp) / "vswhere.exe"
            exe.touch()
            result = "PATH=P\nLIB=L\nINCLUDE=I\nVCToolsInstallDir=T"
            with patch.object(subprocess, "check_output", side_effect=[
                str(base).encode("utf-8-sig"), result.encode("utf-16le"),
            ]) as run:
                self.assertEqual(msvc._discover(exe, Path("cmd.exe"), "x64")["LIB"], "L")
                self.assertEqual(run.call_args.kwargs["cwd"], tools)
                self.assertNotIn(str(base), run.call_args.args[0])
                self.assertIn("-arch=x64", run.call_args.args[0])
                self.assertTrue(all(call.kwargs["timeout"] > 0 for call in run.call_args_list))

    def test_overrides_win_without_mutating_cache(self):
        values = {"PATH": "tools", "LIB": "sdk"}
        with patch.object(msvc, "compiler_environment", return_value=values), \
                patch.object(os, "name", "nt"):
            env = _minimal_environment({"Path": "job", "lib": "custom"})
        self.assertEqual(env["PATH"], "job")
        self.assertEqual(env["LIB"], "custom")
        self.assertEqual(values["LIB"], "sdk")

    def test_non_windows_skips_discovery(self):
        with patch.object(os, "name", "posix"), patch.object(msvc, "_discover") as run:
            _minimal_environment({})
            run.assert_not_called()

    def test_setup_timeout_warns_and_preserves_base_environment(self):
        msvc.compiler_environment.cache_clear()
        self.addCleanup(msvc.compiler_environment.cache_clear)
        with patch.object(msvc, "os") as host, \
                patch.object(msvc.platform, "machine", return_value="AMD64"), \
                patch.object(msvc, "_discover", side_effect=subprocess.TimeoutExpired("setup", 35)):
            host.name = "nt"
            host.environ = {"ProgramFiles": str(Path.cwd()), "SystemRoot": str(Path.cwd())}
            with self.assertWarns(RuntimeWarning):
                self.assertEqual(msvc.compiler_environment(), {})
