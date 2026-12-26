"""Discover local Visual C++ tools without passing job data to setup."""

from __future__ import annotations

import functools
import os
from pathlib import Path
import platform
import subprocess
import sysconfig
import warnings

# Do not inherit arbitrary output of 'set', in particular CL, LINK or credentials.
_KEYS = frozenset("""
PATH LIB LIBPATH INCLUDE VCINSTALLDIR VCTOOLSINSTALLDIR VCTOOLSVERSION
VSINSTALLDIR VISUALSTUDIOVERSION WINDOWSSDKDIR WINDOWSSDKVERSION
WINDOWSSDKLIBVERSION WINDOWSSDKBINPATH WINDOWSSDKVERBINPATH
UNIVERSALCRTSDKDIR UCRTVERSION VSCMD_ARG_TGT_ARCH VSCMD_ARG_HOST_ARCH
""".split())


def _parse(output: bytes) -> dict[str, str]:
    values = {}
    for line in output.decode("utf-16le").splitlines():
        name, sep, value = line.partition("=")
        if sep and name.upper() in _KEYS and value:
            values[name.upper()] = value
    if not {"PATH", "LIB", "INCLUDE", "VCTOOLSINSTALLDIR"} <= values.keys():
        raise ValueError("incomplete Visual C++ environment")
    return values


def _discover(installer: Path, cmd: Path, arch: str) -> dict[str, str]:
    if not installer.is_file():
        return {}
    component = "ARM64" if arch == "arm64" else "x86.x64"
    location = subprocess.check_output(
        [str(installer), "-latest", "-products", "*", "-requires",
         "Microsoft.VisualStudio.Component.VC.Tools." + component,
         "-property", "installationPath", "-utf8"],
        cwd=installer.parent, timeout=10, stderr=subprocess.DEVNULL,
    ).decode("utf-8-sig").strip()
    if not location:
        return {}
    tools = Path(location) / "Common7" / "Tools"
    if not tools.is_absolute() or not (tools / "VsDevCmd.bat").is_file():
        raise ValueError("invalid Visual Studio installation")
    # Only the installed setup script runs under cmd. Its working directory
    # and arguments never come from the job, bundle or declared environment.
    if arch not in ("x64", "x86", "arm64"):
        raise ValueError("unsupported MSVC architecture")
    output = subprocess.check_output(
        [str(cmd), "/d", "/u", "/c", "call", "VsDevCmd.bat", "-no_logo",
         "-arch=" + arch, "-host_arch=" + arch, ">nul", "&&", "set"],
        cwd=tools, timeout=35, stderr=subprocess.DEVNULL,
        env={**os.environ, "VSCMD_SKIP_SENDTELEMETRY": "1"},
    )
    return _parse(output)


@functools.lru_cache(maxsize=1)
def compiler_environment() -> dict[str, str]:
    if os.name != "nt":
        return {}
    root = os.environ.get("ProgramFiles(x86)") or os.environ.get("ProgramFiles")
    system = os.environ.get("SystemRoot")
    machine = platform.machine() or sysconfig.get_platform().removeprefix("win-")
    arch = {"amd64": "x64", "x86_64": "x64", "arm64": "arm64",
            "x86": "x86", "win32": "x86"}.get(machine.lower())
    if not root or not system or not arch:
        return {}
    installer = Path(root) / "Microsoft Visual Studio" / "Installer" / "vswhere.exe"
    cmd = Path(system) / "System32" / "cmd.exe"
    if not installer.is_absolute() or not cmd.is_absolute():
        return {}
    try:
        return _discover(installer, cmd, arch)
    except (OSError, ValueError, subprocess.SubprocessError) as exc:
        warnings.warn(f"Visual C++ setup failed ({type(exc).__name__})", RuntimeWarning)
        return {}
