"""Shared test helpers for the SandCastle suite.

Everything here runs the real code paths: the CLI through a subprocess,
sandboxes through the Linux driver. No network is ever needed (the whole
point of the product is that it works offline).
"""
from __future__ import annotations

import base64
import hashlib
import json
import os
import platform
import subprocess
import sys
import tempfile
import unittest
import zipfile

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Tests that need real Linux primitives (user namespaces, seccomp, /dev,
# /proc) skip honestly on other hosts instead of failing (packaging plan:
# the suite must run green on Windows too — docs/packaging-plan.md).
IS_LINUX = platform.system() == "Linux"
LINUX_ONLY = unittest.skipUnless(
    IS_LINUX, "needs a Linux host (user namespaces / seccomp / real /dev, /proc)")


_sandbox_probe_cache = None


def linux_sandbox_available() -> bool:
    """Empirical, not just binary presence: GitHub-hosted runners ship
    unshare but block unprivileged userns (uid_map write -> EPERM), so a
    real `unshare --user --map-root-user true` is the only honest gate."""
    global _sandbox_probe_cache
    if _sandbox_probe_cache is not None:
        return _sandbox_probe_cache
    if not IS_LINUX:
        _sandbox_probe_cache = False
        return False
    import shutil
    if shutil.which("unshare") is None:
        _sandbox_probe_cache = False
        return False
    try:
        proc = subprocess.run(
            ["unshare", "--user", "--map-root-user", "true"],
            capture_output=True, timeout=15)
        _sandbox_probe_cache = proc.returncode == 0
    except (OSError, subprocess.TimeoutExpired):
        _sandbox_probe_cache = False
    return _sandbox_probe_cache


SANDBOX_ONLY = unittest.skipUnless(
    linux_sandbox_available(),
    "needs a Linux host with util-linux unshare (the real sandbox driver)")

# Reports and package caches live outside the workdir; keep the tests' ones
# away from the developer's own.
os.environ.setdefault("SANDCASTLE_STATE_DIR",
                      tempfile.mkdtemp(prefix="sandcastle-test-state-"))

SPEC_TEMPLATE = {
    "version": 1,
    "workdir": ".",
    "network": {"mode": "off", "strict": False},
    "filesystem": {"mounts": []},
    "limits": {
        "processes": 512,
        "open_files": 256,
        "file_size_mb": 1024,
        "cpu_seconds": 3600,
        "core_mb": 0,
    },
    "env": {"pass": [], "set": {}},
    "offline": {"pip": True, "npm": False},
}


def make_workdir(overrides=None, spec_overrides=None):
    """Create a temp workdir with a valid sandcastle.json; returns its path."""
    workdir = tempfile.mkdtemp(prefix="sandcastle-test-")
    spec = json.loads(json.dumps(SPEC_TEMPLATE))  # deep copy
    if spec_overrides:
        for key, value in spec_overrides.items():
            if isinstance(value, dict) and isinstance(spec.get(key), dict):
                spec[key].update(value)
            else:
                spec[key] = value
    spec["workdir"] = workdir  # absolute: robust regardless of spec cwd
    if overrides:
        spec.update(overrides)
    with open(os.path.join(workdir, "sandcastle.json"), "w", encoding="utf-8") as fh:
        json.dump(spec, fh, indent=2)
    return workdir


def run_cli(args, cwd=None, env_extra=None):
    """Run `python -m sandcastle.cli ARGS` as a subprocess (never nested)."""
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO_ROOT + os.pathsep + env.get("PYTHONPATH", "")
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [sys.executable, "-m", "sandcastle.cli", *args],
        cwd=cwd or REPO_ROOT, env=env, check=False,
        capture_output=True, text=True, timeout=60,
    )


def write_spec(workdir, spec_overrides=None):
    """(Re)write the spec inside an existing workdir; returns its path."""
    spec = json.loads(json.dumps(SPEC_TEMPLATE))
    if spec_overrides:
        for key, value in spec_overrides.items():
            if isinstance(value, dict) and isinstance(spec.get(key), dict):
                spec[key].update(value)
            else:
                spec[key] = value
    spec["workdir"] = workdir
    path = os.path.join(workdir, "sandcastle.json")
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(spec, fh, indent=2)
    return path


def sandbox_run(workdir, cmd, spec_overrides=None):
    """Run cmd inside a real sandbox; returns (proc, report_entries)."""
    from sandcastle import report
    from sandcastle.drivers import get_driver
    from sandcastle.spec import Spec

    spec_path = write_spec(workdir, spec_overrides)
    spec = Spec.load(spec_path)
    proc = get_driver().run(spec, cmd, source_spec_path=spec_path)
    entries = report.read_entries(spec.report_dir)
    return proc, entries


def report_entries(workdir):
    from sandcastle import report
    from sandcastle.spec import Spec
    spec = Spec.load(os.path.join(workdir, "sandcastle.json"))
    return report.read_entries(spec.report_dir)


def _record_digest(data: bytes) -> str:
    digest = hashlib.sha256(data).digest()
    return "sha256=" + base64.urlsafe_b64encode(digest).decode().rstrip("=")


def build_tinydemo_wheel(dest: str) -> str:
    """Hand-craft a valid wheel (no setuptools needed) into dest.

    tinydemo 0.0.1: one module that imports nothing and touches no network.
    """
    init_py = (
        '"""tinydemo: a fixture package with zero behavior."""\n'
        "__version__ = \"0.0.1\"\n"
    ).encode()
    metadata = (
        "Metadata-Version: 2.1\n"
        "Name: tinydemo\n"
        "Version: 0.0.1\n"
        "Summary: fixture package for SandCastle tests\n"
    ).encode()
    wheel_file = (
        "Wheel-Version: 1.0\n"
        "Generator: sandcastle-tests\n"
        "Root-Is-Purelib: true\n"
        "Tag: py3-none-any\n"
    ).encode()
    record_lines = []
    distinfo = "tinydemo-0.0.1.dist-info"
    files = {
        "tinydemo/__init__.py": init_py,
        f"{distinfo}/METADATA": metadata,
        f"{distinfo}/WHEEL": wheel_file,
    }
    for name, data in files.items():
        record_lines.append(f"{name},{_record_digest(data)},{len(data)}")
    record_lines.append(f"{distinfo}/RECORD,,")
    files[f"{distinfo}/RECORD"] = ("\n".join(record_lines) + "\n").encode()

    path = os.path.join(dest, "tinydemo-0.0.1-py3-none-any.whl")
    with zipfile.ZipFile(path, "w") as zf:
        for name, data in files.items():
            zf.writestr(name, data)
    return path
