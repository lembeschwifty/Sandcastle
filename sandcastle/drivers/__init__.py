"""Sandbox drivers: platform abstraction.

v0.1 ships the Linux backend, fully built and tested. The macOS (Seatbelt)
and Windows (AppContainer) backends are planned for v2 and are deliberately
not shipped unverified (League standing order: no untested code presented
as working).
"""
from __future__ import annotations

import platform
import shutil
import subprocess
import sys
import tempfile
import os

from ..spec import Spec

NS_FLAGS = (
    "--user", "--map-root-user",
    "--mount", "--pid", "--fork", "--net", "--ipc", "--uts",
)


class DriverError(RuntimeError):
    pass


class LinuxDriver:
    name = "linux-unshare"

    def available(self) -> "tuple[bool, str]":
        if platform.system() != "Linux":
            return False, f"host is {platform.system()}, driver needs Linux"
        if shutil.which("unshare") is None:
            return False, "util-linux 'unshare' not found on PATH"
        return True, "ok"

    def run(self, spec: Spec, cmd: list, extra_env: "dict | None" = None):
        """Run cmd inside the sandbox; returns CompletedProcess."""
        ok, why = self.available()
        if not ok:
            raise DriverError(f"linux driver unavailable: {why}")

        import json
        # The run-spec is written into workdir/.sandcastle/, so relative
        # paths in the original spec would resolve against the wrong
        # base_dir inside the sandbox: absolutize them here.
        data = dict(spec.raw)
        data["workdir"] = spec.workdir
        data["filesystem"] = {
            "mounts": [
                dict(m, host=host)
                for m, host in zip(
                    spec.raw.get("filesystem", {}).get("mounts", []),
                    [os.path.abspath(m.host) if os.path.isabs(m.host) else
                     os.path.abspath(os.path.join(spec.base_dir, m.host))
                     for m in spec.raw.get("filesystem", {}).get("mounts", [])],
                )
            ]
        }
        spec_path = os.path.join(spec.report_dir, ".spec-run.json")
        with open(spec_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)

        stage = tempfile.mkdtemp(prefix="sandcastle-stage-")
        inner = [sys.executable, "-m", "sandcastle.launch",
                 spec_path, stage, "--", *cmd]
        argv = ["unshare", *NS_FLAGS, *inner]

        env = dict(os.environ)
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env["PYTHONPATH"] = repo_root + os.pathsep + env.get("PYTHONPATH", "")
        if extra_env:
            env.update(extra_env)

        try:
            return subprocess.run(argv, env=env, check=False)
        finally:
            import shutil as _shutil
            _shutil.rmtree(stage, ignore_errors=True)


def get_driver():
    system = platform.system()
    if system == "Linux":
        return LinuxDriver()
    raise DriverError(
        f"No verified driver for {system} yet. The Linux backend is the "
        f"v0.1 target; macOS (Seatbelt) and Windows (AppContainer) are "
        f"planned for v2 with hardware testing."
    )
