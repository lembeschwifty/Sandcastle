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
from .. import gpu

NS_FLAGS = (
    "--user", "--map-root-user",
    "--mount", "--pid", "--fork", "--net", "--ipc", "--uts",
)


class DriverError(RuntimeError):
    pass


def plan_gpu(spec: Spec) -> dict:
    """Validate a GPU request and pick the passthrough strategy.

    Returns {"profiles", "strategy", "flags"}: profiles maps vendor ->
    profile for every enabled vendor (empty for non-GPU specs); flags is
    the complete unshare flag list to use for this run. Non-GPU specs
    keep the exact historical NS_FLAGS (no behavior change). GPU
    requests are validated host-side before anything is launched, so a
    missing GPU fails fast with an actionable message instead of a
    confusing in-sandbox error.
    """
    profiles = spec.gpu_profiles
    if not profiles:
        return {"profiles": {}, "strategy": None, "flags": list(NS_FLAGS)}

    devices: list = []
    for vendor, profile in profiles.items():
        devices.extend(gpu.enumerate_devices(vendor, profile))  # fail fast

    if gpu.mknod_capable():
        # the sandbox mknods its own 0666 nodes on its tmpfs /dev; the
        # standard root mapping is sufficient
        return {"profiles": profiles, "strategy": "mknod",
                "flags": list(NS_FLAGS)}

    # mknod unavailable: bind the host nodes. World-open nodes (NVIDIA
    # ships 0666 root:root) need no mapping at all; group-restricted
    # nodes get the device group mapped (unshare --map-group maps ns
    # gid 0 -> host device group; the group bits then apply).
    needed = sorted({node.gid for node in devices
                     if not gpu.world_open(node)})
    if not needed:
        return {"profiles": profiles, "strategy": "bind",
                "flags": list(NS_FLAGS)}
    if len(needed) > 1:
        # unshare maps a single group per run: two distinct restricted
        # groups cannot both be honored (e.g. amd+nvidia on a host that
        # forbids mknod). Fail fast, never silently drop a device.
        gids = ", ".join(str(g) for g in needed)
        raise DriverError(
            f"gpu: this host does not allow device-mknod inside user "
            f"namespaces, and the requested devices span {len(needed)} "
            f"distinct groups (gids {gids}); unshare can map only one "
            f"group per run. Run one GPU vendor at a time, or use a host "
            f"that allows device-mknod")
    gid = needed[0]
    if gid not in {os.getgid(), *os.getgroups()}:
        raise DriverError(
            f"gpu: this host does not allow device-mknod inside user "
            f"namespaces, so the sandbox needs the GPU device group "
            f"(gid {gid}) to open the devices; add this user to that "
            f"group and try again")
    flags = [f for f in NS_FLAGS if f != "--map-root-user"]
    flags.extend((f"--map-user={os.getuid()}", f"--map-group={gid}"))
    return {"profiles": profiles, "strategy": "bind", "flags": flags}



class LinuxDriver:
    name = "linux-unshare"

    def available(self) -> "tuple[bool, str]":
        if platform.system() != "Linux":
            return False, f"host is {platform.system()}, driver needs Linux"
        if shutil.which("unshare") is None:
            return False, "util-linux 'unshare' not found on PATH"
        return True, "ok"

    def run(self, spec: Spec, cmd: list, extra_env: "dict | None" = None,
            source_spec_path: "str | None" = None):
        """Run cmd inside the sandbox; returns CompletedProcess.

        ``source_spec_path`` is the original sandcastle.json on the host;
        it is passed to the launcher via SANDCASTLE_SPEC_FILE so the
        launcher can re-bind it read-only inside the sandbox when it
        lives under the workdir (League review C1).
        """
        ok, why = self.available()
        if not ok:
            raise DriverError(f"linux driver unavailable: {why}")

        # Native attribution (ADR-011): fail fast, host-side, with an
        # actionable message when this host cannot install USER_NOTIF
        # filters (kernel < 5.0 or the host's own sandbox blocks
        # seccomp(2)). Never silently weaken the attribution promise.
        # Imported here: notify needs Linux-only modules, and this package
        # must load on Windows for the dashboard.
        from .. import notify
        if spec.attribution_native and not notify.capable():
            raise DriverError(
                "attribution.native requires seccomp user-notification, "
                "which this host does not allow (the host sandbox blocks "
                "the seccomp(2) syscall or the kernel is < 5.0). Run "
                "'python3 -m sandcastle.cli probes' and check the "
                "user-notif probe; without it, the sitecustomize tripwire "
                "still attributes Python-level attempts")

        import json
        # The private stage dir is created first: the run-spec snapshot is
        # written INTO it, never into the read-write workdir — a sandboxed
        # workload must not be able to rewrite the spec that authorizes
        # its own or the next run (League review C1). Relative paths in
        # the original spec would also resolve against the wrong base_dir
        # inside the sandbox, so absolutize them here.
        stage = tempfile.mkdtemp(prefix="sandcastle-stage-")
        data = dict(spec.raw)
        data["workdir"] = spec.workdir
        data["filesystem"] = {
            "mounts": [
                dict(m, host=host)
                for m, host in zip(
                    spec.raw.get("filesystem", {}).get("mounts", []),
                    [os.path.abspath(os.path.join(spec.base_dir, m["host"]))
                     for m in spec.raw.get("filesystem", {}).get("mounts", [])],
                )
            ]
        }
        spec_path = os.path.join(stage, ".spec-run.json")
        with open(spec_path, "w", encoding="utf-8") as fh:
            json.dump(data, fh)

        # GPU passthrough (ADR-010/ADR-012): validated + strategy picked
        # host-side; the strategy reaches the stage-2 launcher through the
        # environment (never written into the spec, which is strictly
        # validated).
        gpu_plan = plan_gpu(spec)
        if gpu_plan["profiles"]:
            extra_env = dict(extra_env or {})
            extra_env["SANDCASTLE_GPU_STRATEGY"] = gpu_plan["strategy"]

        from .. import _frozen
        inner = _frozen.module_argv("launch", "__launch") + [
            spec_path, stage, "--", *cmd]
        argv = ["unshare", *gpu_plan["flags"], *inner]

        env = dict(os.environ)
        repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        env["PYTHONPATH"] = repo_root + os.pathsep + env.get("PYTHONPATH", "")
        if source_spec_path:
            env["SANDCASTLE_SPEC_FILE"] = os.path.abspath(source_spec_path)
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
