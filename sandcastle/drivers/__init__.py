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
import threading
import os

from ..spec import Spec, state_root
from .. import _frozen, gpu, report, safepath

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


def check_moat(spec: Spec, stage: str) -> None:
    """Refuse to share a folder that holds what the lockdown rests on.

    If the sandbox can write to Sandcastle's own code, to a folder Python
    imports from, or to the saved cache and reports, then the next run
    executes whatever this one left there, on the host (ADR-017).
    """
    from .. import vm
    zones = safepath.writable_zones(spec)
    for entry in _frozen.code_paths():
        # both spellings: a virtualenv's python is a symlink out of it
        parent = os.path.realpath(os.path.dirname(os.path.abspath(entry)))
        spelled = os.path.join(parent, os.path.basename(entry))
        if (safepath.inside(spelled, zones)
                or safepath.inside(os.path.realpath(entry), zones)):
            raise DriverError(
                f"the sandbox could write to {entry}, which Sandcastle runs "
                f"code from, so a program inside could take over the next "
                f"run. Give the sandbox a folder of its own as \"workdir\", "
                f"or start Sandcastle from a different folder and pass "
                f"--spec")
    for entry in (state_root(), vm.state_root(), stage):
        if safepath.inside(os.path.realpath(entry), zones):
            raise DriverError(
                f"the sandbox could write to {entry}, where Sandcastle keeps "
                f"approved packages and reports. Share a smaller folder (not "
                f"your whole home folder), or set SANDCASTLE_STATE_DIR to a "
                f"folder outside it")


class ReportCollector:
    """Host end of the report pipe.

    The workload can add lines to a pipe but never take one back, so
    ``attempts`` stands even if the workload tries to cover its tracks.
    """

    MAX_BYTES = 8 << 20  # kept on disk; everything after is only counted

    def __init__(self, stage: str, report_dir: str) -> None:
        self.attempts = 0
        self._saved = 0
        os.makedirs(report_dir, mode=0o700, exist_ok=True)
        # opening it empties the previous run's report
        self._out = open(os.path.join(report_dir, report.REPORT_FILENAME),
                         "wb")
        pipe = os.path.join(stage, "report")
        os.mkfifo(pipe, 0o600)
        # held open for writing too, so it never reports end-of-file early
        self._fd = os.open(pipe, os.O_RDWR | os.O_NONBLOCK)
        os.chmod(pipe, 0o200)  # write-only for the workload
        self._done = threading.Event()
        self._thread = threading.Thread(target=self._collect, daemon=True)
        self._thread.start()

    def _collect(self) -> None:
        import select
        pending = b""
        while True:
            finishing = self._done.is_set()
            ready, _, _ = select.select([self._fd], [], [],
                                        0 if finishing else 0.1)
            if not ready:
                if finishing:
                    break
                continue
            *lines, pending = (pending + os.read(self._fd, 65536)).split(b"\n")
            if len(pending) > 65536:
                lines, pending = lines + [pending], b""
            self._keep(lines)
        self._keep([pending])

    def _keep(self, lines: list) -> None:
        for line in lines:
            if not line.strip():
                continue
            self.attempts += 1
            if self._saved + len(line) < self.MAX_BYTES:
                self._saved += len(line) + 1
                self._out.write(line + b"\n")

    def finish(self) -> int:
        self._done.set()
        self._thread.join()
        os.close(self._fd)
        self._out.close()
        return self.attempts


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
        """Run cmd inside the sandbox; returns CompletedProcess, with the
        number of reported network attempts as ``network_attempts``.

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

        # The private stage dir is created first: the run-spec snapshot is
        # written INTO it, never into the read-write workdir — a sandboxed
        # workload must not be able to rewrite the spec that authorizes
        # its own or the next run (League review C1). Relative paths in
        # the original spec would also resolve against the wrong base_dir
        # inside the sandbox, so absolutize them here.
        stage = tempfile.mkdtemp(prefix="sandcastle-stage-")
        try:
            check_moat(spec, stage)
            return self._run_staged(spec, cmd, extra_env, source_spec_path,
                                    stage)
        finally:
            shutil.rmtree(stage, ignore_errors=True)

    def _run_staged(self, spec: Spec, cmd: list, extra_env: "dict | None",
                    source_spec_path: "str | None", stage: str):
        import json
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

        inner = _frozen.module_argv("launch", "__launch") + [
            spec_path, stage, "--", *cmd]
        argv = ["unshare", *gpu_plan["flags"], *inner]

        options = _frozen.child_options()
        env = options["env"]
        if source_spec_path:
            env["SANDCASTLE_SPEC_FILE"] = os.path.abspath(source_spec_path)
        if extra_env:
            env.update(extra_env)

        collector = ReportCollector(stage, spec.report_dir)
        try:
            proc = subprocess.run(argv, check=False, **options)
        finally:
            attempts = collector.finish()
        proc.network_attempts = attempts
        return proc


def get_driver():
    system = platform.system()
    if system == "Linux":
        return LinuxDriver()
    raise DriverError(
        f"No verified driver for {system} yet. The Linux backend is the "
        f"v0.1 target; macOS (Seatbelt) and Windows (AppContainer) are "
        f"planned for v2 with hardware testing."
    )
