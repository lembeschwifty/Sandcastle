"""AMD GPU passthrough planning (ADR-010).

SandCastle's lockdown is extended only by explicit, per-spec opt-in: a
spec may request AMD GPU devices for GPU-enabled runs. This module is
the single place that knows which device nodes a GPU profile needs and
how to find them on the host.

Profiles:
  compute: /dev/kfd + every /dev/dri/renderD*  (ROCm/HIP/OpenCL)
  full:    compute + every /dev/dri/card*     (Vulkan/GL graphics)

Security note (URL-audited; full analysis in ADR-010): GPU device nodes
grant driver-mediated DMA to host memory. The network and filesystem
boundaries are unaffected; the memory boundary is deliberately relaxed
for GPU-enabled runs ONLY. Specs without a ``gpu`` key behave exactly as
before, with byte-identical namespace flags, mounts, and seccomp.

Two device-exposure strategies, picked by the Linux driver:
  mknod:  the sandbox creates its own 0666 device nodes on its tmpfs
          /dev (works when mknod succeeds in a user namespace; no group
          mapping is needed)
  bind:   bind-mount the host device nodes; the driver additionally maps
          the GPU device group (unshare --map-group) so the sandboxed
          process can open them
"""
from __future__ import annotations

import glob
import os
import stat as _stat
import subprocess
import sys

GPU_PROFILES = ("compute", "full")

DEV_ROOT = "/dev"
_KFD = "kfd"
_DRI = "dri"


class GpuError(RuntimeError):
    """Raised when the host cannot satisfy a GPU spec."""


class DeviceNode:
    """One host device node to expose inside the sandbox."""

    __slots__ = ("path", "major", "minor", "gid")

    def __init__(self, path: str, major: int, minor: int, gid: int) -> None:
        self.path = path
        self.major = major
        self.minor = minor
        self.gid = gid


def _char_node(path: str):
    """Return the os.stat result when path is a character device, else None."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    if _stat.S_ISCHR(st.st_mode):
        return st
    return None


def enumerate_devices(profile: str, dev_root: str = DEV_ROOT) -> list:
    """Expand a GPU profile into validated device nodes; fail fast.

    Raises GpuError with an actionable message when the host cannot
    satisfy the profile (missing kernel driver, no render nodes, ...).
    """
    if profile not in GPU_PROFILES:
        raise GpuError(
            f"unknown GPU profile: {profile!r} (must be one of {GPU_PROFILES})")

    dri = os.path.join(dev_root, _DRI)
    nodes: list = []

    # -- kfd: required in both profiles (the ROCm compute interface)
    kfd = os.path.join(dev_root, _KFD)
    st = _char_node(kfd)
    if st is None:
        raise GpuError(
            f"gpu.amd requested but {kfd} is missing or not a character "
            f"device; the amdgpu/ROCm kernel driver must be installed on "
            f"the host")
    nodes.append(DeviceNode(kfd, os.major(st.st_rdev),
                            os.minor(st.st_rdev), st.st_gid))

    # -- render nodes: required in both profiles
    renders = sorted(p for p in glob.glob(os.path.join(dri, "renderD*"))
                     if _char_node(p))
    if not renders:
        raise GpuError(
            f"gpu.amd requested but no render nodes exist under {dri}; "
            f"the amdgpu kernel driver is not loaded")
    for p in renders:
        st = _char_node(p)
        nodes.append(DeviceNode(p, os.major(st.st_rdev),
                                os.minor(st.st_rdev), st.st_gid))

    # -- full profile adds the primary graphics nodes
    if profile == "full":
        cards = sorted(p for p in glob.glob(os.path.join(dri, "card*"))
                       if _char_node(p))
        if not cards:
            raise GpuError(
                f"gpu.amd profile 'full' requested but no card* nodes "
                f"exist under {dri}; graphics (Vulkan/GL) is unavailable")
        for p in cards:
            st = _char_node(p)
            nodes.append(DeviceNode(p, os.major(st.st_rdev),
                                    os.minor(st.st_rdev), st.st_gid))
    return nodes


def host_summary(dev_root: str = DEV_ROOT) -> "str | None":
    """One-line GPU capability summary for `probes`; None when no AMD GPU."""
    st = _char_node(os.path.join(dev_root, _KFD))
    if st is None:
        return None
    renders = [p for p in glob.glob(os.path.join(dev_root, _DRI, "renderD*"))
               if _char_node(p)]
    return f"/dev/kfd present (device group gid {st.st_gid}), " \
           f"{len(renders)} render node(s)"


def mknod_capable() -> bool:
    """True when device nodes can be mknod-ed inside a fresh user namespace.

    Probed empirically (never assumed): mounts a tmpfs inside a real
    unshared user namespace and attempts the mknod. When True, the
    sandbox can create its own 0666 device nodes and no group mapping is
    needed; when False, the driver falls back to bind-mounting the host
    nodes with a group mapping (unshare --map-group).
    """
    repo_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    probe = (
        "import os, stat, sys, tempfile\n"
        f"sys.path.insert(0, {repo_root!r})\n"
        "from sandcastle import mounts\n"
        "with tempfile.TemporaryDirectory(prefix='sc-gpu-probe-') as t:\n"
        "    mounts.mount('tmpfs', t, 'tmpfs', 0, b'size=1m')\n"
        "    try:\n"
        "        os.mknod(os.path.join(t, 'probe'),\n"
        "                 0o666 | stat.S_IFCHR, os.makedev(1, 3))\n"
        "    except OSError:\n"
        "        sys.exit(1)\n"
    )
    env = dict(os.environ)
    env["PYTHONPATH"] = repo_root + os.pathsep + env.get("PYTHONPATH", "")
    argv = ["unshare", "--user", "--map-root-user", "--mount",
            sys.executable, "-c", probe]
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=60, env=env)
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    return proc.returncode == 0
