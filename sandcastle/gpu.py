"""GPU passthrough planning (ADR-010 AMD, ADR-012 NVIDIA).

SandCastle's lockdown is extended only by explicit, per-spec opt-in: a
spec may request AMD and/or NVIDIA GPU devices for GPU-enabled runs.
This module is the single place that knows which device nodes each
vendor's profiles need and how to find them on the host.

AMD profiles:
  compute: /dev/kfd + every /dev/dri/renderD*  (ROCm/HIP/OpenCL)
  full:    compute + every /dev/dri/card*     (Vulkan/GL graphics)

NVIDIA profiles:
  compute: /dev/nvidiactl + every /dev/nvidia[0-9]* + /dev/nvidia-uvm
           (+ /dev/nvidia-uvm-tools when present)   (CUDA/OpenCL)
  full:    compute + /dev/nvidia-modeset           (graphics/modeset)

Security note (URL-audited; full analysis in ADR-010/ADR-012): GPU
device nodes grant driver-mediated DMA to host memory. The network and
filesystem boundaries are unaffected; the memory boundary is
deliberately relaxed for GPU-enabled runs ONLY. Specs without a ``gpu``
key behave exactly as before, with byte-identical namespace flags,
mounts, and seccomp.

Two device-exposure strategies, picked by the Linux driver:
  mknod:  the sandbox creates its own 0666 device nodes on its tmpfs
          /dev (works when mknod succeeds in a user namespace; no group
          mapping is needed). NVIDIA's device major numbers are assigned
          dynamically at module load, but both strategies read
          major/minor from the HOST nodes at run time, so dynamic
          majors are handled.
  bind:   bind-mount the host device nodes. NVIDIA nodes are typically
          world-open (0666 root:root) and need no group mapping; nodes
          that are group-restricted get the same --map-group handling
          as AMD (the driver maps the single required group, and fails
          fast when more than one distinct group would be needed).
"""
from __future__ import annotations

import glob
import os
import stat as _stat
import subprocess
import sys

GPU_VENDORS = ("amd", "nvidia")
GPU_PROFILES = ("compute", "full")

DEV_ROOT = "/dev"
_KFD = "kfd"
_DRI = "dri"


class GpuError(RuntimeError):
    """Raised when the host cannot satisfy a GPU spec."""


class DeviceNode:
    """One host device node to expose inside the sandbox."""

    __slots__ = ("path", "major", "minor", "gid", "mode")

    def __init__(self, path: str, major: int, minor: int, gid: int,
                 mode: int = 0o660) -> None:
        self.path = path
        self.major = major
        self.minor = minor
        self.gid = gid
        self.mode = mode  # st_mode permission bits (group mapping logic)


def world_open(node: DeviceNode) -> bool:
    """True when any user may read and write the node (no gid map needed)."""
    return (node.mode & 0o006) == 0o006


def _char_node(path: str):
    """Return the os.stat result when path is a character device, else None."""
    try:
        st = os.stat(path)
    except OSError:
        return None
    if _stat.S_ISCHR(st.st_mode):
        return st
    return None


def _node(path: str, st) -> DeviceNode:
    """Build a DeviceNode from a stat result of a host char device."""
    return DeviceNode(path, os.major(st.st_rdev), os.minor(st.st_rdev),
                      st.st_gid, _stat.S_IMODE(st.st_mode))


def enumerate_devices(vendor: str, profile: str,
                      dev_root: str = DEV_ROOT) -> list:
    """Expand a vendor GPU profile into validated device nodes; fail fast.

    Raises GpuError with an actionable message when the host cannot
    satisfy the profile (missing kernel driver, no render nodes, ...).
    """
    if profile not in GPU_PROFILES:
        raise GpuError(
            f"unknown GPU profile: {profile!r} (must be one of {GPU_PROFILES})")
    if vendor == "amd":
        return _enumerate_amd(profile, dev_root)
    if vendor == "nvidia":
        return _enumerate_nvidia(profile, dev_root)
    raise GpuError(
        f"unknown GPU vendor: {vendor!r} (must be one of {GPU_VENDORS})")


def _enumerate_amd(profile: str, dev_root: str) -> list:
    """AMD device set (ADR-010): kfd + renderD* (+ card* for full)."""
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
    nodes.append(_node(kfd, st))

    # -- render nodes: required in both profiles
    renders = sorted(p for p in glob.glob(os.path.join(dri, "renderD*"))
                     if _char_node(p))
    if not renders:
        raise GpuError(
            f"gpu.amd requested but no render nodes exist under {dri}; "
            f"the amdgpu kernel driver is not loaded")
    for p in renders:
        nodes.append(_node(p, _char_node(p)))

    # -- full profile adds the primary graphics nodes
    if profile == "full":
        cards = sorted(p for p in glob.glob(os.path.join(dri, "card*"))
                       if _char_node(p))
        if not cards:
            raise GpuError(
                f"gpu.amd profile 'full' requested but no card* nodes "
                f"exist under {dri}; graphics (Vulkan/GL) is unavailable")
        for p in cards:
            nodes.append(_node(p, _char_node(p)))
    return nodes


def _enumerate_nvidia(profile: str, dev_root: str) -> list:
    """NVIDIA device set (ADR-012): ctl + nvidiaN* + uvm (+ modeset)."""
    nodes: list = []

    # -- nvidiactl: the control node every CUDA/OpenCL context opens
    ctl = os.path.join(dev_root, "nvidiactl")
    st = _char_node(ctl)
    if st is None:
        raise GpuError(
            f"gpu.nvidia requested but {ctl} is missing or not a "
            f"character device; the NVIDIA kernel driver must be "
            f"installed on the host")
    nodes.append(_node(ctl, st))

    # -- one node per GPU: /dev/nvidia0, /dev/nvidia1, ...
    #    (glob nvidia[0-9]* so nvidiactl/nvidia-uvm/nvidia-modeset are
    #    never matched here)
    cards = sorted(p for p in glob.glob(os.path.join(dev_root,
                                                     "nvidia[0-9]*"))
                   if _char_node(p))
    if not cards:
        raise GpuError(
            f"gpu.nvidia requested but no nvidia[0-9]* device nodes "
            f"exist under {dev_root}; the NVIDIA kernel driver is not "
            f"loaded or no GPU is present")
    for p in cards:
        nodes.append(_node(p, _char_node(p)))

    # -- nvidia-uvm: required for CUDA (unified memory). The nvidia-uvm
    #    kernel module loads on first CUDA use and nvidia-modprobe creates
    #    the node; when it is absent the in-sandbox run would fail deep
    #    inside libcuda, so fail fast with the host-side fix instead.
    uvm = os.path.join(dev_root, "nvidia-uvm")
    st = _char_node(uvm)
    if st is None:
        raise GpuError(
            f"gpu.nvidia requested but {uvm} is missing; the nvidia-uvm "
            f"kernel module loads on first CUDA use — run a CUDA "
            f"workload once on the host (or 'nvidia-modprobe -u -c=0') "
            f"and retry")
    nodes.append(_node(uvm, st))

    # -- nvidia-uvm-tools: diagnostics interface, include when present
    tools = os.path.join(dev_root, "nvidia-uvm-tools")
    st = _char_node(tools)
    if st is not None:
        nodes.append(_node(tools, st))

    # -- full profile adds the modeset node (graphics)
    if profile == "full":
        modeset = os.path.join(dev_root, "nvidia-modeset")
        st = _char_node(modeset)
        if st is None:
            raise GpuError(
                f"gpu.nvidia profile 'full' requested but {modeset} is "
                f"missing; graphics/modeset is unavailable (enable "
                f"nvidia-drm modeset on the host and retry)")
        nodes.append(_node(modeset, st))
    return nodes


def amd_summary(dev_root: str = DEV_ROOT) -> "str | None":
    """One-line AMD capability summary for `probes`; None when no AMD GPU."""
    st = _char_node(os.path.join(dev_root, _KFD))
    if st is None:
        return None
    renders = [p for p in glob.glob(os.path.join(dev_root, _DRI, "renderD*"))
               if _char_node(p)]
    return f"/dev/kfd present (device group gid {st.st_gid}), " \
           f"{len(renders)} render node(s)"


def nvidia_summary(dev_root: str = DEV_ROOT) -> "str | None":
    """One-line NVIDIA summary for `probes`; None when no NVIDIA GPU."""
    ctl = os.path.join(dev_root, "nvidiactl")
    if _char_node(ctl) is None:
        return None
    cards = [p for p in glob.glob(os.path.join(dev_root, "nvidia[0-9]*"))
             if _char_node(p)]
    uvm = "available" if _char_node(
        os.path.join(dev_root, "nvidia-uvm")) else \
        "missing (loads on first CUDA use)"
    return f"/dev/nvidiactl present, {len(cards)} GPU device(s), " \
           f"nvidia-uvm {uvm}"


def mknod_probe_child() -> int:
    """The mknod probe body, as a hidden CLI entry point (``sandcastle
    __mknod``) so frozen executables can run it without ``python -c``
    (ADR-014). Returns 0 when mknod works in a user namespace, else 1.
    """
    import stat
    import tempfile
    from . import mounts
    with tempfile.TemporaryDirectory(prefix="sc-gpu-probe-") as t:
        mounts.mount("tmpfs", t, "tmpfs", 0, b"size=1m")
        try:
            os.mknod(os.path.join(t, "probe"),
                     0o666 | stat.S_IFCHR, os.makedev(1, 3))
        except OSError:
            return 1
    return 0


def mknod_capable() -> bool:
    """True when device nodes can be mknod-ed inside a fresh user namespace.

    Probed empirically (never assumed): mounts a tmpfs inside a real
    unshared user namespace and attempts the mknod. When True, the
    sandbox can create its own 0666 device nodes and no group mapping is
    needed; when False, the driver falls back to bind-mounting the host
    nodes with a group mapping (unshare --map-group).
    """
    from . import _frozen
    ns = ["unshare", "--user", "--map-root-user", "--mount"]
    if _frozen.frozen():
        # frozen exe: no -c/-m; use the hidden entry point instead
        argv = [*ns, *_frozen.module_argv("gpu", "__mknod")]
        try:
            proc = subprocess.run(argv, capture_output=True, timeout=60,
                                  **_frozen.child_options())
        except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
            return False
        return proc.returncode == 0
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
    argv = [*ns, sys.executable, "-c", probe]
    try:
        proc = subprocess.run(argv, capture_output=True, timeout=60,
                              **_frozen.child_options())
    except (FileNotFoundError, subprocess.TimeoutExpired, OSError):
        return False
    return proc.returncode == 0
