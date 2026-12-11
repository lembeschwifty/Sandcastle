"""Stage-2 launcher: runs INSIDE the namespaces created by the CLI.

Sequence (each step is a lockdown layer; failure is fatal, never silent):
  1. make all mounts private (host never sees our mounts)
  2. mount a fresh tmpfs as the new root
  3. bind-mount the essentials read-only (/usr, /bin, /lib, /lib64, /sbin, /etc)
  4. build a fresh /dev (tmpfs + mknod, fallback: read-only host /dev bind)
  5. mount a fresh /proc for this pid namespace
  6. fresh tmpfs /tmp (scratch space, vanishes with the sandbox)
  7. bind the declared workdir at /work (read-write) + declared extra mounts
  8. bind the offline dependency cache at /var/cache/sandcastle (read-only)
  9. install the network tripwire shim at /opt/sandcastle/shim
 10. pivot_root into the new root, then detach the old (host) root entirely
 11. bring loopback up (the only interface in the namespace)
 12. apply rlimits from the spec
 13. rebuild the environment from scratch (host secrets never enter)
 14. apply the seccomp filter (irreversible; done last so setup can mount)
 15. exec the workload as pid 1 — or, with attribution.native (ADR-011),
     fork the workload as a supervised child and run the user-notify
     supervisor as pid 1 instead (deny-only, fail-closed, keep-alive)
"""
from __future__ import annotations

try:
    import fcntl
except ImportError:  # non-Linux: stage-2 only ever runs inside namespaces
    fcntl = None
import os
try:
    import resource
except ImportError:  # non-Linux: rlimits are applied on Linux only
    resource = None
import shutil
import socket
import stat
import struct
import sys

from . import gpu, mounts, notify, seccomp
from .spec import Spec, path_inside

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHIM_SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "resources", "sitecustomize.py")

ESSENTIALS_RO = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc")
CACHE_MOUNT = "/var/cache/sandcastle"
SHIM_DIR = "/opt/sandcastle/shim"
WORK = "/work"
REPORT_INSIDE = "/work/.sandcastle/network-attempts.jsonl"

SIOCGIFFLAGS = 0x8913
SIOCSIFFLAGS = 0x8914
IFF_UP = 0x1


def _die(msg: str, code: int = 126) -> "None":
    sys.stderr.write(f"sandcastle: {msg}\n")
    sys.exit(code)


def _makedirs(path: str) -> None:
    os.makedirs(path, exist_ok=True)


# -- filesystem construction ------------------------------------------------

def _setup_dev(root: str) -> None:
    devp = os.path.join(root, "dev")
    _makedirs(devp)
    mounts.mount("tmpfs", devp, "tmpfs", 0, b"mode=0755,size=4m")
    nodes = (
        ("null", 1, 3), ("zero", 1, 5), ("full", 1, 7),
        ("random", 1, 8), ("urandom", 1, 9), ("tty", 5, 0),
    )
    created = 0
    for name, major, minor in nodes:
        try:
            os.mknod(os.path.join(devp, name),
                     0o666 | stat.S_IFCHR, os.makedev(major, minor))
            created += 1
        except OSError:
            pass
    if created == 0:
        # mknod unavailable in this environment: fall back to the host's
        # device directory, read-only. Documented residual exposure (URL
        # audit, LOW): host sockets reachable through a ro /dev bind, such
        # as /dev/log, remain reachable from the sandbox; data-only channel.
        mounts.bind("/dev", devp, ro=True)
    _makedirs(os.path.join(devp, "shm"))
    _makedirs(os.path.join(devp, "pts"))
    try:
        mounts.mount("devpts", os.path.join(devp, "pts"), "devpts", 0,
                     b"newinstance,ptmxmode=0666,mode=620")
    except OSError:
        pass
    for link, target in (("fd", "/proc/self/fd"),
                         ("stdin", "/proc/self/fd/0"),
                         ("stdout", "/proc/self/fd/1"),
                         ("stderr", "/proc/self/fd/2")):
        try:
            os.symlink(target, os.path.join(devp, link))
        except FileExistsError:
            pass


def _setup_proc(root: str) -> None:
    _makedirs(os.path.join(root, "proc"))
    mounts.mount("proc", os.path.join(root, "proc"), "proc", 0, None)


def _setup_tmp(root: str) -> None:
    _makedirs(os.path.join(root, "tmp"))
    mounts.mount("tmpfs", os.path.join(root, "tmp"), "tmpfs", 0,
                 b"mode=1777,size=256m")


def _setup_gpu(root: str, devices: list, strategy: str) -> None:
    """Expose the planned GPU device nodes inside the sandbox /dev (ADR-010).

    These are the ONLY read-write device mounts in the sandbox, and they
    exist only for specs that opt in. Failure is fatal, never silent:
    a GPU run that cannot get its devices must not quietly fall back to
    running without them.

    mknod strategy: create 0666 nodes on the tmpfs /dev (no group mapping
    needed; permissions are ours to grant because the tmpfs belongs to
    this namespace). bind strategy: bind the host nodes (the driver has
    mapped the GPU device group so they are openable); also used as the
    per-device fallback when a mknod unexpectedly fails.
    """
    for node in devices:
        dest = os.path.join(root, node.path.lstrip("/"))
        _makedirs(os.path.dirname(dest))
        if strategy == "mknod":
            try:
                os.mknod(dest, 0o666 | stat.S_IFCHR,
                         os.makedev(node.major, node.minor))
                continue
            except OSError:
                pass  # fall through to the bind strategy for this device
        try:
            mounts.bind(node.path, dest, ro=False)
        except OSError as exc:
            _die(f"gpu: cannot expose {node.path} inside the sandbox: {exc}")


def _install_shim(root: str) -> None:
    dest = os.path.join(root, SHIM_DIR.lstrip("/"))
    _makedirs(dest)
    with open(SHIM_SOURCE, "rb") as src:
        data = src.read()
    with open(os.path.join(dest, "sitecustomize.py"), "wb") as out:
        out.write(data)


# -- runtime hardening ------------------------------------------------------

def _lo_up() -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        fcntl.ioctl(s.fileno(), SIOCSIFFLAGS, struct.pack("16sH", b"lo", IFF_UP))
    finally:
        s.close()


def _apply_limits(spec: Spec) -> None:
    limits = spec.limits
    table = {
        "processes": (resource.RLIMIT_NPROC, 1),
        "open_files": (resource.RLIMIT_NOFILE, 1),
        "file_size_mb": (resource.RLIMIT_FSIZE, 1024 * 1024),
        "cpu_seconds": (resource.RLIMIT_CPU, 1),
        "core_mb": (resource.RLIMIT_CORE, 1024 * 1024),
        "memory_mb": (resource.RLIMIT_AS, 1024 * 1024),
    }
    for key, (res, scale) in table.items():
        if key not in limits:
            continue
        value = limits[key] * scale
        resource.setrlimit(res, (value, value))


def _build_env(spec: Spec) -> dict:
    env = {
        "PATH": "/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin",
        "HOME": WORK,
        "TMPDIR": "/tmp",
        "SANDCASTLE": "1",
        "SANDCASTLE_REPORT": REPORT_INSIDE,
        "SANDCASTLE_NETWORK_MODE": spec.network_mode,
        "PYTHONPATH": SHIM_DIR,
    }
    from .spec import DEFAULT_ENV_PASS
    for key in DEFAULT_ENV_PASS + spec.env_pass:
        if key in os.environ:
            env[key] = os.environ[key]
    env.update(spec.env_set)

    offline = spec.offline
    if offline.get("pip"):
        env["PIP_NO_INDEX"] = "1"
        env["PIP_FIND_LINKS"] = CACHE_MOUNT
        env["PIP_DISABLE_PIP_VERSION_CHECK"] = "1"
    if offline.get("npm"):
        env["npm_config_offline"] = "true"
        env["npm_config_prefer_offline"] = "true"
        env["npm_config_fetch_retries"] = "0"
        env["npm_config_cache"] = "/tmp/npm-cache"
    return env


def _resolve(exe: str, env: dict) -> str:
    if "/" in exe:
        return exe
    resolved = shutil.which(exe, path=env["PATH"])
    if resolved is None:
        raise FileNotFoundError(f"command not found: {exe}")
    return resolved


# -- entry point ------------------------------------------------------------

def main(argv) -> int:
    if len(argv) < 4 or argv[2] != "--":
        _die("usage: sandcastle.launch SPEC STAGE -- CMD [ARGS...]")
    spec_path, stage = argv[0], argv[1]
    cmd = argv[3:]
    if not cmd:
        _die("no command to run")

    spec = Spec.load(spec_path)

    root = os.path.join(stage, "root")
    _makedirs(root)

    # 1. private mounts
    try:
        mounts.make_rprivate("/")
    except OSError:
        mounts.mount(None, "/", None, mounts.MS_REC | mounts.MS_SLAVE, None)

    # 2. fresh root (mounted BEFORE creating "old" inside it, or the tmpfs
    #    would hide the directory)
    mounts.mount("tmpfs", root, "tmpfs", 0, b"size=64m,mode=0755")
    _makedirs(os.path.join(root, "old"))

    # 3. essentials, read-only (os.path.join discards the base for
    # absolute paths, so strip the leading slash)
    for d in ESSENTIALS_RO:
        if os.path.exists(d):
            _makedirs(os.path.join(root, d.lstrip("/")))
            mounts.bind(os.path.realpath(d), os.path.join(root, d.lstrip("/")), ro=True)

    # 4-6. dev, proc, tmp
    _setup_dev(root)
    _setup_proc(root)
    _setup_tmp(root)

    # 4.5. GPU device passthrough (ADR-010 AMD, ADR-012 NVIDIA), before
    #      the pivot so the host device nodes are still reachable as bind
    #      sources. The spec is the source of truth for the profiles; the
    #      strategy (mknod vs bind) is chosen host-side by the driver and
    #      passed through the environment. It never reaches the workload:
    #      _build_env below constructs the workload environment from
    #      scratch.
    gpu_profiles = spec.gpu_profiles
    if gpu_profiles:
        strategy = os.environ.get("SANDCASTLE_GPU_STRATEGY", "mknod")
        for vendor, gpu_profile in gpu_profiles.items():
            devices = gpu.enumerate_devices(vendor, gpu_profile)
            _setup_gpu(root, devices, strategy)

    # 7. workdir (rw) + extra mounts from the spec
    _makedirs(os.path.join(root, "work"))
    mounts.bind(spec.workdir, os.path.join(root, "work"))
    # 7.5. trust anchors that live inside the workdir (the spec file that
    #      authorized this run, the offline dependency cache) are re-bound
    #      READ-ONLY over their /work paths: the rw workdir mount must not
    #      let a workload rewrite the spec for the NEXT run or poison the
    #      fetch cache (League review C1). The driver passes the original
    #      spec path via SANDCASTLE_SPEC_FILE.
    protected = []
    spec_file_env = os.environ.get("SANDCASTLE_SPEC_FILE")
    if spec_file_env and os.path.exists(spec_file_env):
        protected.append(spec_file_env)
    if os.path.isdir(spec.cache_dir):
        protected.append(spec.cache_dir)
    for p in protected:
        if not path_inside(p, spec.workdir):
            continue
        target = os.path.join(root, WORK.lstrip("/"),
                              os.path.relpath(p, spec.workdir))
        _makedirs(os.path.dirname(target))
        mounts.bind(os.path.realpath(p), target, ro=True)
    for m in spec.mounts:
        host = m.host if os.path.isabs(m.host) else os.path.abspath(
            os.path.join(spec.base_dir, m.host))
        # m.to is absolute: os.path.join would discard root — strip the
        # slash so the bind lands INSIDE the new root, never on the host
        # path pre-pivot (League review H3)
        _makedirs(os.path.join(root, m.to.lstrip("/")))
        mounts.bind(host, os.path.join(root, m.to.lstrip("/")),
                    ro=(m.mode == "ro"))

    # 8. offline dependency cache (read-only)
    if os.path.isdir(spec.cache_dir):
        _makedirs(os.path.join(root, CACHE_MOUNT.lstrip("/")))
        mounts.bind(spec.cache_dir,
                    os.path.join(root, CACHE_MOUNT.lstrip("/")), ro=True)

    # 9. tripwire shim
    _install_shim(root)

    # 10. pivot into the new root; the host root becomes invisible
    mounts.mount(root, root, None, mounts.MS_BIND | mounts.MS_REC, None)
    mounts.pivot_root(root, os.path.join(root, "old"))
    os.chdir("/")
    try:
        mounts.umount2("/old", mounts.MS_DETACH)
    except OSError:
        pass  # kept in place but detached; harmless

    # 11. loopback up
    _lo_up()

    # 12. rlimits
    _apply_limits(spec)

    # 13. fresh environment (host variables are gone)
    env = _build_env(spec)

    # 14. seccomp, applied last so the setup above could use mount/socket.
    #     In "loopback" mode AF_INET/AF_INET6 stay allowed (the namespace
    #     physically has only lo, so traffic cannot leave); the shim still
    #     blocks and reports non-loopback attempts for Python workloads.
    #     With attribution.native (ADR-011) the blocked families return
    #     USER_NOTIF instead of EPERM; the driver has already verified the
    #     host supports seccomp(2) NEW_LISTENER (fail fast, never degrade).
    if spec.network_mode == "loopback":
        families = (seccomp.AF_PACKET, seccomp.AF_NETLINK)
    else:
        families = seccomp.DEFAULT_BLOCKED_FAMILIES
    if spec.attribution_native:
        try:
            notif_fd = seccomp.apply_notif(
                seccomp.build_filter(blocked_families=families,
                                     user_notif=True))
        except OSError as exc:
            # Kernel refuses user-notify here (or the host sandbox blocks
            # seccomp(2)). Lockdown is not weakened: die loudly instead.
            _die(f"seccomp user-notification unavailable: {exc}; "
                 "run 'sandcastle probes' (user-notif) to check this host",
                 2)
    else:
        seccomp.apply(seccomp.build_filter(blocked_families=families))

    # 15. run the workload: exec as pid 1 (default), or as a supervised
    #     child with the deny-only user-notify supervisor as pid 1.
    os.umask(0o022)
    os.chdir(WORK)
    try:
        exe = _resolve(cmd[0], env)
    except OSError as exc:
        _die(f"cannot run {cmd[0]!r}: {exc}", 127)
    if not spec.attribution_native:
        try:
            os.execve(exe, cmd, env)
        except OSError as exc:
            _die(f"cannot run {cmd[0]!r}: {exc}", 127)
        return 127  # unreachable

    pid = os.fork()
    if pid == 0:
        try:
            os.execve(exe, cmd, env)
        except OSError:
            os._exit(127)  # exec failed; the supervisor forwards this
    code = notify.run(notif_fd, pid, REPORT_INSIDE)
    os._exit(code)


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
