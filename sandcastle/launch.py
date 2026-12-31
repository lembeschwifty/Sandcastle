"""Stage-2 launcher: runs INSIDE the namespaces created by the CLI.

Sequence (each step is a lockdown layer; failure is fatal, never silent):
  1. make all mounts private (host never sees our mounts)
  2. mount a fresh tmpfs as the new root
  3. bind-mount the essentials read-only (/usr, /bin, /lib, /lib64, /sbin, /etc)
  4. build a fresh /dev (tmpfs + mknod, fallback: read-only host /dev bind)
  5. mount a fresh /proc for this pid namespace
     (kernel settings in it read-only)
  6. fresh tmpfs /tmp (scratch space, vanishes with the sandbox)
  7. bind the declared workdir at /work (read-write) + declared extra mounts;
     no symlink a sandbox could have planted is ever followed (ADR-017)
  8. bind the offline dependency cache at /var/cache/sandcastle (read-only)
  9. install the network tripwire shim and its one-way report pipe
 10. pivot_root into the new root, detach the old (host) root entirely and
     make the new root itself read-only
 11. bring loopback up (the only interface in the namespace)
 12. apply rlimits from the spec
 13. rebuild the environment from scratch (host secrets never enter)
 14. give up every capability, then apply the seccomp filter (both
     irreversible; done last so setup can mount)
 15. exec the workload as pid 1 — or, with attribution.native (ADR-011),
     fork the workload as a supervised child and run the user-notify
     supervisor as pid 1 instead (deny-only, fail-closed, keep-alive)
"""
from __future__ import annotations

try:
    import fcntl
except ImportError:  # non-Linux: stage-2 only ever runs inside namespaces
    fcntl = None
import ctypes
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

from . import gpu, mounts, notify, safepath, seccomp
from .spec import Spec

SHIM_SOURCE = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                           "resources", "sitecustomize.py")

ESSENTIALS_RO = ("/usr", "/bin", "/sbin", "/lib", "/lib64", "/etc")
CACHE_MOUNT = "/var/cache/sandcastle"
SHIM_DIR = "/opt/sandcastle/shim"
WORK = "/work"
REPORT_INSIDE = "/opt/sandcastle/report"
REPORT_PIPE = "report"  # name in the stage dir; the driver reads it

# Host files under /etc that only root may read. An ordinary user's sandbox
# cannot open them anyway; one started by root could.
PRIVATE_ETC = ("shadow", "shadow-", "gshadow", "gshadow-", "sudoers",
               "sudoers.d", "ssh", "ssl/private", "krb5.keytab",
               "NetworkManager/system-connections")
# Parts of /proc that change the machine rather than a process. Started by
# root, a sandbox could otherwise write core_pattern and have the kernel
# run a program outside it.
PROC_READ_ONLY = ("sys", "sysrq-trigger", "irq", "bus", "fs", "acpi", "scsi")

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
    for name in PROC_READ_ONLY:
        path = os.path.join(root, "proc", name)
        if os.path.exists(path):
            mounts.bind(path, path, ro=True)


def _hide_private_etc(root: str) -> None:
    """Cover the host's password and key files with empty ones."""
    blank = os.path.join(root, "opt/sandcastle/blank")
    _makedirs(os.path.join(blank, "dir"))
    with open(os.path.join(blank, "file"), "w"):
        pass
    for name in PRIVATE_ETC:
        path = os.path.join(root, "etc", name)
        if os.path.islink(path) or not os.path.exists(path):
            continue
        kind = "dir" if os.path.isdir(path) else "file"
        mounts.bind(os.path.join(blank, kind), path, ro=True)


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


def _bind(root: str, source_fd: int, inside_path: str, ro: bool) -> None:
    """Bind an already checked host file or folder below the new root."""
    kind = "dir" if stat.S_ISDIR(os.fstat(source_fd).st_mode) else "file"
    target = safepath.open_target(root, inside_path, create=kind)
    try:
        mounts.bind(safepath.fd_path(source_fd), safepath.fd_path(target))
    finally:
        os.close(target)
    if ro:
        # reopened: the first descriptor is what the new mount now covers
        target = safepath.open_target(root, inside_path)
        try:
            mounts.set_readonly(safepath.fd_path(target))
        finally:
            os.close(target)


def _mount_folders(root: str, spec: Spec, zones: list) -> list:
    """Bind the workdir and extra mounts; returns the writable ones as
    (real host path, path inside the sandbox)."""
    writable = []
    wanted = [(spec.workdir, WORK, False)]
    wanted += [(spec.mount_host(m), m.to, m.mode == "ro")
               for m in spec.mounts]
    for host, inside_path, ro in wanted:
        source = safepath.open_source(host, zones)
        try:
            _bind(root, source, inside_path, ro)
        finally:
            os.close(source)
        if not ro:
            writable.append((safepath.resolve(host, zones), inside_path))
    return writable


def _protect_file(root: str, path: str, zones: list, writable: list) -> None:
    """Make one host file read-only wherever the sandbox could write to it.

    Each folder above it becomes a mount point too: the kernel refuses to
    rename or remove those, so the workload cannot move the protected file
    aside and leave its own in that place.
    """
    source = safepath.open_source(path, zones)
    try:
        real = safepath.resolve(path, zones)
        for host, inside_path in writable:
            if not safepath.inside(real, [host]):
                continue
            parts = os.path.relpath(real, host).split("/")
            here = inside_path
            for name in parts[:-1]:
                here += "/" + name
                folder = safepath.open_target(root, here)
                try:
                    _bind(root, folder, here, ro=False)
                finally:
                    os.close(folder)
            _bind(root, source, here + "/" + parts[-1], ro=True)
    finally:
        os.close(source)


# -- runtime hardening ------------------------------------------------------

def _lo_up() -> None:
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        fcntl.ioctl(s.fileno(), SIOCSIFFLAGS, struct.pack("16sH", b"lo", IFF_UP))
    finally:
        s.close()


class _CapHeader(ctypes.Structure):
    _fields_ = [("version", ctypes.c_uint32), ("pid", ctypes.c_int)]


class _CapData(ctypes.Structure):
    _fields_ = [("effective", ctypes.c_uint32),
                ("permitted", ctypes.c_uint32),
                ("inheritable", ctypes.c_uint32)]


PR_CAPBSET_DROP = 24
PR_SET_SECUREBITS = 28
PR_CAP_AMBIENT = 47
PR_CAP_AMBIENT_CLEAR_ALL = 4
CAP_VERSION_3 = 0x20080522
# NOROOT, NO_SETUID_FIXUP, KEEP_CAPS off, NO_CAP_AMBIENT_RAISE, all locked:
# being uid 0 in the sandbox stops meaning anything
SECUREBITS = 0b11101111


def _capability_sets() -> dict:
    with open("/proc/self/status") as fh:
        return {line[:6]: int(line.split()[1], 16)
                for line in fh if line.startswith("Cap")}


def _drop_capabilities() -> None:
    """Give up every capability for good, and prove it.

    Setup needed them for mounts; the workload never does. Without them
    the kernel's own permission checks stand behind the seccomp filter.
    """
    libc = seccomp._libc_handle()
    seccomp.set_no_new_privs()
    # these two need CAP_SETPCAP, which a group-mapped GPU run lacks; the
    # check below decides, and no_new_privs keeps exec from regaining any
    for cap in range(64):
        libc.prctl(PR_CAPBSET_DROP, cap, 0, 0, 0)
    libc.prctl(PR_SET_SECUREBITS, SECUREBITS, 0, 0, 0)
    libc.prctl(PR_CAP_AMBIENT, PR_CAP_AMBIENT_CLEAR_ALL, 0, 0, 0)
    header = _CapHeader(CAP_VERSION_3, 0)
    if libc.capset(ctypes.byref(header), (_CapData * 2)()) != 0:
        _die(f"cannot drop capabilities (errno {ctypes.get_errno()})")
    left = _capability_sets()
    if any(left[k] for k in ("CapInh", "CapPrm", "CapEff", "CapAmb")):
        _die(f"capabilities survived the drop: {left}")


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
    _hide_private_etc(root)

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

    # 7. workdir (rw) + extra mounts from the spec. The folders were
    #    writable in earlier runs, so symlinks in them are never followed.
    # 7.5. the spec file that authorized this run is read-only wherever the
    #      sandbox could reach it, or a workload could rewrite it for the
    #      NEXT run (League review C1). The driver passes its path.
    # 8. offline dependency cache (read-only), kept outside the workdir
    try:
        zones = safepath.writable_zones(spec)
        writable = _mount_folders(root, spec, zones)
        spec_file = os.environ.get("SANDCASTLE_SPEC_FILE")
        if spec_file:
            _protect_file(root, spec_file, zones, writable)
        if os.path.isdir(spec.cache_dir):
            cache = safepath.open_source(spec.cache_dir, zones)
            _bind(root, cache, CACHE_MOUNT, ro=True)
            os.close(cache)
    except safepath.UnsafePath as exc:
        _die(str(exc))

    # 9. tripwire shim, and the pipe it reports into
    _install_shim(root)
    pipe = safepath.open_source(os.path.join(stage, REPORT_PIPE), zones)
    _bind(root, pipe, REPORT_INSIDE, ro=True)
    os.close(pipe)

    # 10. pivot into the new root; the host root becomes invisible
    mounts.mount(root, root, None, mounts.MS_BIND | mounts.MS_REC, None)
    mounts.pivot_root(root, os.path.join(root, "old"))
    os.chdir("/")
    try:
        mounts.umount2("/old", mounts.MS_DETACH)
    except OSError as exc:
        _die(f"the host filesystem is still attached: {exc}")
    # nothing but /work, /tmp, /dev and rw mounts stays writable
    mounts.set_readonly("/", recursive=False)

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
        families = seccomp.LOOPBACK_ALLOWED_FAMILIES
    else:
        families = seccomp.DEFAULT_ALLOWED_FAMILIES
    _drop_capabilities()
    if spec.attribution_native:
        try:
            notif_fd = seccomp.apply_notif(
                seccomp.build_filter(allowed_families=families,
                                     user_notif=True))
        except OSError as exc:
            # Kernel refuses user-notify here (or the host sandbox blocks
            # seccomp(2)). Lockdown is not weakened: die loudly instead.
            _die(f"seccomp user-notification unavailable: {exc}; "
                 "run 'sandcastle probes' (user-notif) to check this host",
                 2)
    else:
        seccomp.apply(seccomp.build_filter(allowed_families=families))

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
