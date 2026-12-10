"""Probes: the host's capability matrix for running sandboxes.

Each probe runs in a real namespace via unshare, so a PASS means the
kernel actually allowed the operation unprivileged, not that we hope it
would. The probes are also used by the test suite as the environment gate.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

PROBES = (
    "unshare-binary",
    "userns",
    "tmpfs",
    "proc",
    "mknod",
    "pivot",
    "devpts",
    "lo-up",
    "egress",
    "seccomp",
    "rlimit",
    "gpu-amd",
    "gpu-nvidia",
    "user-notif",
    "kvm",
    "vm-hypervisor",
)

# Probes that run on the HOST itself, not inside a namespace: VMs are
# spawned on the host by `sandcastle vm`, so host capability is what counts.
HOST_SIDE_PROBES = ("unshare-binary", "kvm", "vm-hypervisor")


def _run_probe(name: str):
    """Run one probe in a subprocess; returns (ok, status, detail).

    status is PASS, WARN, or FAIL. WARN means "not available here, and
    that is fine": a warning never fails the probes run (hosts without
    an AMD GPU stay fully supported); it only informs.
    """
    env = dict(os.environ)
    env["PYTHONPATH"] = REPO_ROOT + os.pathsep + env.get("PYTHONPATH", "")

    if name in HOST_SIDE_PROBES:
        return _host_probe(name)

    from . import _frozen
    ns = ["unshare", "--user", "--map-root-user", "--mount",
          "--pid", "--fork", "--net", "--ipc", "--uts"]
    inner = _frozen.module_argv("probes", "__probe") + ["--probe", name]
    try:
        proc = subprocess.run([*ns, *inner], env=env, capture_output=True,
                               text=True, timeout=60)
    except FileNotFoundError:
        return False, "FAIL", "unshare failed to start"
    except subprocess.TimeoutExpired:
        return False, "FAIL", "probe timed out"
    out = (proc.stdout or "").strip()
    if proc.returncode == 0 and out.startswith("OK"):
        return True, "PASS", out[3:].strip()
    if proc.returncode == 0 and out.startswith("WARN"):
        return True, "WARN", out[5:].strip()
    return False, "FAIL", ((proc.stdout + proc.stderr).strip()[:200]
                           or f"exit {proc.returncode}")


def _host_probe(name: str):
    """Probes that run on the host itself (no namespace); (ok, status, detail).

    Like the GPU probes these are WARN-capable where absence is legitimate:
    a missing hypervisor or /dev/kvm never fails the probes run (the
    sandbox itself does not need them); `vm` specs fail fast instead.
    """
    if name == "unshare-binary":
        if shutil.which("unshare"):
            return True, "PASS", "unshare found on PATH"
        return False, "FAIL", "util-linux 'unshare' missing"

    if name == "kvm":
        from . import vm
        if vm.kvm_available():
            return True, "PASS", ("KVM available (/dev/kvm read-write); "
                                  "VMs use hardware acceleration")
        return True, "WARN", ("no /dev/kvm access; VMs fall back to TCG "
                              "software emulation (slower, same isolation); "
                              "vm specs keep working")

    if name == "vm-hypervisor":
        from . import vm
        try:
            prefix = vm.find_hypervisor("auto")
        except vm.VmError as exc:
            return True, "WARN", (f"no hypervisor binary on PATH ({exc}); "
                                  "vm specs fail fast with a clear error")
        version = vm.hypervisor_version(prefix[0])
        return True, "PASS", f"{prefix[0]} found ({version})"

    return False, "FAIL", f"unknown host probe {name}"


def _probe_body(name: str) -> str:
    """Runs inside a fresh namespace; prints OK detail / FAIL reason, exits."""
    import fcntl
    import resource
    import socket
    import struct
    import tempfile

    from . import mounts, seccomp

    try:
        if name == "userns":
            if os.geteuid() != 0:
                return "FAIL map-root-user did not map uid to 0"
            return f"OK uid=0 in user namespace (real uid {os.getuid()})"

        if name == "tmpfs":
            with tempfile.TemporaryDirectory(prefix="sc-probe-") as tmp:
                mounts.mount("tmpfs", tmp, "tmpfs", 0, b"size=1m,mode=0700")
                try:
                    marker = os.path.join(tmp, "probe")
                    with open(marker, "w") as fh:
                        fh.write("x")
                    return "OK tmpfs mounted and writable inside user namespace"
                finally:
                    mounts.umount2(tmp, mounts.MS_DETACH)

        if name == "proc":
            with tempfile.TemporaryDirectory(prefix="sc-probe-") as tmp:
                os.makedirs(os.path.join(tmp, "proc"))
                mounts.mount("proc", os.path.join(tmp, "proc"), "proc", 0, None)
                try:
                    pids = [p for p in os.listdir(os.path.join(tmp, "proc"))
                            if p.isdigit()]
                    return f"OK fresh proc mounted; {len(pids)} pid(s) visible"
                finally:
                    mounts.umount2(os.path.join(tmp, "proc"), mounts.MS_DETACH)

        if name == "mknod":
            import stat as st
            with tempfile.TemporaryDirectory(prefix="sc-probe-") as tmp:
                mounts.mount("tmpfs", tmp, "tmpfs", 0, b"size=1m,mode=0700")
                try:
                    os.mknod(os.path.join(tmp, "null"),
                             0o666 | st.S_IFCHR, os.makedev(1, 3))
                    with open(os.path.join(tmp, "null"), "wb"):
                        pass
                    return "OK /dev/null node created and opened in userns tmpfs"
                except PermissionError:
                    return ("OK degraded: mknod blocked by this kernel/host; "
                            "sandboxes fall back to a read-only /dev bind")
                finally:
                    mounts.umount2(tmp, mounts.MS_DETACH)

        if name == "pivot":
            # After pivot_root the original paths are unreachable from this
            # process, so TemporaryDirectory cleanup would fail; use mkdtemp
            # and tolerate the stray (empty) directory left in /tmp.
            stage = tempfile.mkdtemp(prefix="sc-probe-pivot-")
            root = os.path.join(stage, "root")
            _mkdir = os.makedirs
            _mkdir(root)
            mounts.mount("tmpfs", root, "tmpfs", 0, b"size=1m,mode=0700")
            # "old" must be created AFTER the tmpfs mount or it stays hidden
            _mkdir(os.path.join(root, "old"))
            _mkdir(os.path.join(root, "work"))
            mounts.mount(root, root, None, mounts.MS_BIND | mounts.MS_REC, None)
            mounts.pivot_root(root, os.path.join(root, "old"))
            os.chdir("/")
            mounts.umount2("/old", mounts.MS_DETACH)
            # After umount the empty "old" directory remains on the tmpfs
            # (that is normal); the security property is that it is EMPTY,
            # i.e. no host content is reachable through it.
            leftovers = os.listdir("/old")
            if not leftovers:
                return "OK pivot_root OK; host root detached; /old is empty"
            return f"FAIL host content still reachable via /old: {leftovers[:8]}"

        if name == "devpts":
            with tempfile.TemporaryDirectory(prefix="sc-probe-") as tmp:
                os.makedirs(os.path.join(tmp, "pts"))
                mounts.mount("devpts", os.path.join(tmp, "pts"), "devpts", 0,
                             b"newinstance,ptmxmode=0666,mode=620")
                try:
                    return "OK devpts newinstance mounted"
                finally:
                    mounts.umount2(os.path.join(tmp, "pts"), mounts.MS_DETACH)

        if name == "lo-up":
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            try:
                fcntl.ioctl(s.fileno(), 0x8914, struct.pack("16sH", b"lo", 0x1))
                buf = fcntl.ioctl(s.fileno(), 0x8913,
                                  struct.pack("16sH14s", b"lo", 0, b""))[16:18]
                flags = struct.unpack("H", buf)[0]
            finally:
                s.close()
            if flags & 0x1:
                return "OK loopback up inside fresh network namespace"
            return "FAIL loopback did not come up"

        if name == "egress":
            try:
                socket.create_connection(("1.1.1.1", 443), timeout=3).close()
                return "FAIL egress was possible (network lockdown broken!)"
            except OSError as exc:
                return f"OK egress blocked: {exc}"

        if name == "seccomp":
            seccomp.apply(seccomp.build_filter())
            s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            s.close()
            try:
                socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                return "FAIL AF_INET socket was allowed after filter"
            except OSError as exc:
                if exc.errno == 1:
                    return "OK seccomp: AF_UNIX ok, AF_INET -> EPERM"
                return f"FAIL unexpected errno for AF_INET: {exc.errno}"

        if name == "rlimit":
            resource.setrlimit(resource.RLIMIT_NOFILE, (64, 64))
            soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
            if (soft, hard) == (64, 64):
                return "OK rlimits applied (RLIMIT_NOFILE=64)"
            return "FAIL rlimit did not stick"

        if name == "user-notif":
            import select as _select

            from . import notify as _notify
            try:
                fd = seccomp.apply_notif(seccomp.build_filter(user_notif=True))
            except OSError as exc:
                return (f"WARN seccomp user-notification unavailable here "
                        f"(errno {exc.errno}: kernel < 5.0 or this host's "
                        f"own sandbox blocks seccomp(2)); native "
                        f"attribution cannot be used, specs with "
                        f"attribution.native fail fast with a clear error")
            r, w = os.pipe()
            pid = os.fork()
            if pid == 0:
                os.close(r)
                try:
                    socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                    os.write(w, b"ALLOWED")
                except OSError as exc:
                    os.write(w, str(exc.errno).encode())
                os.close(w)
                os._exit(0)
            os.close(w)
            ready, _, _ = _select.select([fd], [], [], 10)
            if not ready:
                return "FAIL no USER_NOTIF notification arrived"
            req = _notify._recv(fd)
            family = int(req.data.args[0]) & 0xFFFFFFFF
            _notify._deny(fd, int(req.id))
            verdict = os.read(r, 64).decode()
            os.close(r)
            os.waitpid(pid, 0)
            os.close(fd)
            if family == seccomp.AF_INET and verdict == "1":
                return ("OK seccomp user-notification: native attempts are "
                        "attributed and denied with EPERM")
            return (f"FAIL unexpected result family={family} verdict={verdict}")

        if name == "gpu-amd":
            from . import gpu
            summary = gpu.amd_summary()
            if summary is None:
                return ("WARN no AMD GPU on this host (/dev/kfd missing); "
                        "specs with gpu.amd fail fast with a clear error")
            return f"OK {summary}"

        if name == "gpu-nvidia":
            from . import gpu
            summary = gpu.nvidia_summary()
            if summary is None:
                return ("WARN no NVIDIA GPU on this host (/dev/nvidiactl "
                        "missing); specs with gpu.nvidia fail fast with a "
                        "clear error")
            return f"OK {summary}"

        return f"FAIL unknown probe {name}"
    except Exception as exc:  # probe isolation: report, never crash probes
        return f"FAIL {type(exc).__name__}: {exc}"


def run_all() -> int:
    results = []
    for name in PROBES:
        ok, status, detail = _run_probe(name)
        results.append((name, ok, status, detail))
        print(f"{status}  {name:18} {detail}")
    failed = [name for name, ok, _, _ in results if not ok]
    warns = [name for name, ok, st, _ in results if ok and st == "WARN"]
    if failed:
        print(f"\n{len(failed)} probe(s) failed: {', '.join(failed)}")
        return 1
    suffix = f" ({len(warns)} warning(s))" if warns else ""
    print("\nAll probes passed" + suffix +
          ": this host can run locked-down sandboxes "
          "fully unprivileged.")
    return 0


def main(argv) -> int:
    # argv convention: first argument after the script/module name, i.e.
    # main(sys.argv[1:]) -> ["--probe", NAME] for `python -m sandcastle.probes`.
    if len(argv) >= 2 and argv[0] == "--probe":
        out = _probe_body(argv[1])
        print(out)
        return 0 if not out.startswith("FAIL") else 1
    return run_all()


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
