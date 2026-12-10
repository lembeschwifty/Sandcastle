"""In-sandbox supervisor for seccomp user-notification (ADR-011).

When a spec opts into ``attribution: {native: true}``, the seccomp filter
returns SECCOMP_RET_USER_NOTIF for blocked socket() families instead of
EPERM. The kernel suspends the call and hands it to a listener fd; this
module is the supervisor loop that receives each notification, attributes
it (origin exe + argv from /proc), appends a report entry with the same
schema as the sitecustomize tripwire, and then denies the call with EPERM.

Design invariants (ADR-011):
  * DENY-ONLY: the supervisor never CONTINUEs a syscall, so the classic
    seccomp TOCTOU race cannot occur.
  * FAIL-CLOSED: any fault in the supervisor (poll error, ioctl error,
    lost notification fd) kills the workload immediately and exits 125.
    If the supervisor itself dies, the kernel fails pending/future
    notifications with ENOSYS, so the network stays blocked: attribution
    is lost, lockdown never is.
  * KEEP-ALIVE (owner requirement): the loop polls with a short timeout
    and re-checks the listener fd (F_GETFD) every cycle, so a supervisor
    crash cannot trigger a domino effect of silently unsupervised calls.
"""
from __future__ import annotations

import ctypes
import errno
try:
    import fcntl
except ImportError:  # non-Linux: the USER_NOTIF supervisor is Linux-only
    fcntl = None
import json
import os
import platform
import select
import signal
import time

EPERM = 1
POLL_TIMEOUT_MS = 200  # keep-alive cadence: fd health re-checked each cycle
SUPERVISOR_FAULT_EXIT = 125

# ---------------------------------------------------------------------------
# Kernel structures and ioctls (include/uapi/linux/seccomp.h)
# ---------------------------------------------------------------------------

_IOC_WRITE = 1
_IOC_READ = 2
_IOC_MAGIC = 0x21  # seccomp ioctl magic is '!' (include/uapi/linux/seccomp.h)


def _IOC(dir_: int, nr: int, size: int) -> int:
    return (dir_ << 30) | (size << 16) | (_IOC_MAGIC << 8) | nr


class _SeccompData(ctypes.Structure):
    _fields_ = [
        ("nr", ctypes.c_int),
        ("arch", ctypes.c_uint),
        ("instruction_pointer", ctypes.c_ulonglong),
        ("args", ctypes.c_ulonglong * 6),
    ]


class _SeccompNotif(ctypes.Structure):
    # Matches struct seccomp_notif (include/uapi/linux/seccomp.h):
    # {__u64 len; __u64 id; struct seccomp_data data;} — 80 bytes on x86_64.
    # NOTE: the kernel does NOT report the caller's pid here; see _resolve_pid.
    _fields_ = [
        ("len", ctypes.c_ulonglong),
        ("id", ctypes.c_ulonglong),
        ("data", _SeccompData),
    ]


class _SeccompNotifResp(ctypes.Structure):
    _fields_ = [
        ("id", ctypes.c_ulonglong),
        ("val", ctypes.c_longlong),
        ("flags", ctypes.c_int),
    ]


_SIZEOF_NOTIF = ctypes.sizeof(_SeccompNotif)     # 80 on x86_64
_SIZEOF_RESP = ctypes.sizeof(_SeccompNotifResp)  # 24 on x86_64

SECCOMP_IOCTL_NOTIF_RECV = _IOC(_IOC_WRITE | _IOC_READ, 0, _SIZEOF_NOTIF)
SECCOMP_IOCTL_NOTIF_SEND = _IOC(_IOC_WRITE | _IOC_READ, 1, _SIZEOF_RESP)
SECCOMP_IOCTL_NOTIF_ID_VALID = _IOC(_IOC_READ, 2, 8)

FAMILY_NAMES = {2: "AF_INET (IPv4)", 10: "AF_INET6 (IPv6)",
               17: "AF_PACKET", 16: "AF_NETLINK"}

def supported() -> bool:
    """Cheap pre-flight: kernel >= 5.0 and x86_64 (heuristic only)."""
    try:
        major = int(platform.release().split(".")[0])
    except (ValueError, IndexError):
        return False
    return major >= 5 and platform.machine() in ("x86_64", "amd64")


def capable() -> bool:
    """REAL capability check: can this host install a USER_NOTIF filter?

    Forks a throwaway child that actually attempts seccomp(2) with the
    USER_NOTIF flag and reports success/failure through its exit code.
    This catches hosts whose own sandbox blocks the seccomp(2) syscall
    (observed on containerized build hosts: prctl filters still work,
    seccomp(2) returns ENOSYS) — a version check cannot see that.
    The child installs a filter but exits immediately, so the check is
    harmless. Callers use this to fail fast with an actionable message.
    """
    if not hasattr(os, "fork"):
        return False  # non-posix host (Windows): no fork, no USER_NOTIF
    pid = os.fork()
    if pid == 0:
        try:
            from . import seccomp as _seccomp
            fd = _seccomp.apply_notif(_seccomp.build_filter(user_notif=True))
            os.close(fd)
            os._exit(0)
        except OSError as exc:
            os._exit(1 + (exc.errno & 0x7F))
        except Exception:
            os._exit(200)
    _, status = os.waitpid(pid, 0)
    return os.WIFEXITED(status) and os.WEXITSTATUS(status) == 0


# ---------------------------------------------------------------------------
# Attribution helpers
# ---------------------------------------------------------------------------

def origin_for(pid: int) -> str:
    """The executable path behind a pid, or a clear fallback marker."""
    try:
        return os.readlink(f"/proc/{pid}/exe")
    except OSError:
        return "<exited>"


def argv_for(pid: int) -> list:
    """The argv of a pid as a list of strings (best effort)."""
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            raw = fh.read()
        if not raw:
            return []
        return [part.decode("utf-8", "replace") for part in raw.split(b"\0") if part]
    except OSError:
        return []


def write_entry(report_path: str, entry: dict) -> None:
    """Append one report entry to the sandbox's jsonl report file."""
    line = json.dumps(entry, separators=(",", ":"))
    try:
        with open(report_path, "a") as fh:
            fh.write(line + "\n")
    except OSError:
        # The report is an audit aid, never a supervision dependency:
        # losing an entry must not break the deny loop.
        pass


def _supervisor_fault(reason: str):
    """A uniform fault marker for supervisor-fault report entries."""
    return {"ts": round(time.time(), 3), "kind": "supervisor-fault",
            "detail": reason}


# ---------------------------------------------------------------------------
# Notification transport
# ---------------------------------------------------------------------------

def _recv(notif_fd: int) -> _SeccompNotif:
    req = _SeccompNotif()
    req.len = _SIZEOF_NOTIF
    rc = fcntl.ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_RECV, req)
    if rc < 0:
        raise OSError(ctypes.get_errno(), "NOTIF_RECV failed")
    return req


def _deny(notif_fd: int, notif_id: int) -> None:
    resp = _SeccompNotifResp()
    resp.id = notif_id
    resp.val = -EPERM
    resp.flags = 0
    try:
        fcntl.ioctl(notif_fd, SECCOMP_IOCTL_NOTIF_SEND, resp)
    except OSError as exc:
        if exc.errno == errno.ENOENT:
            return  # target died mid-attempt; the block already won
        raise


def _resolve_pid(req, fallback: int) -> int:
    """The kernel notification carries no caller pid (struct seccomp_notif
    has no pid field), so attribute the call by matching the suspended
    syscall (number + instruction pointer) in /proc/<pid>/syscall of each
    descendant. If nothing matches (kernel does not expose the syscall
    state), fall back to the supervised workload pid — best effort, and
    safe: the verdict is deny-only either way."""
    try:
        nr = int(req.data.nr)
        ip = int(req.data.instruction_pointer)
    except (AttributeError, TypeError, ValueError):
        return fallback
    try:
        names = os.listdir("/proc")
    except OSError:
        return fallback
    for name in names:
        if not name.isdigit():
            continue
        try:
            with open(f"/proc/{name}/syscall") as fh:
                parts = fh.read().split()
        except OSError:
            continue
        if len(parts) < 9 or parts[0] != str(nr):
            continue
        try:
            if int(parts[8], 16) == ip:
                return int(name)
        except ValueError:
            continue
    return fallback


# ---------------------------------------------------------------------------
# Supervisor loop
# ---------------------------------------------------------------------------

def run(notif_fd: int, child_pid: int, report_path: str) -> int:
    """Supervise the workload; attribute and deny network attempts.

    Runs until the workload exits; returns its exit code (WEXITSTATUS, or
    128+signal). Any supervisor fault kills the workload, records a
    supervisor-fault entry, and exits 125 (never a silent degrade).
    """
    def fail_closed(reason: str) -> int:
        write_entry(report_path, _supervisor_fault(reason))
        try:
            os.kill(child_pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os._exit(SUPERVISOR_FAULT_EXIT)

    def forward(sig, _frame):  # keep-alive for signals: pass through
        try:
            os.kill(child_pid, sig)
        except ProcessLookupError:
            pass

    for sig in (signal.SIGTERM, signal.SIGINT):
        signal.signal(sig, forward)

    while True:
        # KEEP-ALIVE: re-check the listener fd every cycle so a closed or
        # revoked fd cannot silently stop attribution (owner requirement).
        try:
            fcntl.fcntl(notif_fd, fcntl.F_GETFD)
        except OSError:
            return fail_closed("listener fd invalid (F_GETFD)")

        # Reap anything that exited: the workload itself AND orphans
        # (workload grandchildren reparent to the supervisor as pid 1;
        # unreaped they would zombie and could exhaust the pid space).
        while True:
            try:
                done, status = os.waitpid(-1, os.WNOHANG)
            except ChildProcessError:
                return 0  # no children at all; nothing left to supervise
            if done == 0:
                break  # nothing exited yet
            if done == child_pid:
                if os.WIFEXITED(status):
                    return os.WEXITSTATUS(status)
                if os.WIFSIGNALED(status):
                    return 128 + os.WTERMSIG(status)

        try:
            ready, _, _ = select.select([notif_fd], [], [], POLL_TIMEOUT_MS / 1000)
        except OSError:
            return fail_closed("poll on notification fd failed")
        if not ready:
            continue

        try:
            req = _recv(notif_fd)
        except OSError as exc:
            return fail_closed(f"NOTIF_RECV: {exc}")

        pid = _resolve_pid(req, child_pid)
        family = int(req.data.args[0]) & 0xFFFFFFFF
        write_entry(report_path, {
            "ts": round(time.time(), 3),
            "pid": pid,
            "kind": "socket-create",
            "detail": f"{FAMILY_NAMES.get(family, family)} (native)",
            "origin": f"{origin_for(pid)} (native)",
            "argv": argv_for(pid),
        })

        try:
            _deny(notif_fd, int(req.id))
        except OSError as exc:
            return fail_closed(f"NOTIF_SEND: {exc}")
