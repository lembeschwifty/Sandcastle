"""Hand-built seccomp-BPF filters. Stdlib only (ctypes).

The syscall numbers below are the canonical x86_64 numbers from
arch/x86/entry/syscalls/syscall_64.tbl in the Linux source; each was also
probed empirically on the build host where the outer sandbox allowed it
(syscalls masked by the host's own seccomp were verified against the
kernel table instead).

Filter policy (defense in depth, layer 2 of 3):
  * socket() for every family except AF_UNIX -> EPERM (plus AF_INET and
    AF_INET6 in "loopback" mode). An allowlist: AF_VSOCK reaches the
    hypervisor and ignores network namespaces, and families added to the
    kernel later stay closed (ADR-017)
  * ioctl(TIOCSTI / TIOCLINUX) -> EPERM, so a workload sharing your
    terminal cannot type commands into the shell you return to
  * namespace and mount syscalls (unshare, setns, mount, pivot_root, the
    fsopen/move_mount family) -> EPERM, so a compromised workload cannot
    re-arrange its own isolation
  * ptrace, bpf, kexec, module loading, keyring, perf, process_vm_*,
    userfaultfd, open_by_handle_at, reboot/swap/acct and friends -> EPERM
  * mknod/mknodat (device-node creation; the workload is uid 0 with
    CAP_MKNOD in the userns) and io_uring_setup -> EPERM
  * clone() with any CLONE_NEW* flag -> EPERM; clone3 -> ENOSYS so glibc
    falls back to clone (which is then flag-checked)
  * x32 ABI syscall numbers (nr | 0x40000000) -> KILL_PROCESS (the arch
    gate passes x32, so the bit must be checked explicitly)
  * unknown architecture -> KILL_PROCESS (a wrong-arch binary cannot run
    around the filter)
"""
from __future__ import annotations

import ctypes
import platform

# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

AUDIT_ARCH_X86_64 = 0xC000003E

# canonical x86_64 syscall numbers (see module docstring for provenance)
SYS = {
    "ioctl": 16,
    "socket": 41,
    "clone": 56,
    "ptrace": 101,
    "pivot_root": 155,
    "acct": 163,
    "mount": 165,
    "umount2": 166,
    "swapon": 167,
    "swapoff": 168,
    "reboot": 169,
    "iopl": 172,
    "ioperm": 173,
    "init_module": 175,
    "delete_module": 176,
    "quotactl": 179,
    "lookup_dcookie": 212,
    "kexec_load": 246,
    "add_key": 248,
    "request_key": 249,
    "keyctl": 250,
    "unshare": 272,
    "perf_event_open": 298,
    "open_by_handle_at": 304,
    "setns": 308,
    "process_vm_readv": 310,
    "process_vm_writev": 311,
    "finit_module": 313,
    "kexec_file_load": 320,
    "bpf": 321,
    "userfaultfd": 323,
    "open_tree": 428,
    "move_mount": 429,
    "fsopen": 430,
    "fsconfig": 431,
    "fsmount": 432,
    "fspick": 433,
    "clone3": 435,
    "mount_setattr": 442,
    "mknod": 133,
    "mknodat": 259,
    "io_uring_setup": 425,
    "seccomp": 317,
}

AF_UNIX = 1
AF_INET = 2
AF_INET6 = 10
AF_PACKET = 17
AF_NETLINK = 16

AF_VSOCK = 40
AF_XDP = 44

DEFAULT_ALLOWED_FAMILIES = (AF_UNIX,)
LOOPBACK_ALLOWED_FAMILIES = (AF_UNIX, AF_INET, AF_INET6)

# include/uapi/asm-generic/ioctls.h: push input into a terminal
TIOCSTI = 0x5412
TIOCLINUX = 0x541C

CLONE_NEWNS = 0x00010000
CLONE_NEWCGROUP = 0x02000000
CLONE_NEWUTS = 0x04000000
CLONE_NEWIPC = 0x08000000
CLONE_NEWUSER = 0x10000000
CLONE_NEWPID = 0x20000000
CLONE_NEWNET = 0x40000000
CLONE_NS_MASK = (
    CLONE_NEWNS | CLONE_NEWCGROUP | CLONE_NEWUTS | CLONE_NEWIPC
    | CLONE_NEWUSER | CLONE_NEWPID | CLONE_NEWNET
)

# x32 ABI: on CONFIG_X86_X32_ABI kernels the syscall number carries this
# bit (nr | 0x40000000). The arch gate reports AUDIT_ARCH_X86_64 for x32
# too, so without an explicit check every exact-match deny below would
# fall through to ALLOW (League review 2026-12: proven with a BPF
# interpreter — x32 mount/bpf/ptrace all returned ALLOW).
X32_SYSCALL_BIT = 0x40000000

EPERM = 1
ENOSYS = 38

SECCOMP_RET_ALLOW = 0x7FFF0000
SECCOMP_RET_ERRNO = 0x00050000
SECCOMP_RET_KILL_PROCESS = 0x80000000
# USER_NOTIF (kernel >= 5.0): suspend the syscall and notify a listener fd.
# Used ONLY for deny-with-attribution; the supervisor never CONTINUEs.
SECCOMP_RET_USER_NOTIF = 0x7FC00000
PR_SET_NO_NEW_PRIVS = 38
PR_SET_SECCOMP = 22
SECCOMP_MODE_FILTER = 2
SECCOMP_SET_MODE_FILTER = 2  # seccomp(2) operation: install a filter
SECCOMP_FILTER_FLAG_NEW_LISTENER = 0x8  # return a listener fd

# BPF instruction encoding
BPF_LD = 0x00
BPF_ALU = 0x04
BPF_JMP = 0x05
BPF_RET = 0x06
BPF_W = 0x00
BPF_ABS = 0x20
BPF_K = 0x00
BPF_JEQ = 0x10
BPF_JSET = 0x40
BPF_AND = 0x50

# seccomp_data field offsets (little endian, x86_64)
OFF_NR = 0
OFF_ARCH = 4
OFF_ARG0 = 16
OFF_ARG1 = 24


class UnsupportedArch(RuntimeError):
    """Raised when the seccomp engine runs on an architecture it cannot build for."""


# ---------------------------------------------------------------------------
# Tiny BPF assembler with symbolic labels
# ---------------------------------------------------------------------------

class _Asm:
    def __init__(self) -> None:
        self._prog: list[tuple] = []
        self._labels: dict[str, int] = {}

    def label(self, name: str) -> None:
        self._labels[name] = len(self._prog)

    def _ins(self, code: int, jt, jf, k: int, jt_l=None, jf_l=None) -> None:
        self._prog.append((code, jt, jf, k, jt_l, jf_l))

    def ld_abs(self, k: int) -> None:
        self._ins(BPF_LD | BPF_W | BPF_ABS, 0, 0, k)

    def alu_and(self, k: int) -> None:
        self._ins(BPF_ALU | BPF_AND | BPF_K, 0, 0, k)

    def jeq(self, k: int, jt=0, jf=0, jt_l=None, jf_l=None) -> None:
        self._ins(BPF_JMP | BPF_JEQ | BPF_K, jt, jf, k, jt_l, jf_l)

    def jset(self, k: int, jt=0, jf=0, jt_l=None, jf_l=None) -> None:
        self._ins(BPF_JMP | BPF_JSET | BPF_K, jt, jf, k, jt_l, jf_l)

    def ret(self, k: int) -> None:
        self._ins(BPF_RET | BPF_K, 0, 0, k)

    def assemble(self) -> bytes:
        out = bytearray()
        for i, (code, jt, jf, k, jt_l, jf_l) in enumerate(self._prog):
            if jt_l is not None:
                jt = self._labels[jt_l] - (i + 1)
            if jf_l is not None:
                jf = self._labels[jf_l] - (i + 1)
            if not (0 <= jt <= 255 and 0 <= jf <= 255):
                raise ValueError(f"BPF jump out of range at instruction {i}")
            # struct sock_filter { u16 code; u8 jt; u8 jf; u32 k; }
            out += code.to_bytes(2, "little") + bytes((jt, jf)) + k.to_bytes(4, "little")
        return bytes(out)


# ---------------------------------------------------------------------------
# Filter construction
# ---------------------------------------------------------------------------

def default_denied() -> tuple:
    """Syscalls denied outright (EPERM) inside a SandCastle sandbox."""
    names = (
        "ptrace", "pivot_root", "acct", "mount", "umount2", "swapon",
        "swapoff", "reboot", "iopl", "ioperm", "init_module", "finit_module",
        "delete_module", "quotactl", "lookup_dcookie", "kexec_load",
        "kexec_file_load", "add_key", "request_key", "keyctl", "unshare",
        "setns", "perf_event_open", "open_by_handle_at", "process_vm_readv",
        "process_vm_writev", "userfaultfd", "bpf", "open_tree", "move_mount",
        "fsopen", "fsconfig", "fsmount", "fspick", "mount_setattr",
        # device-node creation: the workload runs as uid 0 with CAP_MKNOD
        # inside the userns, and the project's own mknod probe proves node
        # creation works there; on device-cgroup-permissive hosts a raw
        # disk node could then be opened. All of the sandbox's OWN mknods
        # (launch.py _setup_dev/_setup_gpu) happen BEFORE the filter is
        # installed, so denying them here is safe.
        "mknod", "mknodat",
        # io_uring worker threads can execute ops (incl. IORING_OP_SOCKET
        # on >= 5.19) without the submitter's seccomp filter
        "io_uring_setup",
    )
    return tuple(SYS[n] for n in names)


def build_filter(
    allowed_families: tuple = DEFAULT_ALLOWED_FAMILIES,
    denied: tuple = (),
    user_notif: bool = False,
) -> bytes:
    """Build the seccomp-BPF program (bytes) for the lockdown policy.

    ``denied`` defaults to :func:`default_denied` when empty.

    With ``user_notif=True``, every other socket family returns
    SECCOMP_RET_USER_NOTIF instead of EPERM, so the in-sandbox supervisor
    can attribute the attempt (origin exe + argv) before denying it
    (ADR-011). The verdict is always deny (EPERM); the supervisor never
    CONTINUEs a call, so TOCTOU is impossible.
    """
    if platform.machine().lower() not in ("x86_64", "amd64"):
        raise UnsupportedArch(
            f"seccomp builder supports x86_64 only, found {platform.machine()}"
        )
    if not denied:
        denied = default_denied()

    a = _Asm()
    # architecture gate
    a.ld_abs(OFF_ARCH)
    a.jeq(AUDIT_ARCH_X86_64, jt=0, jf_l="kill")
    # syscall dispatch
    a.ld_abs(OFF_NR)
    # x32 ABI: nr with the x32 bit set is not any canonical x86_64 number,
    # so it must never reach the ALLOW fallthrough — kill the process.
    a.jset(X32_SYSCALL_BIT, jt_l="kill", jf=0)
    a.jeq(SYS["socket"], jt_l="sock", jf=0)
    a.jeq(SYS["ioctl"], jt_l="ioctlchk", jf=0)
    a.jeq(SYS["clone3"], jt_l="enosys", jf=0)
    a.jeq(SYS["clone"], jt_l="clonechk", jf=0)
    for nr in denied:
        a.jeq(nr, jt_l="eperm", jf=0)
    a.ret(SECCOMP_RET_ALLOW)

    # socket(family, ...) family check
    a.label("sock")
    a.ld_abs(OFF_ARG0)
    for fam in allowed_families:
        a.jeq(fam, jt_l="allow", jf=0)
    a.ret(SECCOMP_RET_USER_NOTIF if user_notif
          else SECCOMP_RET_ERRNO | EPERM)

    # ioctl(fd, request) terminal-injection check; the kernel reads the
    # request as 32 bits, so the low word is the whole value
    a.label("ioctlchk")
    a.ld_abs(OFF_ARG1)
    for request in (TIOCSTI, TIOCLINUX):
        a.jeq(request, jt_l="eperm", jf=0)
    a.label("allow")
    a.ret(SECCOMP_RET_ALLOW)

    # clone(flags, ...) namespace-flag check
    a.label("clonechk")
    a.ld_abs(OFF_ARG0)
    a.jset(CLONE_NS_MASK, jt_l="eperm", jf=0)
    a.ret(SECCOMP_RET_ALLOW)

    a.label("eperm")
    a.ret(SECCOMP_RET_ERRNO | EPERM)
    a.label("enosys")
    a.ret(SECCOMP_RET_ERRNO | ENOSYS)
    a.label("kill")
    a.ret(SECCOMP_RET_KILL_PROCESS)
    return a.assemble()


# ---------------------------------------------------------------------------
# Filter installation
# ---------------------------------------------------------------------------

_libc = None


def _libc_handle():
    """Load libc and bind prctl/syscall lazily, on first use.

    ``ctypes.CDLL(None)`` fails at import time on Windows; installing
    seccomp filters is Linux-only at runtime, so lazy loading keeps this
    module importable everywhere (packaging plan: docs/packaging-plan.md).
    """
    global _libc
    if _libc is None:
        import os as _os
        if _os.name != "posix":
            import errno as _errno
            raise OSError(_errno.ENOSYS,
                          "seccomp is Linux-only; this host cannot run "
                          "seccomp-filtered sandboxes")
        libc = ctypes.CDLL(None, use_errno=True)
        libc.prctl.restype = ctypes.c_int
        # PR_SET_SECCOMP passes a struct sock_fprog* as the third argument.
        libc.prctl.argtypes = [
            ctypes.c_int, ctypes.c_ulong, ctypes.c_void_p, ctypes.c_ulong,
            ctypes.c_ulong,
        ]
        libc.syscall.restype = ctypes.c_long
        _libc = libc
    return _libc


class _SockFprog(ctypes.Structure):
    _fields_ = [("len", ctypes.c_ushort), ("filter", ctypes.c_void_p)]


def set_no_new_privs() -> None:
    if _libc_handle().prctl(PR_SET_NO_NEW_PRIVS, 1, 0, 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_NO_NEW_PRIVS failed")


def apply(prog_bytes: bytes) -> None:
    """Install ``prog_bytes`` as the process's seccomp filter (irreversible)."""
    if len(prog_bytes) % 8 != 0 or not prog_bytes:
        raise ValueError("seccomp program must be a non-empty multiple of 8 bytes")
    set_no_new_privs()
    buf = ctypes.create_string_buffer(prog_bytes, len(prog_bytes))
    sfp = _SockFprog(len(prog_bytes) // 8, ctypes.cast(buf, ctypes.c_void_p))
    if _libc_handle().prctl(PR_SET_SECCOMP, SECCOMP_MODE_FILTER,
                            ctypes.byref(sfp), 0, 0) != 0:
        raise OSError(ctypes.get_errno(), "PR_SET_SECCOMP failed")


def apply_notif(prog_bytes: bytes) -> int:
    """Install a USER_NOTIF filter via seccomp(2); return the notif fd.

    USER_NOTIF filters cannot be installed through prctl(2); the seccomp(2)
    syscall is required. glibc has no seccomp() wrapper, so this calls the
    raw syscall (x86_64 nr 317). Raises OSError (ENOSYS/EINVAL) on kernels
    without user-notification support (< 5.0) or hosts whose own sandbox
    blocks seccomp(2), so callers can fail fast with a clear message
    instead of silently weakening attribution.
    """
    if len(prog_bytes) % 8 != 0 or not prog_bytes:
        raise ValueError("seccomp program must be a non-empty multiple of 8 bytes")
    set_no_new_privs()
    buf = ctypes.create_string_buffer(prog_bytes, len(prog_bytes))
    sfp = _SockFprog(len(prog_bytes) // 8, ctypes.cast(buf, ctypes.c_void_p))
    rc = _libc_handle().syscall(
        ctypes.c_long(SYS["seccomp"]),
        ctypes.c_long(SECCOMP_SET_MODE_FILTER),
        ctypes.c_long(SECCOMP_FILTER_FLAG_NEW_LISTENER),
        ctypes.c_void_p(ctypes.addressof(sfp)),
    )
    if rc < 0:
        raise OSError(
            ctypes.get_errno(),
            "seccomp(SECCOMP_SET_MODE_FILTER, NEW_LISTENER) failed",
        )
    return int(rc)
