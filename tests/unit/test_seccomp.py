"""Unit tests for the seccomp-BPF builder (program shape only; enforcement
is exercised for real by the integration suite inside actual sandboxes)."""
import platform
import struct
import unittest

from sandcastle import seccomp

X86_64_ONLY = unittest.skipUnless(
    platform.machine().lower() in ("x86_64", "amd64"),
    "the BPF builder is x86_64-only")


def run_bpf(prog: bytes, nr: int, arch: int = seccomp.AUDIT_ARCH_X86_64,
            arg0: int = 0, arg1: int = 0) -> int:
    """Execute an assembled classic-BPF filter over a synthetic
    seccomp_data and return the RET k-value. Supports exactly the
    instruction kinds build_filter emits (LD|W|ABS, JEQ, JSET, RET)."""
    data = (nr.to_bytes(4, "little") + arch.to_bytes(4, "little")
            + b"\x00" * 8 + arg0.to_bytes(8, "little")
            + arg1.to_bytes(8, "little"))
    A = 0
    pc = 0
    while pc * 8 < len(prog):
        code, jt, jf, k = struct.unpack_from("<HBBI", prog, pc * 8)
        if code == (seccomp.BPF_LD | seccomp.BPF_W | seccomp.BPF_ABS):
            A = int.from_bytes(data[k:k + 4], "little")
        elif code == (seccomp.BPF_JMP | seccomp.BPF_JEQ | seccomp.BPF_K):
            pc += jt if A == k else jf
        elif code == (seccomp.BPF_JMP | seccomp.BPF_JSET | seccomp.BPF_K):
            pc += jt if (A & k) else jf
        elif code == (seccomp.BPF_RET | seccomp.BPF_K):
            return k
        else:
            raise AssertionError(f"unsupported instruction {code:#x}")
        pc += 1
    raise AssertionError("program fell off the end without RET")


def ret_codes(prog: bytes) -> set:
    """All k-values of BPF_RET instructions in the assembled program."""
    codes = set()
    for i in range(0, len(prog), 8):
        code, _jt, _jf, k = struct.unpack_from("<HBBI", prog, i)
        if code == 0x06:  # BPF_RET | BPF_K
            codes.add(k)
    return codes


@X86_64_ONLY
class SeccompBuilderTests(unittest.TestCase):
    def test_canonical_x86_64_syscall_numbers(self):
        # spot-check against arch/x86/entry/syscalls/syscall_64.tbl
        self.assertEqual(seccomp.SYS["socket"], 41)
        self.assertEqual(seccomp.SYS["clone"], 56)
        self.assertEqual(seccomp.SYS["mount"], 165)
        self.assertEqual(seccomp.SYS["lookup_dcookie"], 212)
        self.assertEqual(seccomp.SYS["unshare"], 272)
        self.assertEqual(seccomp.SYS["setns"], 308)
        self.assertEqual(seccomp.SYS["clone3"], 435)
        self.assertEqual(seccomp.SYS["mount_setattr"], 442)

    def test_program_is_multiple_of_8_bytes(self):
        prog = seccomp.build_filter()
        self.assertGreater(len(prog), 0)
        self.assertEqual(len(prog) % 8, 0)

    def test_program_returns_allow_errnoeperm_enosys_kill(self):
        prog = seccomp.build_filter()
        codes = ret_codes(prog)
        self.assertIn(seccomp.SECCOMP_RET_ALLOW, codes)
        self.assertIn(seccomp.SECCOMP_RET_ERRNO | seccomp.EPERM, codes)
        self.assertIn(seccomp.SECCOMP_RET_ERRNO | seccomp.ENOSYS, codes)
        self.assertIn(seccomp.SECCOMP_RET_KILL_PROCESS, codes)

    def test_default_denied_blocks_mount_and_namespace_syscalls(self):
        denied = seccomp.default_denied()
        self.assertIn(seccomp.SYS["mount"], denied)
        self.assertIn(seccomp.SYS["unshare"], denied)
        self.assertIn(seccomp.SYS["setns"], denied)
        self.assertIn(seccomp.SYS["pivot_root"], denied)
        self.assertIn(seccomp.SYS["bpf"], denied)
        self.assertIn(seccomp.SYS["ptrace"], denied)
        self.assertIn(seccomp.SYS["mount_setattr"], denied)

    def test_loopback_mode_keeps_inet_unblocked_by_seccomp(self):
        prog = seccomp.build_filter(
            allowed_families=seccomp.LOOPBACK_ALLOWED_FAMILIES)
        for fam in (seccomp.AF_INET, seccomp.AF_INET6):
            self.assertEqual(run_bpf(prog, seccomp.SYS["socket"], arg0=fam),
                             seccomp.SECCOMP_RET_ALLOW)
        # everything beyond unix and inet stays blocked in loopback mode;
        # kernel-level AF_INET policy is the netns itself (no route out)
        codes = ret_codes(prog)
        self.assertIn(seccomp.SECCOMP_RET_ERRNO | seccomp.EPERM, codes)

    def test_label_jumps_resolve_and_stay_in_range(self):
        # assemble() raises ValueError if any symbolic jump is out of range
        prog = seccomp.build_filter()
        self.assertEqual(len(prog) % 8, 0)

    def test_apply_rejects_malformed_program(self):
        with self.assertRaises(ValueError):
            seccomp.apply(b"\x00" * 7)
        with self.assertRaises(ValueError):
            seccomp.apply(b"")

    def test_user_notif_filter_encodes_user_notif_for_socket_families(self):
        # ADR-011: with user_notif=True the blocked families must return
        # SECCOMP_RET_USER_NOTIF (suspend + notify), not EPERM directly
        prog = seccomp.build_filter(user_notif=True)
        codes = ret_codes(prog)
        self.assertIn(seccomp.SECCOMP_RET_USER_NOTIF, codes)
        # the rest of the policy is unchanged
        self.assertIn(seccomp.SECCOMP_RET_ALLOW, codes)
        self.assertIn(seccomp.SECCOMP_RET_KILL_PROCESS, codes)
        self.assertIn(seccomp.SECCOMP_RET_ERRNO | seccomp.ENOSYS, codes)

    def test_user_notif_replaces_the_family_eperm_ret(self):
        # the socket-family path uses USER_NOTIF instead of EPERM; the
        # EPERM ret remains for the denied-syscall path
        both = ret_codes(seccomp.build_filter())
        notif = ret_codes(seccomp.build_filter(user_notif=True))
        self.assertIn(seccomp.SECCOMP_RET_ERRNO | seccomp.EPERM, both)
        self.assertIn(seccomp.SECCOMP_RET_ERRNO | seccomp.EPERM, notif)
        self.assertNotIn(seccomp.SECCOMP_RET_USER_NOTIF, both)

    def test_default_filter_unchanged_without_user_notif(self):
        # byte-exact: default builds must not change with the new feature
        self.assertEqual(seccomp.build_filter(),
                         seccomp.build_filter(user_notif=False))

    def test_sys_seccomp_number_is_canonical(self):
        # x86_64 syscall 317 = seccomp (syscall_64.tbl)
        self.assertEqual(seccomp.SYS["seccomp"], 317)

    def test_new_listener_flag_value(self):
        # include/uapi/linux/seccomp.h: SECCOMP_FILTER_FLAG_NEW_LISTENER
        self.assertEqual(seccomp.SECCOMP_FILTER_FLAG_NEW_LISTENER, 0x8)

    # -- League review 2026-12: x32 ABI + mknod family (H1/H2) -------------

    def test_canonical_numbers_for_newly_denied_syscalls(self):
        # syscall_64.tbl: mknod=133, mknodat=259, io_uring_setup=425
        self.assertEqual(seccomp.SYS["mknod"], 133)
        self.assertEqual(seccomp.SYS["mknodat"], 259)
        self.assertEqual(seccomp.SYS["io_uring_setup"], 425)

    def test_mknod_family_and_io_uring_are_denied(self):
        denied = seccomp.default_denied()
        for name in ("mknod", "mknodat", "io_uring_setup"):
            self.assertIn(seccomp.SYS[name], denied)

    def test_interpreter_denied_syscalls_get_eperm(self):
        prog = seccomp.build_filter()
        for name in ("mount", "unshare", "setns", "bpf", "ptrace",
                     "mknod", "mknodat", "io_uring_setup"):
            self.assertEqual(run_bpf(prog, seccomp.SYS[name]),
                             seccomp.SECCOMP_RET_ERRNO | seccomp.EPERM, name)

    def test_interpreter_x32_syscalls_are_killed(self):
        # nr | 0x40000000 must KILL, never fall through to ALLOW — this
        # was the proven bypass: x32 mount/bpf/ptrace all returned ALLOW
        prog = seccomp.build_filter()
        for nr in (seccomp.SYS["mount"], seccomp.SYS["bpf"],
                   seccomp.SYS["ptrace"], seccomp.SYS["socket"], 0):
            self.assertEqual(
                run_bpf(prog, nr | seccomp.X32_SYSCALL_BIT),
                seccomp.SECCOMP_RET_KILL_PROCESS, f"nr={nr:#x}")

    def test_interpreter_wrong_arch_is_killed(self):
        prog = seccomp.build_filter()
        self.assertEqual(run_bpf(prog, 0, arch=0x40000003),  # AUDIT_ARCH_I386
                         seccomp.SECCOMP_RET_KILL_PROCESS)

    def test_interpreter_socket_family_policy(self):
        prog = seccomp.build_filter()
        # an allowlist: vsock, xdp and families that don't exist yet included
        for fam in [f for f in range(64) if f != seccomp.AF_UNIX]:
            self.assertEqual(run_bpf(prog, seccomp.SYS["socket"], arg0=fam),
                             seccomp.SECCOMP_RET_ERRNO | seccomp.EPERM,
                             f"family={fam}")
        self.assertEqual(run_bpf(prog, seccomp.SYS["socket"], arg0=1),
                         seccomp.SECCOMP_RET_ALLOW)  # AF_UNIX
        self.assertEqual(run_bpf(prog, 0), seccomp.SECCOMP_RET_ALLOW)  # read

    def test_interpreter_terminal_injection_is_denied(self):
        prog = seccomp.build_filter()
        ioctl = seccomp.SYS["ioctl"]
        for request in (seccomp.TIOCSTI, seccomp.TIOCLINUX,
                        seccomp.TIOCSTI | 1 << 32):  # high word is ignored
            self.assertEqual(run_bpf(prog, ioctl, arg1=request),
                             seccomp.SECCOMP_RET_ERRNO | seccomp.EPERM)
        self.assertEqual(run_bpf(prog, ioctl, arg1=0x5401),  # TCGETS
                         seccomp.SECCOMP_RET_ALLOW)


if __name__ == "__main__":
    unittest.main()
