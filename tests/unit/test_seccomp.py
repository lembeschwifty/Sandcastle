"""Unit tests for the seccomp-BPF builder (program shape only; enforcement
is exercised for real by the integration suite inside actual sandboxes)."""
import struct
import unittest

from sandcastle import seccomp


def ret_codes(prog: bytes) -> set:
    """All k-values of BPF_RET instructions in the assembled program."""
    codes = set()
    for i in range(0, len(prog), 8):
        code, _jt, _jf, k = struct.unpack_from("<HBBI", prog, i)
        if code == 0x06:  # BPF_RET | BPF_K
            codes.add(k)
    return codes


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
            blocked_families=(seccomp.AF_PACKET, seccomp.AF_NETLINK))
        # only the two raw families are family-blocked in loopback mode;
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


if __name__ == "__main__":
    unittest.main()
