"""Unit tests for the user-notify supervisor (ADR-011).

Kernel-dependent behavior (a real attributed run) is covered by the
integration suite and skips honestly on hosts whose sandbox blocks
seccomp(2). Everything here is testable anywhere: ioctl encoding, struct
layout, report entries, attribution fallbacks, and fail-closed logic.
"""
import ctypes
import json
import os
import tempfile
import unittest
from unittest import mock

from sandcastle import notify
from tests.helpers import LINUX_ONLY


class IoctlEncodingTests(unittest.TestCase):
    """The ioctl numbers must match include/uapi/linux/seccomp.h exactly:
    an off-by-one bit here becomes EINVAL (or worse, a no-op) at runtime,
    and the kernel does not negotiate sizes for us."""

    def test_notif_recv_ioctl(self):
        self.assertEqual(notify.SECCOMP_IOCTL_NOTIF_RECV, 0xC0502100)

    def test_notif_send_ioctl(self):
        self.assertEqual(notify.SECCOMP_IOCTL_NOTIF_SEND, 0xC0182101)

    def test_notif_id_valid_ioctl(self):
        self.assertEqual(notify.SECCOMP_IOCTL_NOTIF_ID_VALID, 0x80082102)

    def test_struct_sizes_match_kernel_layouts(self):
        # struct seccomp_notif {u64 len; u64 id; seccomp_data data;}
        self.assertEqual(ctypes.sizeof(notify._SeccompData), 64)
        self.assertEqual(ctypes.sizeof(notify._SeccompNotif), 80)
        # struct seccomp_notif_resp {u64 id; s64 val; s32 flags;}
        self.assertEqual(ctypes.sizeof(notify._SeccompNotifResp), 24)

    def test_notif_struct_has_no_kernel_pid_field(self):
        # the kernel does NOT report the caller pid in the notification;
        # if these fields ever reappear the struct silently grows past 80
        # bytes and every ioctl fails with EINVAL
        names = [name for name, _ in notify._SeccompNotif._fields_]
        self.assertEqual(names, ["len", "id", "data"])


class SupportedTests(unittest.TestCase):
    def test_supported_on_modern_x86_64_kernel(self):
        with mock.patch("platform.release", return_value="6.18.35"), \
                mock.patch("platform.machine", return_value="x86_64"):
            self.assertTrue(notify.supported())

    def test_unsupported_on_old_kernel(self):
        with mock.patch("platform.release", return_value="4.19.0"), \
                mock.patch("platform.machine", return_value="x86_64"):
            self.assertFalse(notify.supported())

    def test_unsupported_on_garbage_release(self):
        with mock.patch("platform.release", return_value=""):
            self.assertFalse(notify.supported())


@LINUX_ONLY
class CapableTests(unittest.TestCase):
    def test_capable_returns_a_real_bool(self):
        # host-dependent by design (forks a child that really attempts
        # seccomp(2) NEW_LISTENER): what is testable anywhere is that
        # the answer is a plain bool, never a crash or a None
        self.assertIsInstance(notify.capable(), bool)


class AttributionHelperTests(unittest.TestCase):
    def test_origin_for_reads_proc_exe(self):
        with mock.patch("os.readlink",
                        return_value="/usr/bin/curl") as rl:
            self.assertEqual(notify.origin_for(123), "/usr/bin/curl")
            rl.assert_called_once_with("/proc/123/exe")

    def test_origin_for_falls_back_on_error(self):
        with mock.patch("os.readlink", side_effect=OSError(3, "nope")):
            self.assertEqual(notify.origin_for(123), "<exited>")

    def test_argv_for_splits_nul_separated_cmdline(self):
        payload = b"/usr/bin/curl\0http://example.com\0\0"
        with mock.patch("builtins.open",
                        mock.mock_open(read_data=payload)):
            self.assertEqual(notify.argv_for(7),
                             ["/usr/bin/curl", "http://example.com"])

    def test_argv_for_empty_cmdline(self):
        with mock.patch("builtins.open", mock.mock_open(read_data=b"")):
            self.assertEqual(notify.argv_for(7), [])

    def test_argv_for_falls_back_on_error(self):
        with mock.patch("builtins.open", side_effect=OSError(2, "gone")):
            self.assertEqual(notify.argv_for(7), [])


class ReportEntryTests(unittest.TestCase):
    def test_write_entry_appends_jsonl(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = os.path.join(tmp, "report.jsonl")
            notify.write_entry(path, {"ts": 1.0, "kind": "socket-create"})
            notify.write_entry(path, {"ts": 2.0, "kind": "socket-create"})
            with open(path) as fh:
                lines = fh.read().splitlines()
            self.assertEqual(len(lines), 2)
            self.assertEqual(json.loads(lines[0])["kind"], "socket-create")
            self.assertEqual(json.loads(lines[1])["ts"], 2.0)

    def test_write_entry_swallows_report_errors(self):
        # the report is an audit aid, never a supervision dependency
        notify.write_entry("/definitely/not/a/dir/report.jsonl",
                           {"kind": "socket-create"})

    def test_supervisor_fault_entry_shape(self):
        entry = notify._supervisor_fault("NOTIF_RECV: boom")
        self.assertEqual(entry["kind"], "supervisor-fault")
        self.assertIn("boom", entry["detail"])
        self.assertIn("ts", entry)


class ResolvePidTests(unittest.TestCase):
    """_resolve_pid: /proc scan by suspended syscall, best-effort."""

    def _fake_req(self, nr=41, ip=0x7F00):
        req = notify._SeccompNotif()
        req.data.nr = nr
        req.data.instruction_pointer = ip
        return req

    def _run(self, req, mapping, fallback):
        """mapping: pid -> /proc/<pid>/syscall text for the fake /proc."""
        import io

        def fake_open(path, *args, **kwargs):
            return io.StringIO(mapping.get(path, ""))

        names = [os.path.basename(os.path.dirname(k))
                 for k in mapping] + ["self"]
        with mock.patch("os.listdir", return_value=names), \
                mock.patch("builtins.open", side_effect=fake_open):
            return notify._resolve_pid(req, fallback)

    def test_matches_suspended_syscall(self):
        mapping = {
            "/proc/7/syscall": "41 0x2 0x1 0x0 0x0 0x0 0x0 0x7ffd 0xdead",
            "/proc/42/syscall": "41 0x2 0x1 0x0 0x0 0x0 0x0 0x7ffd 0x7f00",
        }
        self.assertEqual(self._run(self._fake_req(), mapping, 99), 42)

    def test_no_match_falls_back_to_workload_pid(self):
        mapping = {
            "/proc/7/syscall": "41 0x2 0x1 0x0 0x0 0x0 0x0 0x7ffd 0xdead",
        }
        self.assertEqual(self._run(self._fake_req(), mapping, 99), 99)

    def test_other_syscall_number_not_matched(self):
        mapping = {
            "/proc/7/syscall": "42 0 0 0 0 0 0 0 0x7f00",
        }
        self.assertEqual(self._run(self._fake_req(), mapping, 99), 99)

    def test_short_syscall_line_skipped(self):
        mapping = {
            "/proc/7/syscall": "41 running",
        }
        self.assertEqual(self._run(self._fake_req(), mapping, 99), 99)

    def test_unreadable_proc_entries_skipped(self):
        def boom(path, *a, **k):
            raise OSError(2, "gone")

        with mock.patch("os.listdir", return_value=["7"]), \
                mock.patch("builtins.open", side_effect=boom):
            self.assertEqual(
                notify._resolve_pid(self._fake_req(), 99), 99)

    def test_listdir_failure_falls_back(self):
        with mock.patch("os.listdir", side_effect=OSError(2, "gone")):
            self.assertEqual(notify._resolve_pid(self._fake_req(), 99), 99)


@LINUX_ONLY
class FailClosedTests(unittest.TestCase):
    """Any supervisor fault must kill the workload and exit 125."""

    def _fault(self, child, patches):
        """Run notify.run with patches active; return (kill, exit, report).

        patches: dict of mock target -> MagicMock configured by the test.
        The report text is read inside the tempdir's lifetime (fail_closed
        writes it, then the mocked os._exit raises SystemExit, and the
        TemporaryDirectory would be cleaned up before the test body).
        """
        with tempfile.TemporaryDirectory() as tmp:
            report = os.path.join(tmp, "report.jsonl")
            for target, m in patches.items():
                patcher = mock.patch(target, m)
                patcher.start()
                self.addCleanup(patcher.stop)
            with mock.patch("os.kill") as kill, \
                    mock.patch("os._exit",
                               side_effect=SystemExit(125)) as ex:
                with self.assertRaises(SystemExit):
                    notify.run(3, child, report)
            body = ""
            if os.path.exists(report):
                with open(report) as fh:
                    body = fh.read()
            return kill, ex, body

    def test_invalid_listener_fd_fails_closed(self):
        kill, ex, report = self._fault(1234, {
            "fcntl.fcntl": mock.MagicMock(
                side_effect=OSError(9, "Bad file descriptor")),
        })
        kill.assert_called_once_with(1234, 9)  # SIGKILL
        self.assertEqual(ex.call_args[0][0], 125)
        entry = json.loads(report)
        self.assertEqual(entry["kind"], "supervisor-fault")
        self.assertIn("listener fd", entry["detail"])

    def test_recv_error_fails_closed(self):
        kill, ex, report = self._fault(1234, {
            "fcntl.fcntl": mock.MagicMock(return_value=0),
            "os.waitpid": mock.MagicMock(return_value=(0, 0)),
            "select.select": mock.MagicMock(return_value=([3], [], [])),
            "fcntl.ioctl": mock.MagicMock(
                side_effect=OSError(22, "Invalid argument")),
        })
        kill.assert_called_once_with(1234, 9)
        self.assertEqual(ex.call_args[0][0], 125)
        self.assertIn("NOTIF_RECV", report)

    def test_poll_error_fails_closed(self):
        kill, ex, report = self._fault(1234, {
            "fcntl.fcntl": mock.MagicMock(return_value=0),
            "os.waitpid": mock.MagicMock(return_value=(0, 0)),
            "select.select": mock.MagicMock(
                side_effect=OSError(11, "cannot allocate")),
        })
        kill.assert_called_once_with(1234, 9)
        self.assertIn("poll", report)

    def test_send_error_fails_closed(self):
        # first ioctl (RECV) succeeds, second (SEND deny) fails; the
        # entry must still be written before the fault is declared
        good_req = notify._SeccompNotif()
        good_req.data.nr = 41
        good_req.data.args[0] = 2  # AF_INET
        good_req.id = 77

        def ioctl_side(fd, cmd, arg):
            if cmd == notify.SECCOMP_IOCTL_NOTIF_RECV:
                ctypes.memmove(ctypes.addressof(arg),
                               ctypes.byref(good_req), notify._SIZEOF_NOTIF)
                return 0
            raise OSError(5, "I/O error")

        kill, ex, report = self._fault(1234, {
            "fcntl.fcntl": mock.MagicMock(return_value=0),
            "os.waitpid": mock.MagicMock(return_value=(0, 0)),
            "select.select": mock.MagicMock(return_value=([3], [], [])),
            "os.kill": mock.MagicMock(return_value=None),
            "fcntl.ioctl": mock.MagicMock(side_effect=ioctl_side),
            "sandcastle.notify.origin_for": mock.MagicMock(
                return_value="/usr/bin/curl"),
            "sandcastle.notify.argv_for": mock.MagicMock(
                return_value=["/usr/bin/curl"]),
        })
        kill.assert_called_once_with(1234, 9)
        self.assertIn("NOTIF_SEND", report)
        self.assertIn("socket-create", report)

    def test_exited_workload_exit_code_forwarded(self):
        # child already reaped: waitpid raises ChildProcessError -> the
        # supervisor returns 0 cleanly (nothing left to supervise)
        with tempfile.TemporaryDirectory() as tmp:
            report = os.path.join(tmp, "report.jsonl")
            with mock.patch("os.waitpid",
                            side_effect=ChildProcessError()), \
                    mock.patch("fcntl.fcntl", return_value=0):
                self.assertEqual(notify.run(3, 4242, report), 0)

    def test_orphans_are_reaped_before_the_workload_exits(self):
        # grandchildren reparent to the supervisor (pid 1): the drain loop
        # must reap them, not just the direct child. The mock terminates:
        # first waitpid reaps the orphan, the next returns the workload's
        # exit (a mock that never ends loops forever with real select).
        waitseq = [(7, 0), (4242, 0)]

        def waitpid(_who, _flags):
            return waitseq.pop(0) if waitseq else (0, 0)

        with tempfile.TemporaryDirectory() as tmp:
            report = os.path.join(tmp, "report.jsonl")
            with mock.patch("fcntl.fcntl", return_value=0), \
                    mock.patch("os.waitpid", side_effect=waitpid), \
                    mock.patch("os.WIFEXITED", return_value=True), \
                    mock.patch("os.WEXITSTATUS", return_value=0):
                self.assertEqual(notify.run(3, 4242, report), 0)

    def test_signaled_workload_exit_code_forwarded(self):
        with tempfile.TemporaryDirectory() as tmp:
            report = os.path.join(tmp, "report.jsonl")
            with mock.patch("fcntl.fcntl", return_value=0):
                with mock.patch(
                        "os.waitpid",
                        side_effect=[(4242, 2)]) as wp, \
                        mock.patch("os.WIFEXITED", return_value=False), \
                        mock.patch("os.WIFSIGNALED", return_value=True), \
                        mock.patch("os.WTERMSIG", return_value=9):
                    self.assertEqual(notify.run(3, 4242, report), 128 + 9)


if __name__ == "__main__":
    unittest.main()
