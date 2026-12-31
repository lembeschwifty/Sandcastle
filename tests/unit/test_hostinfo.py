import json
import unittest

from sandcastle import hostinfo


class WindowsParsingTests(unittest.TestCase):
    def test_vm_list_and_gpu(self):
        raw = json.dumps({
            "gpus": ["AMD Radeon"], "gpu_percent": 140.0,
            "gpu_memory_bytes": 5, "hyperv": "ok",
            "vms": [{"id": "a", "name": "lab", "state": "Running",
                     "vcpus": 4, "cpu_percent": 7, "memory_mb": 4096,
                     "uptime_s": 60},
                    {"id": "b", "name": "old", "state": "Off"}]}).encode()
        got = hostinfo.parse_windows_query(b"\xef\xbb\xbf" + raw)
        self.assertEqual(got["gpu"]["percent"], 100.0)
        lab, old = got["machines"]
        self.assertTrue(lab["running"])
        self.assertEqual((old["running"], old["state"]), (False, "Stopped"))
        self.assertIsNone(old["memory_mb"])
        self.assertEqual(got["notes"], [])

    def test_unwrapped_single_vm_and_denied_note(self):
        got = hostinfo.parse_windows_query(json.dumps({
            "vms": {"id": "a", "name": "x", "state": "Off"},
            "gpus": "One", "hyperv": "denied"}).encode())
        self.assertEqual(len(got["machines"]), 1)
        self.assertEqual(got["gpu"]["names"], ["One"])
        self.assertIn("Hyper-V Administrators", got["notes"][0])

    def test_unknown_gpu_load_is_none_not_zero(self):
        got = hostinfo.parse_windows_query(b'{"gpu_percent": null}')
        self.assertIsNone(got["gpu"]["percent"])

    def test_wsl_list_utf16_and_utf8(self):
        text = ("  NAME              STATE           VERSION\r\n"
                "* Ubuntu            Running         2\r\n"
                "  My Distro 24      Stopped         1\r\n")
        for raw in (text.encode("utf-16-le"), text.encode("utf-8")):
            got = hostinfo.parse_wsl_list(raw)
            self.assertEqual([(m["name"], m["running"], m["kind"])
                              for m in got],
                             [("Ubuntu", True, "WSL 2"),
                              ("My Distro 24", False, "WSL 1")])

    def test_wsl_help_text_is_not_a_machine(self):
        self.assertEqual(hostinfo.parse_wsl_list(
            b"Windows Subsystem for Linux has no installed distributions."),
            [])


class LinuxParsingTests(unittest.TestCase):
    def test_proc(self):
        self.assertEqual(hostinfo.parse_proc_stat(
            "cpu  10 0 10 70 10 0 0 0 0 0\ncpu0 1"), (20, 100))
        self.assertEqual(hostinfo.parse_meminfo(
            "MemTotal: 100 kB\nMemFree: 10 kB\nMemAvailable: 40 kB\n"),
            (60 * 1024, 100 * 1024))


class MonitorTests(unittest.TestCase):
    def test_broken_source_reports_none(self):
        class Broken:
            def __getattr__(self, name):
                raise OSError(name)
        mon = hostinfo.HostMonitor(Broken(), start=False)
        mon.sample()
        mon.refresh_inventory()
        snap = mon.snapshot()
        for key in ("cpu_percent", "memory", "gpu", "disk", "uptime_s"):
            self.assertIsNone(snap["host"][key], key)

    def test_cpu_percent_is_a_delta(self):
        class Source:
            times = iter([(0, 0), (25, 100)])

            def cpu_times(self):
                return next(self.times)
        mon = hostinfo.HostMonitor(Source(), start=False)
        mon.sample()
        mon.sample()
        self.assertEqual(mon.snapshot()["history"]["cpu"], [None, 25.0])


if __name__ == "__main__":
    unittest.main()
