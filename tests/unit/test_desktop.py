import json
import os
import subprocess
import sys
import tempfile
import unittest
import unittest.mock as mock

from sandcastle import desktop
from sandcastle.spec import Spec


class DesktopTests(unittest.TestCase):
    def test_dashboard_loads_without_linux_only_modules(self):
        # Windows has no fcntl or resource, and ctypes.CDLL(None) fails there
        code = ("import sys, ctypes\n"
                "sys.modules['fcntl'] = sys.modules['resource'] = None\n"
                "def refuse(*a, **k): raise TypeError('no libc')\n"
                "ctypes.CDLL = refuse\n"
                "import sandcastle.cli, sandcastle.webui, sandcastle.desktop")
        proc = subprocess.run([sys.executable, "-c", code],
                              capture_output=True, text=True)
        self.assertEqual(proc.returncode, 0, proc.stderr)

    def test_edge_found_on_windows(self):
        edge = r"C:\PF86\Microsoft\Edge\Application\msedge.exe"
        self.assertEqual(desktop.find_browser(
            {"ProgramFiles(x86)": r"C:\PF86"}, lambda p: p == edge,
            windows=True), edge)

    def test_no_browser(self):
        self.assertIsNone(desktop.find_browser({}, lambda p: False,
                                               lambda n: None, windows=True))
        self.assertIsNone(desktop.find_browser({}, lambda p: False,
                                               lambda n: None, windows=False))

    def test_default_spec_is_valid_and_kept(self):
        with tempfile.TemporaryDirectory() as home:
            path = desktop.default_spec(home)
            self.assertEqual(Spec.load(path).workdir,
                             os.path.join(home, "workspace"))
            before = os.stat(path).st_mtime_ns
            desktop.default_spec(home)
            self.assertEqual(os.stat(path).st_mtime_ns, before)

    def _profile(self, home, account):
        default = os.path.join(home, "app-window", "Default")
        os.makedirs(default)
        with open(os.path.join(default, "Preferences"), "w") as fh:
            json.dump({"account_info": account}, fh)

    def test_signed_in(self):
        for files, expected in (
                ({}, False),
                ({"Local State": '{"profile": {"info_cache": {"Default": '
                                 '{"user_name": ""}}}}'}, False),
                ({"Local State": '{"profile": {"info_cache": {"Default": '
                                 '{"user_name": "x"}}}}'}, True),
                ({"Local State": "not json"}, True)):
            with tempfile.TemporaryDirectory() as profile:
                for name, text in files.items():
                    with open(os.path.join(profile, name), "w") as fh:
                        fh.write(text)
                self.assertEqual(desktop.signed_in(profile), expected, files)

    def test_window_that_gets_signed_in_is_closed(self):
        with tempfile.TemporaryDirectory() as home, \
                mock.patch.object(desktop, "find_browser",
                                  return_value="edge"), \
                mock.patch.object(desktop.webbrowser, "open") as tab, \
                mock.patch.object(desktop.sys, "stderr"), \
                mock.patch.object(desktop.subprocess, "Popen") as popen:
            popen.return_value.wait.side_effect = lambda _: (
                self._profile(home, [{"email": "x"}]),
                (_ for _ in ()).throw(subprocess.TimeoutExpired("edge", 1)))
            self.assertFalse(desktop.open_window("http://x/", home, 0))
            self.assertIn("--disable-features=msImplicitSignin",
                          popen.call_args[0][0])
            popen.return_value.terminate.assert_called_once()
            tab.assert_called_once()
            # the next start goes straight to a tab
            popen.reset_mock()
            self.assertFalse(desktop.open_window("http://x/", home, 0))
            popen.assert_not_called()


if __name__ == "__main__":
    unittest.main()
