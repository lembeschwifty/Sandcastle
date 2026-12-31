import os
import subprocess
import sys
import tempfile
import unittest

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


if __name__ == "__main__":
    unittest.main()
