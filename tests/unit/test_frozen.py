"""Unit tests for the frozen-executable re-exec helpers (ADR-014)."""
import os
import sys
import unittest
import unittest.mock as mock

from sandcastle import _frozen


class FrozenDetectionTests(unittest.TestCase):
    def test_not_frozen_in_tests(self):
        self.assertFalse(_frozen.frozen())

    def test_frozen_when_pyinstaller_sets_the_flag(self):
        with mock.patch.object(sys, "frozen", True, create=True):
            self.assertTrue(_frozen.frozen())


class ArgvTests(unittest.TestCase):
    def test_module_argv_from_source(self):
        self.assertEqual(_frozen.module_argv("probes", "__probe"),
                         [sys.executable, "-m", "sandcastle.probes"])

    def test_module_argv_frozen_uses_hidden_command(self):
        with mock.patch.object(sys, "frozen", True, create=True):
            self.assertEqual(_frozen.module_argv("launch", "__launch"),
                             [sys.executable, "__launch"])

    def test_cli_argv_from_source(self):
        self.assertEqual(_frozen.cli_argv("run", "--", "echo"),
                         [sys.executable, "-m", "sandcastle.cli",
                          "run", "--", "echo"])

    def test_cli_argv_frozen(self):
        with mock.patch.object(sys, "frozen", True, create=True):
            self.assertEqual(_frozen.cli_argv("run", "--", "echo"),
                             [sys.executable, "run", "--", "echo"])

    def test_pip_argv_from_source_uses_own_interpreter(self):
        self.assertEqual(_frozen.pip_argv(), [sys.executable, "-m", "pip"])

    def test_pip_argv_frozen_uses_system_python_or_clean_error(self):
        with mock.patch.object(sys, "frozen", True, create=True):
            try:
                argv = _frozen.pip_argv()
                # a python from PATH (may legitimately BE sys.executable,
                # e.g. CI runners where python3 on PATH is the interpreter)
                self.assertEqual(argv[1:], ["-m", "pip"])
                self.assertTrue(os.path.basename(argv[0]).startswith("python"))
            except RuntimeError as exc:
                self.assertIn("does not bundle", str(exc))


class HiddenEntryPointTests(unittest.TestCase):
    """cli.main routes the hidden commands to the right module mains."""

    def test_probe_route(self):
        from sandcastle import cli
        with mock.patch("sandcastle.probes.main", return_value=0) as m:
            rc = cli.main(["__probe", "--probe", "kvm"])
        self.assertEqual(rc, 0)
        m.assert_called_once_with(["--probe", "kvm"])

    def test_launch_route(self):
        from sandcastle import cli
        with mock.patch("sandcastle.launch.main", return_value=0) as m:
            rc = cli.main(["__launch", "spec.json", "stage", "--", "echo"])
        self.assertEqual(rc, 0)
        m.assert_called_once_with(["spec.json", "stage", "--", "echo"])

    def test_mknod_route(self):
        from sandcastle import cli
        with mock.patch("sandcastle.gpu.mknod_probe_child", return_value=1) as m:
            rc = cli.main(["__mknod"])
        self.assertEqual(rc, 1)
        m.assert_called_once_with()


if __name__ == "__main__":
    unittest.main()
