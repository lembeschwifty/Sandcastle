"""Portability contract (packaging plan milestone 1, docs/packaging-plan.md).

The package must IMPORT everywhere (Windows included); the Linux-only
primitives must fail with a clean, actionable error where they cannot work,
never an ImportError/AttributeError traceback. On Linux these tests assert
the imports and driver selection still work as before.
"""
import errno
import importlib
import unittest

from tests.helpers import IS_LINUX


class ImportSafetyTests(unittest.TestCase):
    """Every module imports on every platform."""

    def test_all_modules_import(self):
        for name in ("sandcastle", "sandcastle.cli", "sandcastle.webui",
                     "sandcastle.probes", "sandcastle.drivers",
                     "sandcastle.launch", "sandcastle.notify",
                     "sandcastle.seccomp", "sandcastle.mounts",
                     "sandcastle.gpu", "sandcastle.vm", "sandcastle.spec",
                     "sandcastle.depcache", "sandcastle.report"):
            importlib.import_module(name)


@unittest.skipUnless(not IS_LINUX, "asserts the clean non-Linux failure paths")
class NonLinuxFailureTests(unittest.TestCase):
    def test_mount_raises_clean_oserror(self):
        from sandcastle import mounts
        with self.assertRaises(OSError) as ctx:
            mounts.mount("tmpfs", "/nonexistent-target", "tmpfs", 0, None)
        self.assertEqual(ctx.exception.errno, errno.ENOSYS)
        self.assertIn("Linux-only", str(ctx.exception))

    def test_seccomp_raises_clean_oserror(self):
        from sandcastle import seccomp
        with self.assertRaises(OSError) as ctx:
            seccomp.set_no_new_privs()
        self.assertEqual(ctx.exception.errno, errno.ENOSYS)
        self.assertIn("Linux-only", str(ctx.exception))

    def test_notify_capable_is_false_without_fork(self):
        from sandcastle import notify
        self.assertFalse(notify.capable())

    def test_get_driver_raises_clean_driver_error(self):
        from sandcastle.drivers import DriverError, get_driver
        with self.assertRaises(DriverError) as ctx:
            get_driver()
        self.assertIn("No verified driver", str(ctx.exception))


@unittest.skipUnless(IS_LINUX, "asserts the Linux driver path is intact")
class LinuxDriverTests(unittest.TestCase):
    def test_linux_driver_selected(self):
        from sandcastle.drivers import LinuxDriver, get_driver
        self.assertIsInstance(get_driver(), LinuxDriver)

    def test_capable_returns_bool(self):
        from sandcastle import notify
        self.assertIsInstance(notify.capable(), bool)
