"""Unit tests for AMD GPU passthrough planning (ADR-010).

The build host has no AMD GPU (honest limitation), so device discovery
is tested with a patched _char_node (which itself is tested against
REAL host nodes like /dev/null) plus real glob patterns against fake
trees. The mknod probe and the driver's flag selection are exercised
with mocks where the host cannot provide the real thing.
"""
import os
import types
import unittest
import unittest.mock as mock

from sandcastle import gpu


def fake_char_factory(paths, gid=44, major=235, minors=None):
    """A stand-in for gpu._char_node: char devices only for known paths."""
    minors = minors or {}
    def fake(path):
        if path not in paths:
            return None
        return types.SimpleNamespace(
            st_gid=gid, st_rdev=os.makedev(major, minors.get(path, 0)))
    return fake


class _PatchMixin:
    """Shared helpers: patch _char_node and glob for fake device trees."""

    def _patch(self, paths, **kw):
        return mock.patch("sandcastle.gpu._char_node", fake_char_factory(paths, **kw))

    def _patch_glob(self, found):
        import fnmatch
        return mock.patch("sandcastle.gpu.glob.glob",
                          lambda pattern: [p for p in found
                                          if fnmatch.fnmatch(p, pattern)])


class DeviceNodeTests(unittest.TestCase):
    def test_real_char_node_detects_dev_null(self):
        st = gpu._char_node("/dev/null")
        self.assertIsNotNone(st, "host /dev/null must read as a char device")
        self.assertGreaterEqual(os.major(st.st_rdev), 0)

    def test_real_char_node_rejects_regular_file(self):
        with open("/tmp/sc-gpu-not-a-device", "w") as fh:
            fh.write("x")
        self.addCleanup(os.remove, "/tmp/sc-gpu-not-a-device")
        self.assertIsNone(gpu._char_node("/tmp/sc-gpu-not-a-device"))

    def test_real_char_node_rejects_missing(self):
        self.assertIsNone(gpu._char_node("/tmp/sc-gpu-no-such-path"))


class EnumerateDevicesTests(_PatchMixin, unittest.TestCase):
    def test_compute_profile_expansion(self):
        paths = {"/dev/kfd", "/dev/dri/renderD128", "/dev/dri/renderD129"}
        found = ["/dev/dri/renderD129", "/dev/dri/renderD128"]  # unsorted on purpose
        with self._patch(paths), self._patch_glob(found):
            nodes = gpu.enumerate_devices("compute")
        self.assertEqual([n.path for n in nodes],
                         ["/dev/kfd", "/dev/dri/renderD128",
                          "/dev/dri/renderD129"])
        for node in nodes:
            self.assertEqual(node.major, 235)
            self.assertEqual(node.gid, 44)

    def test_full_profile_adds_cards_sorted(self):
        paths = {"/dev/kfd", "/dev/dri/renderD128", "/dev/dri/card0"}
        found = ["/dev/dri/card0", "/dev/dri/renderD128"]
        with self._patch(paths), self._patch_glob(found):
            nodes = gpu.enumerate_devices("full")
        self.assertEqual([n.path for n in nodes],
                         ["/dev/kfd", "/dev/dri/renderD128",
                          "/dev/dri/card0"])

    def test_unknown_profile_rejected(self):
        with self.assertRaises(gpu.GpuError) as ctx:
            gpu.enumerate_devices("turbo")
        self.assertIn("unknown GPU profile", str(ctx.exception))

    def test_missing_kfd_fails_fast_with_actionable_message(self):
        paths = {"/dev/dri/renderD128"}
        with self._patch(paths), self._patch_glob(["/dev/dri/renderD128"]):
            with self.assertRaises(gpu.GpuError) as ctx:
                gpu.enumerate_devices("compute")
        self.assertIn("/dev/kfd", str(ctx.exception))
        self.assertIn("amdgpu", str(ctx.exception))

    def test_no_render_nodes_fails_fast(self):
        paths = {"/dev/kfd"}
        with self._patch(paths), self._patch_glob([]):
            with self.assertRaises(gpu.GpuError) as ctx:
                gpu.enumerate_devices("compute")
        self.assertIn("render nodes", str(ctx.exception))

    def test_full_profile_without_cards_fails_fast(self):
        paths = {"/dev/kfd", "/dev/dri/renderD128"}
        with self._patch(paths), self._patch_glob(["/dev/dri/renderD128"]):
            with self.assertRaises(gpu.GpuError) as ctx:
                gpu.enumerate_devices("full")
        self.assertIn("full", str(ctx.exception))

    def test_non_char_kfd_rejected(self):
        # kfd exists but is not a character device: fail, never assume
        paths = {"/dev/dri/renderD128"}
        with self._patch(paths), self._patch_glob(["/dev/dri/renderD128"]):
            with self.assertRaises(gpu.GpuError):
                gpu.enumerate_devices("compute")


class HostSummaryTests(_PatchMixin, unittest.TestCase):
    def test_no_gpu_host_returns_none(self):
        if gpu._char_node("/dev/kfd") is not None:
            self.skipTest("host has a real AMD GPU")
        self.assertIsNone(gpu.host_summary())

    def test_gpu_host_summary(self):
        paths = {"/dev/kfd", "/dev/dri/renderD128"}
        with self._patch(paths), self._patch_glob(["/dev/dri/renderD128"]):
            summary = gpu.host_summary()
        self.assertIn("/dev/kfd present", summary)
        self.assertIn("1 render node(s)", summary)


class MknodProbeTests(unittest.TestCase):
    def test_probe_returns_bool(self):
        # on this host mknod is blocked, so the honest expectation is False;
        # the test pins that the probe runs end to end and returns a bool
        result = gpu.mknod_capable()
        self.assertIsInstance(result, bool)

    def test_probe_failure_path_is_false(self):
        with mock.patch("subprocess.run",
                        side_effect=FileNotFoundError("no unshare")):
            self.assertFalse(gpu.mknod_capable())


class SetupGpuTests(unittest.TestCase):
    """launch._setup_gpu logic (mount effects mocked; no real mounts).

    The real bind path is exercised by every existing sandbox test (the
    same mounts.bind call the essentials use); here we verify the GPU
    decision logic: mknod mode, per-device bind fallback, fatal errors.
    """

    def _run(self, strategy, devices):
        import sandcastle.launch as launch
        with mock.patch("sandcastle.launch.mounts.bind") as bind, \
             mock.patch("sandcastle.launch.os.mknod") as mknod:
            launch._setup_gpu("/fake-root", devices, strategy)
        return bind, mknod

    def test_mknod_strategy_creates_0666_nodes(self):
        import stat as stat_module
        devices = [gpu.DeviceNode("/dev/kfd", 235, 0, 44)]
        bind, mknod = self._run("mknod", devices)
        mknod.assert_called_once_with(
            "/fake-root/dev/kfd",
            0o666 | stat_module.S_IFCHR, os.makedev(235, 0))
        bind.assert_not_called()

    def test_mknod_failure_falls_back_to_bind(self):
        import sandcastle.launch as launch
        devices = [gpu.DeviceNode("/dev/kfd", 235, 0, 44)]
        with mock.patch("sandcastle.launch.mounts.bind") as bind, \
             mock.patch("sandcastle.launch.os.mknod",
                        side_effect=OSError(1, "not permitted")):
            launch._setup_gpu("/fake-root", devices, "mknod")
        bind.assert_called_once_with("/dev/kfd", "/fake-root/dev/kfd",
                                     ro=False)

    def test_bind_strategy_binds_every_device_rw(self):
        devices = [gpu.DeviceNode("/dev/kfd", 235, 0, 44),
                   gpu.DeviceNode("/dev/dri/renderD128", 226, 128, 44),
                   gpu.DeviceNode("/dev/dri/card0", 226, 0, 44)]
        bind, mknod = self._run("bind", devices)
        mknod.assert_not_called()
        self.assertEqual(bind.call_count, 3)
        for call, dev in zip(bind.call_args_list, devices):
            self.assertEqual(call.args, (dev.path,
                                         "/fake-root" + dev.path))
            self.assertEqual(call.kwargs, {"ro": False})

    def test_bind_failure_is_fatal_never_silent(self):
        import sandcastle.launch as launch
        devices = [gpu.DeviceNode("/dev/kfd", 235, 0, 44)]
        with mock.patch("sandcastle.launch.mounts.bind",
                        side_effect=OSError(22, "nope")), \
             mock.patch("sandcastle.launch.os.mknod",
                        side_effect=OSError(1, "not permitted")):
            with self.assertRaises(SystemExit) as ctx:
                launch._setup_gpu("/fake-root", devices, "mknod")
        # _die exits 126 with the device named in the message
        self.assertEqual(ctx.exception.code, 126)


if __name__ == "__main__":
    unittest.main()
