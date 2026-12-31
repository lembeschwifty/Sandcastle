"""Unit tests for GPU passthrough planning (ADR-010 AMD, ADR-012 NVIDIA).

The build host has no AMD or NVIDIA GPU (honest limitation), so device
discovery is tested with a patched _char_node (which itself is tested
against REAL host nodes like /dev/null) plus real glob patterns against
fake trees. The mknod probe and the driver's flag selection are
exercised with mocks where the host cannot provide the real thing.
"""
import shutil
import os
import types
import tempfile
import unittest
import unittest.mock as mock

from sandcastle import gpu
from tests.helpers import LINUX_ONLY, SANDBOX_ONLY


def fake_char_factory(paths, gid=44, major=235, minors=None, mode=0o660):
    """A stand-in for gpu._char_node: char devices only for known paths."""
    minors = minors or {}
    def fake(path):
        if path not in paths:
            return None
        return types.SimpleNamespace(
            st_gid=gid, st_mode=mode,
            st_rdev=os.makedev(major, minors.get(path, 0)))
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


@LINUX_ONLY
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

    def test_world_open_nodes_need_no_group_mapping(self):
        # NVIDIA ships 0666 root:root: world-open, no --map-group needed
        self.assertTrue(gpu.world_open(gpu.DeviceNode("/dev/nvidiactl", 195, 0, 0, 0o666)))
        self.assertFalse(gpu.world_open(gpu.DeviceNode("/dev/kfd", 235, 0, 44, 0o660)))
        self.assertFalse(gpu.world_open(gpu.DeviceNode("/dev/kfd", 235, 0, 44, 0o600)))


@LINUX_ONLY
class AmdEnumerateDevicesTests(_PatchMixin, unittest.TestCase):
    def test_compute_profile_expansion(self):
        paths = {"/dev/kfd", "/dev/dri/renderD128", "/dev/dri/renderD129"}
        found = ["/dev/dri/renderD129", "/dev/dri/renderD128"]  # unsorted on purpose
        with self._patch(paths), self._patch_glob(found):
            nodes = gpu.enumerate_devices("amd", "compute")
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
            nodes = gpu.enumerate_devices("amd", "full")
        self.assertEqual([n.path for n in nodes],
                         ["/dev/kfd", "/dev/dri/renderD128",
                          "/dev/dri/card0"])

    def test_unknown_profile_rejected(self):
        with self.assertRaises(gpu.GpuError) as ctx:
            gpu.enumerate_devices("amd", "turbo")
        self.assertIn("unknown GPU profile", str(ctx.exception))

    def test_missing_kfd_fails_fast_with_actionable_message(self):
        paths = {"/dev/dri/renderD128"}
        with self._patch(paths), self._patch_glob(["/dev/dri/renderD128"]):
            with self.assertRaises(gpu.GpuError) as ctx:
                gpu.enumerate_devices("amd", "compute")
        self.assertIn("/dev/kfd", str(ctx.exception))
        self.assertIn("amdgpu", str(ctx.exception))

    def test_no_render_nodes_fails_fast(self):
        paths = {"/dev/kfd"}
        with self._patch(paths), self._patch_glob([]):
            with self.assertRaises(gpu.GpuError) as ctx:
                gpu.enumerate_devices("amd", "compute")
        self.assertIn("render nodes", str(ctx.exception))

    def test_full_profile_without_cards_fails_fast(self):
        paths = {"/dev/kfd", "/dev/dri/renderD128"}
        with self._patch(paths), self._patch_glob(["/dev/dri/renderD128"]):
            with self.assertRaises(gpu.GpuError) as ctx:
                gpu.enumerate_devices("amd", "full")
        self.assertIn("full", str(ctx.exception))

    def test_non_char_kfd_rejected(self):
        # kfd exists but is not a character device: fail, never assume
        paths = {"/dev/dri/renderD128"}
        with self._patch(paths), self._patch_glob(["/dev/dri/renderD128"]):
            with self.assertRaises(gpu.GpuError):
                gpu.enumerate_devices("amd", "compute")


@LINUX_ONLY
class NvidiaEnumerateDevicesTests(_PatchMixin, unittest.TestCase):
    """NVIDIA device sets (ADR-012): ctl + nvidiaN* + uvm (+ modeset)."""

    def _nv_paths(self, full=False):
        paths = {"/dev/nvidiactl", "/dev/nvidia0", "/dev/nvidia1",
                 "/dev/nvidia-uvm", "/dev/nvidia-uvm-tools"}
        if full:
            paths.add("/dev/nvidia-modeset")
        return paths

    def test_compute_profile_expansion_sorted(self):
        paths = self._nv_paths()
        found = sorted(paths)  # glob returns ctl/modeset-ish names too; the
        # factory only answers known paths, and enumerate globs nvidia[0-9]*
        with self._patch(paths), self._patch_glob(found):
            nodes = gpu.enumerate_devices("nvidia", "compute")
        self.assertEqual([n.path for n in nodes],
                         ["/dev/nvidiactl", "/dev/nvidia0", "/dev/nvidia1",
                          "/dev/nvidia-uvm", "/dev/nvidia-uvm-tools"])

    def test_full_profile_adds_modeset(self):
        paths = self._nv_paths(full=True)
        with self._patch(paths), self._patch_glob(sorted(paths)):
            nodes = gpu.enumerate_devices("nvidia", "full")
        self.assertEqual(nodes[-1].path, "/dev/nvidia-modeset")
        self.assertEqual(len(nodes), 6)

    def test_missing_ctl_fails_fast_with_actionable_message(self):
        paths = {"/dev/nvidia0", "/dev/nvidia-uvm"}
        with self._patch(paths), self._patch_glob(sorted(paths)):
            with self.assertRaises(gpu.GpuError) as ctx:
                gpu.enumerate_devices("nvidia", "compute")
        self.assertIn("/dev/nvidiactl", str(ctx.exception))
        self.assertIn("NVIDIA kernel driver", str(ctx.exception))

    def test_no_gpu_nodes_fails_fast(self):
        paths = {"/dev/nvidiactl", "/dev/nvidia-uvm"}
        with self._patch(paths), self._patch_glob(sorted(paths)):
            with self.assertRaises(gpu.GpuError) as ctx:
                gpu.enumerate_devices("nvidia", "compute")
        self.assertIn("nvidia[0-9]*", str(ctx.exception))

    def test_missing_uvm_fails_fast_with_host_side_fix(self):
        # uvm loads on first CUDA use: the error must say so, not fail
        # deep inside libcuda later
        paths = {"/dev/nvidiactl", "/dev/nvidia0"}
        with self._patch(paths), self._patch_glob(sorted(paths)):
            with self.assertRaises(gpu.GpuError) as ctx:
                gpu.enumerate_devices("nvidia", "compute")
        self.assertIn("/dev/nvidia-uvm", str(ctx.exception))
        self.assertIn("nvidia-modprobe", str(ctx.exception))

    def test_uvm_tools_optional(self):
        # uvm-tools is diagnostics: present -> included, absent -> fine
        paths = {"/dev/nvidiactl", "/dev/nvidia0", "/dev/nvidia-uvm"}
        with self._patch(paths), self._patch_glob(sorted(paths)):
            nodes = gpu.enumerate_devices("nvidia", "compute")
        self.assertNotIn("/dev/nvidia-uvm-tools", [n.path for n in nodes])

    def test_full_profile_without_modeset_fails_fast(self):
        paths = self._nv_paths()  # no modeset
        with self._patch(paths), self._patch_glob(sorted(paths)):
            with self.assertRaises(gpu.GpuError) as ctx:
                gpu.enumerate_devices("nvidia", "full")
        self.assertIn("full", str(ctx.exception))
        self.assertIn("nvidia-modeset", str(ctx.exception))

    def test_unknown_vendor_rejected(self):
        with self.assertRaises(gpu.GpuError) as ctx:
            gpu.enumerate_devices("intel", "compute")
        self.assertIn("unknown GPU vendor", str(ctx.exception))


@LINUX_ONLY
class SummaryTests(_PatchMixin, unittest.TestCase):
    def test_no_amd_host_returns_none(self):
        if gpu._char_node("/dev/kfd") is not None:
            self.skipTest("host has a real AMD GPU")
        self.assertIsNone(gpu.amd_summary())

    def test_amd_host_summary(self):
        paths = {"/dev/kfd", "/dev/dri/renderD128"}
        with self._patch(paths), self._patch_glob(["/dev/dri/renderD128"]):
            summary = gpu.amd_summary()
        self.assertIn("/dev/kfd present", summary)
        self.assertIn("1 render node(s)", summary)

    def test_no_nvidia_host_returns_none(self):
        if gpu._char_node("/dev/nvidiactl") is not None:
            self.skipTest("host has a real NVIDIA GPU")
        self.assertIsNone(gpu.nvidia_summary())

    def test_nvidia_host_summary(self):
        paths = {"/dev/nvidiactl", "/dev/nvidia0", "/dev/nvidia1",
                 "/dev/nvidia-uvm"}
        with self._patch(paths), self._patch_glob(sorted(paths)):
            summary = gpu.nvidia_summary()
        self.assertIn("/dev/nvidiactl present", summary)
        self.assertIn("2 GPU device(s)", summary)
        self.assertIn("nvidia-uvm available", summary)

    def test_nvidia_summary_reports_missing_uvm(self):
        paths = {"/dev/nvidiactl", "/dev/nvidia0"}
        with self._patch(paths), self._patch_glob(sorted(paths)):
            summary = gpu.nvidia_summary()
        self.assertIn("nvidia-uvm missing", summary)


@LINUX_ONLY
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


@SANDBOX_ONLY  # real mounts/mknod need working unprivileged userns
class SetupGpuTests(unittest.TestCase):
    """launch._setup_gpu logic (mount effects mocked; no real mounts).

    The real bind path is exercised by every existing sandbox test (the
    same mounts.bind call the essentials use); here we verify the GPU
    decision logic: mknod mode, per-device bind fallback, fatal errors.
    """

    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="sandcastle-root-")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)

    def _run(self, strategy, devices):
        import sandcastle.launch as launch
        with mock.patch("sandcastle.launch.mounts.bind") as bind, \
             mock.patch("sandcastle.launch.os.mknod") as mknod:
            launch._setup_gpu(self.root, devices, strategy)
        return bind, mknod

    def test_mknod_strategy_creates_0666_nodes(self):
        import stat as stat_module
        devices = [gpu.DeviceNode("/dev/kfd", 235, 0, 44)]
        bind, mknod = self._run("mknod", devices)
        mknod.assert_called_once_with(
            self.root + "/dev/kfd",
            0o666 | stat_module.S_IFCHR, os.makedev(235, 0))
        bind.assert_not_called()

    def test_mknod_strategy_works_with_dynamic_nvidia_majors(self):
        # NVIDIA majors are assigned at module load (e.g. 511): the mknod
        # must copy the HOST node's major/minor, never assume a fixed one
        import stat as stat_module
        devices = [gpu.DeviceNode("/dev/nvidiactl", 511, 0, 0),
                   gpu.DeviceNode("/dev/nvidia-uvm", 234, 0, 0)]
        bind, mknod = self._run("mknod", devices)
        self.assertEqual(mknod.call_count, 2)
        self.assertEqual(
            mknod.call_args_list[0].args[2], os.makedev(511, 0))
        self.assertEqual(
            mknod.call_args_list[1].args[2], os.makedev(234, 0))
        bind.assert_not_called()

    def test_mknod_failure_falls_back_to_bind(self):
        import sandcastle.launch as launch
        devices = [gpu.DeviceNode("/dev/kfd", 235, 0, 44)]
        with mock.patch("sandcastle.launch.mounts.bind") as bind, \
             mock.patch("sandcastle.launch.os.mknod",
                        side_effect=OSError(1, "not permitted")):
            launch._setup_gpu(self.root, devices, "mknod")
        bind.assert_called_once_with("/dev/kfd", self.root + "/dev/kfd",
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
                                         self.root + dev.path))
            self.assertEqual(call.kwargs, {"ro": False})

    def test_bind_failure_is_fatal_never_silent(self):
        import sandcastle.launch as launch
        devices = [gpu.DeviceNode("/dev/kfd", 235, 0, 44)]
        with mock.patch("sandcastle.launch.mounts.bind",
                        side_effect=OSError(22, "nope")), \
             mock.patch("sandcastle.launch.os.mknod",
                        side_effect=OSError(1, "not permitted")):
            with self.assertRaises(SystemExit) as ctx:
                launch._setup_gpu(self.root, devices, "mknod")
        # _die exits 126 with the device named in the message
        self.assertEqual(ctx.exception.code, 126)


if __name__ == "__main__":
    unittest.main()
