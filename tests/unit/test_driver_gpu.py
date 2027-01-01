"""Unit tests for the GPU-aware driver planning (ADR-010/ADR-012) and the
spec's gpu key validation. The host has no AMD or NVIDIA GPU, so the
driver's plan_gpu is exercised with mocked probes; the fail-fast path
against the real GPU-less host is covered in tests/integration (end to
end, CLI included).
"""
import os
import tempfile
import unittest
import unittest.mock as mock

from sandcastle import gpu
from sandcastle.drivers import DriverError, NS_FLAGS, plan_gpu
from sandcastle.spec import Spec, SpecError

from tests.helpers import LINUX_ONLY, SPEC_TEMPLATE


def make_spec(gpu_value=None, workdir=tempfile.gettempdir()):
    data = {"version": 1, "workdir": workdir}
    if gpu_value is not None:
        data["gpu"] = gpu_value
    return Spec(data, workdir)


class SpecGpuValidationTests(unittest.TestCase):
    def setUp(self):
        self.wd = tempfile.gettempdir()

    def test_gpu_defaults_to_off(self):
        self.assertEqual(make_spec().gpu_profiles, {})

    def test_amd_true_means_compute(self):
        spec = make_spec({"amd": True})
        self.assertEqual(spec.gpu_profiles, {"amd": "compute"})

    def test_amd_false_is_explicitly_off(self):
        spec = make_spec({"amd": False})
        self.assertEqual(spec.gpu_profiles, {})

    def test_nvidia_true_means_compute(self):
        spec = make_spec({"nvidia": True})
        self.assertEqual(spec.gpu_profiles, {"nvidia": "compute"})

    def test_nvidia_false_is_explicitly_off(self):
        spec = make_spec({"nvidia": False})
        self.assertEqual(spec.gpu_profiles, {})

    def test_profile_compute(self):
        spec = make_spec({"amd": {"profile": "compute"}})
        self.assertEqual(spec.gpu_profiles, {"amd": "compute"})

    def test_profile_full(self):
        spec = make_spec({"amd": {"profile": "full"}})
        self.assertEqual(spec.gpu_profiles, {"amd": "full"})

    def test_profile_default_compute(self):
        spec = make_spec({"amd": {}})
        self.assertEqual(spec.gpu_profiles, {"amd": "compute"})

    def test_both_vendors_in_one_spec(self):
        spec = make_spec({"amd": {"profile": "compute"},
                          "nvidia": {"profile": "full"}})
        self.assertEqual(spec.gpu_profiles,
                         {"amd": "compute", "nvidia": "full"})

    def test_mixed_true_and_object_forms(self):
        spec = make_spec({"amd": True, "nvidia": {"profile": "full"}})
        self.assertEqual(spec.gpu_profiles,
                         {"amd": "compute", "nvidia": "full"})

    def test_unknown_profile_rejected(self):
        with self.assertRaises(SpecError) as ctx:
            make_spec({"amd": {"profile": "deluxe"}})
        self.assertIn("gpu.amd.profile", str(ctx.exception))

    def test_unknown_nvidia_profile_rejected(self):
        with self.assertRaises(SpecError) as ctx:
            make_spec({"nvidia": {"profile": "deluxe"}})
        self.assertIn("gpu.nvidia.profile", str(ctx.exception))

    def test_unknown_gpu_key_rejected(self):
        with self.assertRaises(SpecError) as ctx:
            make_spec({"intel": True})
        self.assertIn("unknown gpu key", str(ctx.exception))

    def test_gpu_key_without_vendor_rejected(self):
        with self.assertRaises(SpecError) as ctx:
            Spec({"version": 1, "workdir": self.wd, "gpu": {}}, self.wd)
        self.assertIn("requires an 'amd' and/or 'nvidia' key",
                      str(ctx.exception))

    def test_unknown_amd_key_rejected(self):
        with self.assertRaises(SpecError) as ctx:
            make_spec({"amd": {"profile": "compute", "vram": "max"}})
        self.assertIn("unknown gpu.amd key", str(ctx.exception))

    def test_unknown_nvidia_key_rejected(self):
        with self.assertRaises(SpecError) as ctx:
            make_spec({"nvidia": {"profile": "compute", "persistence": True}})
        self.assertIn("unknown gpu.nvidia key", str(ctx.exception))

    def test_non_bool_non_object_vendor_rejected(self):
        with self.assertRaises(SpecError) as ctx:
            make_spec({"amd": "fast"})
        self.assertIn("gpu.amd must be", str(ctx.exception))

    def test_non_object_gpu_rejected(self):
        with self.assertRaises(SpecError) as ctx:
            Spec({"version": 1, "workdir": self.wd, "gpu": ["amd"]}, self.wd)
        self.assertIn("gpu must be an object", str(ctx.exception))

    def test_amd_false_not_in_template(self):
        # the shipped template stays GPU-free: default off, no surprise keys
        self.assertNotIn("gpu", SPEC_TEMPLATE)


@LINUX_ONLY
class PlanGpuTests(unittest.TestCase):
    """Flag selection and fail-fast host validation (probes mocked)."""

    def setUp(self):
        # group-restricted AMD-style devices (gid 44, mode 0660)
        self.devices = [gpu.DeviceNode("/dev/kfd", 235, 0, 44),
                        gpu.DeviceNode("/dev/dri/renderD128", 226, 128, 44)]
        # world-open NVIDIA-style devices (root:root 0666, dynamic major)
        self.nv_devices = [gpu.DeviceNode("/dev/nvidiactl", 511, 0, 0, 0o666),
                           gpu.DeviceNode("/dev/nvidia0", 511, 0, 0, 0o666),
                           gpu.DeviceNode("/dev/nvidia-uvm", 234, 0, 0, 0o666)]

    def test_no_gpu_keeps_historical_flags(self):
        plan = plan_gpu(make_spec())
        self.assertEqual(plan["profiles"], {})
        self.assertIsNone(plan["strategy"])
        self.assertEqual(plan["flags"], list(NS_FLAGS))

    def test_mknod_strategy_keeps_root_mapping(self):
        with mock.patch("sandcastle.drivers.gpu.enumerate_devices",
                        return_value=self.devices), \
             mock.patch("sandcastle.drivers.gpu.mknod_capable",
                        return_value=True):
            plan = plan_gpu(make_spec({"amd": True}))
        self.assertEqual(plan["profiles"], {"amd": "compute"})
        self.assertEqual(plan["strategy"], "mknod")
        self.assertEqual(plan["flags"], list(NS_FLAGS))

    def test_mknod_strategy_for_nvidia(self):
        with mock.patch("sandcastle.drivers.gpu.enumerate_devices",
                        return_value=self.nv_devices), \
             mock.patch("sandcastle.drivers.gpu.mknod_capable",
                        return_value=True):
            plan = plan_gpu(make_spec({"nvidia": {"profile": "full"}}))
        self.assertEqual(plan["profiles"], {"nvidia": "full"})
        self.assertEqual(plan["strategy"], "mknod")
        self.assertEqual(plan["flags"], list(NS_FLAGS))

    def test_bind_strategy_maps_gpu_group(self):
        with mock.patch("sandcastle.drivers.gpu.enumerate_devices",
                        return_value=self.devices), \
             mock.patch("sandcastle.drivers.gpu.mknod_capable",
                        return_value=False), \
             mock.patch("sandcastle.drivers.os.getgid", return_value=1000), \
             mock.patch("sandcastle.drivers.os.getgroups",
                        return_value=[44, 108]), \
             mock.patch("sandcastle.drivers.os.getuid", return_value=1000):
            plan = plan_gpu(make_spec({"amd": {"profile": "full"}}))
        self.assertEqual(plan["strategy"], "bind")
        self.assertNotIn("--map-root-user", plan["flags"])
        self.assertIn("--map-group=44", plan["flags"])
        self.assertIn("--map-user=1000", plan["flags"])
        # namespace/mount/pid/... flags survive the swap
        for flag in ("--mount", "--pid", "--fork", "--net", "--ipc", "--uts",
                     "--user"):
            self.assertIn(flag, plan["flags"])

    def test_bind_strategy_world_open_needs_no_group_mapping(self):
        # NVIDIA nodes are 0666 root:root: bind without touching groups,
        # keeping the standard root mapping exactly as historical runs
        with mock.patch("sandcastle.drivers.gpu.enumerate_devices",
                        return_value=self.nv_devices), \
             mock.patch("sandcastle.drivers.gpu.mknod_capable",
                        return_value=False), \
             mock.patch("sandcastle.drivers.os.getgid", return_value=1000), \
             mock.patch("sandcastle.drivers.os.getgroups",
                        return_value=[108]):
            plan = plan_gpu(make_spec({"nvidia": True}))
        self.assertEqual(plan["strategy"], "bind")
        self.assertEqual(plan["flags"], list(NS_FLAGS))
        self.assertNotIn("--map-group=0", plan["flags"])

    def test_bind_strategy_without_group_membership_fails(self):
        with mock.patch("sandcastle.drivers.gpu.enumerate_devices",
                        return_value=self.devices), \
             mock.patch("sandcastle.drivers.gpu.mknod_capable",
                        return_value=False), \
             mock.patch("sandcastle.drivers.os.getgid", return_value=1000), \
             mock.patch("sandcastle.drivers.os.getgroups",
                        return_value=[108, 999]):
            with self.assertRaises(DriverError) as ctx:
                plan_gpu(make_spec({"amd": True}))
        self.assertIn("gid 44", str(ctx.exception))
        self.assertIn("add this user", str(ctx.exception))

    def test_bind_strategy_two_restricted_groups_fails_fast(self):
        # amd (gid 44, 0660) + nvidia (gid 110, 0660) on a no-mknod host:
        # unshare maps ONE group per run; never silently drop a device
        nvidia_restricted = [gpu.DeviceNode("/dev/nvidiactl", 511, 0, 110, 0o660)]
        def fake_enumerate(vendor, profile):
            return self.devices if vendor == "amd" else nvidia_restricted
        with mock.patch("sandcastle.drivers.gpu.enumerate_devices",
                        side_effect=fake_enumerate), \
             mock.patch("sandcastle.drivers.gpu.mknod_capable",
                        return_value=False), \
             mock.patch("sandcastle.drivers.os.getgid", return_value=1000), \
             mock.patch("sandcastle.drivers.os.getgroups",
                        return_value=[44, 110]):
            with self.assertRaises(DriverError) as ctx:
                plan_gpu(make_spec({"amd": True, "nvidia": True}))
        self.assertIn("distinct groups", str(ctx.exception))
        self.assertIn("one GPU vendor at a time", str(ctx.exception))

    def test_bind_strategy_mixed_world_open_plus_one_group_maps_one(self):
        # world-open NVIDIA nodes + one restricted AMD group: only the
        # restricted group is mapped; the world-open nodes need nothing
        def fake_enumerate(vendor, profile):
            return self.devices if vendor == "amd" else self.nv_devices
        with mock.patch("sandcastle.drivers.gpu.enumerate_devices",
                        side_effect=fake_enumerate), \
             mock.patch("sandcastle.drivers.gpu.mknod_capable",
                        return_value=False), \
             mock.patch("sandcastle.drivers.os.getgid", return_value=1000), \
             mock.patch("sandcastle.drivers.os.getgroups",
                        return_value=[44, 108]), \
             mock.patch("sandcastle.drivers.os.getuid", return_value=1000):
            plan = plan_gpu(make_spec({"amd": {"profile": "compute"},
                                       "nvidia": {"profile": "compute"}}))
        self.assertEqual(plan["strategy"], "bind")
        self.assertIn("--map-group=44", plan["flags"])
        self.assertNotIn("--map-group=0", plan["flags"])

    def test_enumerate_runs_per_vendor_before_any_strategy_probe(self):
        calls = []
        def fake_enumerate(vendor, profile):
            calls.append((vendor, profile))
            return self.devices if vendor == "amd" else self.nv_devices
        with mock.patch("sandcastle.drivers.gpu.enumerate_devices",
                        side_effect=fake_enumerate), \
             mock.patch("sandcastle.drivers.gpu.mknod_capable",
                        return_value=True):
            plan = plan_gpu(make_spec({"amd": True, "nvidia": True}))
        self.assertEqual(sorted(calls), [("amd", "compute"),
                                          ("nvidia", "compute")])
        self.assertEqual(plan["strategy"], "mknod")

    def test_missing_gpu_devices_fail_fast_before_flags(self):
        # enumerate_devices runs before any strategy probe: a missing GPU
        # must raise GpuError, not a group complaint
        with mock.patch("sandcastle.drivers.gpu.enumerate_devices",
                        side_effect=gpu.GpuError("gpu.nvidia requested but "
                                                "/dev/nvidiactl is missing")):
            with self.assertRaises(gpu.GpuError):
                plan_gpu(make_spec({"nvidia": True}))


if __name__ == "__main__":
    unittest.main()
