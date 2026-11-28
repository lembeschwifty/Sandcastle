"""Unit tests for the GPU-aware driver planning (ADR-010) and the spec's
gpu key validation. The host has no AMD GPU, so the driver's plan_gpu is
exercised with mocked probes; the fail-fast path against the real
GPU-less host is covered in tests/integration (end to end, CLI included).
"""
import os
import types
import unittest
import unittest.mock as mock

from sandcastle import gpu
from sandcastle.drivers import DriverError, NS_FLAGS, plan_gpu
from sandcastle.spec import Spec, SpecError

from tests.helpers import SPEC_TEMPLATE


def make_spec(gpu_value=None, workdir="/tmp"):
    data = {"version": 1, "workdir": workdir}
    if gpu_value is not None:
        data["gpu"] = gpu_value
    return Spec(data, workdir)


class SpecGpuValidationTests(unittest.TestCase):
    def setUp(self):
        self.wd = "/tmp"

    def test_gpu_defaults_to_off(self):
        self.assertIsNone(make_spec().gpu_amd_profile)

    def test_amd_true_means_compute(self):
        spec = make_spec({"amd": True})
        self.assertEqual(spec.gpu_amd_profile, "compute")

    def test_amd_false_is_explicitly_off(self):
        spec = make_spec({"amd": False})
        self.assertIsNone(spec.gpu_amd_profile)

    def test_profile_compute(self):
        spec = make_spec({"amd": {"profile": "compute"}})
        self.assertEqual(spec.gpu_amd_profile, "compute")

    def test_profile_full(self):
        spec = make_spec({"amd": {"profile": "full"}})
        self.assertEqual(spec.gpu_amd_profile, "full")

    def test_profile_default_compute(self):
        spec = make_spec({"amd": {}})
        self.assertEqual(spec.gpu_amd_profile, "compute")

    def test_unknown_profile_rejected(self):
        with self.assertRaises(SpecError) as ctx:
            make_spec({"amd": {"profile": "deluxe"}})
        self.assertIn("gpu.amd.profile", str(ctx.exception))

    def test_unknown_gpu_key_rejected(self):
        with self.assertRaises(SpecError) as ctx:
            make_spec({"nvidia": True})
        self.assertIn("unknown gpu key", str(ctx.exception))

    def test_gpu_key_without_amd_rejected(self):
        with self.assertRaises(SpecError) as ctx:
            make_spec({})
        # empty gpu object: amd key required
        with self.assertRaises(SpecError) as ctx:
            Spec({"version": 1, "workdir": self.wd, "gpu": {}}, self.wd)
        self.assertIn("requires an 'amd' key", str(ctx.exception))

    def test_unknown_amd_key_rejected(self):
        with self.assertRaises(SpecError) as ctx:
            make_spec({"amd": {"profile": "compute", "vram": "max"}})
        self.assertIn("unknown gpu.amd key", str(ctx.exception))

    def test_non_bool_non_object_amd_rejected(self):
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


class PlanGpuTests(unittest.TestCase):
    """Flag selection and fail-fast host validation (probes mocked)."""

    def setUp(self):
        self.devices = [gpu.DeviceNode("/dev/kfd", 235, 0, 44),
                        gpu.DeviceNode("/dev/dri/renderD128", 226, 128, 44)]

    def test_no_gpu_keeps_historical_flags(self):
        plan = plan_gpu(make_spec())
        self.assertIsNone(plan["profile"])
        self.assertIsNone(plan["strategy"])
        self.assertEqual(plan["flags"], list(NS_FLAGS))

    def test_mknod_strategy_keeps_root_mapping(self):
        with mock.patch("sandcastle.drivers.gpu.enumerate_devices",
                        return_value=self.devices), \
             mock.patch("sandcastle.drivers.gpu.mknod_capable",
                        return_value=True):
            plan = plan_gpu(make_spec({"amd": True}))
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

    def test_missing_gpu_devices_fail_fast_before_flags(self):
        # enumerate_devices runs before any strategy probe: a missing GPU
        # must raise GpuError, not a group complaint
        with mock.patch("sandcastle.drivers.gpu.enumerate_devices",
                        side_effect=gpu.GpuError("gpu.amd requested but "
                                                 "/dev/kfd is missing")):
            with self.assertRaises(gpu.GpuError):
                plan_gpu(make_spec({"amd": True}))


if __name__ == "__main__":
    unittest.main()
