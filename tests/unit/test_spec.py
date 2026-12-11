"""Unit tests for spec validation (fail-fast on every mistake)."""
import os
import unittest

from tests.helpers import make_workdir
from sandcastle.spec import Spec, SpecError, RESERVED_MOUNT_TARGETS


def load_with(workdir, mutate):
    path = os.path.join(workdir, "sandcastle.json")
    spec = Spec.load(path)
    mutate(spec.raw)
    return Spec(spec.raw, spec.base_dir)


class SpecValidationTests(unittest.TestCase):
    def setUp(self):
        self.workdir = make_workdir()

    def test_valid_minimal_spec_loads(self):
        spec = Spec.load(os.path.join(self.workdir, "sandcastle.json"))
        self.assertEqual(spec.network_mode, "off")
        self.assertFalse(spec.network_strict)
        self.assertEqual(spec.workdir, self.workdir)

    def test_unknown_top_level_key_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw.update({"surprise": 1}))

    def test_wrong_version_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw.update({"version": 2}))

    def test_invalid_network_mode_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir,
                     lambda raw: raw["network"].update({"mode": "wifi"}))

    def test_unknown_network_key_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir,
                     lambda raw: raw["network"].update({"allow": ["x"]}))

    def test_nonexistent_workdir_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir,
                     lambda raw: raw.update({"workdir": "/definitely/not/here"}))

    def test_mount_needs_exactly_host_to_mode(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw["filesystem"].update(
                {"mounts": [{"host": self.workdir, "to": "/data"}]}))

    def test_mount_bad_mode_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw["filesystem"].update(
                {"mounts": [{"host": self.workdir, "to": "/data",
                             "mode": "rxw"}]}))

    def test_mount_relative_target_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw["filesystem"].update(
                {"mounts": [{"host": self.workdir, "to": "data",
                             "mode": "ro"}]}))

    def test_mount_traversal_rejected(self):
        # ".." in the target would escape the new root via path joining
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw["filesystem"].update(
                {"mounts": [{"host": self.workdir, "to": "/data/../..",
                             "mode": "ro"}]}))
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw["filesystem"].update(
                {"mounts": [{"host": self.workdir, "to": "/data/../../etc",
                             "mode": "rw"}]}))

    def test_mount_reserved_targets_rejected(self):
        for target in RESERVED_MOUNT_TARGETS:
            with self.assertRaises(SpecError, msg=target):
                load_with(self.workdir, lambda raw, t=target: raw[
                    "filesystem"].update(
                    {"mounts": [{"host": self.workdir, "to": t,
                                 "mode": "ro"}]}))
        # children of reserved targets are reserved too
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw["filesystem"].update(
                {"mounts": [{"host": self.workdir, "to": "/proc/self",
                             "mode": "ro"}]}))

    def test_mount_host_must_exist(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw["filesystem"].update(
                {"mounts": [{"host": "./no-such-dir", "to": "/data",
                             "mode": "ro"}]}))

    def test_unknown_limit_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir,
                     lambda raw: raw["limits"].update({"rams": 1}))

    def test_negative_limit_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir,
                     lambda raw: raw["limits"].update({"processes": -1}))

    def test_env_set_must_map_str_to_str(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw["env"].update(
                {"set": {"SECRET_CODE": 12345}}))

    def test_invalid_json_rejected(self):
        path = os.path.join(self.workdir, "broken.json")
        with open(path, "w") as fh:
            fh.write("{not json")
        with self.assertRaises(SpecError):
            Spec.load(path)


class AttributionValidationTests(unittest.TestCase):
    """ADR-011: attribution is opt-in, strict, default off."""

    def setUp(self):
        self.workdir = make_workdir()

    def test_default_off(self):
        spec = Spec.load(os.path.join(self.workdir, "sandcastle.json"))
        self.assertFalse(spec.attribution_native)

    def test_native_true_is_accepted(self):
        spec = load_with(self.workdir, lambda raw: raw.update(
            {"attribution": {"native": True}}))
        self.assertTrue(spec.attribution_native)

    def test_native_false_is_accepted(self):
        spec = load_with(self.workdir, lambda raw: raw.update(
            {"attribution": {"native": False}}))
        self.assertFalse(spec.attribution_native)

    def test_unknown_key_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw.update(
                {"attribution": {"native": True, "cgroups": True}}))

    def test_non_bool_native_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw.update(
                {"attribution": {"native": "yes"}}))

    def test_non_object_attribution_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir,
                      lambda raw: raw.update({"attribution": True}))


class VmValidationTests(unittest.TestCase):
    """ADR-013: the vm section is opt-in, strict, default off."""

    def setUp(self):
        self.workdir = make_workdir()
        self.image = os.path.join(self.workdir, "disk.img")
        with open(self.image, "wb") as fh:
            fh.write(b"\0" * 16)

    def vm(self, **overrides):
        section = {"enabled": True, "image": "disk.img"}
        section.update(overrides)
        return load_with(self.workdir,
                         lambda raw: raw.update({"vm": section}))

    def test_default_off_and_vm_config_none(self):
        spec = Spec.load(os.path.join(self.workdir, "sandcastle.json"))
        self.assertIsNone(spec.vm_config)

    def test_enabled_false_with_no_other_keys_is_off(self):
        spec = load_with(self.workdir,
                         lambda raw: raw.update({"vm": {"enabled": False}}))
        self.assertIsNone(spec.vm_config)

    def test_enabled_false_forbids_other_keys(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw.update(
                {"vm": {"enabled": False, "image": "disk.img"}}))

    def test_enabled_requires_image(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir,
                      lambda raw: raw.update({"vm": {"enabled": True}}))

    def test_image_must_exist(self):
        with self.assertRaises(SpecError):
            self.vm(image="no-such-disk.img")

    def test_vm_config_normalizes_defaults_and_abs_paths(self):
        spec = self.vm(network="user", ssh_port=2222, ssh_user="agent")
        cfg = spec.vm_config
        self.assertEqual(cfg["image"], self.image)  # resolved against spec dir
        self.assertEqual(cfg["hypervisor"], "auto")
        self.assertEqual(cfg["cpus"], 2)
        self.assertEqual(cfg["memory_mb"], 2048)
        self.assertEqual(cfg["network"], "user")
        self.assertEqual(cfg["ssh_port"], 2222)
        self.assertEqual(cfg["ssh_user"], "agent")

    def test_unknown_vm_key_rejected(self):
        with self.assertRaises(SpecError):
            self.vm(hypervisor2="qemu")

    def test_non_object_vm_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw.update({"vm": True}))

    def test_enabled_must_be_bool(self):
        with self.assertRaises(SpecError):
            self.vm(enabled="yes")

    def test_hypervisor_choice_validated(self):
        with self.assertRaises(SpecError):
            self.vm(hypervisor="virtualbox")
        spec = self.vm(hypervisor="qemu")
        self.assertEqual(spec.vm_config["hypervisor"], "qemu")

    def test_cpus_and_memory_ranges(self):
        with self.assertRaises(SpecError):
            self.vm(cpus=0)
        with self.assertRaises(SpecError):
            self.vm(cpus=65)
        with self.assertRaises(SpecError):
            self.vm(cpus=True)  # bool is not a cpu count
        with self.assertRaises(SpecError):
            self.vm(memory_mb=64)
        spec = self.vm(cpus=8, memory_mb=8192)
        self.assertEqual(spec.vm_config["cpus"], 8)
        self.assertEqual(spec.vm_config["memory_mb"], 8192)

    def test_network_modes(self):
        with self.assertRaises(SpecError):
            self.vm(network="bridge")
        self.assertEqual(self.vm(network="none").vm_config["network"], "none")
        self.assertEqual(self.vm().vm_config["network"], "none")  # default

    def test_ssh_port_requires_user_network(self):
        with self.assertRaises(SpecError):
            self.vm(ssh_port=2222)  # default network is "none"
        with self.assertRaises(SpecError):
            self.vm(network="user", ssh_port=80)  # below the allowed range
        with self.assertRaises(SpecError):
            self.vm(network="user", ssh_port=True)
        spec = self.vm(network="user", ssh_port=65535)
        self.assertEqual(spec.vm_config["ssh_port"], 65535)

    def test_ssh_user_validated(self):
        with self.assertRaises(SpecError):
            self.vm(network="user", ssh_port=2222, ssh_user="bad user")
        with self.assertRaises(SpecError):
            self.vm(network="user", ssh_port=2222, ssh_user="")

    def test_kernel_and_initrd_must_exist_when_given(self):
        with self.assertRaises(SpecError):
            self.vm(kernel="vmlinuz")
        kernel = os.path.join(self.workdir, "vmlinuz")
        with open(kernel, "wb") as fh:
            fh.write(b"MZ")
        spec = self.vm(kernel="vmlinuz", append="console=ttyS0")
        self.assertEqual(spec.vm_config["kernel"], kernel)
        self.assertEqual(spec.vm_config["append"], "console=ttyS0")


class MountNormalizationTests(unittest.TestCase):
    """League review 2026-12 (H3/M5): mount targets are normalized before
    the reserved-target check; "/" and leading "//" are rejected."""

    def setUp(self):
        self.workdir = make_workdir()

    def test_mount_root_target_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw["filesystem"].update(
                {"mounts": [{"host": self.workdir, "to": "/", "mode": "ro"}]}))

    def test_mount_double_slash_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw["filesystem"].update(
                {"mounts": [{"host": self.workdir, "to": "//proc", "mode": "ro"}]}))

    def test_mount_dot_segments_normalized(self):
        spec = load_with(self.workdir, lambda raw: raw["filesystem"].update(
            {"mounts": [{"host": self.workdir, "to": "/./data", "mode": "ro"}]}))
        self.assertEqual(spec.mounts[0].to, "/data")

    def test_mount_reserved_after_normalization(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw["filesystem"].update(
                {"mounts": [{"host": self.workdir, "to": "/proc/../proc",
                             "mode": "ro"}]}))  # ".." rejected outright
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw["filesystem"].update(
                {"mounts": [{"host": self.workdir, "to": "//work/x",
                             "mode": "ro"}]}))

    def test_version_bool_rejected(self):
        # True == 1 would slip through a plain != check
        with self.assertRaises(SpecError):
            load_with(self.workdir, lambda raw: raw.update({"version": True}))

    def test_limit_bool_rejected(self):
        with self.assertRaises(SpecError):
            load_with(self.workdir,
                      lambda raw: raw["limits"].update({"processes": True}))


class PathInsideTests(unittest.TestCase):
    def test_path_inside(self):
        from sandcastle.spec import path_inside
        self.assertTrue(path_inside("/a/b/c", "/a/b"))
        self.assertTrue(path_inside("/a/b", "/a/b"))
        self.assertFalse(path_inside("/a/bc", "/a/b"))
        self.assertFalse(path_inside("/other", "/a/b"))
        self.assertFalse(path_inside("C:/x", "C:/y"))  # different roots


if __name__ == "__main__":
    unittest.main()
