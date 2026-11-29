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


if __name__ == "__main__":
    unittest.main()
