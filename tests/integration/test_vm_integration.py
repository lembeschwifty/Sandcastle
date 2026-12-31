"""Integration tests for the `sandcastle vm` commands (ADR-013).

The CLI paths that need no hypervisor run everywhere (fail-fast behavior,
clean exit codes, probe registration). The live boot is opt-in and honest:
it runs only when SANDCASTLE_TEST_VM_IMAGE points at a bootable disk image
on a host with a hypervisor — everywhere else it skips with the reason.
"""
import json
import os
import tempfile
import unittest

from sandcastle import probes
from tests.helpers import make_workdir, run_cli


class VmCliTests(unittest.TestCase):
    def setUp(self):
        self.workdir = make_workdir()
        self.state = tempfile.mkdtemp(prefix="sc-vm-cli-state-")
        self.env = {"SANDCASTLE_VM_STATE_DIR": self.state}

    def test_vm_help_lists_all_actions(self):
        proc = run_cli(["vm", "--help"], cwd=self.workdir, env_extra=self.env)
        self.assertEqual(proc.returncode, 0)
        for action in ("start", "stop", "status", "console", "ssh"):
            self.assertIn(action, proc.stdout)

    def test_vm_start_without_vm_section_fails_fast(self):
        proc = run_cli(["vm", "start"], cwd=self.workdir, env_extra=self.env)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no enabled 'vm' section", proc.stderr)

    def test_vm_status_without_vm_section_fails_fast(self):
        proc = run_cli(["vm", "status"], cwd=self.workdir, env_extra=self.env)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("vm", proc.stderr)

    def test_vm_stop_without_state_is_clean(self):
        proc = run_cli(["vm", "stop"], cwd=self.workdir, env_extra=self.env)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("no VM recorded", proc.stdout)

    def test_vm_console_without_state_fails_fast(self):
        from tests.helpers import write_spec
        with open(os.path.join(self.workdir, "disk.img"), "wb") as fh:
            fh.write(b"\0" * 16)
        write_spec(self.workdir, {"vm": {"enabled": True, "image": "disk.img"}})
        proc = run_cli(["vm", "console"], cwd=self.workdir, env_extra=self.env)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("no VM recorded", proc.stderr)

    def test_probe_list_contains_vm_probes(self):
        self.assertIn("kvm", probes.PROBES)
        self.assertIn("vm-hypervisor", probes.PROBES)
        self.assertEqual(len(probes.PROBES), 16)
        self.assertIn("kvm", probes.HOST_SIDE_PROBES)
        self.assertIn("vm-hypervisor", probes.HOST_SIDE_PROBES)

    def test_host_side_probes_are_warn_capable(self):
        # on a host with neither /dev/kvm nor qemu these must WARN, never FAIL
        for name in ("kvm", "vm-hypervisor"):
            ok, status, detail = probes._host_probe(name)
            self.assertTrue(ok, f"{name} must never fail the probes run")
            self.assertIn(status, ("PASS", "WARN"))


class VmSpecRoundTripTests(unittest.TestCase):
    def test_vm_section_round_trips_through_cli_spec_load(self):
        workdir = make_workdir()
        with open(os.path.join(workdir, "disk.img"), "wb") as fh:
            fh.write(b"\0" * 16)
        state = tempfile.mkdtemp(prefix="sc-vm-cli-state-")
        proc = run_cli(
            ["vm", "status"], cwd=workdir,
            env_extra={"SANDCASTLE_VM_STATE_DIR": state})
        # no vm section yet -> exit 2; add one -> exit 1 (not running)
        self.assertEqual(proc.returncode, 2)
        from tests.helpers import write_spec
        write_spec(workdir, {"vm": {"enabled": True, "image": "disk.img",
                                     "network": "user", "ssh_port": 22022,
                                     "ssh_user": "agent"}})
        proc = run_cli(["vm", "status"], cwd=workdir,
                       env_extra={"SANDCASTLE_VM_STATE_DIR": state})
        self.assertEqual(proc.returncode, 1)
        self.assertIn("not running", proc.stdout)
        proc = run_cli(["vm", "status", "--json"], cwd=workdir,
                       env_extra={"SANDCASTLE_VM_STATE_DIR": state})
        self.assertEqual(proc.returncode, 1)
        info = json.loads(proc.stdout)
        self.assertFalse(info["running"])


class LiveVmTests(unittest.TestCase):
    """Honest live boot: only with a real image and hypervisor, else skip."""

    def test_live_boot_status_stop(self):
        image = os.environ.get("SANDCASTLE_TEST_VM_IMAGE")
        if not image or not os.path.isfile(image):
            self.skipTest(
                "set SANDCASTLE_TEST_VM_IMAGE=<bootable disk image> on a host "
                "with qemu-system installed to run the live VM boot test")
        from sandcastle import vm
        try:
            vm.find_hypervisor("auto")
        except vm.VmError as exc:
            self.skipTest(f"no hypervisor on this host: {exc}")

        workdir = make_workdir()
        from tests.helpers import write_spec
        write_spec(workdir, {"vm": {"enabled": True, "image": image,
                                     "cpus": 1, "memory_mb": 512,
                                     "allow_emulation": True,
                                     "network": "none"}})
        state = tempfile.mkdtemp(prefix="sc-vm-live-state-")
        env = {"SANDCASTLE_VM_STATE_DIR": state}

        proc = run_cli(["vm", "start"], cwd=workdir, env_extra=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("VM started", proc.stdout)
        proc = run_cli(["vm", "status"], cwd=workdir, env_extra=env)
        self.assertEqual(proc.returncode, 0)
        self.assertIn("running", proc.stdout)
        proc = run_cli(["vm", "stop"], cwd=workdir, env_extra=env)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        proc = run_cli(["vm", "status"], cwd=workdir, env_extra=env)
        self.assertEqual(proc.returncode, 1)


if __name__ == "__main__":
    unittest.main()
