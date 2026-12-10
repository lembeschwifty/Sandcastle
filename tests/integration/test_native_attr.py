"""Integration tests for native-code attribution (ADR-011).

Two host classes, two honest behaviors:

* CAPABLE hosts (kernel >= 5.0, outer sandbox allows seccomp(2)): the
  full real path runs — a workload's native socket() attempt is
  attributed to its executable and denied with EPERM, and exit codes
  forward through the supervisor.
* INCAPABLE hosts (like the CI-less build sandbox: the outer sandbox
  blocks seccomp(2), observed errno EINVAL/EOPNOTSUPP): specs with
  attribution.native must fail fast host-side with an actionable
  DriverError, and these tests verify exactly that instead of skipping
  everything.
"""
import os
import shutil
import unittest

from tests.helpers import SANDBOX_ONLY, make_workdir, sandbox_run, write_spec
from sandcastle import notify
from sandcastle.drivers import DriverError, get_driver
from sandcastle.spec import Spec

CURL = shutil.which("curl")


@SANDBOX_ONLY
class AttributionFailFastTests(unittest.TestCase):
    """Incapable host: the driver must refuse attribution specs loudly."""

    def setUp(self):
        self.workdir = make_workdir()

    def test_driver_fail_fast_when_incapable(self):
        if notify.capable():
            self.skipTest("host supports user-notify: fail-fast path "
                          "cannot occur here")
        spec_path = write_spec(self.workdir,
                                {"attribution": {"native": True}})
        spec = Spec.load(spec_path)
        with self.assertRaises(DriverError) as ctx:
            get_driver().run(spec, ["true"])
        self.assertIn("attribution.native", str(ctx.exception))
        self.assertIn("probes", str(ctx.exception))

    def test_normal_specs_unaffected_by_host_capability(self):
        # attribution is opt-in: a default spec runs identically on any
        # host, capable or not
        proc, _entries = sandbox_run(self.workdir, ["true"])
        self.assertEqual(proc.returncode, 0)


@unittest.skipUnless(notify.capable(),
                     "host sandbox blocks seccomp(2); the live "
                     "attribution path needs a capable host (verified on "
                     "the CI runners where the probe passes)")
class AttributionLiveTests(unittest.TestCase):
    """Capable host: real attributed runs end to end."""

    def setUp(self):
        self.workdir = make_workdir()

    def test_native_socket_attempt_attributed_and_denied(self):
        if not CURL:
            self.skipTest("curl not present on host")
        proc, entries = sandbox_run(self.workdir, [CURL, "-sS",
                                                   "http://example.com"],
                                   {"attribution": {"native": True}})
        # the network stays blocked: curl must fail, never connect
        self.assertNotEqual(proc.returncode, 0)
        native = [e for e in entries if e.get("origin", "").endswith("(native)")]
        self.assertTrue(native, f"no native entry in {entries}")
        entry = native[0]
        self.assertEqual(entry["kind"], "socket-create")
        self.assertIn("AF_INET", entry["detail"])
        self.assertIn("curl", entry["origin"])
        self.assertEqual(entry["argv"][0], CURL)

    def test_workload_exit_code_forwards_through_supervisor(self):
        proc, _entries = sandbox_run(self.workdir, ["sh", "-c", "exit 42"],
                                     {"attribution": {"native": True}})
        self.assertEqual(proc.returncode, 42)

    def test_clean_workload_no_report_entries(self):
        proc, entries = sandbox_run(self.workdir, ["true"],
                                    {"attribution": {"native": True}})
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(entries, [])


if __name__ == "__main__":
    unittest.main()
