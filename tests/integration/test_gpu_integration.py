"""Integration tests for GPU passthrough (ADR-010 AMD, ADR-012 NVIDIA).

This build host has NO AMD or NVIDIA GPU (stated honestly in the module
docstring): the tests here cover the REAL end-to-end fail-fast path
(CLI included), the probes WARN semantics on a GPU-less host, and the
console's handling of GPU specs over the real HTTP API. The
GPU-present paths are covered by unit tests with probed mocks and
await hardware verification on the owner's machines.
"""
import os
import unittest

from tests.helpers import SANDBOX_ONLY, make_workdir, run_cli, write_spec


@SANDBOX_ONLY
class GpuFailFastTests(unittest.TestCase):
    """A GPU spec on a GPU-less host must fail fast, cleanly, exit 2.

    Each test writes its own spec: a shared file mutated across tests
    made the outcomes order-dependent (caught by a failing run).
    """

    @classmethod
    def setUpClass(cls):
        cls.workdir = make_workdir()

    def _spec(self, gpu=None):
        overrides = {"gpu": gpu} if gpu is not None else None
        return write_spec(self.workdir, overrides)

    def test_run_fails_fast_with_actionable_error(self):
        if os.path.exists("/dev/kfd"):
            self.skipTest("host has a real AMD GPU")
        proc = run_cli(["run", "--spec",
                        self._spec({"amd": {"profile": "compute"}}),
                        "--", "echo", "hi"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("/dev/kfd", proc.stderr)
        self.assertIn("amdgpu", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_shell_fails_fast_too(self):
        if os.path.exists("/dev/kfd"):
            self.skipTest("host has a real AMD GPU")
        proc = run_cli(["shell", "--spec",
                        self._spec({"amd": True})])
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)

    def test_nvidia_run_fails_fast_with_actionable_error(self):
        if os.path.exists("/dev/nvidiactl"):
            self.skipTest("host has a real NVIDIA GPU")
        proc = run_cli(["run", "--spec",
                        self._spec({"nvidia": {"profile": "compute"}}),
                        "--", "echo", "hi"])
        self.assertEqual(proc.returncode, 2)
        self.assertIn("/dev/nvidiactl", proc.stderr)
        self.assertIn("NVIDIA kernel driver", proc.stderr)
        self.assertNotIn("Traceback", proc.stderr)

    def test_nvidia_shell_fails_fast_too(self):
        if os.path.exists("/dev/nvidiactl"):
            self.skipTest("host has a real NVIDIA GPU")
        proc = run_cli(["shell", "--spec",
                        self._spec({"nvidia": True})])
        self.assertEqual(proc.returncode, 2)
        self.assertNotIn("Traceback", proc.stderr)

    def test_non_gpu_run_unchanged_on_same_host(self):
        # sanity: the GPU-less host still runs ordinary sandboxes fine
        proc = run_cli(["run", "--spec", self._spec(),
                        "--", "echo", "gpu-off-ok"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn("gpu-off-ok", proc.stdout)


@SANDBOX_ONLY
class ProbesGpuWarnTests(unittest.TestCase):
    def test_gpu_amd_probe_warns_never_fails_on_gpuless_host(self):
        from sandcastle import probes
        ok, status, detail = probes._run_probe("gpu-amd")
        if os.path.exists("/dev/kfd"):
            self.skipTest("host has a real AMD GPU")
        self.assertTrue(ok)
        self.assertEqual(status, "WARN")
        self.assertIn("/dev/kfd", detail)

    def test_gpu_nvidia_probe_warns_never_fails_on_gpuless_host(self):
        from sandcastle import probes
        ok, status, detail = probes._run_probe("gpu-nvidia")
        if os.path.exists("/dev/nvidiactl"):
            self.skipTest("host has a real NVIDIA GPU")
        self.assertTrue(ok)
        self.assertEqual(status, "WARN")
        self.assertIn("/dev/nvidiactl", detail)

    def test_probes_run_all_passes_with_warning(self):
        # full probes run: the WARN probes must not fail the overall run
        from sandcastle import probes
        import io
        import contextlib
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = probes.run_all()
        self.assertEqual(rc, 0)
        self.assertIn("WARN  gpu-amd", buf.getvalue())
        self.assertIn("WARN  gpu-nvidia", buf.getvalue())
        # self-consistent count: the summary must match the WARN lines,
        # whatever the host (hosts without user-notify or with a GPU warn
        # differently; a hardcoded count breaks on them)
        warn_lines = [ln for ln in buf.getvalue().splitlines()
                      if ln.startswith("WARN  ")]
        expected = f"({len(warn_lines)} warning(s))"
        self.assertIn(expected, buf.getvalue())

    def test_probe_body_direct(self):
        from sandcastle import probes
        out = probes._probe_body("gpu-amd")
        self.assertTrue(out.startswith("OK") or out.startswith("WARN"))
        out = probes._probe_body("gpu-nvidia")
        self.assertTrue(out.startswith("OK") or out.startswith("WARN"))

    def test_probe_list_contains_both_gpu_probes(self):
        from sandcastle import probes
        self.assertIn("gpu-amd", probes.PROBES)
        self.assertIn("gpu-nvidia", probes.PROBES)
        self.assertEqual(len(probes.PROBES), 16)  # + kvm, vm-hypervisor (ADR-013)


class ConsoleGpuApiTests(unittest.TestCase):
    """GPU specs must round-trip the console API with validation."""

    @classmethod
    def setUpClass(cls):
        cls.workdir = make_workdir()
        import threading
        from sandcastle import webui
        server, port, token = webui.serve(
            os.path.join(cls.workdir, "sandcastle.json"), port=0)
        cls.server, cls.port, cls.token = server, port, token
        # serve() attaches the Console to the generated handler subclass
        cls.console = server.RequestHandlerClass.console
        cls.thread = threading.Thread(target=server.serve_forever,
                                       daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()

    def _request(self, method, path, body=None):
        import http.client
        import json
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        headers = {"X-Sandcastle-Token": self.token}
        data = None
        if body is not None:
            data = json.dumps(body)
            headers["Content-Type"] = "application/json"
        conn.request(method, path, body=data, headers=headers)
        resp = conn.getresponse()
        payload = json.loads(resp.read())
        conn.close()
        return resp.status, payload

    def test_gpu_spec_roundtrip(self):
        status, payload = self._request("GET", "/api/spec")
        spec = payload["spec"]
        spec["gpu"] = {"amd": {"profile": "full"}}
        status, payload = self._request("POST", "/api/spec",
                                        body={"spec": spec})
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        status, payload = self._request("GET", "/api/spec")
        self.assertEqual(payload["spec"]["gpu"]["amd"]["profile"], "full")

    def test_invalid_gpu_profile_rejected(self):
        status, payload = self._request("GET", "/api/spec")
        spec = payload["spec"]
        spec["gpu"] = {"amd": {"profile": "bogus"}}
        status, payload = self._request("POST", "/api/spec",
                                        body={"spec": spec})
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])
        self.assertIn("gpu.amd.profile", payload["error"])

    def test_invalid_nvidia_gpu_profile_rejected(self):
        status, payload = self._request("GET", "/api/spec")
        spec = payload["spec"]
        spec["gpu"] = {"nvidia": {"profile": "bogus"}}
        status, payload = self._request("POST", "/api/spec",
                                        body={"spec": spec})
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])
        self.assertIn("gpu.nvidia.profile", payload["error"])

    def test_nvidia_spec_roundtrip(self):
        # unittest runs methods alphabetically: this test sorts before
        # test_overview_exposes_gpu_state, so it restores the amd-full
        # spec on disk at the end (order-dependency lesson, AMD mission).
        status, payload = self._request("GET", "/api/spec")
        spec = payload["spec"]
        original_gpu = spec.get("gpu")
        spec["gpu"] = {"nvidia": {"profile": "full"}}
        status, payload = self._request("POST", "/api/spec",
                                        body={"spec": spec})
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        status, payload = self._request("GET", "/api/spec")
        self.assertEqual(payload["spec"]["gpu"]["nvidia"]["profile"],
                         "full")
        # restore the state the later tests expect
        spec = payload["spec"]
        spec["gpu"] = original_gpu if original_gpu else {"amd":
                                                         {"profile": "full"}}
        status, payload = self._request("POST", "/api/spec",
                                        body={"spec": spec})
        self.assertEqual(status, 200)

    def test_overview_exposes_gpu_state(self):
        status, payload = self._request("GET", "/api/overview")
        self.assertEqual(status, 200)
        self.assertEqual(payload["spec"]["gpu"]["amd"]["profile"], "full")

    @SANDBOX_ONLY  # namespace probes need a Linux host
    def test_probes_snapshot_includes_gpu_probe(self):
        # wait for the background probes run to finish (bounded)
        import time
        deadline = time.time() + 90
        snapshot = self.console.probes_snapshot()
        while snapshot["status"] == "running" and time.time() < deadline:
            time.sleep(0.5)
            snapshot = self.console.probes_snapshot()
        names = [p["name"] for p in snapshot["probes"]]
        self.assertIn("gpu-amd", names)
        self.assertIn("gpu-nvidia", names)
        if not os.path.exists("/dev/kfd"):
            gpu = [p for p in snapshot["probes"] if p["name"] == "gpu-amd"][0]
            self.assertEqual(gpu["status"], "WARN")
        if not os.path.exists("/dev/nvidiactl"):
            nv = [p for p in snapshot["probes"] if p["name"] == "gpu-nvidia"][0]
            self.assertEqual(nv["status"], "WARN")


if __name__ == "__main__":
    unittest.main()
