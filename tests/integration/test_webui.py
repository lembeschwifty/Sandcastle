"""Integration tests for the SandCastle Console web UI.

A real console server is started on an ephemeral loopback port per test
class; requests hit the real HTTP layer, auth checks included.
"""
import base64
import http.client
import json
import os
import socket
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock as mock
import urllib.error
import urllib.request

from tests.helpers import (SANDBOX_ONLY, make_workdir, sandbox_run,
                           write_spec)
from tests.unit.test_vm import FAKE_HYPERVISOR

REPO_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def make_server(spec_path):
    from sandcastle import webui
    server, port, token = webui.serve(spec_path, port=0)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    return server, port, token


def request(port, path, token=None, method="GET", body=None, host=None):
    """Raw request with full control over headers (Host spoofing etc.)."""
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=10)
    headers = {}
    if token:
        headers["X-Sandcastle-Token"] = token
    if body is not None:
        headers["Content-Type"] = "application/json"
        body = json.dumps(body)
    conn.putrequest(method, path, skip_host=(host is not None))
    if host is not None:
        conn.putheader("Host", host)
    for key, value in headers.items():
        conn.putheader(key, value)
    if body is not None:
        conn.putheader("Content-Length", str(len(body)))
    conn.endheaders()
    if body is not None:
        conn.send(body.encode())
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    try:
        payload = json.loads(data)
    except (json.JSONDecodeError, UnicodeDecodeError):
        payload = data.decode("utf-8", "replace")
    return resp.status, payload


class ConsoleSecurityTests(unittest.TestCase):
    """The console must be unreachable without token and to other hosts."""

    @classmethod
    def setUpClass(cls):
        cls.workdir = make_workdir()
        cls.server, cls.port, cls.token = make_server(
            os.path.join(cls.workdir, "sandcastle.json"))

    def test_missing_token_rejected(self):
        status, payload = request(self.port, "/api/spec")
        self.assertEqual(status, 403)

    def test_wrong_token_rejected(self):
        status, _ = request(self.port, "/api/spec", token="not-the-token")
        self.assertEqual(status, 403)

    def test_spoofed_host_header_rejected(self):
        # DNS-rebinding protection: only 127.0.0.1/localhost are served
        status, _ = request(self.port, "/api/spec", token=self.token,
                            host="evil.example")
        self.assertEqual(status, 403)

    def test_page_requires_token_in_query(self):
        # no token in the query: denied
        try:
            urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/", timeout=10)
            self.fail("expected 403 without token")
        except urllib.error.HTTPError as exc:
            self.assertEqual(exc.code, 403)
        # valid token in the query: the console page is served
        with urllib.request.urlopen(
                f"http://127.0.0.1:{self.port}/?token={self.token}",
                timeout=10) as resp:
            self.assertEqual(resp.status, 200)
            self.assertIn("SandCastle Console",
                          resp.read().decode("utf-8"))

    def test_static_assets_served(self):
        for name in ("app.js", "style.css"):
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{self.port}/{name}?token={self.token}",
                    timeout=10) as resp:
                self.assertEqual(resp.status, 200, name)

    def test_asset_subresources_served_without_token(self):
        # Regression: browsers cannot attach ?token= to subresource
        # requests; app.js/style.css are public repo code, so they must
        # load without the token or the console renders unstyled.
        for name in ("app.js", "style.css"):
            with urllib.request.urlopen(
                    f"http://127.0.0.1:{self.port}/{name}", timeout=10) as resp:
                self.assertEqual(resp.status, 200, name)
                self.assertGreater(len(resp.read()), 1000, name)  # real content

    def test_page_and_api_still_require_token(self):
        # the page and API stay gated even though assets are public
        for path in ("/", "/index.html", "/api/spec", "/api/overview"):
            try:
                urllib.request.urlopen(
                    f"http://127.0.0.1:{self.port}{path}", timeout=10)
                self.fail(f"expected 403 without token for {path}")
            except urllib.error.HTTPError as exc:
                self.assertEqual(exc.code, 403, path)


class ConsoleApiTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workdir = make_workdir()
        cls.server, cls.port, cls.token = make_server(
            os.path.join(cls.workdir, "sandcastle.json"))

    def test_overview_shape(self):
        status, payload = request(self.port, "/api/overview",
                                  token=self.token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["spec"]["version"], 1)
        self.assertIn("probes", payload)
        self.assertIn("runs", payload)

    def test_spec_roundtrip_and_validation(self):
        status, payload = request(self.port, "/api/spec", token=self.token)
        self.assertEqual(status, 200)
        spec = payload["spec"]

        # invalid spec is rejected without being written
        bad = dict(spec)
        bad["version"] = 2
        status, payload = request(self.port, "/api/spec", token=self.token,
                                  method="POST", body={"spec": bad})
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])
        self.assertIn("version", payload["error"])

        # a strict loopback spec saves and round-trips
        good = dict(spec)
        good["network"] = {"mode": "loopback", "strict": True}
        status, payload = request(self.port, "/api/spec", token=self.token,
                                  method="POST", body={"spec": good})
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        status, payload = request(self.port, "/api/spec", token=self.token)
        self.assertEqual(payload["spec"]["network"]["mode"], "loopback")
        self.assertTrue(payload["spec"]["network"]["strict"])

    def test_run_command_validation(self):
        status, payload = request(self.port, "/api/run", token=self.token,
                                  method="POST", body={"cmd": []})
        self.assertEqual(status, 400)
        status, payload = request(self.port, "/api/run", token=self.token,
                                  method="POST",
                                  body={"cmd": "echo not-a-list"})
        self.assertEqual(status, 400)

    @SANDBOX_ONLY
    def test_run_echo_end_to_end(self):
        status, payload = request(self.port, "/api/run", token=self.token,
                                  method="POST",
                                  body={"cmd": ["echo", "hello", "console"]})
        self.assertEqual(status, 200)
        run_id = payload["run_id"]
        deadline = time.time() + 30
        while time.time() < deadline:
            status, run = request(self.port, f"/api/runs/{run_id}",
                                 token=self.token)
            self.assertEqual(status, 200)
            if run["status"] == "done":
                break
            time.sleep(0.3)
        self.assertEqual(run["status"], "done")
        self.assertEqual(run["returncode"], 0)
        self.assertIn("hello console", run["output"])

    @SANDBOX_ONLY
    def test_report_reflects_real_sandbox_entries(self):
        # generate a real blocked attempt through the real driver
        script = os.path.join(self.workdir, "trynet.py")
        with open(script, "w") as fh:
            fh.write("import socket\n"
                     "try:\n"
                     "    socket.create_connection(('93.184.216.34', 80))\n"
                     "except OSError:\n"
                     "    pass\n")
        sandbox_run(self.workdir, ["python3", "trynet.py"])
        status, payload = request(self.port, "/api/report", token=self.token)
        self.assertEqual(status, 200)
        self.assertGreaterEqual(payload["summary"]["count"], 1)
        self.assertIn("socket-create", payload["summary"]["by_kind"])
        self.assertIn("pre-fetch", " ".join(payload["advice"]))

    def test_fetch_gate_denial_over_api(self):
        status, payload = request(self.port, "/api/fetch",
                                  token=self.token, method="POST",
                                  body={"tool": "pip",
                                        "packages": ["tinydemo"],
                                        "approved_by": "  "})
        self.assertEqual(status, 200)
        self.assertFalse(payload["ok"])
        self.assertTrue(payload["gate"])
        self.assertIn("Pre-Build Dependency Gate", payload["error"])

    def test_fetch_with_approver_never_reports_gate(self):
        # the gate is satisfied here, so a failure (e.g. this host forbids
        # package operations) must be a download failure, NOT a gate denial
        status, payload = request(self.port, "/api/fetch",
                                  token=self.token, method="POST",
                                  body={"tool": "pip",
                                        "packages": ["tinydemo"],
                                        "approved_by": "the mission owner"})
        self.assertEqual(status, 200)
        if not payload["ok"]:
            self.assertFalse(payload["gate"],
                              "satisfied gate mislabeled as denial")

    def test_verify_cache_without_manifest(self):
        status, payload = request(self.port, "/api/verify-cache",
                                  token=self.token, method="POST", body={})
        self.assertEqual(status, 200)
        self.assertFalse(payload["ok"])
        self.assertTrue(any("no manifest" in p for p in payload["problems"]))


class ConsoleMissingKeyTests(unittest.TestCase):
    """Malformed POSTs (missing keys) must get clean 400 JSON, never a
    crashed request thread / connection reset (v0.1.1 regression tests).
    """

    @classmethod
    def setUpClass(cls):
        cls.workdir = make_workdir()
        cls.server, cls.port, cls.token = make_server(
            os.path.join(cls.workdir, "sandcastle.json"))

    def test_spec_post_without_key(self):
        status, payload = request(self.port, "/api/spec", token=self.token,
                                  method="POST", body={})
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])
        self.assertIn("spec must be a JSON object", payload["error"])

    def test_spec_post_with_non_object_spec(self):
        for bad in (None, [], "version 1", 1):
            status, payload = request(self.port, "/api/spec",
                                      token=self.token, method="POST",
                                      body={"spec": bad})
            self.assertEqual(status, 400, bad)
            self.assertFalse(payload["ok"], bad)

    def test_spec_post_with_empty_body(self):
        status, payload = request(self.port, "/api/spec", token=self.token,
                                  method="POST")
        # bodyless POST parses to {}: same clean 400, not a crash
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])

    def test_run_post_without_key(self):
        status, payload = request(self.port, "/api/run", token=self.token,
                                  method="POST", body={})
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])

    def test_fetch_post_without_keys(self):
        status, payload = request(self.port, "/api/fetch", token=self.token,
                                  method="POST", body={})
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])

    def test_fetch_post_with_none_tool(self):
        status, payload = request(self.port, "/api/fetch", token=self.token,
                                  method="POST", body={"tool": None})
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])

    def test_server_still_alive_after_malformed_posts(self):
        # the real regression check: none of the above may kill the
        # request thread; the server must keep serving normally
        status, payload = request(self.port, "/api/spec", token=self.token)
        self.assertEqual(status, 200)
        self.assertEqual(payload["spec"]["version"], 1)


def _free_port():
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class ConsoleVmApiTests(unittest.TestCase):
    """VM API surface without a hypervisor: shape, auth, fail-fast paths."""

    @classmethod
    def setUpClass(cls):
        cls.workdir = make_workdir()
        cls.server, cls.port, cls.token = make_server(
            os.path.join(cls.workdir, "sandcastle.json"))
        cls.state_dir = tempfile.mkdtemp(prefix="sc-webui-vm-state-")

    def test_vm_routes_require_token(self):
        for path in ("/api/vm", "/api/vm/console/stream"):
            status, _ = request(self.port, path)
            self.assertEqual(status, 403, path)
        status, _ = request(self.port, "/api/vm/start", method="POST", body={})
        self.assertEqual(status, 403)

    def test_vm_info_without_section(self):
        status, payload = request(self.port, "/api/vm", token=self.token)
        self.assertEqual(status, 200)
        self.assertFalse(payload["enabled"])
        self.assertFalse(payload["running"])

    def test_overview_includes_vm(self):
        status, payload = request(self.port, "/api/overview", token=self.token)
        self.assertEqual(status, 200)
        self.assertIn("vm", payload)
        self.assertFalse(payload["vm"]["enabled"])

    def test_vm_start_without_section_is_clean_400(self):
        status, payload = request(self.port, "/api/vm/start", token=self.token,
                                  method="POST", body={})
        self.assertEqual(status, 400)
        self.assertFalse(payload["ok"])
        self.assertIn("vm", payload["error"])

    def test_vm_stop_is_idempotent(self):
        with mock.patch.dict(os.environ,
                             {"SANDCASTLE_VM_STATE_DIR": self.state_dir}):
            status, payload = request(self.port, "/api/vm/stop",
                                      token=self.token, method="POST", body={})
        self.assertEqual(status, 200)
        self.assertTrue(payload["ok"])
        self.assertFalse(payload["stopped"])

    def test_vm_console_input_validation(self):
        for bad in ({}, {"text": ""}, {"text": None}, {"text": 42}):
            status, payload = request(self.port, "/api/vm/console/input",
                                      token=self.token, method="POST", body=bad)
            self.assertEqual(status, 400, bad)
            self.assertFalse(payload["ok"], bad)

    def test_vm_console_stream_without_vm_is_400(self):
        status, payload = request(self.port, "/api/vm/console/stream",
                                  token=self.token)
        self.assertEqual(status, 400)


@unittest.skipUnless(hasattr(socket, "AF_UNIX"),
                     "the console unix socket needs AF_UNIX (Linux hosts)")
class ConsoleVmLiveTests(unittest.TestCase):
    """Full VM lifecycle through the web API with a stub hypervisor."""

    @classmethod
    def setUpClass(cls):
        cls.workdir = make_workdir()
        with open(os.path.join(cls.workdir, "disk.img"), "wb") as fh:
            fh.write(b"\0" * 16)
        cls.ssh_port = _free_port()
        write_spec(cls.workdir, {"vm": {"enabled": True, "image": "disk.img",
                                        "network": "user",
                                        "allow_emulation": True,
                                        "ssh_port": cls.ssh_port,
                                        "ssh_user": "agent"}})
        cls.state_dir = tempfile.mkdtemp(prefix="sc-webui-vm-live-")
        cls.stub = os.path.join(cls.workdir, "fake_qemu.py")
        with open(cls.stub, "w", encoding="utf-8") as fh:
            fh.write(FAKE_HYPERVISOR)
        cls.server, cls.port, cls.token = make_server(
            os.path.join(cls.workdir, "sandcastle.json"))

    def _vm_patches(self):
        return (mock.patch.dict(os.environ,
                                {"SANDCASTLE_VM_STATE_DIR": self.state_dir}),
                mock.patch("sandcastle.vm.find_hypervisor",
                           lambda name, arch=None: [sys.executable, self.stub]),
                mock.patch("sandcastle.vm.kvm_available",
                           lambda path="/dev/kvm": False))

    def test_vm_lifecycle_and_console_over_api(self):
        p_env, p_hv, p_kvm = self._vm_patches()
        with p_env, p_hv, p_kvm:
            status, payload = request(self.port, "/api/vm/start",
                                      token=self.token, method="POST", body={})
            self.assertEqual(status, 200, payload)
            self.assertTrue(payload["ok"])
            self.assertTrue(payload["vm"]["running"])

            # double start fails fast with a clean 400
            status, payload = request(self.port, "/api/vm/start",
                                      token=self.token, method="POST", body={})
            self.assertEqual(status, 400)
            self.assertIn("already running", payload["error"])

            status, info = request(self.port, "/api/vm", token=self.token)
            self.assertEqual(status, 200)
            self.assertTrue(info["running"])
            self.assertEqual(info["config"]["network"], "user")
            self.assertIn("agent@127.0.0.1", info["ssh_command"])
            self.assertIn(str(self.ssh_port), info["ssh_command"])

            # the overview draws it as a machine, for paired devices too
            con = self.server.console
            for payload in (con.live(), con.viewer_payload()):
                self.assertEqual(payload["machines"][0]["name"],
                                 "Sandcastle VM")
                self.assertTrue(payload["machines"][0]["running"])
            shared = json.dumps(con.viewer_payload())
            for private in ("ssh", "sock", "disk.img", "agent@"):
                self.assertNotIn(private, shared)

            # console: SSE stream + input echo through the stub hypervisor
            conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=15)
            conn.request("GET", "/api/vm/console/stream?token=" + self.token)
            resp = conn.getresponse()
            self.assertEqual(resp.status, 200)
            self.assertIn("text/event-stream", resp.getheader("Content-Type"))
            status, _ = request(self.port, "/api/vm/console/input",
                                token=self.token, method="POST",
                                body={"text": "hello vm\n"})
            self.assertEqual(status, 200)
            seen = b""
            deadline = time.time() + 10
            while time.time() < deadline:
                line = resp.fp.readline()
                if not line:
                    break
                if line.startswith(b"data: "):
                    seen += base64.b64decode(line[6:].strip())
                if b"hello vm" in seen:
                    break
            conn.close()
            self.assertIn(b"fake-console> hello vm", seen)

            status, payload = request(self.port, "/api/vm/stop",
                                      token=self.token, method="POST", body={})
            self.assertEqual(status, 200)
            self.assertTrue(payload["stopped"])
            status, info = request(self.port, "/api/vm", token=self.token)
            self.assertFalse(info["running"])


if __name__ == "__main__":
    unittest.main()
