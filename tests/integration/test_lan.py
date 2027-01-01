"""The view-only network page (ADR-016), over real HTTP on loopback."""
import http.client
import json
import os
import threading
import unittest

from sandcastle import lan, webui
from sandcastle.hostinfo import HostMonitor
from tests.helpers import make_workdir

SECRET = "hunter2-in-a-command"


class FakeSource:
    def inventory(self):
        return {"gpu": None, "notes": ["owner-only note"], "machines": [
            {"id": "1", "name": "lab", "kind": "Hyper-V", "running": True,
             "state": "Running", "vcpus": 2, "memory_mb": 1024,
             "cpu_percent": 1, "uptime_s": 1, "disk_path": SECRET}]}


def call(netloc, path, method="GET", body=None, headers=None):
    conn = http.client.HTTPConnection(netloc, timeout=10)
    conn.request(method, path, None if body is None else json.dumps(body),
                 headers or {})
    resp = conn.getresponse()
    data = resp.read()
    conn.close()
    return resp, data


class LanTests(unittest.TestCase):
    def setUp(self):
        monitor = HostMonitor(FakeSource(), start=False)
        monitor.refresh_inventory()
        self.server, self.port, self.token = webui.serve(
            os.path.join(make_workdir(), "sandcastle.json"), 0,
            monitor=monitor, lan_port=0, lan_address="127.0.0.1")
        threading.Thread(target=self.server.serve_forever,
                         daemon=True).start()
        self.console = self.server.console
        self.console.lan.start()
        self.net = self.console.lan.netloc
        self.addCleanup(self.server.server_close)
        self.addCleanup(self.server.shutdown)
        self.addCleanup(self.console.lan.stop)

    def pair(self):
        resp, _ = call(self.net, "/api/pair", "POST",
                       {"code": self.console.lan.book.code.lower()})
        self.assertEqual(resp.status, 200)
        cookie = resp.getheader("Set-Cookie")
        self.assertIn("HttpOnly", cookie)
        self.assertIn("SameSite=Strict", cookie)
        return {"Cookie": cookie.split(";")[0]}

    def test_disconnects_are_quiet_but_real_errors_are_not(self):
        for error, shown in ((ConnectionResetError, 0), (ValueError, 1)):
            seen = []
            try:
                raise error
            except error:
                lan.quiet_disconnect(lambda *a: seen.append(a), None, None)
            self.assertEqual(len(seen), shown)

    def test_off_by_default(self):
        self.assertFalse(lan.LanShare(dict).state()["on"])

    def test_unpaired_device_gets_no_figures(self):
        self.assertEqual(call(self.net, "/api/live")[0].status, 401)
        self.assertEqual(call(self.net, "/")[0].status, 200)

    def test_paired_payload_leaks_nothing_private(self):
        self.console.runs[1] = {"id": 1, "cmd": ["x", SECRET],
                                "status": "done", "returncode": 0,
                                "output": [SECRET], "started": 1.0}
        resp, data = call(self.net, "/api/live", headers=self.pair())
        self.assertEqual(resp.status, 200)
        text = data.decode()
        for private in (SECRET, self.token, self.console.lan.book.code,
                        self.console.spec_path, "owner-only note"):
            self.assertNotIn(private, text)
        self.assertEqual(json.loads(text)["machines"][0]["name"], "lab")

    def test_no_control_routes_even_with_owner_token(self):
        headers = dict(self.pair(), **{"X-Sandcastle-Token": self.token})
        for path in ("run", "spec", "fetch", "lan", "probes",
                     "verify-cache"):
            resp, _ = call(self.net, "/api/" + path, "POST", {}, headers)
            self.assertEqual(resp.status, 404, path)
        for path in ("overview", "spec", "report", "runs", "runs/1"):
            resp, _ = call(self.net, "/api/" + path, headers=headers)
            self.assertEqual(resp.status, 404, path)

    def test_viewer_cookie_is_useless_on_the_console(self):
        resp, _ = call(f"127.0.0.1:{self.port}", "/api/live",
                       headers=self.pair())
        self.assertEqual(resp.status, 403)

    def test_foreign_host_and_origin_rejected(self):
        resp, _ = call(self.net, "/", headers={"Host": "evil.example"})
        self.assertEqual(resp.status, 403)
        resp, _ = call(self.net, "/api/pair", "POST",
                       {"code": self.console.lan.book.code},
                       {"Origin": "http://evil.example"})
        self.assertEqual(resp.status, 403)

    def test_path_traversal(self):
        self.assertEqual(call(self.net, "/../webui.py")[0].status, 404)

    def test_malformed_pairing(self):
        for body in ({}, [], {"code": 5}, "x", {"code": "A" * 5000}):
            self.assertEqual(call(self.net, "/api/pair", "POST",
                                  body)[0].status, 400)

    def test_reset_and_stop_unpair(self):
        cookie = self.pair()
        self.console.lan.book.reset()
        self.assertEqual(call(self.net, "/api/live",
                              headers=cookie)[0].status, 401)
        self.console.lan.stop()
        with self.assertRaises(OSError):
            call(self.net, "/")

    def test_owner_can_toggle_and_static_needs_no_token(self):
        own = f"127.0.0.1:{self.port}"
        for name in ("app.js", "qr.js", "style.css", "icon.svg"):
            self.assertEqual(call(own, "/" + name)[0].status, 200, name)
        auth = {"X-Sandcastle-Token": self.token}
        _, data = call(own, "/api/lan", "POST", {"on": False}, auth)
        self.assertFalse(json.loads(data)["lan"]["on"])
        self.assertEqual(call(own, "/api/lan", "POST", {}, auth)[0].status,
                         400)

    def test_public_address_refused(self):
        share = lan.LanShare(dict, 0, "8.8.8.8")
        with self.assertRaisesRegex(lan.LanError, "public address"):
            share.start()


class PairingBookTests(unittest.TestCase):
    def test_guess_limit_per_client_then_recovers(self):
        now = [0.0]
        book = lan.PairingBook(lambda: now[0])
        for _ in range(lan.MAX_FAILS_PER_CLIENT):
            self.assertEqual(book.pair("nope", "a", "")[1], "wrong")
        self.assertEqual(book.pair(book.code, "a", "")[1], "wait")
        self.assertEqual(book.pair(book.code, "b", "")[1], "ok")
        now[0] = lan.WINDOW_S + 1
        self.assertEqual(book.pair(book.code, "a", "")[1], "ok")

    def test_device_cap(self):
        book = lan.PairingBook()
        for i in range(lan.MAX_DEVICES + 5):
            book.pair(book.code, str(i), "")
        self.assertEqual(len(book.devices()), lan.MAX_DEVICES)

    def test_local_addresses(self):
        for good in ("192.168.1.4", "10.0.0.1", "100.70.1.1", "127.0.0.1"):
            self.assertTrue(lan.is_local_address(good), good)
        for bad in ("8.8.8.8", "0.0.0.0", "224.0.0.1", "host"):
            self.assertFalse(lan.is_local_address(bad), bad)


if __name__ == "__main__":
    unittest.main()
