"""SandCastle Console: the zero-dependency local web dashboard.

League decision (owner, Nov 2026): the approved React prototype is the
design reference; the product implementation keeps SandCastle's
zero-dependency identity, so the console is hand-rolled — Python stdlib
http.server plus vanilla HTML/CSS/JS served from resources/web/.

Security posture (built in from the start, URL-audited):
- the console binds 127.0.0.1 ONLY; a --bind flag does not exist on
  purpose. Other devices get a separate, view-only server (lan.py)
- every request must carry the per-launch session token (created with
  secrets at startup, compared constant-time); first page load passes it
  in the ?token= query, API calls send it in X-Sandcastle-Token. The
  static script, style and icon files hold no secrets and need no token
- the Host header must be 127.0.0.1[:port] or localhost[:port]
  (DNS-rebinding / drive-by protection)
- requests bodies are size-capped and JSON only
- sandbox runs are launched through the SAME CLI code path a human uses
  (`python -m sandcastle.cli run ...`), with commands as argument lists —
  never through a shell
"""
from __future__ import annotations

import base64
import http.server
import json
import os
import re
import secrets
import socket
import subprocess
import sys
import threading
import time
import hmac

from . import __version__, _frozen, depcache, report, vm as vm_mod
from .drivers import DriverError, get_driver
from .hostinfo import HostMonitor
from .lan import DEFAULT_LAN_PORT, LanError, LanShare, quiet_disconnect
from .spec import Spec, SpecError
from .vm import VmError

WEB_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "resources", "web")
ALLOWED_HOSTS = ("127.0.0.1", "localhost")
STATIC_FILES = {"index.html": "text/html; charset=utf-8",
                "app.js": "text/javascript; charset=utf-8",
                "qr.js": "text/javascript; charset=utf-8",
                "icon.svg": "image/svg+xml",
                "style.css": "text/css; charset=utf-8"}
SECURITY_HEADERS = (
    ("Cache-Control", "no-store"),
    ("X-Content-Type-Options", "nosniff"),
    ("Referrer-Policy", "no-referrer"),
    ("X-Frame-Options", "DENY"),
    ("Content-Security-Policy",
     "default-src 'none'; script-src 'self'; style-src 'self'; "
     "img-src 'self'; connect-src 'self'; base-uri 'none'; "
     "form-action 'none'; frame-ancestors 'none'"),
)
MAX_BODY_BYTES = 1 << 20  # 1 MiB; a spec or package list is far smaller
MAX_CMD_ARGS = 64

DEFAULT_PORT = 8642


def read_static(name: str):
    """(content type, bytes) for a known file, else None."""
    if name not in STATIC_FILES:
        return None
    try:
        with open(os.path.join(WEB_ROOT, name), "rb") as fh:
            return STATIC_FILES[name], fh.read()
    except OSError:
        return None


class Console:
    """Application state for one dashboard launch."""

    def __init__(self, spec_path: str, monitor=None,
                 lan_port: int = DEFAULT_LAN_PORT,
                 lan_address: "str | None" = None) -> None:
        self.spec_path = os.path.abspath(spec_path)
        self.token = secrets.token_urlsafe(24)
        self.repo_root = os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))
        self.runs: dict = {}
        self._runs_lock = threading.Lock()
        self._next_run_id = 1
        self._probes_lock = threading.Lock()
        self._vm_console = None  # shared VmConsoleSession, see vm_*()
        self._vm_console_lock = threading.Lock()
        self.monitor = monitor or HostMonitor()
        self.lan = LanShare(self.viewer_payload, lan_port, lan_address)
        self.sandbox = self._sandbox_support()
        self._probes = {"status": "unsupported", "probes": [], "ok": False}
        if self.sandbox["ok"]:
            self.rerun_probes()

    @staticmethod
    def _sandbox_support() -> dict:
        """Can this host run sandboxes at all? (No Windows driver yet.)"""
        try:
            ok, why = get_driver().available()
        except DriverError as exc:
            ok, why = False, str(exc)
        return {"ok": ok, "reason": None if ok else why}

    # -- live figures ------------------------------------------------------

    def _blocked_count(self) -> "int | None":
        try:
            return len(report.read_entries(self.spec().report_dir))
        except (SpecError, OSError):
            return None

    def live(self) -> dict:
        """Everything the owner's overview needs, polled every 2 s."""
        try:
            vm = self.vm_info()
        except (SpecError, OSError) as exc:
            vm = {"enabled": False, "running": False, "note": str(exc)}
        snap = self.monitor.snapshot()
        snap["machines"] = self._vm_machine(vm) + snap["machines"]
        return dict(snap, role="owner", vm=vm,
                    version=__version__, sandbox=self.sandbox,
                    runs=self.recent_runs(),
                    blocked=self._blocked_count(), lan=self.lan.state())

    @staticmethod
    def _vm_machine(vm: dict) -> list:
        """The spec's own VM, in the shape the overview draws."""
        if not vm["enabled"]:
            return []
        return [{"id": "sandcastle-vm", "name": "Sandcastle VM",
                 "kind": "QEMU", "running": vm["running"],
                 "state": "Running" if vm["running"] else "Stopped",
                 "vcpus": vm["config"]["cpus"],
                 "memory_mb": vm["config"]["memory_mb"],
                 "cpu_percent": None, "uptime_s": vm.get("uptime_s")}]

    def viewer_payload(self) -> dict:
        """What a paired device may see. An allowlist, built by hand: a new
        field in live() must not reach the network by accident."""
        snap = self.monitor.snapshot()
        try:
            snap["machines"] = (self._vm_machine(self.vm_info())
                                + snap["machines"])
        except (SpecError, OSError):
            pass
        return {
            "role": "viewer", "version": __version__,
            "host": snap["host"], "history": snap["history"],
            "machines": [{k: m[k] for k in (
                "id", "name", "kind", "running", "state", "vcpus",
                "memory_mb", "cpu_percent", "uptime_s")}
                for m in snap["machines"]],
            "machines_ready": snap["machines_ready"],
            "machine_notes": [],
            "runs": [{"id": r["id"], "status": r["status"],
                      "returncode": r["returncode"],
                      "started": r["started"]} for r in self.recent_runs()],
            "blocked": self._blocked_count(),
        }

    # -- spec -----------------------------------------------------------

    def spec(self) -> Spec:
        return Spec.load(self.spec_path)

    def save_spec(self, data: dict) -> None:
        spec = Spec(data, os.path.dirname(self.spec_path))
        tmp = self.spec_path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2)
            fh.write("\n")
        os.replace(tmp, self.spec_path)
        return spec

    # -- probes -----------------------------------------------------------

    def _probe_host(self) -> None:
        ok, probes = self._run_probes()
        with self._probes_lock:
            self._probes = {"status": "done", "ok": ok, "probes": probes}

    def _run_probes(self):
        # Called one by one: capturing run_all()'s output would redirect
        # stdout for the whole process and swallow the startup link.
        from . import probes
        results, all_ok = [], True
        for name in probes.PROBES:
            ok, status, detail = probes._run_probe(name)
            if status == "PASS" and "degraded" in detail.lower():
                status = "DEGRADED"
            results.append({"name": name, "detail": detail,
                            "status": status})
            all_ok = all_ok and ok
        return all_ok, results

    def probes_snapshot(self) -> dict:
        with self._probes_lock:
            return dict(self._probes)

    def rerun_probes(self) -> None:
        if not self.sandbox["ok"]:
            return
        with self._probes_lock:
            self._probes = {"status": "running", "probes": [], "ok": None}
        threading.Thread(target=self._probe_host, daemon=True).start()

    # -- report -----------------------------------------------------------

    def report_summary(self) -> dict:
        spec = self.spec()
        entries = report.read_entries(spec.report_dir)
        return {"summary": report.aggregate(entries),
                "advice": report.scrutiny_advice(None)}

    # -- runs ---------------------------------------------------------------

    def start_run(self, cmd: list) -> dict:
        if not isinstance(cmd, list) or not cmd:
            raise SpecError("cmd must be a non-empty list of strings")
        if len(cmd) > MAX_CMD_ARGS:
            raise SpecError(f"cmd too long (max {MAX_CMD_ARGS} args)")
        for arg in cmd:
            if not isinstance(arg, str) or not arg:
                raise SpecError("cmd arguments must be non-empty strings")
        with self._runs_lock:
            run_id = self._next_run_id
            self._next_run_id += 1
            rec = {"id": run_id, "cmd": list(cmd), "status": "running",
                   "returncode": None, "output": [], "started": time.time()}
            self.runs[run_id] = rec
        threading.Thread(target=self._exec_run, args=(rec,),
                         daemon=True).start()
        return rec

    def _exec_run(self, rec: dict) -> None:
        env = dict(os.environ)
        env["PYTHONPATH"] = (self.repo_root + os.pathsep
                             + env.get("PYTHONPATH", ""))
        argv = _frozen.cli_argv("run", "--spec", self.spec_path, "--",
                                *rec["cmd"])
        try:
            proc = subprocess.Popen(
                argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT,
                text=True, env=env)
            for line in proc.stdout:
                rec["output"].append(line)
            proc.wait()
            rec["returncode"] = proc.returncode
            rec["status"] = "done"
        except OSError as exc:  # command could not start at all
            rec["output"].append(f"sandcastle console: {exc}\n")
            rec["returncode"] = 127
            rec["status"] = "done"

    def recent_runs(self) -> list:
        with self._runs_lock:
            runs = sorted(self.runs.values(),
                          key=lambda r: -r["started"])
        return [{"id": r["id"], "cmd": r["cmd"], "status": r["status"],
                 "returncode": r["returncode"],
                 "started": round(r["started"], 3)} for r in runs[:10]]

    # -- fetch gate -----------------------------------------------------------

    def fetch(self, tool: str, packages: list, approver: str) -> dict:
        spec = self.spec()
        if tool not in ("pip", "npm"):
            raise SpecError("tool must be pip or npm")
        if (not isinstance(packages, list)
                or not packages
                or not all(isinstance(p, str) and p.strip()
                          for p in packages)):
            raise SpecError("packages must be a non-empty list of names")
        try:
            if tool == "pip":
                manifest = depcache.fetch_pip(packages, spec.cache_dir,
                                              approver)
            else:
                manifest = depcache.fetch_npm(packages, spec.cache_dir,
                                              approver)
        except depcache.GateError as exc:
            return {"ok": False, "gate": True, "error": str(exc)}
        except depcache.DownloadError as exc:
            return {"ok": False, "gate": False, "error": str(exc)}
        return {"ok": True, "manifest": manifest}

    def verify_cache(self) -> list:
        return depcache.verify(self.spec().cache_dir)

    # -- vm (ADR-013) ---------------------------------------------------------

    def vm_info(self) -> dict:
        """VM status for the dashboard/API; never raises for a plain spec."""
        spec = self.spec()
        cfg = spec.vm_config
        if cfg is None:
            return {"enabled": False, "running": False,
                    "note": "no enabled 'vm' section in this spec "
                            "(see the README 'Virtual machines' section)"}
        info = vm_mod.status(self.spec_path)
        info["enabled"] = True
        info["config"] = {k: cfg[k] for k in
                          ("hypervisor", "cpus", "memory_mb", "network")}
        return info

    def vm_start(self) -> dict:
        """Same code path as `sandcastle vm start` (sandcastle.vm.start)."""
        spec = self.spec()
        vm_mod.start(spec, self.spec_path)  # raises VmError -> clean 400
        return vm_mod.status(self.spec_path)

    def vm_stop(self) -> dict:
        self.vm_console_close()
        return vm_mod.stop(self.spec_path)

    def vm_console_session(self) -> "VmConsoleSession":
        """The shared console attach; created on first use, reused after."""
        spec = self.spec()
        if spec.vm_config is None:
            raise VmError("spec has no enabled 'vm' section")
        state, alive, matches = vm_mod.inspect(self.spec_path)
        if state is None or not (alive and matches):
            raise VmError("VM is not running; start it first")
        with self._vm_console_lock:
            sess = self._vm_console
            if (sess is not None and not sess.closed
                    and sess.sock_path == state["console_socket"]):
                return sess
            if sess is not None:
                sess.close()
            sess = VmConsoleSession(state["console_socket"])
            self._vm_console = sess
            return sess

    def vm_console_close(self) -> None:
        with self._vm_console_lock:
            if self._vm_console is not None:
                self._vm_console.close()
                self._vm_console = None


class VmConsoleSession:
    """One attach to the VM serial console unix socket, shared by all SSE
    listeners: a reader thread appends to a ring buffer; each stream reads
    from its own offset. Output crosses to the browser as base64 SSE events,
    input comes back as POSTed text — no websockets, stdlib only."""

    MAX_BUF = 4 << 20  # 4 MiB backlog cap

    def __init__(self, sock_path: str) -> None:
        self.sock_path = sock_path
        if not hasattr(socket, "AF_UNIX"):
            raise VmError("the VM console needs unix sockets, which this "
                          "computer's Python doesn't have")
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            self.sock.connect(sock_path)
        except OSError as exc:
            self.sock.close()
            raise VmError(f"can't open the VM console: {exc}") from exc
        self.buf = bytearray()
        self.base = 0  # bytes dropped from the front (buf overflow)
        self.closed = False
        self.cond = threading.Condition()
        self._thread = threading.Thread(target=self._reader, daemon=True)
        self._thread.start()

    def _reader(self) -> None:
        while True:
            try:
                data = self.sock.recv(4096)
            except OSError:
                data = b""
            with self.cond:
                if not data:
                    self.closed = True
                    self.cond.notify_all()
                    return
                self.buf.extend(data)
                if len(self.buf) > self.MAX_BUF:
                    overflow = len(self.buf) - self.MAX_BUF
                    del self.buf[:overflow]
                    self.base += overflow
                self.cond.notify_all()

    def read_from(self, offset: int, timeout: float = 15.0):
        """(new_bytes, new_offset, closed); waits up to timeout for data."""
        with self.cond:
            if self.base + len(self.buf) <= offset and not self.closed:
                self.cond.wait(timeout)
            pos = max(0, offset - self.base)
            if pos < len(self.buf):
                return bytes(self.buf[pos:]), self.base + len(self.buf), \
                    self.closed
            return b"", offset, self.closed

    def send(self, data: bytes) -> None:
        self.sock.sendall(data)

    def close(self) -> None:
        with self.cond:
            if self.closed:
                return
            self.closed = True
            self.cond.notify_all()
        try:
            self.sock.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
        try:
            self.sock.close()
        except OSError:
            pass


# ---------------------------------------------------------------------------
# HTTP layer
# ---------------------------------------------------------------------------

def _json_bytes(payload, status):
    body = json.dumps(payload).encode("utf-8")
    return status, "application/json; charset=utf-8", body


NO_TOKEN_PAGE = (
    b"<!DOCTYPE html><html lang=\"en\"><meta charset=\"utf-8\">"
    b"<title>Sandcastle</title><h1>This link is missing its key</h1>"
    b"<p>Open the dashboard with the full link Sandcastle printed when it "
    b"started. The key changes each time it starts.</p></html>")


class Handler(http.server.BaseHTTPRequestHandler):
    console: Console = None  # set by serve()
    server_version = "SandCastleConsole/" + __version__
    protocol_version = "HTTP/1.1"

    # -- plumbing -----------------------------------------------------------

    def log_message(self, fmt, *args):  # quieter default logging
        # the query can hold the session token: keep it out of the log
        line = re.sub(r"\?\S*", "", fmt % args)
        sys.stderr.write("[console] %s - %s\n"
                         % (self.address_string(), ascii(line)[1:-1]))

    def _host_ok(self) -> bool:
        host = (self.headers.get("Host") or "").split(":")[0].lower()
        return host in ALLOWED_HOSTS

    def _token_ok(self) -> bool:
        token = self.headers.get("X-Sandcastle-Token")
        if not token:
            token = self.path_query().get("token", [""])[0]
        return hmac.compare_digest(token or "",
                                   self.console.token)

    def path_query(self) -> dict:
        from urllib.parse import urlparse, parse_qs
        parsed = urlparse(self.path)
        return parse_qs(parsed.query)

    def route(self):
        from urllib.parse import urlparse
        return urlparse(self.path).path

    def _send(self, status, ctype, body: bytes):
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in SECURITY_HEADERS:
            self.send_header(key, value)
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _deny(self):
        status, ctype, body = _json_bytes({"error": "forbidden"}, 403)
        self._send(status, ctype, body)

    def _read_json(self):
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError:
            return None, "bad Content-Length"
        if length < 0:
            self.close_connection = True
            return None, "bad Content-Length"
        if length > MAX_BODY_BYTES:
            self.close_connection = True  # the body stays unread
            return None, "body too large"
        if length == 0:
            return {}, None  # bodyless POST (verify-cache, probes, ...)
        try:
            data = json.loads(self.rfile.read(length).decode("utf-8"))
        except (json.JSONDecodeError, UnicodeDecodeError):
            return None, "invalid JSON"
        return data, None

    # -- routing ------------------------------------------------------------

    def do_GET(self):
        if not self._host_ok():
            self._deny()
            return
        route = self.route()
        con = self.console
        static = route.lstrip("/")
        if static in STATIC_FILES and static != "index.html":
            self._serve_static(static)
            return
        if not self._token_ok():
            if route in ("/", "/index.html"):
                self._send(403, "text/html; charset=utf-8", NO_TOKEN_PAGE)
            else:
                self._deny()
            return

        if route in ("/", "/index.html"):
            self._serve_static("index.html")
            return
        if route == "/api/session":
            self._send_json({"role": "owner", "paired": True})
            return
        if route == "/api/live":
            self._send_json(con.live())
            return
        if route == "/api/overview":
            spec = con.spec()
            payload = {
                "version": __version__,
                "spec": spec.raw,
                "network": {"mode": spec.network_mode,
                            "strict": spec.network_strict},
                "probes": con.probes_snapshot(),
                "runs": con.recent_runs(),
                "vm": con.vm_info(),
            }
            self._send_json(payload)
            return
        if route == "/api/vm":
            self._send_json(con.vm_info())
            return
        if route == "/api/vm/console/stream":
            self._handle_vm_console_stream()
            return
        if route == "/api/spec":
            self._send_json({"spec": con.spec().raw})
            return
        if route == "/api/report":
            self._send_json(con.report_summary())
            return
        if route == "/api/runs":
            self._send_json({"runs": con.recent_runs()})
            return
        m = re.match(r"^/api/runs/(\d+)$", route)
        if m:
            rec = con.runs.get(int(m.group(1)))
            if rec is None:
                self._send_json({"error": "no such run"}, 404)
            else:
                self._send_json({"id": rec["id"], "cmd": rec["cmd"],
                                 "status": rec["status"],
                                 "returncode": rec["returncode"],
                                 "output": "".join(rec["output"])})
            return
        self._send_json({"error": "not found"}, 404)

    def do_POST(self):
        if not self._host_ok() or not self._token_ok():
            self.close_connection = True  # the body stays unread
            self._deny()
            return
        route = self.route()
        con = self.console
        data, err = self._read_json()
        if err:
            self._send_json({"error": err}, 400)
            return
        if not isinstance(data, dict):
            self._send_json({"error": "JSON object expected"}, 400)
            return

        if route == "/api/spec":
            spec_data = data.get("spec")
            if not isinstance(spec_data, dict):
                # missing or non-object "spec" key: a clean 400, never a
                # crashed request thread (None used to reach Spec.__init__
                # and raise an unhandled TypeError)
                self._send_json({"ok": False,
                                 "error": "spec must be a JSON object"}, 400)
                return
            try:
                con.save_spec(spec_data)
                self._send_json({"ok": True})
            except SpecError as exc:
                self._send_json({"ok": False, "error": str(exc)}, 400)
            return
        if route == "/api/run":
            try:
                rec = con.start_run(data.get("cmd"))
                self._send_json({"ok": True, "run_id": rec["id"]})
            except SpecError as exc:
                self._send_json({"ok": False, "error": str(exc)}, 400)
            return
        if route == "/api/fetch":
            try:
                result = con.fetch(data.get("tool"),
                                   data.get("packages") or [],
                                   data.get("approved_by") or "")
                self._send_json(result)
            except SpecError as exc:
                self._send_json({"ok": False, "error": str(exc)}, 400)
            return
        if route == "/api/verify-cache":
            problems = con.verify_cache()
            self._send_json({"ok": not problems, "problems": problems})
            return
        if route == "/api/lan":
            try:
                if data.get("on") is True:
                    con.lan.start()
                elif data.get("on") is False:
                    con.lan.stop()
                elif data.get("reset") is True:
                    con.lan.book.reset()
                else:
                    self._send_json({"ok": False,
                                     "error": "send on or reset"}, 400)
                    return
            except LanError as exc:
                self._send_json({"ok": False, "error": str(exc),
                                 "lan": con.lan.state()}, 409)
                return
            self._send_json({"ok": True, "lan": con.lan.state()})
            return
        if route == "/api/probes":
            con.rerun_probes()
            self._send_json({"ok": True})
            return
        if route == "/api/vm/start":
            try:
                info = con.vm_start()
            except (SpecError, VmError) as exc:
                self._send_json({"ok": False, "error": str(exc)}, 400)
                return
            self._send_json({"ok": True, "vm": info})
            return
        if route == "/api/vm/stop":
            try:
                result = con.vm_stop()
            except (SpecError, VmError) as exc:
                self._send_json({"ok": False, "error": str(exc)}, 400)
                return
            self._send_json({"ok": True, **result})
            return
        if route == "/api/vm/console/input":
            text = data.get("text")
            if not isinstance(text, str) or not text or len(text) > 4096:
                self._send_json({"ok": False,
                                 "error": "text must be a non-empty string "
                                          "of at most 4096 characters"}, 400)
                return
            try:
                session = con.vm_console_session()
            except VmError as exc:
                self._send_json({"ok": False, "error": str(exc)}, 400)
                return
            try:
                session.send(text.encode("utf-8"))
            except OSError as exc:
                self._send_json({"ok": False, "error": str(exc)}, 400)
                return
            self._send_json({"ok": True})
            return
        if route == "/api/vm/console/detach":
            con.vm_console_close()
            self._send_json({"ok": True})
            return
        self._send_json({"error": "not found"}, 404)

    def _handle_vm_console_stream(self):
        """SSE stream of the VM serial console (base64 payloads, ping
        keepalives, 'closed' event when the hypervisor side goes away).
        No Content-Length + Connection: close: the body ends when we do."""
        try:
            session = self.console.vm_console_session()
        except VmError as exc:
            self._send_json({"error": str(exc)}, 400)
            return
        self.send_response(200)
        self.send_header("Content-Type", "text/event-stream; charset=utf-8")
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Connection", "close")
        self.end_headers()
        offset = 0
        try:
            while True:
                chunk, offset, closed = session.read_from(offset)
                if chunk:
                    payload = base64.b64encode(chunk).decode("ascii")
                    self.wfile.write(f"data: {payload}\n\n".encode())
                elif not closed:
                    self.wfile.write(b": ping\n\n")  # keepalive
                if closed:
                    self.wfile.write(b"event: closed\ndata: {}\n\n")
                self.wfile.flush()
                if closed:
                    break
        except (BrokenPipeError, ConnectionResetError, OSError):
            pass  # browser tab closed or navigated away

    def _serve_static(self, name):
        found = read_static(name)
        if found:
            self._send(200, *found)
        else:
            self._send_json({"error": "not found"}, 404)

    def _send_json(self, payload, status=200):
        status, ctype, body = _json_bytes(payload, status)
        self._send(status, ctype, body)


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR lets another program take over the port.
    allow_reuse_address = sys.platform != "win32"

    def handle_error(self, request, client_address):
        quiet_disconnect(super().handle_error, request, client_address)


def serve(spec_path: str, port: int = DEFAULT_PORT, **console_options):
    """Create the server (loopback only) and return (server, port, token)."""
    Spec.load(spec_path)  # fail fast on a broken spec
    handler = type("BoundHandler", (Handler,), {})
    handler.console = Console(spec_path, **console_options)
    server = _Server(("127.0.0.1", port), handler)
    server.console = handler.console
    return server, server.server_address[1], handler.console.token


def serve_forever(spec_path: str, port: int = DEFAULT_PORT,
                  lan: bool = False, window: bool = False,
                  token_file: "str | None" = None,
                  **console_options) -> int:
    try:
        server, actual_port, token = serve(spec_path, port,
                                           **console_options)
    except OSError as exc:
        sys.stderr.write(f"sandcastle: port {port} isn't available "
                         f"({exc.strerror or exc}). Sandcastle may already "
                         "be running; close it or pass --port.\n")
        return 1
    share = server.console.lan
    url = f"http://127.0.0.1:{actual_port}/?token={token}"
    sys.stdout.write(
        f"\nSandCastle Console v{__version__}\n"
        f"  spec:     {os.path.abspath(spec_path)}\n"
        f"  serving:  {url}\n"
        f"            this computer only, full control\n")
    if lan:
        try:
            share.start()
            state = share.state()
            sys.stdout.write(
                f"  network:  {state['url']}  code {state['code']}\n"
                f"            other devices, view only\n")
        except LanError as exc:
            sys.stdout.write(f"  network:  off. {exc}\n")
    sys.stdout.write("\n  Ctrl-C to stop\n")
    sys.stdout.flush()
    if token_file:
        # scriptable/agent-friendly: the URL+token on disk (0600), because
        # a frozen exe's stdout banner may stay buffered when piped
        fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(url + "\n")
    worker = threading.Thread(target=server.serve_forever, daemon=True)
    worker.start()
    try:
        if window:
            from . import desktop
            if desktop.open_window(url):
                return 0
        while worker.is_alive():
            worker.join(1)
    except KeyboardInterrupt:
        pass
    finally:
        share.stop()
        server.console.vm_console_close()
        server.shutdown()
        server.server_close()
    return 0
