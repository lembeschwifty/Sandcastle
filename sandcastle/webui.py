"""SandCastle Console: the zero-dependency local web dashboard.

League decision (owner, Nov 2026): the approved React prototype is the
design reference; the product implementation keeps SandCastle's
zero-dependency identity, so the console is hand-rolled — Python stdlib
http.server plus vanilla HTML/CSS/JS served from resources/web/.

Security posture (built in from the start, URL-audited):
- binds 127.0.0.1 ONLY; a --bind flag does not exist on purpose
- the page and every API call must carry the per-launch session token
  (created with secrets at startup, compared constant-time); first page
  load passes it in the ?token= query, API calls send it in
  X-Sandcastle-Token. The asset subresources (app.js, style.css) are
  exempt from the token — they are public repo code and browsers cannot
  attach the query token to subresource requests — but they are still
  Host-header checked like everything else; index.html (the page) stays
  token-gated.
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

from . import __version__, depcache, report, vm as vm_mod
from .spec import Spec, SpecError
from .vm import VmError

WEB_ROOT = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                        "resources", "web")
ALLOWED_HOSTS = ("127.0.0.1", "localhost")
STATIC_FILES = {"index.html": "text/html; charset=utf-8",
                "app.js": "text/javascript; charset=utf-8",
                "style.css": "text/css; charset=utf-8"}
MAX_BODY_BYTES = 1 << 20  # 1 MiB; a spec or package list is far smaller
MAX_CMD_ARGS = 64

DEFAULT_PORT = 8642


class Console:
    """Application state for one dashboard launch."""

    def __init__(self, spec_path: str) -> None:
        self.spec_path = os.path.abspath(spec_path)
        self.token = secrets.token_urlsafe(24)
        self.repo_root = os.path.dirname(os.path.dirname(
            os.path.abspath(__file__)))
        self.runs: dict = {}
        self._runs_lock = threading.Lock()
        self._next_run_id = 1
        self._probes_lock = threading.Lock()
        self._probes = {"status": "running", "probes": [], "ok": None}
        self._vm_console = None  # shared VmConsoleSession, see vm_*()
        self._vm_console_lock = threading.Lock()
        threading.Thread(target=self._probe_host, daemon=True).start()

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
        import io
        import contextlib
        from . import probes
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = probes.run_all()
        probes = []
        for line in buf.getvalue().splitlines():
            m = re.match(r"^(PASS|FAIL|WARN)\s+(\S+)\s+(.*)$", line)
            if m:
                status, name, detail = m.groups()
                if "degraded" in detail.lower():
                    status = "DEGRADED"
                probes.append({"name": name, "detail": detail,
                               "status": status})
        return rc == 0, probes

    def probes_snapshot(self) -> dict:
        with self._probes_lock:
            return dict(self._probes)

    def rerun_probes(self) -> None:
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
        from . import _frozen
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
        self.sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        self.sock.connect(sock_path)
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


class Handler(http.server.BaseHTTPRequestHandler):
    console: Console = None  # set by serve()
    server_version = "SandCastleConsole/" + __version__
    protocol_version = "HTTP/1.1"

    # -- plumbing -----------------------------------------------------------

    def log_message(self, fmt, *args):  # quieter default logging
        sys.stderr.write("[console] %s - %s\n"
                         % (self.address_string(), fmt % args))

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
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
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
        if length > MAX_BODY_BYTES:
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

        # Static assets (app.js, style.css) are public code that ships in
        # the repo — no secrets. Browsers cannot attach the ?token= query to
        # subresource requests, so gating them broke styling/JS entirely
        # (unstyled page, dead console). The page itself and every API
        # call remain token-gated (ADR-009); the Host check above still
        # applies to everything, static included.
        static = route.lstrip("/")
        if static in STATIC_FILES and static != "index.html":
            self._serve_static(static)
            return
        if not self._token_ok():
            self._deny()
            return

        if route in ("/", "/index.html"):
            self._serve_static("index.html")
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
        path = os.path.join(WEB_ROOT, name)
        if not os.path.isfile(path):
            self._send_json({"error": "not found"}, 404)
            return
        with open(path, "rb") as fh:
            body = fh.read()
        self._send(200, STATIC_FILES[name], body)

    def _send_json(self, payload, status=200):
        status, ctype, body = _json_bytes(payload, status)
        self._send(status, ctype, body)


class _Server(http.server.ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def serve(spec_path: str, port: int = DEFAULT_PORT):
    """Create the server (loopback only) and return (server, port, token)."""
    Spec.load(spec_path)  # fail fast on a broken spec
    handler = type("BoundHandler", (Handler,), {})
    handler.console = Console(spec_path)
    server = _Server(("127.0.0.1", port), handler)
    return server, server.server_address[1], handler.console.token


def serve_forever(spec_path: str, port: int = DEFAULT_PORT,
                  token_file: "str | None" = None) -> int:
    server, actual_port, token = serve(spec_path, port)
    url = f"http://127.0.0.1:{actual_port}/?token={token}"
    sys.stdout.write(
        f"\nSandCastle Console v{__version__}\n"
        f"  spec:     {os.path.abspath(spec_path)}\n"
        f"  serving:  {url}\n"
        f"  loopback only; the token above authorizes this session\n\n"
        f"  Ctrl-C to stop\n")
    sys.stdout.flush()
    if token_file:
        # scriptable/agent-friendly: the URL+token on disk (0600), because
        # a frozen exe's stdout banner may stay buffered when piped
        fd = os.open(token_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as fh:
            fh.write(url + "\n")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.shutdown()
        server.server_close()
    return 0
