"""View-only dashboard for other devices on the local network (ADR-016).

This is a second, separate HTTP server. It is not the console with some
buttons hidden: its handler has no code that can start a run, change the
rules or fetch a package, so a paired device (or someone who steals its
cookie) can look and do nothing else.

- off until turned on, and gone as soon as it is turned off
- binds the one private address of the active network, never 0.0.0.0, and
  refuses public addresses and public clients
- a device pairs once with an eight-character code; wrong guesses are
  rate-limited; the code and every pairing die with the process
- the payload is an allowlist: no command lines, output, paths, rules or
  package names leave the computer
- plain HTTP: other people on the same network could read the figures in
  transit, which is why nothing sensitive is in them
"""
from __future__ import annotations

import collections
import hmac
import http.server
import ipaddress
import json
import secrets
import socket
import socketserver
import sys
import threading
import time
from urllib.parse import urlparse

DEFAULT_LAN_PORT = 8643
COOKIE = "sandcastle_viewer"
# no 0/O, 1/I/L: the code is read off one screen and typed into another
CODE_ALPHABET = "23456789ABCDEFGHJKMNPQRSTUVWXYZ"
CODE_LENGTH = 8
MAX_DEVICES = 32
MAX_CONNECTIONS = 64
MAX_PAIR_BODY = 1024
WINDOW_S = 60.0
MAX_FAILS_PER_CLIENT = 5
MAX_FAILS_TOTAL = 30


class LanError(RuntimeError):
    """Sharing could not be turned on; the message is for the person."""


def is_local_address(address: str) -> bool:
    try:
        ip = ipaddress.ip_address(address)
    except ValueError:
        return False
    return not (ip.is_global or ip.is_multicast or ip.is_unspecified)


def find_lan_address() -> str:
    """The address of the interface that carries the default route.

    connect() on a UDP socket only picks a route; no packet is sent.
    """
    probe = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    try:
        probe.connect(("192.0.2.1", 9))
        address = probe.getsockname()[0]
    except OSError:
        raise LanError("This computer isn't connected to a network.") from None
    finally:
        probe.close()
    if ipaddress.ip_address(address).is_loopback:
        raise LanError("This computer isn't connected to a network.")
    return address


def describe_device(user_agent: str) -> str:
    """A fixed label from the User-Agent, never the header itself."""
    ua = user_agent.lower()
    for needle, label in (("iphone", "iPhone"), ("ipad", "iPad"),
                          ("android", "Android device"),
                          ("windows", "Windows PC"), ("cros", "Chromebook"),
                          ("macintosh", "Mac"), ("linux", "Linux PC")):
        if needle in ua:
            return label
    return "Unknown device"


class PairingBook:
    """The current code, the paired devices, and the wrong guesses."""

    def __init__(self, clock=time.time) -> None:
        self._clock = clock
        self._lock = threading.Lock()
        self._devices: dict = {}
        self._fails: collections.deque = collections.deque()
        self.code = self._new_code()

    @staticmethod
    def _new_code() -> str:
        return "".join(secrets.choice(CODE_ALPHABET)
                       for _ in range(CODE_LENGTH))

    def reset(self) -> None:
        with self._lock:
            self.code = self._new_code()
            self._devices.clear()

    def pair(self, code: str, client: str, label: str):
        """Returns (session token or None, "ok" | "wrong" | "wait")."""
        now = self._clock()
        cleaned = "".join(ch for ch in code.upper() if ch.isalnum())
        with self._lock:
            while self._fails and now - self._fails[0][0] > WINDOW_S:
                self._fails.popleft()
            mine = sum(1 for _, who in self._fails if who == client)
            if (mine >= MAX_FAILS_PER_CLIENT
                    or len(self._fails) >= MAX_FAILS_TOTAL):
                return None, "wait"
            if not hmac.compare_digest(cleaned.encode("utf-8"),
                                       self.code.encode("ascii")):
                self._fails.append((now, client))
                return None, "wrong"
            if len(self._devices) >= MAX_DEVICES:
                oldest = min(self._devices,
                             key=lambda t: self._devices[t]["seen"])
                del self._devices[oldest]
            token = secrets.token_urlsafe(32)
            self._devices[token] = {"label": label, "address": client,
                                    "paired": now, "seen": now}
            return token, "ok"

    def check(self, token: str) -> bool:
        with self._lock:
            device = self._devices.get(token)
            if device is None:
                return False
            device["seen"] = self._clock()
            return True

    def devices(self) -> list:
        with self._lock:
            return [{"label": d["label"], "address": d["address"],
                     "seen_s_ago": max(0, round(self._clock() - d["seen"]))}
                    for d in self._devices.values()]


class ViewerHandler(http.server.BaseHTTPRequestHandler):
    """GET the page, POST the code, GET the figures. Nothing else exists."""

    share: "LanShare" = None
    protocol_version = "HTTP/1.1"
    server_version = "Sandcastle"
    sys_version = ""
    timeout = 15      # an idle or trickling client cannot hold a thread

    def log_message(self, fmt, *args):
        pass          # a stranger's bytes never reach the terminal

    def _send(self, status, ctype, body: bytes, cookie: str = "") -> None:
        from .webui import SECURITY_HEADERS
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        for key, value in SECURITY_HEADERS:
            self.send_header(key, value)
        if cookie:
            self.send_header("Set-Cookie", f"{COOKIE}={cookie}; Path=/; "
                                           "HttpOnly; SameSite=Strict")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(body)

    def _json(self, payload, status=200, cookie="") -> None:
        self._send(status, "application/json; charset=utf-8",
                   json.dumps(payload).encode("utf-8"), cookie)

    def _allowed(self) -> bool:
        # The Host check stops DNS rebinding; the client check stops a
        # forwarded port from quietly publishing the dashboard.
        if (is_local_address(self.client_address[0])
                and (self.headers.get("Host") or "").lower()
                == self.share.netloc):
            return True
        self.close_connection = True
        self._json({"error": "forbidden"}, 403)
        return False

    def _paired(self) -> bool:
        for part in (self.headers.get("Cookie") or "").split(";"):
            name, _, value = part.strip().partition("=")
            if name == COOKIE and self.share.book.check(value):
                return True
        return False

    def do_GET(self):
        from .webui import read_static
        if not self._allowed():
            return
        route = urlparse(self.path).path
        if route == "/api/session":
            self._json({"role": "viewer", "paired": self._paired()})
        elif route == "/api/live":
            if self._paired():
                self._json(self.share.payload())
            else:
                self._json({"error": "not paired"}, 401)
        else:
            found = read_static("index.html" if route == "/"
                                else route.lstrip("/"))
            if found:
                self._send(200, *found)
            else:
                self._json({"error": "not found"}, 404)

    def do_POST(self):
        # Close after every POST: an unread body must not be parsed as the
        # next request on a kept-alive connection.
        self.close_connection = True
        if not self._allowed():
            return
        origin = self.headers.get("Origin")
        if origin is not None and origin != "http://" + self.share.netloc:
            self._json({"error": "forbidden"}, 403)
            return
        if urlparse(self.path).path != "/api/pair":
            self._json({"error": "not found"}, 404)
            return
        try:
            length = int(self.headers.get("Content-Length", ""))
            if not 0 < length <= MAX_PAIR_BODY:
                raise ValueError
            code = json.loads(self.rfile.read(length).decode("utf-8"))["code"]
            if not isinstance(code, str):
                raise ValueError
        except (ValueError, KeyError, TypeError, RecursionError):
            self._json({"error": "bad request"}, 400)
            return
        token, why = self.share.book.pair(
            code, self.client_address[0],
            describe_device(self.headers.get("User-Agent") or ""))
        if token:
            self._json({"ok": True}, cookie=token)
        else:
            self._json({"ok": False, "reason": why},
                       429 if why == "wait" else 403)


def quiet_disconnect(report, request, client_address) -> None:
    """Skip the traceback when a browser just went away; keep real ones."""
    if not isinstance(sys.exc_info()[1], (ConnectionError, TimeoutError)):
        report(request, client_address)


class _ViewerServer(http.server.ThreadingHTTPServer):
    daemon_threads = True
    # On Windows SO_REUSEADDR lets another program take over the port.
    allow_reuse_address = sys.platform != "win32"

    def __init__(self, *args) -> None:
        self._slots = threading.BoundedSemaphore(MAX_CONNECTIONS)
        super().__init__(*args)

    def handle_error(self, request, client_address):
        quiet_disconnect(super().handle_error, request, client_address)

    def server_bind(self):
        # HTTPServer.server_bind also looks the address up in DNS, which can
        # hang for a long time on a home network and is never used here.
        socketserver.TCPServer.server_bind(self)
        self.server_name, self.server_port = self.server_address[:2]

    def process_request(self, request, client_address):
        if not self._slots.acquire(blocking=False):
            self.shutdown_request(request)
            return
        super().process_request(request, client_address)

    def process_request_thread(self, request, client_address):
        try:
            super().process_request_thread(request, client_address)
        finally:
            self._slots.release()

    def handle_error(self, request, client_address):
        pass          # dropped connections are routine on a network


class LanShare:
    """Turns the viewer server on and off. `payload` supplies the figures."""

    def __init__(self, payload, port: int = DEFAULT_LAN_PORT,
                 address: "str | None" = None) -> None:
        self.payload = payload
        self.book = PairingBook()
        self.netloc = ""
        self._port = port
        self._address = address
        self._server = None
        self._lock = threading.Lock()

    def start(self) -> None:
        with self._lock:
            if self._server:
                return
            address = self._address or find_lan_address()
            if not is_local_address(address):
                raise LanError(f"{address} is a public address, so sharing "
                               "there would put the dashboard on the "
                               "internet. Connect through a home router or "
                               "pick a private address.")
            handler = type("BoundViewer", (ViewerHandler,), {"share": self})
            try:
                server = _ViewerServer((address, self._port), handler)
            except OSError as exc:
                raise LanError(f"Port {self._port} on {address} isn't "
                               f"available ({exc.strerror or exc}).") from exc
            self.netloc = f"{address}:{server.server_address[1]}"
            self._server = server
            threading.Thread(target=server.serve_forever,
                             daemon=True).start()

    def stop(self) -> None:
        with self._lock:
            server, self._server = self._server, None
            if server:
                server.shutdown()
                server.server_close()
        # new code, no paired devices: "off" also means "forgotten"
        self.book.reset()

    def state(self) -> dict:
        """For the owner's dashboard only: this includes the code."""
        if not self._server:
            return {"on": False, "devices": []}
        return {"on": True, "url": f"http://{self.netloc}/",
                "code": self.book.code, "devices": self.book.devices()}
