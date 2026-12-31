# SandCastle in-sandbox network tripwire (layer 3: detection + reporting).
#
# This file is copied into every sandbox at /opt/sandcastle/shim/ and put on
# PYTHONPATH so Python auto-imports it at interpreter startup. It reports
# every network attempt (socket creation, connect, sendto, DNS resolution)
# to the owner's report file with the originating file, then raises a clear
# error. Non-Python workloads are still hard-blocked by the seccomp filter
# (layer 2) and the empty network namespace (layer 1); they simply do not
# get the structured report.
import json
import os
import socket
import sys
import time

_REPORT = os.environ.get("SANDCASTLE_REPORT", "")
_MODE = os.environ.get("SANDCASTLE_NETWORK_MODE", "off")
_INET_FAMILIES = (socket.AF_INET, socket.AF_INET6)

_FAMILY_NAMES = {socket.AF_INET: "AF_INET (IPv4)",
                 socket.AF_INET6: "AF_INET6 (IPv6)"}


def _family_name(family):
    return _FAMILY_NAMES.get(family, f"family={family}")

_RealSocket = socket.socket
_RealGetAddrInfo = socket.getaddrinfo


def _is_loopback(address) -> bool:
    """True for 127.x.x.x, ::1, localhost, or empty/ANY loopback targets."""
    try:
        host = address[0] if isinstance(address, tuple) else str(address)
    except Exception:
        return False
    if host in ("", "localhost"):
        return True
    import ipaddress
    try:
        return ipaddress.ip_address(host).is_loopback
    except ValueError:
        return False


def _origin() -> str:
    """Best-effort identification of the file that triggered the attempt."""
    for depth in range(2, 16):
        try:
            frame = sys._getframe(depth)
        except ValueError:
            break
        filename = frame.f_code.co_filename
        base = filename.rsplit("/", 1)[-1]
        if not (base.startswith("socket.py") or base == "sitecustomize.py"):
            return filename
    return "unknown"


def _report(kind: str, detail: str) -> None:
    if not _REPORT:
        return
    try:
        entry = {
            "ts": round(time.time(), 3),
            "pid": os.getpid(),
            "kind": kind,
            "detail": detail[:300],
            "origin": _origin(),
            "argv": [str(a)[:200] for a in sys.argv[:8]],
        }
        # A one-way pipe to the host: what was reported cannot be read
        # back, edited or erased from in here. One write keeps lines whole.
        fd = os.open(_REPORT, os.O_WRONLY | os.O_APPEND)
        try:
            os.write(fd, json.dumps(entry).encode("utf-8") + b"\n")
        finally:
            os.close(fd)
    except OSError:
        pass  # reporting must never mask the block itself


def _fmt(address) -> str:
    try:
        if isinstance(address, tuple):
            return f"{address[0]}:{address[1]}"
        return str(address)
    except Exception:  # pragma: no cover
        return "unknown"


def _blocked(kind: str, detail: str):
    _report(kind, detail)
    return OSError(
        101,
        f"SandCastle network lockdown: {kind} to {detail} is blocked "
        f"and was reported for owner scrutiny",
    )


def _inet_allowed(family, address) -> bool:
    """Whether an INET operation is permitted under the current mode."""
    if _MODE != "loopback":
        return False
    return _is_loopback(address)


class _GuardedSocket(_RealSocket):
    def __init__(self, family=socket.AF_INET, *args, **kwargs):
        if family in _INET_FAMILIES and _MODE != "loopback":
            raise _blocked("socket-create", _family_name(family))
        super().__init__(family, *args, **kwargs)

    def connect(self, address):
        if self.family in _INET_FAMILIES and not _inet_allowed(self.family, address):
            raise _blocked("connect", _fmt(address))
        return super().connect(address)

    def connect_ex(self, address):
        if self.family in _INET_FAMILIES and not _inet_allowed(self.family, address):
            raise _blocked("connect_ex", _fmt(address))
        return super().connect_ex(address)

    def sendto(self, data, *rest):
        if self.family in _INET_FAMILIES:
            target = rest[-1] if rest else "unknown"
            if not _inet_allowed(self.family, target):
                raise _blocked("sendto", _fmt(target))
        return super().sendto(data, *rest)


def _guarded_getaddrinfo(host, port, *args, **kwargs):
    host_str = str(host)
    try:
        socket.inet_pton(socket.AF_INET, host_str)
        numeric = True
    except OSError:
        try:
            socket.inet_pton(socket.AF_INET6, host_str)
            numeric = True
        except OSError:
            numeric = False
    if not numeric:
        _report("dns-resolve", host_str)
    try:
        return _RealGetAddrInfo(host, port, *args, **kwargs)
    except socket.gaierror:
        raise


socket.socket = _GuardedSocket
socket.getaddrinfo = _guarded_getaddrinfo
