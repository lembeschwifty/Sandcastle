"""Virtual machines (ADR-013): an opt-in, hypervisor-backed loginable VM.

SandCastle's namespaces share the host kernel; the VM is the stronger,
hardware-virtualized boundary for interactive testing and analysis: a
user or an agent logs into a real guest (serial console or a loopback-only
ssh forward) and works there, with the hypervisor — not the host kernel —
between the guest and the host.

Design rules, same as the rest of the project:

- Zero Python dependencies. The hypervisor is an external SYSTEM binary
  (like util-linux ``unshare`` for the sandbox driver): looked up on PATH,
  probed, and failed fast with an actionable message when missing. QEMU
  is the first supported hypervisor; the registry makes adding another
  one a small change.
- Opt-in per spec: the ``vm`` section (strictly validated in spec.py).
  Specs without it are byte-identical in behavior to before.
- Probed, never assumed: /dev/kvm is opened read-write per run. Without it
  only software emulation (TCG) is left, and QEMU's security policy covers
  guests only under hardware virtualization, so the start is refused unless
  the spec says ``allow_emulation`` for a trusted guest (ADR-017); the ssh port is checked free before
  launch; the hypervisor must create its console socket during startup
  or the start fails closed and the child is killed.
- State lives OUTSIDE the workdir (``~/.local/state/sandcastle/vm/...``,
  overridable with SANDCASTLE_VM_STATE_DIR): the workdir is mounted
  read-write at /work inside sandboxes, and a sandboxed workload must
  never reach the VM console socket or the pid state. The sandbox's own
  /tmp is a fresh tmpfs, so host state paths are unreachable from inside
  a sandbox by default.
- stop() only ever signals a pid whose /proc cmdline equals the recorded
  hypervisor argv (tamper guard), escalates SIGTERM -> SIGKILL, and is
  idempotent.
- Networking: ``none`` (default) gives the guest no network at all.
  ``user`` is a sealed QEMU user-mode network (restrict=on) that carries
  only the optional hostfwd, bound to 127.0.0.1, from a host port to guest
  port 22 for ssh login: the guest cannot open a connection to anything.
  ``internet`` removes the seal (a trust decision like a spec mount): the
  guest then reaches the internet, the local network AND services that
  listen on the host's own 127.0.0.1, which QEMU answers for at 10.0.2.2.
- Disk, kernel and initrd files inside a folder a sandbox can write to are
  opened without following symlinks and handed to the hypervisor already
  open, so a sandboxed program cannot swap in another host file (ADR-017).
- No host filesystem sharing (no 9p/virtfs) in this version: files move
  via ssh/scp or the console, keeping the default exposure at zero.

Honest limitation: the build host has no hypervisor/KVM/guest image, so
live boots are covered by an opt-in integration test (set
SANDCASTLE_TEST_VM_IMAGE); everything else is unit-tested with a stub
hypervisor process.
"""

from __future__ import annotations

import getpass
import hashlib
import json
import os
import platform
import shlex
import shutil
import signal
import socket
import stat
import subprocess
import sys
import time

from . import safepath
from .spec import Spec, VM_HYPERVISORS

STATE_VERSION = 1
KVM_DEVICE = "/dev/kvm"

STATE_FILE = "vm.json"
CONSOLE_SOCKET = "console.sock"
PID_FILE = "hypervisor.pid"
LOG_FILE = "hypervisor.log"

# Hypervisor registry: per host arch, hypervisor name -> binary on PATH.
# "auto" picks the first registry entry whose binary is found.
HYPERVISORS = ("qemu",)
_ARCH_BINARIES = {
    "x86_64": {"qemu": "qemu-system-x86_64"},
    "AMD64": {"qemu": "qemu-system-x86_64"},  # Windows reports AMD64; which() finds the .exe
    "aarch64": {"qemu": "qemu-system-aarch64"},
    "arm64": {"qemu": "qemu-system-aarch64"},
}
_MACHINES = {"x86_64": "q35"}


class VmError(RuntimeError):
    """Raised when the host cannot satisfy a vm request."""


# Popen handles of hypervisors spawned by this process, kept referenced so
# the child is never GC-warned (or left unreaped) while it runs. On Windows
# a terminated pid stays valid while a handle is open, so liveness of our
# own children must go through poll(), not os.kill(pid, 0).
_spawned: list = []


def _child_proc(pid):
    for proc in _spawned:
        if proc.pid == pid:
            return proc
    return None

# Windows has no SIGKILL (SIGTERM maps to TerminateProcess there anyway);
# VMs are a Linux feature, this only keeps the module importable everywhere.
_SIGKILL = getattr(signal, "SIGKILL", signal.SIGTERM)


# -- host capability probing ------------------------------------------------


def _which(binary: str) -> "str | None":
    return shutil.which(binary)


def host_arch() -> str:
    return platform.machine()


def kvm_available(path: str = KVM_DEVICE) -> bool:
    """True when /dev/kvm opens read-write (hardware acceleration available).

    Probed empirically, never assumed. When False only software emulation
    is left, which is slower and not a security boundary.
    """
    try:
        fd = os.open(path, os.O_RDWR)
    except OSError:
        return False
    os.close(fd)
    return True


def find_hypervisor(name: str, arch: "str | None" = None) -> list:
    """Resolve a hypervisor name to a command prefix (a list of str).

    Production hypervisors are a single-element [path]; returning a list
    keeps the door open for interpreter+script prefixes in tests. Raises
    VmError with an actionable message when nothing is found.
    """
    arch = arch or host_arch()
    table = _ARCH_BINARIES.get(arch)
    if table is None:
        raise VmError(
            f"vm: host architecture {arch!r} has no hypervisor mapping "
            f"(supported: {', '.join(sorted(_ARCH_BINARIES))})")
    if name not in VM_HYPERVISORS:
        raise VmError(f"vm.hypervisor must be one of {VM_HYPERVISORS}")
    wanted = HYPERVISORS if name == "auto" else (name,)
    missing = []
    for hv in wanted:
        binary = table.get(hv)
        if not binary:
            continue
        path = _which(binary)
        if path:
            return [path]
        missing.append(binary)
    raise VmError(
        f"vm: no supported hypervisor binary found on PATH (looked for: "
        f"{', '.join(missing)}); install qemu-system for this host arch, "
        f"or point PATH at it, and retry")


def hypervisor_version(binary: str) -> str:
    try:
        proc = subprocess.run([binary, "-version"], capture_output=True,
                              text=True, timeout=10)
    except (OSError, subprocess.TimeoutExpired):
        return "version unknown"
    lines = (proc.stdout or proc.stderr or "").strip().splitlines()
    return lines[0] if lines else "version unknown"


def port_free(port: int, host: str = "127.0.0.1") -> bool:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        s.bind((host, port))
        return True
    except OSError:
        return False
    finally:
        s.close()


# -- state ------------------------------------------------------------------


def state_root() -> str:
    override = os.environ.get("SANDCASTLE_VM_STATE_DIR")
    if override:
        return override
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(
        os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "sandcastle", "vm")


def state_dir_for(spec_path: str) -> str:
    """Per-spec VM state directory, keyed by the spec's absolute path."""
    key = hashlib.sha256(os.path.abspath(spec_path).encode("utf-8")).hexdigest()[:16]
    return os.path.join(state_root(), key)


def _read_state(sdir: str) -> "dict | None":
    try:
        with open(os.path.join(sdir, STATE_FILE), "r", encoding="utf-8") as fh:
            data = json.load(fh)
    except (OSError, json.JSONDecodeError):
        return None
    return data if isinstance(data, dict) else None


def _write_state(sdir: str, state: dict) -> None:
    tmp = os.path.join(sdir, STATE_FILE + ".tmp")
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(state, fh, indent=2)
        fh.write("\n")
    os.replace(tmp, os.path.join(sdir, STATE_FILE))


def _remove_if_exists(path: str) -> None:
    try:
        os.unlink(path)
    except OSError:
        pass


def _clear_state(sdir: str) -> None:
    # the hypervisor log is kept for post-mortems; sockets/state go away
    for name in (STATE_FILE, CONSOLE_SOCKET, PID_FILE):
        _remove_if_exists(os.path.join(sdir, name))


def _log_tail(path: str, lines: int = 8) -> str:
    try:
        with open(path, "r", encoding="utf-8", errors="replace") as fh:
            tail = "".join(fh.readlines()[-lines:]).rstrip()
        return tail or "(empty log)"
    except OSError:
        return "(no log)"


# -- process inspection (tamper guard) ---------------------------------------


def _pid_alive(pid) -> bool:
    if not isinstance(pid, int) or pid <= 0:
        return False
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except PermissionError:
        # EPERM means "exists, but not ours" on POSIX. On Windows os.kill(0)
        # maps to TerminateProcess, and a dead pid raises access-denied
        # instead — VMs are a Linux feature; there, False is the answer.
        return os.name == "posix"
    except OSError:
        return False
    return True


def _read_cmdline(pid: int) -> "list | None":
    try:
        with open(f"/proc/{pid}/cmdline", "rb") as fh:
            raw = fh.read()
    except OSError:
        return None
    return [p.decode("utf-8", "replace") for p in raw.split(b"\0") if p]


def _pid_matches(pid: int, expected_argv: list) -> bool:
    """True when the pid's cmdline equals the recorded hypervisor argv.

    This is the tamper guard: stop()/status()/start() only trust a pid
    that is demonstrably the hypervisor we launched, so a rewritten state
    file cannot turn 'vm stop' into signaling an arbitrary process.
    On hosts without /proc (VMs are Linux-only anyway) the check falls
    back to the pid being alive.
    """
    if not expected_argv:
        return False
    cmdline = _read_cmdline(pid)
    if cmdline is None:
        return True  # no /proc: Linux-only feature, alive is the best we get
    return cmdline == list(expected_argv)


def _pid_dead(pid) -> bool:
    proc = _child_proc(pid)
    if proc is not None:
        return proc.poll() is not None  # also reaps the zombie
    return not _pid_alive(pid)


def inspect(spec_path: str):
    """Return (state, alive, matches) for the VM recorded for this spec."""
    sdir = state_dir_for(spec_path)
    state = _read_state(sdir)
    if state is None:
        return None, False, False
    pid = state.get("pid")
    alive = not _pid_dead(pid)
    matches = alive and _pid_matches(pid, state.get("argv") or [])
    return state, alive, matches


def _wait_dead(pid: int, timeout: float) -> bool:
    deadline = time.time() + timeout
    while time.time() < deadline:
        if _pid_dead(pid):
            return True
        time.sleep(0.1)
    return _pid_dead(pid)


# -- hypervisor argv ----------------------------------------------------------


def build_qemu_argv(cfg: dict, prefix: list, sdir: str, kvm: bool,
                    arch: "str | None" = None) -> list:
    """Build the QEMU command line as an argument list (never a shell).

    The VM is headless (-display none, no default devices) with a serial
    console on a unix socket; networking is explicit: 'none' or user-mode
    NAT with an optional loopback-only ssh hostfwd.
    """
    arch = arch or host_arch()
    machine = _MACHINES.get(arch, "virt")
    console_sock = os.path.join(sdir, CONSOLE_SOCKET)
    argv = list(prefix)
    argv += [
        "-name", "sandcastle-vm",
        "-machine", machine,
        "-smp", str(cfg["cpus"]),
        "-m", str(cfg["memory_mb"]),
    ]
    if kvm:
        argv += ["-enable-kvm", "-cpu", "host"]
    argv += [
        "-drive", f"file={cfg['image']},if=virtio,format=raw,media=disk",
    ]
    if cfg.get("kernel"):
        argv += ["-kernel", cfg["kernel"]]
    if cfg.get("initrd"):
        argv += ["-initrd", cfg["initrd"]]
    if cfg.get("append"):
        argv += ["-append", cfg["append"]]
    argv += [
        "-nodefaults", "-display", "none",
        "-serial", f"unix:{console_sock},server,nowait",
        "-pidfile", os.path.join(sdir, PID_FILE),
    ]
    if cfg["network"] in ("user", "internet"):
        netdev = "user,id=sc0"
        if cfg["network"] == "user":
            netdev += ",restrict=on"
        if cfg.get("ssh_port"):
            # loopback-only inbound forward: host 127.0.0.1:port -> guest :22
            netdev += f",hostfwd=tcp:127.0.0.1:{cfg['ssh_port']}-:22"
        argv += ["-netdev", netdev, "-device", "virtio-net-pci,netdev=sc0"]
    else:
        argv += ["-nic", "none"]
    return argv


def _pin_files(spec: Spec, cfg: dict) -> tuple:
    """(cfg, fds): guest files a sandbox could have swapped, held open."""
    zones = safepath.writable_zones(spec)
    cfg, fds = dict(cfg), []
    try:
        for key in ("image", "kernel", "initrd"):
            if key not in cfg:
                continue
            real = safepath.resolve(cfg[key], zones)
            if not hasattr(os, "O_PATH") or not safepath.inside(real, zones):
                continue
            fd = safepath.open_source(real, zones)
            fds.append(fd)
            if not stat.S_ISREG(os.fstat(fd).st_mode):
                raise VmError(f"vm.{key} is not a regular file: {cfg[key]}")
            cfg[key] = safepath.fd_path(fd)
    except (OSError, VmError) as exc:
        for fd in fds:
            os.close(fd)
        raise VmError(f"vm: {exc}") from exc
    return cfg, tuple(fds)


# -- lifecycle ----------------------------------------------------------------


def start(spec: Spec, spec_path: str, boot_wait: float = 15.0) -> dict:
    """Spawn the VM in the background; returns the recorded state.

    Fails fast (VmError, nothing left running) when the spec has no
    enabled vm section, no hypervisor is found, the ssh port is taken,
    a VM is already running, or the hypervisor exits / never creates its
    console socket during startup.
    """
    cfg = spec.vm_config
    if cfg is None:
        raise VmError(
            "spec has no enabled 'vm' section; add one to the spec "
            "(see the README 'Virtual machines' section)")
    sdir = state_dir_for(spec_path)
    os.makedirs(sdir, exist_ok=True)
    os.chmod(sdir, 0o700)

    state, alive, matches = inspect(spec_path)
    if state is not None and alive:
        if matches:
            raise VmError(
                f"VM already running (pid {state['pid']}); "
                f"'sandcastle vm stop' first")
        raise VmError(
            f"recorded VM pid {state['pid']} is alive but its cmdline does "
            f"not match the recorded hypervisor argv; refusing to start "
            f"over a possibly tampered state file — remove "
            f"{os.path.join(sdir, STATE_FILE)} manually if you are sure")

    prefix = find_hypervisor(cfg["hypervisor"])
    kvm = kvm_available()
    if not kvm and not cfg["allow_emulation"]:
        raise VmError(
            "this computer offers Sandcastle no hardware virtualization "
            "(/dev/kvm), only software emulation, which QEMU does not "
            "consider a security boundary: a hostile guest could break out. "
            "Use a Linux host with KVM, or, for a guest you trust, add "
            "\"allow_emulation\": true to the spec's 'vm' section")
    if (cfg.get("ssh_port")
            and not port_free(cfg["ssh_port"])):
        raise VmError(
            f"vm.ssh_port {cfg['ssh_port']} is already bound on 127.0.0.1; "
            f"choose another port or stop the service using it")

    pinned_cfg, pinned = _pin_files(spec, cfg)
    argv = build_qemu_argv(pinned_cfg, prefix, sdir, kvm)
    console_sock = os.path.join(sdir, CONSOLE_SOCKET)
    _remove_if_exists(console_sock)
    log_path = os.path.join(sdir, LOG_FILE)
    log = open(log_path, "ab")
    try:
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                stdout=log, stderr=subprocess.STDOUT,
                                start_new_session=True, close_fds=True,
                                pass_fds=pinned)
    except OSError as exc:
        raise VmError(f"vm: cannot start {prefix[0]}: {exc}") from exc
    finally:
        log.close()  # the child keeps its own dup of the fd
        for fd in pinned:
            os.close(fd)
    _spawned.append(proc)

    # fail closed: the hypervisor must stay up and create its console socket
    deadline = time.time() + boot_wait
    while time.time() < deadline:
        rc = proc.poll()
        if rc is not None:
            raise VmError(
                f"vm: hypervisor exited during startup (rc={rc}); "
                f"log tail:\n{_log_tail(log_path)}")
        if os.path.exists(console_sock):
            break
        time.sleep(0.1)
    else:
        proc.kill()
        proc.wait()
        raise VmError(
            f"vm: hypervisor did not create its console socket within "
            f"{boot_wait:.0f}s; killed pid {proc.pid}; "
            f"log tail:\n{_log_tail(log_path)}")

    state = {
        "version": STATE_VERSION,
        "pid": proc.pid,
        "argv": argv,
        "hypervisor": cfg["hypervisor"],
        "binary": prefix[0],
        "kvm": kvm,
        "image": cfg["image"],
        "network": cfg["network"],
        "console_socket": console_sock,
        "log": log_path,
        "started_epoch": time.time(),
        "started_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "spec_path": os.path.abspath(spec_path),
    }
    if cfg.get("ssh_port"):
        state["ssh_port"] = cfg["ssh_port"]
    if cfg.get("ssh_user"):
        state["ssh_user"] = cfg["ssh_user"]
    _write_state(sdir, state)
    return state


def stop(spec_path: str, term_timeout: float = 10.0) -> dict:
    """Terminate the recorded VM. Idempotent; never signals a foreign pid.

    Returns {"stopped": bool, "refused": bool, "note": str}.
    """
    sdir = state_dir_for(spec_path)
    state, alive, matches = inspect(spec_path)
    if state is None:
        return {"stopped": False, "refused": False,
                "note": "no VM recorded for this spec"}
    pid = state["pid"]
    if not alive:
        _clear_state(sdir)
        return {"stopped": False, "refused": False,
                "note": f"stale state removed (pid {pid} is not running)"}
    if not matches:
        _clear_state(sdir)
        return {"stopped": False, "refused": True,
                "note": (f"refused to signal pid {pid}: its cmdline does not "
                         f"match the recorded hypervisor argv (tampered state "
                         f"file); state file removed")}
    try:
        os.kill(pid, signal.SIGTERM)
    except OSError:
        pass  # already gone
    if not _wait_dead(pid, term_timeout):
        try:
            os.kill(pid, _SIGKILL)
        except OSError:
            pass  # already gone
        _wait_dead(pid, 5.0)
    _clear_state(sdir)
    return {"stopped": _pid_dead(pid), "refused": False,
            "note": f"VM pid {pid} stopped"}


def status(spec_path: str) -> dict:
    """Connection info for the recorded VM; {"running": bool, ...}."""
    sdir = state_dir_for(spec_path)
    state, alive, matches = inspect(spec_path)
    running = bool(alive and matches)
    info = {"running": running, "state_dir": sdir}
    if state is not None:
        info.update({
            "pid": state.get("pid"),
            "hypervisor": state.get("hypervisor"),
            "binary": state.get("binary"),
            "kvm": state.get("kvm"),
            "image": state.get("image"),
            "network": state.get("network"),
            "console_socket": state.get("console_socket"),
            "log": state.get("log"),
            "started_at": state.get("started_at"),
            "uptime_s": (round(time.time() - state["started_epoch"], 1)
                         if running and state.get("started_epoch") else None),
            "spec_path": state.get("spec_path"),
        })
        if state.get("ssh_port"):
            info["ssh_port"] = state["ssh_port"]
        if running and state.get("ssh_port"):
            info["ssh_command"] = shell_join(ssh_command(state))
    return info


# -- login --------------------------------------------------------------------


def shell_join(args: list) -> str:
    return " ".join(shlex.quote(a) for a in args)


def ssh_command(state: dict, cmd: "list | None" = None) -> list:
    """The ssh argument list for the VM's loopback forward (or to run cmd)."""
    port = state.get("ssh_port")
    if state.get("network") not in ("user", "internet") or not port:
        raise VmError(
            'this VM has no ssh forward (the spec needs vm.network "user" '
            'with vm.ssh_port); log in via \'sandcastle vm console\' instead')
    user = state.get("ssh_user") or getpass.getuser()
    args = ["ssh", "-o", "StrictHostKeyChecking=accept-new",
            "-p", str(port), f"{user}@127.0.0.1"]
    if cmd:
        args.extend(cmd)
    return args


def console(spec: Spec, spec_path: str) -> int:
    """Attach this terminal to the VM serial console (the guest login)."""
    if spec.vm_config is None:
        raise VmError("spec has no enabled 'vm' section")
    state, alive, matches = inspect(spec_path)
    if state is None:
        raise VmError("no VM recorded for this spec; 'sandcastle vm start' first")
    if not (alive and matches):
        raise VmError(
            f"VM is not running (pid {state['pid']}); "
            f"'sandcastle vm start' to relaunch")
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    try:
        sock.connect(state["console_socket"])
    except OSError as exc:
        sock.close()
        raise VmError(
            f"cannot attach to the VM console socket "
            f"{state['console_socket']}: {exc}")
    return _attach(sock, sys.stdin.fileno(), sys.stdout.fileno(),
                   sys.stdin.isatty())


def _attach(sock, in_fd: int, out_fd: int, interactive: bool) -> int:
    """Pump bytes between the console socket and stdio until either side
    closes. On an interactive terminal the tty is set raw and Ctrl-]
    (0x1d) detaches cleanly, like telnet."""
    import select
    old_term = None
    if interactive:
        import termios
        import tty
        old_term = termios.tcgetattr(in_fd)
        tty.setraw(in_fd)
    try:
        while True:
            try:
                ready, _, _ = select.select([sock, in_fd], [], [])
            except OSError:
                break
            if sock in ready:
                try:
                    data = sock.recv(4096)
                except OSError:
                    break
                if not data:
                    break  # hypervisor closed the console
                os.write(out_fd, data)
            if in_fd in ready:
                try:
                    data = os.read(in_fd, 4096)
                except OSError:
                    break
                if not data:
                    break  # EOF on stdin (agent piping a command)
                if interactive and data == b"\x1d":
                    break  # Ctrl-] detaches
                try:
                    sock.sendall(data)
                except OSError:
                    break
    finally:
        if old_term is not None:
            import termios
            termios.tcsetattr(in_fd, termios.TCSADRAIN, old_term)
        sock.close()
    return 0
