"""Unit tests for the VM boundary module (ADR-013).

The build host has no hypervisor/KVM/guest image (honest limitation), so
the lifecycle is exercised against a STUB hypervisor: a small Python
process that mimics the two things start() depends on (staying alive, and
creating the -serial unix socket), spawned through the real Popen path.
argv construction, capability probing and the tamper guard are tested
directly; the live boot is an opt-in integration test
(SANDCASTLE_TEST_VM_IMAGE).
"""
import json
import os
import platform
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import unittest.mock as mock

from sandcastle import vm
from sandcastle.spec import Spec
from tests.helpers import make_workdir

IS_LINUX = platform.system() == "Linux"

FAKE_HYPERVISOR = r'''
import os, signal, socket, sys, threading, time

if os.environ.get("FAKE_HYPERVISOR_IGNORE_TERM") == "1":
    signal.signal(signal.SIGTERM, signal.SIG_IGN)

sock_path = None
args = sys.argv[1:]
for i, a in enumerate(args):
    if a == "-serial" and i + 1 < len(args):
        spec = args[i + 1]
        if spec.startswith("unix:"):
            sock_path = spec[len("unix:"):].split(",")[0]

stop = threading.Event()

def serve():
    if not sock_path:
        return
    if not hasattr(socket, "AF_UNIX"):
        # no unix sockets on this host (some Windows builds): start() only
        # checks that the console socket path appears, so a plain file does
        os.close(os.open(sock_path, os.O_CREAT | os.O_WRONLY, 0o600))
        return
    try:
        if os.path.exists(sock_path):
            os.unlink(sock_path)
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(sock_path)
        s.listen(1)
        s.settimeout(0.2)
        while not stop.is_set():
            try:
                conn, _ = s.accept()
            except socket.timeout:
                continue
            with conn:
                while not stop.is_set():
                    try:
                        data = conn.recv(4096)
                    except OSError:
                        break
                    if not data:
                        break
                    try:
                        conn.sendall(b"fake-console> " + data)
                    except OSError:
                        break
    except OSError:
        pass

if sock_path:
    threading.Thread(target=serve, daemon=True).start()
    time.sleep(0.3)  # let the socket file appear before the parent polls

while not stop.is_set():
    time.sleep(0.2)
'''


def free_port() -> int:
    s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    s.bind(("127.0.0.1", 0))
    port = s.getsockname()[1]
    s.close()
    return port


class VmTestCase(unittest.TestCase):
    """Common fixture: temp state dir, stub hypervisor, vm-enabled workdir."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix="sc-vm-test-")
        self.addCleanup(shutil.rmtree, self.tmp, True)
        self.state_root = os.path.join(self.tmp, "state")
        self.stub = os.path.join(self.tmp, "fake_qemu.py")
        with open(self.stub, "w", encoding="utf-8") as fh:
            fh.write(FAKE_HYPERVISOR)
        self.workdir = make_workdir()
        with open(os.path.join(self.workdir, "disk.img"), "wb") as fh:
            fh.write(b"\0" * 16)
        self.spec_path = os.path.join(self.workdir, "sandcastle.json")
        self._env = mock.patch.dict(
            os.environ, {"SANDCASTLE_VM_STATE_DIR": self.state_root})
        self._env.start()
        self.addCleanup(self._env.stop)
        self._hv = mock.patch(
            "sandcastle.vm.find_hypervisor",
            lambda name, arch=None: [sys.executable, self.stub])
        self._hv.start()
        self.addCleanup(self._hv.stop)
        self._kvm = mock.patch("sandcastle.vm.kvm_available",
                               lambda path="/dev/kvm": False)
        self._kvm.start()
        self.addCleanup(self._kvm.stop)

    def write_vm_spec(self, **vm_overrides):
        section = {"enabled": True, "image": "disk.img",
                   "allow_emulation": True}
        section.update(vm_overrides)
        with open(self.spec_path, "r", encoding="utf-8") as fh:
            raw = json.load(fh)
        raw["vm"] = section
        with open(self.spec_path, "w", encoding="utf-8") as fh:
            json.dump(raw, fh, indent=2)
        return Spec.load(self.spec_path)


class EmulationGateTests(VmTestCase):
    def test_start_without_kvm_is_refused_by_default(self):
        spec = self.write_vm_spec(allow_emulation=False)
        before = len(vm._spawned)
        with self.assertRaises(vm.VmError) as ctx:
            vm.start(spec, self.spec_path)
        self.assertEqual(len(vm._spawned), before)  # nothing was launched
        self.assertIn("allow_emulation", str(ctx.exception))


class KvmAvailableTests(unittest.TestCase):
    def test_missing_device_is_false(self):
        self.assertFalse(vm.kvm_available("/dev/definitely-not-kvm"))

    @unittest.skipUnless(IS_LINUX, "/dev/null check needs a Linux host")
    def test_dev_null_opens_rw(self):
        # /dev/null accepts O_RDWR, so the probe mechanism itself is real
        self.assertTrue(vm.kvm_available("/dev/null"))


class FindHypervisorTests(unittest.TestCase):
    def test_resolves_binary_for_arch(self):
        with mock.patch("sandcastle.vm.host_arch", return_value="x86_64"), \
             mock.patch("sandcastle.vm._which",
                        lambda b: "/usr/bin/" + b if b else None):
            self.assertEqual(vm.find_hypervisor("auto"),
                             ["/usr/bin/qemu-system-x86_64"])
            self.assertEqual(vm.find_hypervisor("qemu"),
                             ["/usr/bin/qemu-system-x86_64"])

    def test_missing_binary_raises_actionable_error(self):
        with mock.patch("sandcastle.vm.host_arch", return_value="x86_64"), \
             mock.patch("sandcastle.vm._which", lambda b: None):
            with self.assertRaises(vm.VmError) as ctx:
                vm.find_hypervisor("auto")
            self.assertIn("qemu-system-x86_64", str(ctx.exception))

    def test_unknown_arch_rejected(self):
        with self.assertRaises(vm.VmError):
            vm.find_hypervisor("auto", arch="mips")

    def test_windows_amd64_maps_to_x86_64_qemu(self):
        # platform.machine() is "AMD64" on Windows; the QEMU binary is the
        # x86_64 one (found as qemu-system-x86_64.exe via PATHEXT)
        with mock.patch("sandcastle.vm.host_arch", return_value="AMD64"), \
             mock.patch("sandcastle.vm._which",
                        lambda b: "C:/qemu/bin/" + b + ".exe"):
            self.assertEqual(vm.find_hypervisor("auto"),
                             ["C:/qemu/bin/qemu-system-x86_64.exe"])

    def test_unknown_hypervisor_name_rejected(self):
        with self.assertRaises(vm.VmError):
            vm.find_hypervisor("virtualbox", arch="x86_64")


class BuildQemuArgvTests(unittest.TestCase):
    def cfg(self, **overrides):
        base = {"hypervisor": "qemu", "image": "/x/disk.img", "cpus": 4,
                "memory_mb": 4096, "network": "none"}
        base.update(overrides)
        return base

    def test_headless_kvm_user_network_with_ssh_forward(self):
        argv = vm.build_qemu_argv(
            self.cfg(network="user", ssh_port=2222),
            ["qemu-system-x86_64"], "/state", kvm=True, arch="x86_64")
        self.assertEqual(argv[0], "qemu-system-x86_64")
        self.assertTrue(all(isinstance(a, str) for a in argv))
        self.assertIn("-machine", argv)
        self.assertEqual(argv[argv.index("-machine") + 1], "q35")
        self.assertEqual(argv[argv.index("-smp") + 1], "4")
        self.assertEqual(argv[argv.index("-m") + 1], "4096")
        self.assertIn("-enable-kvm", argv)
        self.assertEqual(argv[argv.index("-cpu") + 1], "host")
        self.assertEqual(argv[argv.index("-drive") + 1],
                         "file=/x/disk.img,if=virtio,format=raw,media=disk")
        self.assertIn("-nodefaults", argv)
        self.assertEqual(argv[argv.index("-display") + 1], "none")
        self.assertEqual(argv[argv.index("-serial") + 1],
                         "unix:" + os.path.join("/state", "console.sock")
                         + ",server,nowait")
        self.assertEqual(argv[argv.index("-pidfile") + 1],
                         os.path.join("/state", "hypervisor.pid"))
        # loopback-only inbound forward, guest port 22
        netdev = argv[argv.index("-netdev") + 1]
        self.assertEqual(netdev, "user,id=sc0,restrict=on,"
                                 "hostfwd=tcp:127.0.0.1:2222-:22")
        self.assertEqual(argv[argv.index("-device") + 1],
                         "virtio-net-pci,netdev=sc0")

    def test_no_kvm_omits_acceleration_flags(self):
        argv = vm.build_qemu_argv(self.cfg(), ["qemu-system-x86_64"],
                                  "/state", kvm=False, arch="x86_64")
        self.assertNotIn("-enable-kvm", argv)
        self.assertNotIn("-cpu", argv)

    def test_network_none_has_no_netdev(self):
        argv = vm.build_qemu_argv(self.cfg(), ["qemu-system-x86_64"],
                                  "/state", kvm=False, arch="x86_64")
        self.assertNotIn("-netdev", argv)
        self.assertEqual(argv[argv.index("-nic") + 1], "none")

    def test_direct_kernel_boot_args(self):
        argv = vm.build_qemu_argv(
            self.cfg(kernel="/x/vmlinuz", initrd="/x/initrd.img",
                     append="console=ttyS0 rw"),
            ["qemu-system-x86_64"], "/state", kvm=False, arch="x86_64")
        self.assertEqual(argv[argv.index("-kernel") + 1], "/x/vmlinuz")
        self.assertEqual(argv[argv.index("-initrd") + 1], "/x/initrd.img")
        self.assertEqual(argv[argv.index("-append") + 1], "console=ttyS0 rw")

    def test_arm_uses_virt_machine(self):
        argv = vm.build_qemu_argv(self.cfg(), ["qemu-system-aarch64"],
                                  "/state", kvm=True, arch="aarch64")
        self.assertEqual(argv[argv.index("-machine") + 1], "virt")


class PortFreeTests(unittest.TestCase):
    def test_bound_port_is_not_free(self):
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.bind(("127.0.0.1", 0))
        s.listen(1)
        port = s.getsockname()[1]
        try:
            self.assertFalse(vm.port_free(port))
        finally:
            s.close()
        self.assertTrue(vm.port_free(port))


class StateTests(unittest.TestCase):
    def test_state_dir_keyed_by_spec_path(self):
        a = vm.state_dir_for("/tmp/a/sandcastle.json")
        b = vm.state_dir_for("/tmp/b/sandcastle.json")
        self.assertNotEqual(a, b)
        self.assertEqual(a, vm.state_dir_for("/tmp/a/sandcastle.json"))
        self.assertTrue(a.startswith(vm.state_root()))

    def test_inspect_without_state(self):
        with mock.patch.dict(os.environ,
                             {"SANDCASTLE_VM_STATE_DIR": tempfile.mkdtemp()}):
            state, alive, matches = vm.inspect("/tmp/whatever/sandcastle.json")
        self.assertIsNone(state)
        self.assertFalse(alive)
        self.assertFalse(matches)

    def test_write_read_roundtrip(self):
        sdir = tempfile.mkdtemp(prefix="sc-vm-state-")
        self.addCleanup(shutil.rmtree, sdir, True)
        vm._write_state(sdir, {"pid": 123, "argv": ["qemu", "-name", "x"]})
        self.assertEqual(vm._read_state(sdir)["pid"], 123)
        # corrupt state reads as absent, never crashes
        with open(os.path.join(sdir, vm.STATE_FILE), "w") as fh:
            fh.write("{not json")
        self.assertIsNone(vm._read_state(sdir))


class LifecycleTests(VmTestCase):
    def test_start_status_stop_with_stub_hypervisor(self):
        spec = self.write_vm_spec()
        state = vm.start(spec, self.spec_path, boot_wait=10)
        self.assertFalse(vm._pid_dead(state["pid"]))
        self.assertTrue(os.path.exists(state["console_socket"]))
        self.assertFalse(state["kvm"])  # patched off
        self.assertTrue(os.path.exists(
            os.path.join(vm.state_dir_for(self.spec_path), vm.STATE_FILE)))

        st, alive, matches = vm.inspect(self.spec_path)
        self.assertTrue(alive and matches)
        info = vm.status(self.spec_path)
        self.assertTrue(info["running"])
        self.assertEqual(info["pid"], state["pid"])
        self.assertEqual(info["network"], "none")

        # starting twice fails fast
        with self.assertRaises(vm.VmError) as ctx:
            vm.start(spec, self.spec_path, boot_wait=5)
        self.assertIn("already running", str(ctx.exception))

        result = vm.stop(self.spec_path, term_timeout=5)
        self.assertTrue(result["stopped"])
        self.assertTrue(vm._pid_dead(state["pid"]))
        self.assertFalse(os.path.exists(
            os.path.join(vm.state_dir_for(self.spec_path), vm.STATE_FILE)))
        self.assertFalse(os.path.exists(state["console_socket"]))

        # stop is idempotent
        again = vm.stop(self.spec_path)
        self.assertFalse(again["stopped"])
        self.assertIn("no VM recorded", again["note"])
        self.assertFalse(vm.status(self.spec_path)["running"])

    def test_start_requires_enabled_vm_section(self):
        spec = Spec.load(self.spec_path)  # no vm key
        with self.assertRaises(vm.VmError) as ctx:
            vm.start(spec, self.spec_path)
        self.assertIn("no enabled 'vm' section", str(ctx.exception))

    def test_start_fails_fast_without_hypervisor(self):
        spec = self.write_vm_spec()
        with mock.patch("sandcastle.vm.find_hypervisor",
                        side_effect=vm.VmError("no hypervisor binary")):
            with self.assertRaises(vm.VmError):
                vm.start(spec, self.spec_path)
        state, alive, _ = vm.inspect(self.spec_path)
        self.assertIsNone(state)

    def test_start_fails_fast_when_ssh_port_taken(self):
        blocker = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        blocker.bind(("127.0.0.1", 0))
        blocker.listen(1)
        port = blocker.getsockname()[1]
        self.addCleanup(blocker.close)
        spec = self.write_vm_spec(network="user", ssh_port=port)
        with self.assertRaises(vm.VmError) as ctx:
            vm.start(spec, self.spec_path, boot_wait=5)
        self.assertIn(str(port), str(ctx.exception))
        state, _, _ = vm.inspect(self.spec_path)
        self.assertIsNone(state)

    def test_ssh_port_forward_recorded_in_state(self):
        spec = self.write_vm_spec(network="user", ssh_port=free_port(),
                                  ssh_user="agent")
        state = vm.start(spec, self.spec_path, boot_wait=10)
        self.addCleanup(vm.stop, self.spec_path)
        self.assertEqual(state["ssh_port"], spec.vm_config["ssh_port"])
        info = vm.status(self.spec_path)
        self.assertIn("ssh -o StrictHostKeyChecking=accept-new -p ",
                      info["ssh_command"])
        self.assertIn("agent@127.0.0.1", info["ssh_command"])

    @unittest.skipUnless(IS_LINUX, "the /proc cmdline tamper guard is Linux-only")
    def test_stop_refuses_pid_with_mismatched_cmdline(self):
        spec = self.write_vm_spec()
        state = vm.start(spec, self.spec_path, boot_wait=10)
        foreign = subprocess.Popen([sys.executable, "-c",
                                    "import time; time.sleep(60)"])
        self.addCleanup(lambda: foreign.poll() is None
                        and foreign.kill())
        # tamper: point the state file at the foreign process
        sdir = vm.state_dir_for(self.spec_path)
        state["pid"] = foreign.pid
        vm._write_state(sdir, state)
        _, alive, matches = vm.inspect(self.spec_path)
        self.assertTrue(alive)
        self.assertFalse(matches)
        result = vm.stop(self.spec_path, term_timeout=2)
        self.assertTrue(result["refused"])
        self.assertIn("refused", result["note"])
        self.assertIsNone(foreign.poll(), "foreign process must survive")
        self.assertIsNone(vm._read_state(sdir), "state file is removed")

    def test_sigterm_escalates_when_ignored(self):
        spec = self.write_vm_spec()
        with mock.patch.dict(os.environ,
                             {"FAKE_HYPERVISOR_IGNORE_TERM": "1"}):
            state = vm.start(spec, self.spec_path, boot_wait=10)
        result = vm.stop(self.spec_path, term_timeout=1)
        self.assertTrue(result["stopped"])
        self.assertTrue(vm._pid_dead(state["pid"]))


class SshCommandTests(unittest.TestCase):
    def test_ssh_command_shape(self):
        state = {"network": "user", "ssh_port": 2222, "ssh_user": "agent"}
        self.assertEqual(
            vm.ssh_command(state),
            ["ssh", "-o", "StrictHostKeyChecking=accept-new",
             "-p", "2222", "agent@127.0.0.1"])
        self.assertEqual(
            vm.ssh_command(state, ["ls", "/"]),
            ["ssh", "-o", "StrictHostKeyChecking=accept-new",
             "-p", "2222", "agent@127.0.0.1", "ls", "/"])

    def test_ssh_command_requires_forward(self):
        with self.assertRaises(vm.VmError):
            vm.ssh_command({"network": "none"})
        with self.assertRaises(vm.VmError):
            vm.ssh_command({"network": "user"})  # no ssh_port

    def test_shell_join_quotes(self):
        self.assertEqual(vm.shell_join(["ssh", "a b"]), "ssh 'a b'")


class ConsoleTests(VmTestCase):
    def test_console_without_state_fails_fast(self):
        spec = self.write_vm_spec()
        with self.assertRaises(vm.VmError) as ctx:
            vm.console(spec, self.spec_path)
        self.assertIn("no VM recorded", str(ctx.exception))

    @unittest.skipUnless(IS_LINUX, "select() on pipes is a Linux test path")
    def test_attach_pumps_both_directions(self):
        spec = self.write_vm_spec()
        state = vm.start(spec, self.spec_path, boot_wait=10)
        self.addCleanup(vm.stop, self.spec_path)

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        sock.connect(state["console_socket"])
        in_r, in_w = os.pipe()    # stands in for the user's stdin
        out_r, out_w = os.pipe()  # stands in for the user's stdout
        rc_holder = {}

        def run():
            rc_holder["rc"] = vm._attach(sock, in_r, out_w, interactive=False)

        t = threading.Thread(target=run)
        t.start()
        os.write(in_w, b"hello vm\n")
        # the stub console echoes with a prefix
        deadline = time.time() + 5
        buf = b""
        while time.time() < deadline and b"fake-console> hello vm\n" not in buf:
            import select as _select
            r, _, _ = _select.select([out_r], [], [], 0.5)
            if r:
                buf += os.read(out_r, 4096)
        self.assertIn(b"fake-console> hello vm\n", buf)
        os.close(in_w)  # EOF on stdin ends the attach
        t.join(timeout=5)
        self.assertEqual(rc_holder.get("rc"), 0)
        os.close(in_r)
        os.close(out_r)
        os.close(out_w)


if __name__ == "__main__":
    unittest.main()
