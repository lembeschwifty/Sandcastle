"""Integration tests: real sandboxes through the real Linux driver.

Every test spawns a fresh sandbox via unshare (never nested: these run in
the host test process, not inside another sandbox). Workloads report their
observations by writing files into /work (the host-side workdir).
"""
import json
import os
import subprocess
import sys
import unittest

from tests.helpers import (SANDBOX_ONLY, make_workdir, run_cli,
                           sandbox_run, write_spec)

EGRESS_PROBE = (
    "import socket, sys\n"
    "try:\n"
    "    socket.create_connection(('93.184.216.34', 80), timeout=2)\n"
    "    print('CONNECTED-BAD')\n"
    "except OSError as e:\n"
    "    print('BLOCKED')\n"
)


@SANDBOX_ONLY
class SandboxTests(unittest.TestCase):
    def setUp(self):
        self.workdir = make_workdir()

    def _script(self, name, code):
        path = os.path.join(self.workdir, name)
        with open(path, "w") as fh:
            fh.write(code)
        return path

    def _read(self, name):
        path = os.path.join(self.workdir, name)
        with open(path) as fh:
            return fh.read().strip()

    # -- the core promise ------------------------------------------------

    def test_egress_blocked_and_reported(self):
        code = (
            "import socket\n"
            "try:\n"
            "    socket.create_connection(('93.184.216.34', 80), timeout=2)\n"
            "    result = 'CONNECTED-BAD'\n"
            "except OSError:\n"
            "    result = 'BLOCKED'\n"
            "with open('/work/egress.txt', 'w') as fh:\n"
            "    fh.write(result)\n"
        )
        self._script("trynet.py", code)
        proc, entries = sandbox_run(self.workdir, ["python3", "trynet.py"])
        self.assertEqual(self._read("egress.txt"), "BLOCKED")
        self.assertEqual(proc.returncode, 0)
        self.assertGreaterEqual(len(entries), 1)
        self.assertEqual(entries[0]["kind"], "socket-create")
        self.assertIn("AF_INET", entries[0]["detail"])
        self.assertTrue(entries[0]["origin"].endswith("trynet.py"))

    def test_raw_socket_syscall_gets_eperm(self):
        # bypass Python's socket class entirely: raw socket(2) via ctypes
        code = (
            "import ctypes, errno\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "rc = libc.syscall(41, 2, 1, 0)  # socket(AF_INET, SOCK_STREAM)\n"
            "with open('/work/raw.txt', 'w') as fh:\n"
            "    fh.write('EPERM' if rc == -1 and ctypes.get_errno() == "
            "errno.EPERM else f'rc={rc} errno={ctypes.get_errno()}')\n"
        )
        self._script("raw.py", code)
        sandbox_run(self.workdir, ["python3", "raw.py"])
        self.assertEqual(self._read("raw.txt"), "EPERM")

    def test_host_root_invisible(self):
        code = (
            "import os\n"
            "with open('/work/root.txt', 'w') as fh:\n"
            "    fh.write(str(os.path.exists('/home') or "
            "os.path.exists('/root')) + '\\n')\n"
            "    fh.write('old-empty:' + str(not os.path.exists('/old') or "
            "os.listdir('/old') == []) + '\\n')\n"
        )
        self._script("look.py", code)
        sandbox_run(self.workdir, ["python3", "look.py"])
        self.assertIn("False", self._read("root.txt"))
        self.assertIn("old-empty:True", self._read("root.txt"))

    def test_env_scrubbed_and_fresh(self):
        code = (
            "import os\n"
            "with open('/work/env.txt', 'w') as fh:\n"
            "    fh.write('secret:' + str('SANDCASTLE_TEST_SECRET' in "
            "os.environ) + '\\n')\n"
            "    fh.write('marker:' + os.environ.get('SANDCASTLE', '') + "
            "'\\n')\n"
            "    fh.write('mode:' + os.environ.get('SANDCASTLE_NETWORK_MODE',"
            " '') + '\\n')\n"
        )
        self._script("env.py", code)
        os.environ["SANDCASTLE_TEST_SECRET"] = "hunter2"
        try:
            sandbox_run(self.workdir, ["python3", "env.py"])
        finally:
            del os.environ["SANDCASTLE_TEST_SECRET"]
        text = self._read("env.txt")
        self.assertIn("secret:False", text)
        self.assertIn("marker:1", text)
        self.assertIn("mode:off", text)

    def test_workload_is_pid1_of_its_namespace(self):
        code = (
            "import os\n"
            "with open('/work/pid.txt', 'w') as fh:\n"
            "    fh.write(str(os.getpid()))\n"
        )
        self._script("pid.py", code)
        sandbox_run(self.workdir, ["python3", "pid.py"])
        self.assertEqual(self._read("pid.txt"), "1")

    def test_tmp_is_ephemeral(self):
        code1 = (
            "import os\n"
            "open('/tmp/marker', 'w').write('x')\n"
            "with open('/work/tmp1.txt', 'w') as fh:\n"
            "    fh.write(str(os.path.exists('/tmp/marker')))\n"
        )
        code2 = (
            "import os\n"
            "with open('/work/tmp2.txt', 'w') as fh:\n"
            "    fh.write(str(os.path.exists('/tmp/marker')))\n"
        )
        self._script("t1.py", code1)
        self._script("t2.py", code2)
        sandbox_run(self.workdir, ["python3", "t1.py"])
        self.assertEqual(self._read("tmp1.txt"), "True")
        sandbox_run(self.workdir, ["python3", "t2.py"])
        self.assertEqual(self._read("tmp2.txt"), "False")

    def test_workdir_writable_and_shared(self):
        code = (
            "with open('/work/from-inside.txt', 'w') as fh:\n"
            "    fh.write('hello from the sandbox')\n"
        )
        self._script("w.py", code)
        sandbox_run(self.workdir, ["python3", "w.py"])
        self.assertEqual(self._read("from-inside.txt"),
                         "hello from the sandbox")

    def test_etc_read_only_including_submounts(self):
        # /etc/hosts is a submount on some hosts (virtiofs): the recursive
        # mount_setattr read-only must cover it too (HOSTS_RO_OK).
        code = (
            "try:\n"
            "    open('/etc/hosts', 'a').close()\n"
            "    with open('/work/ro.txt', 'w') as fh:\n"
            "        fh.write('WRITABLE-BAD')\n"
            "except OSError as e:\n"
            "    with open('/work/ro.txt', 'w') as fh:\n"
            "        fh.write('RO_OK:' + str(e.errno))\n"
        )
        self._script("ro.py", code)
        sandbox_run(self.workdir, ["python3", "ro.py"])
        self.assertIn("RO_OK", self._read("ro.txt"))

    def test_escape_attempts_blocked(self):
        code = (
            "import ctypes, errno\n"
            "libc = ctypes.CDLL(None, use_errno=True)\n"
            "results = []\n"
            "ctypes.set_errno(0)\n"
            "rc = libc.syscall(165, b'none', b'/', b'none', 0, None)\n"
            "results.append(('mount', rc, ctypes.get_errno()))\n"
            "ctypes.set_errno(0)\n"
            "rc = libc.syscall(272, 0x00010000)  # unshare(CLONE_NEWNS)\n"
            "results.append(('unshare', rc, ctypes.get_errno()))\n"
            "ctypes.set_errno(0)\n"
            "rc = libc.syscall(435, 0, 0, 0, 0, 0, 0, 0)  # clone3\n"
            "results.append(('clone3', rc, ctypes.get_errno()))\n"
            "with open('/work/esc.txt', 'w') as fh:\n"
            "    for name, rc, err in results:\n"
            "        fh.write(f'{name}:rc={rc},errno={err}\\n')\n"
        )
        self._script("esc.py", code)
        sandbox_run(self.workdir, ["python3", "esc.py"])
        text = self._read("esc.txt")
        self.assertIn("mount:rc=-1,errno=1", text)       # EPERM
        self.assertIn("unshare:rc=-1,errno=1", text)     # EPERM
        self.assertIn("clone3:rc=-1,errno=38", text)     # ENOSYS

    def test_rlimits_applied(self):
        code = (
            "import resource\n"
            "with open('/work/rl.txt', 'w') as fh:\n"
            "    fh.write(str(resource.getrlimit(resource.RLIMIT_NOFILE)))\n"
        )
        self._script("rl.py", code)
        sandbox_run(self.workdir, ["python3", "rl.py"],
                    spec_overrides={"limits": {"open_files": 64}})
        self.assertEqual(self._read("rl.txt"), "(64, 64)")

    def test_loopback_mode_allows_local_blocks_egress(self):
        code = (
            "import socket\n"
            "out = []\n"
            "srv = socket.socket()\n"
            "srv.bind(('127.0.0.1', 0))\n"
            "srv.listen(1)\n"
            "out.append('bind-ok')\n"
            "c = socket.socket()\n"
            "c.settimeout(2)\n"
            "try:\n"
            "    c.connect(('93.184.216.34', 80))\n"
            "    out.append('EGRESS-BAD')\n"
            "except OSError:\n"
            "    out.append('egress-blocked')\n"
            "with open('/work/lo.txt', 'w') as fh:\n"
            "    fh.write(','.join(out))\n"
        )
        self._script("lo.py", code)
        _, entries = sandbox_run(self.workdir, ["python3", "lo.py"],
                                 spec_overrides={
                                     "network": {"mode": "loopback"}})
        self.assertIn("bind-ok", self._read("lo.txt"))
        self.assertIn("egress-blocked", self._read("lo.txt"))
        self.assertNotIn("EGRESS-BAD", self._read("lo.txt"))
        # the blocked egress attempt is still reported for scrutiny
        self.assertGreaterEqual(len(entries), 1)

    # -- the dependency gate, end to end ---------------------------------

    def test_offline_pip_installs_from_cache(self):
        probe = subprocess.run([sys.executable, "-m", "pip", "--version"],
                               capture_output=True, check=False)
        if probe.returncode != 0:
            self.skipTest(
                "outer sandbox forbids pip; offline-pip path is verified "
                "by design and on the gate commands")
        from tests.helpers import build_tinydemo_wheel
        cache = os.path.join(self.workdir, ".sandcastle", "cache")
        os.makedirs(cache, exist_ok=True)
        build_tinydemo_wheel(cache)
        code = (
            "import subprocess, sys\n"
            "rc = subprocess.call([sys.executable, '-m', 'pip', 'install', "
            "'tinydemo', '--quiet'])\n"
            "import importlib\n"
            "ok = False\n"
            "if rc == 0:\n"
            "    ok = importlib.import_module('tinydemo').__version__ == "
            "'0.0.1'\n"
            "with open('/work/pip.txt', 'w') as fh:\n"
            "    fh.write(f'rc={rc} imported={ok}')\n"
        )
        self._script("pipcheck.py", code)
        sandbox_run(self.workdir, ["python3", "pipcheck.py"])
        self.assertIn("rc=0 imported=True", self._read("pip.txt"))

    def test_unfetched_package_fails_fast(self):
        code = (
            "import subprocess, sys\n"
            "rc = subprocess.call([sys.executable, '-m', 'pip', 'install', "
            "'definitely-not-a-real-package-xyz'])\n"
            "with open('/work/nofetch.txt', 'w') as fh:\n"
            "    fh.write(str(rc))\n"
        )
        self._script("nofetch.py", code)
        sandbox_run(self.workdir, ["python3", "nofetch.py"])
        self.assertNotEqual(self._read("nofetch.txt"), "0")

    # -- CLI surface ------------------------------------------------------

    def test_strict_mode_exit_78_on_attempt(self):
        script = os.path.join(self.workdir, "trynet.py")
        with open(script, "w") as fh:
            fh.write(EGRESS_PROBE)
        write_spec(self.workdir, spec_overrides={
            "network": {"mode": "off", "strict": True}})
        proc = run_cli(["run", "--spec",
                        os.path.join(self.workdir, "sandcastle.json"),
                        "--", "python3", "trynet.py"])
        self.assertEqual(proc.returncode, 78)

    def test_fetch_gate_denied_without_approval_exit_77(self):
        proc = run_cli(["fetch", "--spec",
                        os.path.join(self.workdir, "sandcastle.json"),
                        "pip", "tinydemo"])
        self.assertEqual(proc.returncode, 77)
        self.assertIn("Pre-Build Dependency Gate", proc.stderr)

    def test_report_command_shows_attempts(self):
        script = os.path.join(self.workdir, "trynet.py")
        with open(script, "w") as fh:
            fh.write(EGRESS_PROBE)
        run_cli(["run", "--spec",
                 os.path.join(self.workdir, "sandcastle.json"),
                 "--", "python3", "trynet.py"])
        proc = run_cli(["report", "--spec",
                        os.path.join(self.workdir, "sandcastle.json")])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("blocked and reported", proc.stdout)
        self.assertIn("trynet.py", proc.stdout)

    def test_probes_command_passes(self):
        proc = run_cli(["probes"])
        self.assertEqual(proc.returncode, 0)
        self.assertIn("All probes passed", proc.stdout)

    # -- League review 2026-12 (H3, C1) ------------------------------------

    def test_spec_mount_lands_inside_sandbox(self):
        # H3 regression: the bind target must be root+to, not the absolute
        # host path (os.path.join(root, "/data") == "/data" pre-pivot)
        host_dir = os.path.join(self.workdir, "hostdata")
        os.makedirs(host_dir)
        with open(os.path.join(host_dir, "hello.txt"), "w") as fh:
            fh.write("mount-ok")
        code = (
            "with open('/data/hello.txt') as fh:\n"
            "    r = fh.read()\n"
            "with open('/work/out.txt', 'w') as fh:\n"
            "    fh.write(r)\n"
        )
        self._script("readmount.py", code)
        proc, _ = sandbox_run(self.workdir, ["python3", "readmount.py"],
                              spec_overrides={"filesystem": {"mounts": [
                                  {"host": host_dir, "to": "/data",
                                   "mode": "ro"}]}})
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(self._read("out.txt"), "mount-ok")

    def test_spec_file_read_only_inside_sandbox(self):
        # C1: the spec lives in the rw workdir but is re-bound read-only
        # over /work/sandcastle.json, so a workload cannot rewrite the
        # spec that authorizes the next run
        code = (
            "try:\n"
            "    open('/work/sandcastle.json', 'w').write('{}')\n"
            "    result = 'WRITABLE-BAD'\n"
            "except OSError:\n"
            "    result = 'RO-OK'\n"
            "with open('/work/specro.txt', 'w') as fh:\n"
            "    fh.write(result)\n"
        )
        self._script("writespec.py", code)
        proc, _ = sandbox_run(self.workdir, ["python3", "writespec.py"])
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(self._read("specro.txt"), "RO-OK")

    def test_cache_read_only_via_work_path(self):
        # C1/M16: the offline cache is ro-bound at /var/cache/sandcastle;
        # its /work/.sandcastle/cache shadow must be read-only too
        cache = os.path.join(self.workdir, ".sandcastle", "cache")
        os.makedirs(cache, exist_ok=True)
        code = (
            "try:\n"
            "    open('/work/.sandcastle/cache/poison.whl', 'wb').write(b'x')\n"
            "    result = 'WRITABLE-BAD'\n"
            "except OSError:\n"
            "    result = 'RO-OK'\n"
            "with open('/work/cachero.txt', 'w') as fh:\n"
            "    fh.write(result)\n"
        )
        self._script("writecache.py", code)
        proc, _ = sandbox_run(self.workdir, ["python3", "writecache.py"])
        self.assertEqual(proc.returncode, 0)
        self.assertEqual(self._read("cachero.txt"), "RO-OK")


if __name__ == "__main__":
    unittest.main()
