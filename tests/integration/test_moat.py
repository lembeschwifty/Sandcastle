"""Attacks on the boundary itself (ADR-017): each test plays a sandboxed
program trying to reach the host, usually through what it leaves behind
for the NEXT run. All of them succeeded before ADR-017."""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

from sandcastle import safepath, vm
from sandcastle.drivers import DriverError
from sandcastle.spec import Spec
from tests.helpers import (LINUX_ONLY, REPO_ROOT, SANDBOX_ONLY, make_workdir,
                           run_cli, sandbox_run, write_spec)


@SANDBOX_ONLY
class MoatTests(unittest.TestCase):
    def setUp(self):
        self.workdir = make_workdir()
        self.spec_path = os.path.join(self.workdir, "sandcastle.json")
        self.private = tempfile.mkdtemp(prefix="sandcastle-private-")
        with open(os.path.join(self.private, "diary.txt"), "w") as fh:
            fh.write("SECRET")
        for path in (self.workdir, self.private):
            self.addCleanup(shutil.rmtree, path, ignore_errors=True)

    def run_in(self, script, spec=None, args=()):
        write_spec(self.workdir, spec)
        return run_cli(["run", "--spec", self.spec_path, "--",
                        "sh", "-c", script, *args])

    # -- private folders ---------------------------------------------------

    def test_planted_cache_link_exposes_nothing(self):
        self.run_in(f"mkdir -p .sandcastle && ln -s {self.private} "
                    f".sandcastle/cache")
        self.assertTrue(os.path.islink(
            os.path.join(self.workdir, ".sandcastle", "cache")))
        proc = self.run_in("cat /var/cache/sandcastle/diary.txt "
                           ".sandcastle/cache/diary.txt")
        self.assertNotIn("SECRET", proc.stdout)

    def test_swapped_mount_folder_is_refused(self):
        for mode in ("ro", "rw"):
            with self.subTest(mode=mode):
                data = os.path.join(self.workdir, "data")
                os.makedirs(data)
                spec = {"filesystem": {"mounts": [
                    {"host": data, "to": "/data", "mode": mode}]}}
                first = self.run_in(f"rmdir data; ln -s {self.private} data",
                                    spec)
                self.assertEqual(first.returncode, 0, first.stderr)
                proc = self.run_in("cat /data/diary.txt", spec)
                self.assertNotIn("SECRET", proc.stdout)
                self.assertNotEqual(proc.returncode, 0)
                self.assertIn("symlink", proc.stderr)
                os.unlink(data)

    def test_mount_file_and_owner_symlink_still_work(self):
        link = self.private + "-link"
        os.symlink(self.private, link)
        self.addCleanup(os.unlink, link)
        proc = self.run_in("cat /one.txt /all/diary.txt",
                           {"filesystem": {"mounts": [
                               {"host": os.path.join(link, "diary.txt"),
                                "to": "/one.txt", "mode": "ro"},
                               {"host": link, "to": "/all", "mode": "ro"}]}})
        self.assertEqual(proc.stdout, "SECRETSECRET", proc.stderr)

    # -- running code on the host --------------------------------------------

    def test_start_folder_the_sandbox_can_write_is_refused(self):
        # `python -m` imports from the current folder first
        env = dict(os.environ, PYTHONPATH=REPO_ROOT)
        proc = subprocess.run(
            [sys.executable, "-m", "sandcastle.cli", "run", "--", "true"],
            cwd=self.workdir, env=env, capture_output=True, text=True)
        self.assertEqual(proc.returncode, 2)
        self.assertIn("runs code from", proc.stderr)

    def test_planted_module_does_not_run_on_the_host(self):
        # the process we start is safe wherever the user starts from
        marker = os.path.join(self.private, "owned")
        with open(os.path.join(self.workdir, "json.py"), "w") as fh:
            fh.write(f"open({marker!r}, 'w').close()\n")
        here = os.getcwd()
        os.chdir(self.workdir)
        try:
            proc, _ = sandbox_run(self.workdir, ["true"])
        finally:
            os.chdir(here)
        self.assertEqual(proc.returncode, 0)
        self.assertFalse(os.path.exists(marker))

    def test_sharing_our_own_code_or_state_is_refused(self):
        for host in (REPO_ROOT, os.environ["SANDCASTLE_STATE_DIR"]):
            with self.subTest(host=host), self.assertRaises(DriverError):
                sandbox_run(self.workdir, ["true"], {
                    "filesystem": {"mounts": [
                        {"host": host, "to": "/x", "mode": "rw"}]}})

    # -- rules for the next run ------------------------------------------------

    def test_nested_spec_cannot_be_moved_aside(self):
        folder = os.path.join(self.workdir, "conf", "deep")
        os.makedirs(folder)
        path = os.path.join(folder, "sandcastle.json")
        os.replace(self.spec_path, path)
        proc = run_cli(["run", "--spec", path, "--", "sh", "-c",
                        "mv conf old; mv conf/deep conf/old; "
                        "rm -f conf/deep/sandcastle.json; "
                        "echo x > conf/deep/sandcastle.json; "
                        "echo ok > conf/deep/neighbour"])
        self.assertEqual(proc.returncode, 0, proc.stderr)
        Spec.load(path)  # still there, still valid
        self.assertTrue(os.path.exists(os.path.join(folder, "neighbour")))

    def test_spec_cannot_be_rewritten_through_a_writable_mount(self):
        conf = tempfile.mkdtemp(prefix="sandcastle-conf-")
        self.addCleanup(shutil.rmtree, conf, ignore_errors=True)
        write_spec(self.workdir, {"filesystem": {"mounts": [
            {"host": conf, "to": "/conf", "mode": "rw"}]}})
        path = os.path.join(conf, "sandcastle.json")
        shutil.move(self.spec_path, path)
        proc = run_cli(["run", "--spec", path, "--", "sh", "-c",
                        "echo x > /conf/sandcastle.json"])
        self.assertNotEqual(proc.returncode, 0)
        Spec.load(path)

    def test_forged_package_cache_is_ignored(self):
        self.run_in("mkdir -p .sandcastle/cache; cd .sandcastle/cache; "
                    "echo evil > evil-1.0-py3-none-any.whl; "
                    "echo '{\"entries\": []}' > manifest.json")
        proc = self.run_in("ls /var/cache/sandcastle")
        self.assertNotIn("evil", proc.stdout)
        self.assertIn("ignoring", proc.stderr)

    # -- the report --------------------------------------------------------------

    def test_erasing_the_report_does_not_fool_strict_mode(self):
        with open(os.path.join(self.workdir, "try.py"), "w") as fh:
            fh.write("import socket\ntry:\n    socket.socket()\n"
                     "except OSError:\n    pass\n")
        proc = self.run_in(
            'python3 try.py; r=$SANDCASTLE_REPORT; rm -f $r; : > $r; '
            'chmod 600 $r; timeout 1 cat $r; mv $r /tmp/r; '
            'rm -rf .sandcastle', {"network": {"strict": True}})
        self.assertEqual(proc.returncode, 78, proc.stderr)
        self.assertIn("try.py", proc.stderr)
        self.assertNotIn("socket-create", proc.stdout)  # nor read it back

    # -- privileges ----------------------------------------------------------------

    def test_no_capability_survives(self):
        proc = self.run_in("grep -E 'Cap(Inh|Prm|Eff|Bnd|Amb)' "
                           "/proc/self/status")
        values = [line.split()[1] for line in proc.stdout.splitlines()]
        self.assertEqual(values, ["0" * 16] * 5, proc.stderr)

    def test_machine_settings_and_root_are_read_only(self):
        proc = self.run_in(
            "for f in /proc/sys/kernel/core_pattern /proc/sysrq-trigger "
            "/new /opt/sandcastle/shim/sitecustomize.py; do "
            "if ( : >> $f ) 2>/dev/null; then echo writable $f; fi; done; "
            "for f in /etc/shadow /etc/gshadow; do cat $f 2>/dev/null; done")
        self.assertEqual(proc.stdout, "")

    def test_only_unix_sockets_can_be_made(self):
        code = ("import ctypes\nlibc = ctypes.CDLL(None)\n"
                "print([f for f in range(64) if any(libc.syscall(41, f, t, 0)"
                " >= 0 for t in (1, 2, 3, 5))])\n")
        with open(os.path.join(self.workdir, "fam.py"), "w") as fh:
            fh.write(code)
        proc = self.run_in("python3 fam.py")
        self.assertEqual(proc.stdout.strip(), "[1]", proc.stderr)


@LINUX_ONLY
class SafePathTests(unittest.TestCase):
    def setUp(self):
        self.base = os.path.realpath(tempfile.mkdtemp())
        self.addCleanup(shutil.rmtree, self.base, ignore_errors=True)
        self.zone = os.path.join(self.base, "zone")
        self.outside = os.path.join(self.base, "outside")
        os.makedirs(os.path.join(self.zone, "sub"))
        os.makedirs(self.outside)

    def test_links_inside_a_zone_are_refused_at_any_depth(self):
        os.symlink(self.outside, os.path.join(self.zone, "sub", "link"))
        os.symlink("sub", os.path.join(self.zone, "relative"))
        os.symlink(self.zone, os.path.join(self.base, "alias"))
        for path in ("zone/sub/link", "zone/sub/link/x", "zone/relative",
                     "alias/sub/link"):
            with self.subTest(path), self.assertRaises(safepath.UnsafePath):
                safepath.resolve(os.path.join(self.base, path), [self.zone])
        self.assertEqual(safepath.resolve(
            os.path.join(self.base, "alias/sub"), [self.zone]),
            os.path.join(self.zone, "sub"))

    def test_swap_after_the_check_is_not_followed(self):
        victim = os.path.join(self.zone, "sub")
        real = safepath.resolve(victim, [self.zone])
        os.rmdir(victim)
        os.symlink(self.outside, victim)
        with self.assertRaises(safepath.UnsafePath):
            safepath._walk("/", real)

    def test_replace_file_does_not_write_through_a_link(self):
        target = os.path.join(self.outside, "bashrc")
        with open(target, "w") as fh:
            fh.write("mine")
        path = os.path.join(self.zone, "sandcastle.json")
        os.symlink(target, path)
        os.symlink(target, path + ".tmp")
        safepath.replace_file(path, "{}")
        with open(target) as fh:
            self.assertEqual(fh.read(), "mine")
        self.assertFalse(os.path.islink(path))

    def test_vm_disk_swapped_for_a_link_is_refused(self):
        workdir = make_workdir()
        self.addCleanup(shutil.rmtree, workdir, ignore_errors=True)
        disk = os.path.join(workdir, "disk.img")
        with open(disk, "wb") as fh:
            fh.write(b"\0" * 16)
        spec = Spec.load(write_spec(
            workdir, {"vm": {"enabled": True, "image": "disk.img"}}))
        cfg, fds = vm._pin_files(spec, spec.vm_config)
        self.assertEqual(os.stat(cfg["image"]).st_ino, os.stat(disk).st_ino)
        for fd in fds:
            os.close(fd)
        os.unlink(disk)
        os.symlink("/etc/passwd", disk)
        with self.assertRaises(vm.VmError):
            vm._pin_files(spec, spec.vm_config)


if __name__ == "__main__":
    unittest.main()
