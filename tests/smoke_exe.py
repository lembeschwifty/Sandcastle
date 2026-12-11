"""Smoke test for a built sandcastle executable (ADR-014).

Usage: python3 tests/smoke_exe.py dist/sandcastle [dist/sandcastle.exe]

Runs the portable checks on every OS, plus OS-specific ones:
Linux: a real sandboxed `run -- echo ok`.
Windows: `run` must fail fast with the clean one-line driver error (rc 2).

Exits 0 when all checks pass, 1 otherwise. Never needs the network.
"""
import os
import platform
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request

IS_WINDOWS = platform.system() == "Windows"


def run(exe, args, cwd, timeout=60, env=None):
    return subprocess.run([exe, *args], cwd=cwd, capture_output=True,
                          text=True, timeout=timeout, env=env)


def check(name, cond, detail=""):
    print(("PASS" if cond else "FAIL") + f"  {name}  {detail}")
    return bool(cond)


def main() -> int:
    exe = os.path.abspath(sys.argv[1])
    assert os.path.isfile(exe), f"no such executable: {exe}"
    if not IS_WINDOWS and not os.access(exe, os.X_OK):
        os.chmod(exe, 0o755)  # CI artifact downloads lose the exec bit
    ok = True

    tmp = tempfile.mkdtemp(prefix="sc-smoke-")

    # 1. version — the exe must self-identify as the SAME version as the
    #    source tree it was built from; a stale binary fails the smoke
    #    (League review: dist/ once held a 0.4.0 exe under a 0.5.0 tree)
    sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
    from sandcastle import __version__ as expected_version
    p = run(exe, ["--version"], tmp)
    ok &= check("--version", p.returncode == 0
                and f"sandcastle {expected_version}" in p.stdout,
                p.stdout.strip() or p.stderr.strip()[:120])

    # 2. probes: must not traceback; host-side probes present
    p = run(exe, ["probes"], tmp, timeout=300)
    ok &= check("probes no traceback",
                "Traceback" not in p.stderr and p.returncode in (0, 1),
                f"rc={p.returncode}")
    ok &= check("probes lists kvm + vm-hypervisor",
                "kvm" in p.stdout and "vm-hypervisor" in p.stdout)

    # 3. vm status on a spec without a vm section -> clean exit 2
    with open(os.path.join(tmp, "sandcastle.json"), "w") as fh:
        fh.write('{"version": 1, "workdir": "."}')
    p = run(exe, ["vm", "status"], tmp)
    ok &= check("vm status without vm section -> rc 2, clean message",
                p.returncode == 2 and "vm" in p.stderr
                and "Traceback" not in p.stderr,
                p.stderr.strip()[:120])

    # 4. ui boots and serves. Poll the port instead of parsing stdout
    # (a frozen exe's banner may stay buffered when piped): page without
    # token must be 403, public asset must be 200, API must be 403.
    import socket as _socket
    _s = _socket.socket()
    _s.bind(("127.0.0.1", 0))
    port = _s.getsockname()[1]
    _s.close()
    token_file = os.path.join(tmp, "console-url.txt")
    proc = subprocess.Popen([exe, "ui", "--spec",
                             os.path.join(tmp, "sandcastle.json"),
                             "--port", str(port), "--token-file", token_file],
                            cwd=tmp, stdout=subprocess.PIPE,
                            stderr=subprocess.STDOUT, text=True)
    try:
        base = f"http://127.0.0.1:{port}/"
        up = False
        deadline = time.time() + 30
        while time.time() < deadline and proc.poll() is None:
            try:
                urllib.request.urlopen(base, timeout=2)
                up = True
                break
            except urllib.error.HTTPError as exc:
                up = True  # 403 still proves the server is up and gating
                break
            except OSError:
                time.sleep(0.5)
        ok &= check("ui server comes up", up)
        # the URL+token land in --token-file even when stdout stays buffered
        url = None
        deadline = time.time() + 10
        while time.time() < deadline and url is None:
            if os.path.exists(token_file):
                with open(token_file) as fh:
                    url = fh.read().strip() or None
            if url is None:
                time.sleep(0.3)
        ok &= check("ui --token-file written", url is not None)
        if url:
            with urllib.request.urlopen(url, timeout=10) as resp:
                ok &= check("ui page 200 with token", resp.status == 200)
        if up:
            try:
                urllib.request.urlopen(base, timeout=5)
                ok &= check("ui page 403 without token", False)
            except urllib.error.HTTPError as exc:
                ok &= check("ui page 403 without token", exc.code == 403)
            with urllib.request.urlopen(base + "style.css", timeout=5) as r:
                ok &= check("ui style.css 200 without token (public asset)",
                            r.status == 200 and len(r.read()) > 1000)
            try:
                urllib.request.urlopen(base + "api/spec", timeout=5)
                ok &= check("ui api 403 without token", False)
            except urllib.error.HTTPError as exc:
                ok &= check("ui api 403 without token", exc.code == 403)
    finally:
        proc.terminate()
        try:
            proc.wait(timeout=10)
        except subprocess.TimeoutExpired:
            proc.kill()

    # 5. OS-specific run behavior. On Linux, a real sandboxed run only
    # when this host actually allows unprivileged userns (GitHub-hosted
    # runners block uid_map writes even though unshare exists); elsewhere
    # the run must still fail cleanly (no traceback).
    if IS_WINDOWS:
        p = run(exe, ["run", "--", "echo", "hi"], tmp)
        ok &= check("run on Windows -> rc 2, clean one-line driver error",
                    p.returncode == 2 and "No verified driver" in p.stderr
                    and "Traceback" not in p.stderr,
                    p.stderr.strip()[:120])
    else:
        sandbox_ok = False
        try:
            probe = subprocess.run(
                ["unshare", "--user", "--map-root-user", "true"],
                capture_output=True, timeout=15)
            sandbox_ok = probe.returncode == 0
        except (OSError, subprocess.TimeoutExpired):
            sandbox_ok = False
        p = run(exe, ["run", "--", "echo", "smoke-ok"], tmp, timeout=120)
        if sandbox_ok:
            ok &= check("run -- echo smoke-ok inside a real sandbox",
                        p.returncode == 0 and "smoke-ok" in p.stdout,
                        (p.stdout + p.stderr).strip()[:160])
        else:
            ok &= check("run fails cleanly on a userns-blocked host (no traceback)",
                        p.returncode != 0 and "Traceback" not in p.stderr
                        and "Traceback" not in p.stdout,
                        (p.stdout + p.stderr).strip()[:160])

    print("SMOKE " + ("PASS" if ok else "FAIL"))
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
