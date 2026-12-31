"""SandCastle CLI entry point."""
from __future__ import annotations

import argparse
import json
import os
import shlex
import subprocess
import sys

from . import __version__, _frozen, depcache, report, safepath
from .drivers import DriverError, get_driver
from .gpu import GpuError
from .spec import SPEC_FILENAME, Spec, SpecError
from .vm import VmError


def starter_spec() -> dict:
    return {
        "version": 1,
        "workdir": ".",
        "network": {"mode": "off", "strict": False},
        "filesystem": {"mounts": []},
        "limits": {
            "processes": 512,
            "open_files": 256,
            "file_size_mb": 1024,
            "cpu_seconds": 3600,
            "core_mb": 0,
        },
        "env": {"pass": [], "set": {}},
        "offline": {"pip": True, "npm": False},
    }


def _cmd_init(args) -> int:
    path = os.path.abspath(args.spec)
    if os.path.lexists(path) and not args.force:
        print(f"{path} already exists (use --force to overwrite)")
        return 1
    spec = starter_spec()
    folder = os.path.dirname(path)
    if any(safepath.inside(os.path.realpath(p), [os.path.realpath(folder)])
           for p in _frozen.code_paths()):
        # Sandcastle runs code from this folder, so the sandbox must not get it
        # (drivers.check_moat): give it a folder of its own instead
        spec["workdir"] = "workspace"
        os.makedirs(os.path.join(folder, "workspace"), exist_ok=True)
    safepath.replace_file(path, json.dumps(spec, indent=2) + "\n")
    print(f"created {path}")
    if spec["workdir"] != ".":
        print(f"The sandbox gets the folder {spec['workdir']}/ next to it; "
              f"put the files it needs there.")
    print("Edit workdir/mounts/limits, then run: "
          f"sandcastle run --spec {os.path.basename(path)} -- <command>")
    return 0


def _load_spec_with_path(args):
    path = getattr(args, "spec", None) or os.path.join(os.getcwd(), SPEC_FILENAME)
    if not os.path.exists(path):
        # fail loudly; implicit specs hide which sandbox ran.
        raise SpecError(f"no spec found at {path}; run 'sandcastle init' or pass --spec")
    return Spec.load(path), os.path.abspath(path)


def _load_spec(args) -> Spec:
    return _load_spec_with_path(args)[0]


def _note_old_cache(spec: Spec) -> None:
    if os.path.lexists(spec.legacy_cache_dir) and not os.path.isdir(
            spec.cache_dir):
        sys.stderr.write(
            f"sandcastle: ignoring {spec.legacy_cache_dir}: sandboxed "
            f"programs can write there. Approved packages now live outside "
            f"the workdir; run 'sandcastle fetch' again to get them.\n")


def _cmd_run(args) -> int:
    spec, spec_path = _load_spec_with_path(args)
    _note_old_cache(spec)
    driver = get_driver()
    cmd = list(args.command)
    if cmd and cmd[0] == "--":  # argparse REMAINDER keeps the separator
        cmd = cmd[1:]
    if not cmd:
        raise SpecError("run requires a command after --")
    proc = driver.run(spec, cmd, source_spec_path=spec_path)
    entries = report.read_entries(spec.report_dir)
    summary = report.aggregate(entries)
    if summary["count"]:
        sys.stderr.write(report.render(summary) + "\n")
    if spec.network_strict and proc.network_attempts:
        return 78  # EX_CONFIG: strict mode treats any attempt as failure
    return proc.returncode


def _cmd_shell(args) -> int:
    spec, spec_path = _load_spec_with_path(args)
    _note_old_cache(spec)
    driver = get_driver()
    shell = spec.env_set.get("SHELL") or os.environ.get("SHELL") or "/bin/bash"
    if not os.path.exists(shell):
        shell = "/bin/sh"
    proc = driver.run(spec, [shell], source_spec_path=spec_path)
    entries = report.read_entries(spec.report_dir)
    summary = report.aggregate(entries)
    if summary["count"]:
        sys.stderr.write(report.render(summary) + "\n")
    return proc.returncode


def _cmd_fetch(args) -> int:
    spec = _load_spec(args)
    cache = spec.cache_dir
    try:
        if args.tool == "pip":
            manifest = depcache.fetch_pip(args.packages, cache,
                                          args.approved_by, no_deps=args.no_deps)
        else:
            manifest = depcache.fetch_npm(args.packages, cache, args.approved_by)
    except depcache.GateError as exc:
        print(f"sandcastle fetch: {exc}", file=sys.stderr)
        return 77  # EX_NOPERM: gate not satisfied
    except depcache.DownloadError as exc:
        print(f"sandcastle fetch: {exc}", file=sys.stderr)
        return 1  # the gate was satisfied; the download itself failed
    print(f"fetched {len(manifest['entries'])} artifact(s) into {cache}")
    print(f"manifest: {os.path.join(cache, depcache.MANIFEST)}")
    print(f"scrutiny record (URL review required): "
          f"{os.path.join(cache, depcache.SCRUTINY)}")
    return 0


def _cmd_fetch_verify(args) -> int:
    spec = _load_spec(args)
    problems = depcache.verify(spec.cache_dir)
    if problems:
        for p in problems:
            print(f"PROBLEM  {p}")
        return 1
    print(f"cache intact: {spec.cache_dir}")
    return 0


def _cmd_report(args) -> int:
    spec = _load_spec(args)
    entries = report.read_entries(spec.report_dir)
    summary = report.aggregate(entries)
    if args.json:
        print(json.dumps({"spec": spec.raw, "summary": summary,
                          "entries": entries}, indent=2))
    else:
        print(report.render(summary))
    return 0


def _cmd_probes(args) -> int:
    from . import probes
    return probes.run_all()


def _cmd_vm(args) -> int:
    from . import vm as vm_mod
    spec, path = _load_spec_with_path(args)
    action = args.vm_action

    if action == "start":
        state = vm_mod.start(spec, path)
        accel = ("KVM hardware acceleration" if state["kvm"]
                 else "software emulation, trusted guests only: "
                      "NOT a security boundary")
        print(f"VM started: pid {state['pid']} ({state['binary']}; {accel})")
        print(f"  image:   {state['image']}")
        if state["network"] == "internet":
            print("  network: OPEN. The guest can reach the internet, your "
                  "local network, and services on this computer")
        if state.get("ssh_port"):
            print(f"  ssh:     {vm_mod.shell_join(vm_mod.ssh_command(state))}")
        print("  console: sandcastle vm console   (Ctrl-] detaches when interactive)")
        print("  status:  sandcastle vm status")
        print("  stop:    sandcastle vm stop")
        return 0

    if action == "stop":
        result = vm_mod.stop(path)
        print(result["note"])
        return 1 if result.get("refused") else 0

    if action == "status":
        if spec.vm_config is None:
            raise VmError("spec has no enabled 'vm' section; nothing to report")
        info = vm_mod.status(path)
        if getattr(args, "json", False):
            print(json.dumps(info, indent=2))
        elif info["running"]:
            print(f"running: pid {info['pid']} ({info['binary']}), "
                  f"kvm={'on' if info['kvm'] else 'off'}, "
                  f"uptime {info['uptime_s']}s")
            print(f"  image:   {info['image']}")
            if info.get("ssh_command"):
                print(f"  ssh:     {info['ssh_command']}")
            print("  console: sandcastle vm console")
        else:
            print("not running ('sandcastle vm start' to launch)")
        return 0 if info["running"] else 1

    if action == "console":
        return vm_mod.console(spec, path)

    if action == "ssh":
        if spec.vm_config is None:
            raise VmError("spec has no enabled 'vm' section")
        state, alive, matches = vm_mod.inspect(path)
        if state is None or not (alive and matches):
            raise VmError("VM is not running; 'sandcastle vm start' first")
        cmd = list(getattr(args, "ssh_cmd", None) or [])
        if cmd and cmd[0] == "--":  # argparse REMAINDER keeps the separator
            cmd = cmd[1:]
        target = vm_mod.ssh_command(state, cmd or None)
        if not cmd:
            print(vm_mod.shell_join(target))
            return 0
        return subprocess.run(target, check=False).returncode

    raise VmError(f"unknown vm action: {action}")


def _cmd_ui(args) -> int:
    from . import webui
    path = getattr(args, "spec", None) or os.path.join(os.getcwd(), SPEC_FILENAME)
    _load_spec(args)  # standard fail-fast if no spec exists
    return webui.serve_forever(path, args.port, lan=args.lan,
                               token_file=args.token_file,
                               lan_port=args.lan_port,
                               lan_address=args.lan_address)


def _cmd_desktop(args) -> int:
    from . import desktop, webui
    path = args.spec
    if path is None:
        path = os.path.join(os.getcwd(), SPEC_FILENAME)
        if not os.path.exists(path):
            path = desktop.default_spec()
    return webui.serve_forever(path, args.port, lan=not args.no_lan,
                               window=True, lan_port=args.lan_port,
                               lan_address=args.lan_address)


def _add_lan_options(parser) -> None:
    from .lan import DEFAULT_LAN_PORT
    parser.add_argument("--lan-port", type=int, default=DEFAULT_LAN_PORT,
                        help="port for other devices (default: %(default)s)")
    parser.add_argument("--lan-address", default=None, metavar="ADDRESS",
                        help="private address to share on "
                             "(default: the active network's)")


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="sandcastle",
        description="Locked-down sandboxes for AI development and testing. "
                    "Zero dependencies; Linux kernel primitives only.",
    )
    parser.add_argument("--version", action="version",
                        version=f"sandcastle {__version__}")
    sub = parser.add_subparsers(dest="command", required=False)

    p_init = sub.add_parser("init", help="write a starter sandcastle.json",
                            description="Write a starter sandcastle.json spec "
                                        "in the current directory.")
    p_init.add_argument("--spec", default=SPEC_FILENAME,
                        help="spec file to write (default: %(default)s)")
    p_init.add_argument("--force", action="store_true",
                        help="overwrite an existing spec")
    p_init.set_defaults(func=_cmd_init)

    p_run = sub.add_parser(
        "run", help="run a command inside the sandbox",
        description="Run a command inside a locked-down sandbox. "
                    "Network attempts are blocked and reported to "
                    "the workdir report; strict specs fail (exit 78) "
                    "if any attempt occurs.")
    p_run.add_argument("--spec", default=None,
                       help="path to sandcastle.json "
                            "(default: ./sandcastle.json)")
    p_run.add_argument("command", nargs=argparse.REMAINDER, metavar="cmd",
                       help="command to run, after --")
    p_run.set_defaults(func=_cmd_run)

    p_shell = sub.add_parser(
        "shell", help="interactive shell inside the sandbox",
        description="Start an interactive shell inside a locked-down "
                    "sandbox, using $SHELL (or /bin/sh).")
    p_shell.add_argument("--spec", default=None,
                         help="path to sandcastle.json "
                              "(default: ./sandcastle.json)")
    p_shell.set_defaults(func=_cmd_shell)

    p_fetch = sub.add_parser(
        "fetch", help="pre-fetch dependencies into the offline cache",
        description="Download third-party dependencies into the offline "
                    "cache BEFORE a sandboxed build. Host-side only, and "
                    "gated by the Pre-Build Dependency Gate: it requires "
                    "the mission owner's approval via --approved-by, and "
                    "the download is recorded for security scrutiny.")
    p_fetch.add_argument("--spec", default=None,
                         help="path to sandcastle.json "
                              "(default: ./sandcastle.json)")
    p_fetch.add_argument("tool", choices=["pip", "npm"],
                         help="package tool the artifacts come from")
    p_fetch.add_argument("packages", nargs="+", metavar="package",
                         help="package name(s) to fetch")
    p_fetch.add_argument("--no-deps", action="store_true",
                         help="pip: do not resolve dependencies")
    p_fetch.add_argument("--approved-by", default=None, metavar="OWNER",
                         help="record the mission owner's approval "
                              "(required by the Pre-Build Dependency Gate)")
    p_fetch.set_defaults(func=_cmd_fetch)

    p_verify = sub.add_parser(
        "verify-cache", help="verify cache artifact hashes",
        description="Re-hash the offline cache and compare against the "
                    "fetch manifest; reports any tampering.")
    p_verify.add_argument("--spec", default=None,
                          help="path to sandcastle.json "
                               "(default: ./sandcastle.json)")
    p_verify.set_defaults(func=_cmd_fetch_verify)

    p_report = sub.add_parser(
        "report", help="show the network-attempt report",
        description="Show blocked network attempts recorded by the last "
                    "sandbox run, with where they came from and what to "
                    "do about them.")
    p_report.add_argument("--spec", default=None,
                          help="path to sandcastle.json "
                               "(default: ./sandcastle.json)")
    p_report.add_argument("--json", action="store_true",
                         help="emit machine-readable JSON instead")
    p_report.set_defaults(func=_cmd_report)

    p_probes = sub.add_parser(
        "probes", help="probe host sandbox capabilities",
        description="Check whether this host can run locked-down "
                    "sandboxes unprivileged (namespaces, seccomp, "
                    "pivot_root, ...).")
    p_probes.set_defaults(func=_cmd_probes)

    p_ui = sub.add_parser(
        "ui", help="launch the local web dashboard",
        description="Start the SandCastle Console: a zero-dependency web "
                    "dashboard for specs, runs, reports, probes and the "
                    "fetch gate. Binds to 127.0.0.1 only; a per-launch "
                    "session token (printed on startup) authorizes it. "
                    "--lan adds a separate view-only page for paired "
                    "devices on the local network.")
    p_ui.add_argument("--spec", default=None,
                      help="path to sandcastle.json "
                           "(default: ./sandcastle.json)")
    p_ui.add_argument("--port", type=int, default=8642,
                     help="port on 127.0.0.1 (default: %(default)s)")
    p_ui.add_argument("--token-file", default=None, metavar="PATH",
                      help="also write the console URL+token to this file "
                           "(mode 0600) — for scripts/agents, since a frozen "
                           "exe's stdout banner may stay buffered when piped")
    p_ui.add_argument("--lan", action="store_true",
                      help="also share a view-only page on the local network")
    _add_lan_options(p_ui)
    p_ui.set_defaults(func=_cmd_ui)

    p_vm = sub.add_parser(
        "vm", help="manage the spec's virtual machine (opt-in VM boundary)",
        description="Manage the opt-in virtual machine declared by the "
                    "spec's 'vm' section (ADR-013): start/stop a "
                    "hypervisor-backed VM on this host, then log into it "
                    "via the serial console or a loopback-only ssh "
                    "forward. The VM runs on the HOST, not inside a "
                    "sandbox: it provides a hardware kernel boundary "
                    "between guest and host for interactive testing and "
                    "analysis.")
    vm_sub = p_vm.add_subparsers(dest="vm_action", required=True)

    def _add_vm_action(name, help_text, with_json=False, with_cmd=False):
        p = vm_sub.add_parser(name, help=help_text)
        p.add_argument("--spec", default=None,
                       help="path to sandcastle.json "
                            "(default: ./sandcastle.json)")
        if with_json:
            p.add_argument("--json", action="store_true",
                           help="machine-readable output")
        if with_cmd:
            # dest must not be "command": the top-level subparsers already
            # use that dest, and main() treats args.command == [] as bare `run`
            p.add_argument("ssh_cmd", nargs=argparse.REMAINDER, metavar="cmd",
                           help="optional: run this command over ssh, after --")
        return p

    _add_vm_action("start", "spawn the VM in the background and print how to log in")
    _add_vm_action("stop", "terminate the VM (SIGTERM, escalating to SIGKILL)")
    _add_vm_action("status", "show whether the VM is running and how to reach it "
                             "(exit 0 running, 1 not running)", with_json=True)
    _add_vm_action("console", "attach this terminal to the VM serial console "
                              "(log in at the guest prompt; Ctrl-] detaches)")
    _add_vm_action("ssh", "print the ssh command for the VM's loopback forward, "
                          "or run a command over ssh", with_cmd=True)
    p_vm.set_defaults(func=_cmd_vm)

    p_desk = sub.add_parser(
        "desktop", help="open the dashboard in its own window",
        description="Open the dashboard as a desktop window and share a "
                    "view-only page with paired devices on the local "
                    "network. Closing the window stops both.")
    p_desk.add_argument("--spec", default=None,
                        help="path to sandcastle.json (default: "
                             "./sandcastle.json, else ~/.sandcastle)")
    p_desk.add_argument("--port", type=int, default=8642,
                        help="port on 127.0.0.1 (default: %(default)s)")
    p_desk.add_argument("--no-lan", action="store_true",
                        help="don't share on the local network")
    _add_lan_options(p_desk)
    p_desk.set_defaults(func=_cmd_desktop)

    return parser


def main(argv=None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    # Hidden re-exec entry points for frozen (PyInstaller) executables,
    # which cannot do `python -m ...` (ADR-014, sandcastle/_frozen.py).
    if argv[:1] == ["__probe"]:
        from . import probes
        return probes.main(argv[1:])
    if argv[:1] == ["__launch"]:
        from . import launch
        return launch.main(argv[1:])
    if argv[:1] == ["__mknod"]:
        from . import gpu
        return gpu.mknod_probe_child()
    parser = build_parser()
    args = parser.parse_args(argv)
    if getattr(args, "command", None) is None:
        # bare `sandcastle`: show the way in, don't just error out
        parser.print_help()
        return 0
    if args.command == []:
        # `run` requires a command; REMAINDER returns [] for bare `run`
        parser.error("run requires a command after --")
    try:
        return args.func(args)
    except SpecError as exc:
        print(f"sandcastle: {exc}", file=sys.stderr)
        return 2
    except (DriverError, GpuError, VmError, safepath.UnsafePath) as exc:
        # environment cannot satisfy the request (GPU missing, driver or
        # hypervisor unavailable, bad vm state): a clean one-line error,
        # never a traceback
        print(f"sandcastle: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
