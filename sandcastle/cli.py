"""SandCastle CLI entry point."""
from __future__ import annotations

import argparse
import json
import os
import sys

from . import __version__, depcache, report
from .drivers import DriverError, get_driver
from .gpu import GpuError
from .spec import SPEC_FILENAME, Spec, SpecError


def _cmd_init(args) -> int:
    path = os.path.abspath(args.spec)
    if os.path.exists(path) and not args.force:
        print(f"{path} already exists (use --force to overwrite)")
        return 1
    spec = {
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
    with open(path, "w", encoding="utf-8") as fh:
        json.dump(spec, fh, indent=2)
        fh.write("\n")
    print(f"created {path}")
    print("Edit workdir/mounts/limits, then run: "
          f"sandcastle run --spec {os.path.basename(path)} -- <command>")
    return 0


def _load_spec(args) -> Spec:
    path = getattr(args, "spec", None) or os.path.join(os.getcwd(), SPEC_FILENAME)
    if not os.path.exists(path):
        # fail loudly; implicit specs hide which sandbox ran.
        raise SpecError(f"no spec found at {path}; run 'sandcastle init' or pass --spec")
    return Spec.load(path)


def _prepare_workdir(spec: Spec) -> None:
    os.makedirs(spec.report_dir, exist_ok=True)
    # fresh report per run
    path = os.path.join(spec.report_dir, report.REPORT_FILENAME)
    if os.path.exists(path):
        os.remove(path)


def _cmd_run(args) -> int:
    spec = _load_spec(args)
    _prepare_workdir(spec)
    driver = get_driver()
    cmd = list(args.command)
    if cmd and cmd[0] == "--":  # argparse REMAINDER keeps the separator
        cmd = cmd[1:]
    if not cmd:
        raise SpecError("run requires a command after --")
    proc = driver.run(spec, cmd)
    entries = report.read_entries(spec.report_dir)
    summary = report.aggregate(entries)
    if summary["count"]:
        sys.stderr.write(report.render(summary) + "\n")
    if spec.network_strict and summary["count"]:
        return 78  # EX_CONFIG: strict mode treats any attempt as failure
    return proc.returncode


def _cmd_shell(args) -> int:
    spec = _load_spec(args)
    _prepare_workdir(spec)
    driver = get_driver()
    shell = spec.env_set.get("SHELL") or os.environ.get("SHELL") or "/bin/bash"
    if not os.path.exists(shell):
        shell = "/bin/sh"
    proc = driver.run(spec, [shell])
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


def _cmd_doctor(args) -> int:
    from . import doctor
    return doctor.run_all()


def _cmd_ui(args) -> int:
    from . import webui
    path = getattr(args, "spec", None) or os.path.join(os.getcwd(), SPEC_FILENAME)
    _load_spec(args)  # standard fail-fast if no spec exists
    return webui.serve_forever(path, args.port)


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

    p_doctor = sub.add_parser(
        "doctor", help="probe host sandbox capabilities",
        description="Check whether this host can run locked-down "
                    "sandboxes unprivileged (namespaces, seccomp, "
                    "pivot_root, ...).")
    p_doctor.set_defaults(func=_cmd_doctor)

    p_ui = sub.add_parser(
        "ui", help="launch the local web dashboard",
        description="Start the SandCastle Console: a zero-dependency web "
                    "dashboard for specs, runs, reports, doctor and the "
                    "fetch gate. Binds to 127.0.0.1 only; a per-launch "
                    "session token (printed on startup) authorizes it.")
    p_ui.add_argument("--spec", default=None,
                      help="path to sandcastle.json "
                           "(default: ./sandcastle.json)")
    p_ui.add_argument("--port", type=int, default=8642,
                     help="port on 127.0.0.1 (default: %(default)s)")
    p_ui.set_defaults(func=_cmd_ui)

    return parser


def main(argv=None) -> int:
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
    except (DriverError, GpuError) as exc:
        # environment cannot satisfy the request (GPU missing, driver
        # unavailable): a clean one-line error, never a traceback
        print(f"sandcastle: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
