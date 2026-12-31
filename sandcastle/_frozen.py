"""Re-exec helpers for frozen (PyInstaller) executables — ADR-014.

From source, SandCastle re-execs itself as ``python -m sandcastle.<module>``
(stage-2 launch, probes, the console's run path). A frozen onefile
executable has no ``-m`` and no bundled pip, so those re-execs go through
hidden CLI entry points (``sandcastle __probe ...`` etc., routed in
cli.main) and pip runs on a system interpreter from PATH when present.
"""

from __future__ import annotations

import os
import sys


def frozen() -> bool:
    """True when running inside a PyInstaller-frozen executable."""
    return bool(getattr(sys, "frozen", False))


def program_dir() -> str:
    """The folder this running copy of the package was loaded from."""
    return os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def code_paths() -> list:
    """Every place this process runs code from."""
    return list(dict.fromkeys(
        [program_dir(), sys.prefix, sys.executable]
        + [p or os.getcwd() for p in sys.path]))


def child_options(env: "dict | None" = None) -> dict:
    """``cwd`` and ``env`` for every child that runs our own Python code.

    ``python -m`` and ``python -c`` import from the current folder first.
    Started from a workdir, they would run a json.py that a sandboxed
    program left there, on the host and before any lockdown (ADR-017). So
    children start in our own folder and import only from it.
    """
    env = dict(os.environ if env is None else env)
    env.pop("PYTHONPATH", None)
    if not frozen():  # a bundled standard library must not reach system pip
        env["PYTHONPATH"] = program_dir()
    return {"cwd": program_dir(), "env": env}


def module_argv(module: str, hidden_cmd: str) -> list:
    """Argv prefix that re-runs ``sandcastle.<module>`` in a child process.

    Source: ``[python, -m, sandcastle.<module>]``. Frozen: the executable
    plus the hidden command that cli.main routes to that module's main.
    """
    if frozen():
        return [sys.executable, hidden_cmd]
    return [sys.executable, "-m", f"sandcastle.{module}"]


def cli_argv(*args: str) -> list:
    """Argv to run ``sandcastle <args>`` as a child process."""
    if frozen():
        return [sys.executable, *args]
    return [sys.executable, "-m", "sandcastle.cli", *args]


def pip_argv() -> list:
    """Argv prefix for running pip.

    The frozen exe does not bundle pip; from source it uses its own
    interpreter. Frozen, a system python3/python on PATH is used; when
    none exists the caller gets a clean error (fetch needs pip).
    """
    if not frozen():
        return [sys.executable, "-m", "pip"]
    import shutil
    for name in ("python3", "python"):
        path = shutil.which(name)
        if path:
            return [path, "-m", "pip"]
    raise RuntimeError(
        "sandcastle fetch needs pip, but the frozen sandcastle executable "
        "does not bundle it and no python3/python was found on PATH; "
        "install Python or run fetch from a source checkout")
