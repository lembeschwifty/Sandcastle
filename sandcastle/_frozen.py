"""Re-exec helpers for frozen (PyInstaller) executables — ADR-014.

From source, SandCastle re-execs itself as ``python -m sandcastle.<module>``
(stage-2 launch, probes, the console's run path). A frozen onefile
executable has no ``-m`` and no bundled pip, so those re-execs go through
hidden CLI entry points (``sandcastle __probe ...`` etc., routed in
cli.main) and pip runs on a system interpreter from PATH when present.
"""

from __future__ import annotations

import sys


def frozen() -> bool:
    """True when running inside a PyInstaller-frozen executable."""
    return bool(getattr(sys, "frozen", False))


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
