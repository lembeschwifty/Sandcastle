"""Opens the dashboard in its own window, like a desktop app.

Edge or Chrome in --app mode draws a window with no tabs or address bar.
Edge ships with Windows, so this needs nothing installed. The window gets
its own profile folder, which makes the process we start the one that owns
the window: when it exits, the window was closed.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
import time
import webbrowser

HOME_DIR = os.path.join(os.path.expanduser("~"), ".sandcastle")

_WINDOWS_BROWSERS = (r"Microsoft\Edge\Application\msedge.exe",
                     r"Google\Chrome\Application\chrome.exe")
_OTHER_BROWSERS = ("microsoft-edge", "google-chrome", "chromium",
                   "chromium-browser")


def find_browser(environ=os.environ, exists=os.path.isfile,
                 which=shutil.which, windows=sys.platform == "win32"):
    if windows:
        for relative in _WINDOWS_BROWSERS:
            for root in ("ProgramFiles(x86)", "ProgramFiles", "LocalAppData"):
                if environ.get(root):
                    path = environ[root] + "\\" + relative
                    if exists(path):
                        return path
        return None
    for name in _OTHER_BROWSERS:
        if which(name):
            return which(name)
    return None


def default_spec(home: str = HOME_DIR) -> str:
    """Rules file for a double-click launch; created on first use."""
    from .cli import starter_spec
    path = os.path.join(home, "sandcastle.json")
    if not os.path.exists(path):
        os.makedirs(os.path.join(home, "workspace"), exist_ok=True)
        with open(path, "w", encoding="utf-8") as fh:
            json.dump(dict(starter_spec(), workdir="workspace"), fh, indent=2)
            fh.write("\n")
    return path


def open_window(url: str, home: str = HOME_DIR) -> bool:
    """Show the dashboard and wait. True once the person closes the window;
    False if there is no window of ours to wait for (a normal tab)."""
    browser = find_browser()
    if browser:
        started = time.monotonic()
        try:
            proc = subprocess.Popen(
                [browser, "--app=" + url,
                 "--user-data-dir=" + os.path.join(home, "window"),
                 "--no-first-run", "--no-default-browser-check",
                 "--disable-background-mode", "--window-size=1360,900"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
            proc.wait()
        except OSError:
            pass
        else:
            # An instant exit means the browser handed the window to a
            # process that was already running, so it is still open.
            return time.monotonic() - started > 5
    webbrowser.open(url)
    return False
