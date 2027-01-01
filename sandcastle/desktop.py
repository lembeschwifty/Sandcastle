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


def signed_in(profile: str) -> bool:
    """Did the browser sign this window's profile in to an account?

    Edge signs a new profile in to the Windows account and syncs it,
    passwords included, unless told not to. Only looks at whether account
    fields are filled in. An unreadable file counts as signed in.
    """
    for name in ("Local State", os.path.join("Default", "Preferences")):
        try:
            with open(os.path.join(profile, name), encoding="utf-8") as fh:
                data = json.load(fh)
            if data.get("account_info"):
                return True
            cache = data.get("profile", {}).get("info_cache", {})
            if any(entry.get("user_name") or entry.get("gaia_name")
                   for entry in cache.values()):
                return True
        except FileNotFoundError:
            continue
        except (OSError, ValueError, AttributeError):
            return True
    return False


def open_window(url: str, home: str = HOME_DIR, check_every: float = 5) -> bool:
    """Show the dashboard and wait. True once the person closes the window;
    False if there is no window of ours to wait for (a normal tab)."""
    browser = find_browser()
    # Not "window": before the switch below, Edge signed that folder in.
    profile = os.path.join(home, "app-window")
    if browser and not signed_in(profile):
        started = time.monotonic()
        try:
            proc = subprocess.Popen(
                [browser, "--app=" + url, "--user-data-dir=" + profile,
                 # Edge's own name for its automatic sign-in. It could be
                 # renamed in an update, so the result is checked below.
                 "--disable-features=msImplicitSignin", "--disable-sync",
                 "--no-first-run", "--no-default-browser-check",
                 "--disable-background-mode", "--window-size=1360,900"],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        except OSError:
            proc = None
        while proc:
            try:
                proc.wait(check_every)
            except subprocess.TimeoutExpired:
                if not signed_in(profile):
                    continue
                time.sleep(min(1, check_every))
                if not signed_in(profile):  # caught the file mid-write
                    continue
                proc.terminate()
                break
            # An instant exit means the browser handed the window to a
            # process that was already running, so it is still open.
            return time.monotonic() - started > 5
    if browser and signed_in(profile):
        sys.stderr.write(
            "sandcastle: the browser signed Sandcastle's own window in to "
            "your account,\n  so the dashboard opens in a normal tab "
            f"instead. To undo it, delete\n  {profile}\n")
    webbrowser.open(url)
    return False
