"""Offline dependency cache + the Pre-Build Dependency Gate.

League standing order (owner, Nov 2026): in security-related builds,
third-party dependency downloads are allowed only in the initial build
phase, only with the mission owner's explicit approval, and only after the
Security Auditer (URL) scrutinizes each package. ``sandcastle fetch`` is
the product-side embodiment: it downloads artifacts to a local cache on
the host (never inside a sandbox), records a hash manifest, and emits a
scrutiny record for review before the artifacts are used.

Inside the sandbox, pip resolves from this cache with --no-index
(see launch._build_env), so dependency installation needs no network.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time

MANIFEST = "manifest.json"
SCRUTINY = "dep-scrutiny.json"

# Package-name allowlists (League review H4): package strings are appended
# to the pip/npm argv, and both tools parse options anywhere in argv — a
# "package" of "--index-url=http://attacker/simple" silently redirects the
# download and the artifacts then get hash-blessed into the manifest.
# Only plain registry names (with optional version pins) are accepted;
# anything starting with "-", containing whitespace, ":", "@" URLs,
# or shell metacharacters is rejected before the subprocess is built.
_PIP_NAME = re.compile(
    r"^[A-Za-z0-9]([A-Za-z0-9._-]*[A-Za-z0-9])?"      # name
    r"(\[[A-Za-z0-9._,-]+\])?"                        # extras
    r"(==[A-Za-z0-9._!+-]+)?$"                         # exact pin
)
_NPM_NAME = re.compile(
    r"^(@[A-Za-z0-9._-]+/)?"                           # optional scope
    r"[A-Za-z0-9._-]+"                                 # name
    r"(@[A-Za-z0-9._~+-]+)?$"                          # optional version
)

DEFAULT_PIP_INDEX = "https://pypi.org/simple"


def validate_package_names(tool: str, pkgs: list) -> None:
    """Reject anything that is not a plain registry package name.

    Raises DownloadError (a usage/environment error, exit 1 — NOT a gate
    denial, exit 77) so option-injection attempts fail loudly.
    """
    pattern = _PIP_NAME if tool == "pip" else _NPM_NAME
    for p in pkgs:
        if not isinstance(p, str) or not pattern.match(p):
            raise DownloadError(
                f"invalid {tool} package name: {p!r} — pass plain package "
                "names only (options, URLs, and version specifiers other "
                "than '==<version>' are not allowed)"
            )


class GateError(RuntimeError):
    """Raised when the Pre-Build Dependency Gate is not satisfied."""


class DownloadError(RuntimeError):
    """Raised when the gate is satisfied but the download itself fails."""


def sha256_file(path: str) -> str:
    digest = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _load_json(path: str, default):
    if not os.path.exists(path):
        return default
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (json.JSONDecodeError, OSError):
        return default


def _save_json(path: str, data) -> None:
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(data, fh, indent=2, sort_keys=True)
        fh.write("\n")
    os.replace(tmp, path)


def _gate(approved_by):
    if not approved_by or not approved_by.strip():
        raise GateError(
            "Pre-Build Dependency Gate: owner approval is required. "
            "Re-run with --approved-by '<your name>' to record approval; "
            "URL (Security Auditer) reviews the scrutiny record before "
            "these artifacts are used in a build."
        )


def _record(cache: str, tool: str, pkgs: list, approved_by: str) -> dict:
    manifest_path = os.path.join(cache, MANIFEST)
    manifest = _load_json(manifest_path, {"version": 1, "tool": tool, "entries": []})
    known = {(e["file"], e["sha256"]) for e in manifest["entries"]}
    for name in sorted(os.listdir(cache)):
        full = os.path.join(cache, name)
        if not os.path.isfile(full) or name in (MANIFEST, SCRUTINY):
            continue
        digest = sha256_file(full)
        if (name, digest) in known:
            continue
        manifest["entries"].append({
            "file": name,
            "sha256": digest,
            "size": os.path.getsize(full),
            "requested_pkgs": list(pkgs),
            "fetched_at": round(time.time(), 3),
        })
    manifest["approved_by"] = approved_by
    _save_json(manifest_path, manifest)

    scrutiny_path = os.path.join(cache, SCRUTINY)
    scrutiny = _load_json(scrutiny_path, [])
    scrutiny.append({
        "tool": tool,
        "packages": list(pkgs),
        "requested_by": "sandcastle fetch",
        "approved_by": approved_by,
        "status": "pending URL review",
        "requested_at": round(time.time(), 3),
    })
    _save_json(scrutiny_path, scrutiny)
    return manifest


def fetch_pip(pkgs: list, cache: str, approved_by: str, no_deps: bool = False) -> dict:
    """Host-side (never sandboxed): pip download into the offline cache."""
    _gate(approved_by)
    validate_package_names("pip", pkgs)
    os.makedirs(cache, mode=0o700, exist_ok=True)
    from . import _frozen
    try:
        argv = _frozen.pip_argv() + ["download", "-d", cache]
    except RuntimeError as exc:
        raise DownloadError(str(exc)) from exc
    if no_deps:
        argv.append("--no-deps")
    # pin the index explicitly: a pip.conf / PIP_INDEX_URL redirect must
    # not change where gated artifacts come from
    argv += ["--index-url", DEFAULT_PIP_INDEX]
    argv.extend(pkgs)
    # never from the caller's folder: pip and npm read code and settings
    # (an .npmrc, a planted pip/ package) from where they start
    proc = subprocess.run(argv, check=False, **_frozen.child_options())
    if proc.returncode != 0:
        raise DownloadError(f"pip download failed with exit code {proc.returncode}")
    return _record(cache, "pip", pkgs, approved_by)


def fetch_npm(pkgs: list, cache: str, approved_by: str) -> dict:
    """Host-side: npm pack into the offline cache."""
    _gate(approved_by)
    validate_package_names("npm", pkgs)
    import shutil
    from . import _frozen
    if shutil.which("npm") is None:
        # a missing tool is an environment error, not a gate denial
        raise DownloadError("npm not found on PATH")
    os.makedirs(cache, mode=0o700, exist_ok=True)
    argv = ["npm", "pack", "--pack-destination", cache, *pkgs]
    proc = subprocess.run(argv, check=False, **_frozen.child_options())
    if proc.returncode != 0:
        raise DownloadError(f"npm pack failed with exit code {proc.returncode}")
    return _record(cache, "npm", pkgs, approved_by)


def verify(cache: str) -> list:
    """Return a list of problems (empty = cache intact)."""
    problems = []
    manifest_path = os.path.join(cache, MANIFEST)
    manifest = _load_json(manifest_path, None)
    if manifest is None:
        return [f"no manifest at {manifest_path}"]
    known = set()
    for entry in manifest["entries"]:
        known.add(entry["file"])
        full = os.path.join(cache, entry["file"])
        if os.path.islink(full) or not os.path.isfile(full):
            problems.append(f"missing or not a regular file: {entry['file']}")
            continue
        digest = sha256_file(full)
        if digest != entry["sha256"]:
            problems.append(f"hash mismatch: {entry['file']} (expected {entry['sha256']}, found {digest})")
    # files that appeared in the cache WITHOUT going through the gate are
    # exactly as dangerous as modified ones: pip --no-index --find-links
    # would install them (League review M16)
    for name in sorted(os.listdir(cache)):
        if name in (MANIFEST, SCRUTINY) or name.endswith(".tmp"):
            continue
        full = os.path.join(cache, name)
        if os.path.islink(full) or not os.path.isfile(full):
            problems.append(f"unexpected non-regular file in cache: {name}")
        elif name not in known:
            problems.append(f"unexpected file not in manifest: {name}")
    return problems
