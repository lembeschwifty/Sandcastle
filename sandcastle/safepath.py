"""Paths a sandboxed program may have tampered with (ADR-017).

Anything inside a folder the sandbox can write to (the workdir and the
read-write mounts, called *zones* here) is attacker-controlled once a run
has happened. A symlink left there must never decide which host file the
NEXT run, or a host-side command, opens. This module resolves such paths
without following planted symlinks, and hands out file descriptors so the
thing that was checked is the thing that gets used.
"""
from __future__ import annotations

import os
import stat
import tempfile

_MAX_LINKS = 40


class UnsafePath(OSError):
    """A path goes through a symlink that a sandbox could have planted."""


def inside(path: str, zones) -> bool:
    """True when the real *path* is one of the real *zones* or below one."""
    for zone in zones:
        try:
            if os.path.commonpath((path, zone)) == zone:
                return True
        except ValueError:  # different Windows drives
            pass
    return False


def writable_zones(spec) -> list:
    """Real host folders the sandbox for *spec* can write to."""
    hosts = [spec.workdir] + [spec.mount_host(m) for m in spec.mounts
                              if m.mode == "rw"]
    return [os.path.realpath(h) for h in hosts]


def resolve(path: str, zones) -> str:
    """Real path of *path*, refusing symlinks that live inside a zone.

    Symlinks outside every zone are the host owner's own and are followed.
    """
    path = os.path.abspath(path)
    if os.name != "posix":
        real = os.path.realpath(path)
        if inside(path, zones) and not inside(real, zones):
            raise UnsafePath(f"{path} leads out of a sandbox-writable folder")
        return real
    todo = path.split("/")[::-1]
    current, links = "/", 0
    while todo:
        name = todo.pop()
        if name in ("", "."):
            continue
        if name == "..":
            current = os.path.dirname(current)
            continue
        step = os.path.join(current, name)
        if not stat.S_ISLNK(os.lstat(step).st_mode):
            current = step
            continue
        if inside(current, zones):
            raise UnsafePath(
                f"{step} is a symlink inside a folder the sandbox can write "
                f"to; refusing to follow it (a sandboxed program may have "
                f"planted it to reach other files)")
        links += 1
        if links > _MAX_LINKS:
            raise UnsafePath(f"{path}: too many symlinks")
        target = os.readlink(step)
        if target.startswith("/"):
            current = "/"
        todo.extend(target.split("/")[::-1])
    return current


def _step(dir_fd: int, name: str, shown: str) -> int:
    fd = os.open(name, os.O_PATH | os.O_NOFOLLOW, dir_fd=dir_fd)
    if stat.S_ISLNK(os.fstat(fd).st_mode):
        os.close(fd)
        raise UnsafePath(f"{shown}: {name} is a symlink; refusing to follow it")
    return fd


def _walk(start: str, relative: str, create: "str | None" = None) -> int:
    """O_PATH fd for *relative* below *start*, following no symlink at all.

    ``create`` ("dir" or "file") makes missing components.
    """
    fd = os.open(start, os.O_PATH | os.O_DIRECTORY)
    parts = [p for p in relative.split("/") if p and p != "."]
    if ".." in parts:
        raise UnsafePath(f"{relative} must not contain '..'")
    for i, name in enumerate(parts):
        try:
            if create:
                try:
                    if create == "file" and i == len(parts) - 1:
                        os.close(os.open(name, os.O_CREAT | os.O_EXCL
                                         | os.O_WRONLY, 0o644,
                                         dir_fd=fd))
                    else:
                        os.mkdir(name, 0o755, dir_fd=fd)
                except FileExistsError:
                    pass
            following = _step(fd, name, relative)
        finally:
            os.close(fd)
        fd = following
    return fd


def open_source(path: str, zones) -> int:
    """O_PATH fd for a host path, checked and pinned in one go.

    The path is resolved first, then re-walked following no symlink, so a
    swap between the two steps fails instead of being followed.
    """
    return _walk("/", resolve(path, zones))


def open_target(root: str, inside_path: str, create: "str | None" = None) -> int:
    """O_PATH fd for a path below the new root, following no symlink.

    Before pivot_root an absolute symlink would resolve against the HOST.
    """
    return _walk(root, inside_path, create)


def fd_path(fd: int) -> str:
    return f"/proc/self/fd/{fd}"


def replace_file(path: str, text: str) -> None:
    """Write *path* atomically without following a planted symlink."""
    folder = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix=".sandcastle-", dir=folder)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(tmp, 0o644)
        os.replace(tmp, path)
    except BaseException:
        os.unlink(tmp)
        raise
