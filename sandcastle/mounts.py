"""Mount helpers on top of mount(2)/umount2(2)/pivot_root(2) via ctypes.

All functions raise OSError on failure. Callers must already be inside a
user + mount namespace (unprivileged is fine: a user namespace grants
CAP_SYS_ADMIN over the mount namespace it creates).
"""
from __future__ import annotations

import ctypes

MS_RDONLY = 1
MS_REMOUNT = 32
MS_BIND = 4096
MS_REC = 16384
MS_PRIVATE = 1 << 18
MS_SLAVE = 1 << 19
MS_DETACH = 2

_libc = None
_pivot_root = None
_SYSCALL_PIVOT_ROOT = None


def _libc_handle():
    """Load libc and bind the used symbols lazily, on first use.

    ``ctypes.CDLL(None)`` fails at import time on Windows; the mount paths
    are Linux-only at runtime, so lazy loading keeps this module importable
    everywhere (packaging plan: docs/packaging-plan.md).
    """
    global _libc, _pivot_root, _SYSCALL_PIVOT_ROOT
    if _libc is None:
        import os as _os
        if _os.name != "posix":
            import errno as _errno
            raise OSError(_errno.ENOSYS,
                          "mount(2)/pivot_root(2) are Linux-only; "
                          "this host cannot run sandboxes")
        libc = ctypes.CDLL(None, use_errno=True)
        libc.mount.restype = ctypes.c_int
        libc.mount.argtypes = [
            ctypes.c_char_p, ctypes.c_char_p, ctypes.c_char_p,
            ctypes.c_ulong, ctypes.c_void_p,
        ]
        libc.umount2.restype = ctypes.c_int
        libc.umount2.argtypes = [ctypes.c_char_p, ctypes.c_int]
        libc.syscall.restype = ctypes.c_long
        try:
            pr = libc.pivot_root
            pr.restype = ctypes.c_int
            pr.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
            _pivot_root = pr
            _SYSCALL_PIVOT_ROOT = None  # symbol available
        except AttributeError:  # pragma: no cover - glibc exports it normally
            _pivot_root = None
            _SYSCALL_PIVOT_ROOT = 155
        _libc = libc
    return _libc

# mount_setattr(2), kernel 5.1+: the only way to make a bind mount with
# submounts read-only as a whole. Without it, read-only isolation of
# directory trees that contain mounts (e.g. /etc with its virtiofs
# hosts/hostname/resolv.conf submounts) is incomplete, so SandCastle fails
# loudly instead of silently weakening.
SYS_MOUNT_SETATTR = 442
MOUNT_ATTR_RDONLY = 0x1
AT_RECURSIVE = 0x8000
AT_FDCWD = -100


class _MountAttr(ctypes.Structure):
    _fields_ = [
        ("attr_set", ctypes.c_uint64),
        ("attr_clr", ctypes.c_uint64),
        ("propagation", ctypes.c_uint64),
        ("userns_mount", ctypes.c_uint64),
    ]


def set_readonly(target: str, recursive: bool = True) -> None:
    """Mark the mount at target (by default all its children too) read-only."""
    attr = _MountAttr(MOUNT_ATTR_RDONLY, 0, 0, 0)
    rc = _libc_handle().syscall(ctypes.c_long(SYS_MOUNT_SETATTR),
                                ctypes.c_int(AT_FDCWD), _p(target),
                                ctypes.c_uint(AT_RECURSIVE if recursive else 0),
                                ctypes.byref(attr),
                                ctypes.sizeof(attr))
    if rc != 0:
        raise OSError(ctypes.get_errno(),
                      f"mount_setattr(RDONLY) on {target!r} failed; "
                      f"host kernel needs Linux 5.1+ for verified read-only isolation")

def _p(value):
    if value is None:
        return None
    if isinstance(value, bytes):
        return value
    return value.encode()


def mount(source, target, fstype=None, flags=0, data=None) -> None:
    rc = _libc_handle().mount(_p(source), _p(target), _p(fstype), flags,
                              _p(data))
    if rc != 0:
        raise OSError(ctypes.get_errno(), f"mount({source!r} -> {target!r})")


def umount2(target, flags=MS_DETACH) -> None:
    rc = _libc_handle().umount2(_p(target), flags)
    if rc != 0:
        raise OSError(ctypes.get_errno(), f"umount2({target!r})")


def pivot_root(new_root: str, put_old: str) -> None:
    libc = _libc_handle()
    if _pivot_root is not None:
        rc = _pivot_root(_p(new_root), _p(put_old))
    else:  # pragma: no cover
        rc = libc.syscall(_SYSCALL_PIVOT_ROOT, _p(new_root), _p(put_old))
    if rc != 0:
        raise OSError(ctypes.get_errno(), f"pivot_root({new_root!r}, {put_old!r})")


def bind(source: str, target: str, ro: bool = False) -> None:
    """Recursively bind-mount source at target.

    ``ro`` marks the whole subtree read-only via mount_setattr(AT_RECURSIVE):
    a plain remount can leave submounts writable, and bind mounts share
    storage with the host, so that would be a host-write escape route.
    """
    mount(source, target, None, MS_BIND | MS_REC, None)
    if ro:
        set_readonly(target)


def make_rprivate(root: str = "/") -> None:
    """Make all mounts under ``root`` private so host mounts do not propagate."""
    mount(None, root, None, MS_REC | MS_PRIVATE, None)
