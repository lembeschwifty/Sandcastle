"""Sandbox specification: loading, validation, defaults.

A spec is a JSON file (default name ``sandcastle.json``). Unknown keys are
rejected so mistakes fail fast instead of silently changing behavior.
"""
from __future__ import annotations

import hashlib
import json
import os
import posixpath
import re

SPEC_FILENAME = "sandcastle.json"


def path_inside(path: str, directory: str) -> bool:
    """True when the absolute *path* lies inside the absolute *directory*.

    Used to keep host-side trust anchors (the spec file, the offline
    cache) outside the read-write reach of the sandbox when they live
    under the workdir.
    """
    try:
        return os.path.commonpath(
            (os.path.abspath(path), os.path.abspath(directory))
        ) == os.path.abspath(directory)
    except ValueError:  # different drives (Windows) — never "inside"
        return False



def state_root() -> str:
    """Host folder for everything Sandcastle must be able to trust later.

    The dependency cache and the attempt reports live here, never in the
    workdir: the sandbox can write to the workdir (ADR-017).
    """
    override = os.environ.get("SANDCASTLE_STATE_DIR")
    if override:
        return os.path.abspath(override)
    base = os.environ.get("XDG_STATE_HOME") or os.path.join(
        os.path.expanduser("~"), ".local", "state")
    return os.path.join(base, "sandcastle")


DEFAULT_ENV_PASS = ("LANG", "LC_ALL", "TERM", "TZ")

NETWORK_MODES = ("off", "loopback")
MOUNT_MODES = ("ro", "rw")

# GPU passthrough vendors (ADR-010 AMD, ADR-012 NVIDIA) and profiles.
# Defined here (not in gpu.py) so spec validation never imports runtime
# modules.
GPU_VENDORS = ("amd", "nvidia")
GPU_PROFILES = ("compute", "full")

# VM boundary (ADR-013): an opt-in, hypervisor-backed loginable VM per
# spec. Hypervisor and network-mode names live here (not in vm.py) so
# spec validation never imports runtime modules.
VM_HYPERVISORS = ("auto", "qemu")
# "user" is a sealed network that only carries the ssh login; "internet" also
# lets the guest reach out through the host (ADR-017).
VM_NETWORK_MODES = ("none", "user", "internet")
VM_KEYS = (
    "enabled", "hypervisor", "image", "kernel", "initrd", "append",
    "cpus", "memory_mb", "network", "ssh_port", "ssh_user",
    "allow_emulation",
)
VM_CPU_RANGE = (1, 64)
VM_MEMORY_MB_RANGE = (128, 262144)  # 128 MiB .. 256 GiB
VM_PORT_RANGE = (1024, 65535)

# Mount targets the sandbox builds itself; spec mounts must not shadow
# them (would break pivot_root, the fresh /proc, /dev, /tmp, /work, or
# the cache mount).
RESERVED_MOUNT_TARGETS = (
    "/old", "/proc", "/dev", "/tmp", "/work", "/opt", "/var/cache/sandcastle",
)

_LIMIT_KEYS = (
    "processes", "open_files", "file_size_mb", "cpu_seconds", "core_mb",
    "memory_mb",
)


class SpecError(ValueError):
    """Raised when a sandbox spec is invalid."""


class Mount:
    __slots__ = ("host", "to", "mode")

    def __init__(self, host: str, to: str, mode: str) -> None:
        self.host = host
        self.to = to
        self.mode = mode


class Spec:
    def __init__(self, data: dict, base_dir: str) -> None:
        self.base_dir = base_dir  # directory containing the spec file
        self.raw = data
        self._validate()

    # -- loading -----------------------------------------------------------

    @classmethod
    def load(cls, path: str) -> "Spec":
        path = os.path.abspath(path)
        try:
            with open(path, "r", encoding="utf-8") as fh:
                data = json.load(fh)
        except json.JSONDecodeError as exc:
            raise SpecError(f"{path}: invalid JSON: {exc}") from exc
        if not isinstance(data, dict):
            raise SpecError(f"{path}: spec must be a JSON object")
        return cls(data, os.path.dirname(path))

    # -- validated fields --------------------------------------------------

    @property
    def workdir(self) -> str:
        wd = self.raw.get("workdir", ".")
        return os.path.abspath(os.path.join(self.base_dir, wd))

    @property
    def network_mode(self) -> str:
        return self.raw.get("network", {}).get("mode", "off")

    @property
    def network_strict(self) -> bool:
        return bool(self.raw.get("network", {}).get("strict", False))

    @property
    def mounts(self):
        return [
            Mount(m["host"], posixpath.normpath(m["to"]), m["mode"])
            for m in self.raw.get("filesystem", {}).get("mounts", [])
        ]

    @property
    def limits(self) -> dict:
        return dict(self.raw.get("limits", {}))

    @property
    def env_pass(self) -> tuple:
        return tuple(self.raw.get("env", {}).get("pass", ()))

    @property
    def env_set(self) -> dict:
        return dict(self.raw.get("env", {}).get("set", {}))

    @property
    def offline(self) -> dict:
        return self.raw.get("offline", {"pip": True, "npm": False})

    @property
    def gpu_profiles(self) -> dict:
        """{vendor: profile} for every enabled GPU vendor; empty = GPU off.

        A vendor set to true (or an object without a profile) uses the
        default profile, "compute"; false or absent means explicitly off.
        """
        gpu = self.raw.get("gpu", {})
        profiles = {}
        for vendor in GPU_VENDORS:
            value = gpu.get(vendor)
            if value is True:
                profiles[vendor] = "compute"
            elif value is False or value is None:
                continue
            else:
                profiles[vendor] = value.get("profile", "compute")
        return profiles

    @property
    def vm_config(self) -> "dict | None":
        """Normalized VM config with absolute host paths, or None when off.

        Opt-in per spec (ADR-013), default off: the key absent or
        ``enabled: false`` means no VM. Image/kernel/initrd are resolved
        against the spec's directory so relative paths survive the
        absolutization the driver applies to run specs.
        """
        vm = self.raw.get("vm")
        if not isinstance(vm, dict) or not vm.get("enabled", False):
            return None
        cfg = {
            "hypervisor": vm.get("hypervisor", "auto"),
            "image": self._resolve_host_path(vm["image"]),
            "cpus": vm.get("cpus", 2),
            "memory_mb": vm.get("memory_mb", 2048),
            "network": vm.get("network", "none"),
            "allow_emulation": vm.get("allow_emulation", False),
        }
        for key in ("kernel", "initrd"):
            if key in vm:
                cfg[key] = self._resolve_host_path(vm[key])
        for key in ("append", "ssh_port", "ssh_user"):
            if key in vm:
                cfg[key] = vm[key]
        return cfg

    @property
    def attribution_native(self) -> bool:
        """Opt-in native-code attribution via seccomp user-notify (ADR-011).

        GPU-style: default off; enabling it changes the supervision model
        (the workload runs as a supervised child instead of exec-as-pid-1).
        """
        return bool(self.raw.get("attribution", {}).get("native", False))

    def mount_host(self, mount: Mount) -> str:
        """Absolute host path of an extra mount."""
        return os.path.abspath(os.path.join(self.base_dir, mount.host))

    def _state_dir(self, kind: str) -> str:
        # one per real workdir, so every spelling of the path shares it
        real = os.path.realpath(self.workdir)
        name = re.sub(r"[^A-Za-z0-9._-]", "_", os.path.basename(real))[:40]
        key = hashlib.sha256(os.fsencode(real)).hexdigest()[:16]
        return os.path.join(state_root(), kind, f"{name}-{key}")

    @property
    def cache_dir(self) -> str:
        return self._state_dir("cache")

    @property
    def report_dir(self) -> str:
        return self._state_dir("reports")

    @property
    def legacy_cache_dir(self) -> str:
        """Where the cache lived before ADR-017. Never read: a sandboxed
        program could have written it."""
        return os.path.join(self.workdir, ".sandcastle", "cache")

    # -- validation ---------------------------------------------------------

    def _validate(self) -> None:
        if not isinstance(self.raw, dict):
            raise SpecError("spec must be a JSON object")
        allowed = {
            "version", "workdir", "network", "filesystem", "limits",
            "env", "offline", "gpu", "attribution", "vm",
        }
        unknown = set(self.raw) - allowed
        if unknown:
            raise SpecError(f"unknown spec key(s): {', '.join(sorted(unknown))}")

        version = self.raw.get("version")
        # bool is a subclass of int: True == 1 would slip through a plain
        # != check, so reject bools explicitly
        if isinstance(version, bool) or version != 1:
            raise SpecError("spec version must be 1")

        wd = self.raw.get("workdir", ".")
        if not isinstance(wd, str) or not wd:
            raise SpecError("workdir must be a non-empty string")
        if not os.path.isdir(self.workdir):
            raise SpecError(f"workdir does not exist: {self.workdir}")

        net = self.raw.get("network", {})
        if not isinstance(net, dict):
            raise SpecError("network must be an object")
        unknown_net = set(net) - {"mode", "strict"}
        if unknown_net:
            raise SpecError(f"unknown network key(s): {', '.join(sorted(unknown_net))}")
        if net.get("mode", "off") not in NETWORK_MODES:
            raise SpecError(f"network.mode must be one of {NETWORK_MODES}")

        fs = self.raw.get("filesystem", {})
        if not isinstance(fs, dict):
            raise SpecError("filesystem must be an object")
        unknown_fs = set(fs) - {"mounts"}
        if unknown_fs:
            raise SpecError(f"unknown filesystem key(s): {', '.join(sorted(unknown_fs))}")
        for i, m in enumerate(fs.get("mounts", [])):
            if not isinstance(m, dict) or set(m) != {"host", "to", "mode"}:
                raise SpecError(f"filesystem.mounts[{i}] needs exactly host, to, mode")
            if m["mode"] not in MOUNT_MODES:
                raise SpecError(f"filesystem.mounts[{i}].mode must be ro or rw")
            if (not isinstance(m["to"], str) or not m["to"].startswith("/")
                    or m["to"].startswith("//")):
                raise SpecError(f"filesystem.mounts[{i}].to must be an absolute path inside the sandbox")
            # normalize before every check below: "/./etc", "//proc" and
            # friends must not slip past the reserved-target comparison
            norm_to = posixpath.normpath(m["to"])
            # traversal: ".." segments would escape the new root via join
            if ".." in m["to"].split("/"):
                raise SpecError(f"filesystem.mounts[{i}].to must not contain '..'")
            if norm_to == "/":
                raise SpecError(
                    f"filesystem.mounts[{i}].to / is reserved "
                    f"for the sandbox itself")
            for reserved in RESERVED_MOUNT_TARGETS:
                if norm_to == reserved or norm_to.startswith(reserved + "/"):
                    raise SpecError(
                        f"filesystem.mounts[{i}].to {m['to']} is reserved "
                        f"for the sandbox itself")
            if os.path.isabs(m["host"]):
                host_path = m["host"]
            else:
                host_path = os.path.abspath(os.path.join(self.base_dir, m["host"]))
            if not os.path.exists(host_path):
                raise SpecError(f"filesystem.mounts[{i}].host does not exist: {m['host']}")

        limits = self.raw.get("limits", {})
        if not isinstance(limits, dict):
            raise SpecError("limits must be an object")
        for key, value in limits.items():
            if key not in _LIMIT_KEYS:
                raise SpecError(f"unknown limit: {key}")
            if isinstance(value, bool) or not isinstance(value, int) or value < 0:
                raise SpecError(f"limits.{key} must be a non-negative integer")

        env = self.raw.get("env", {})
        if not isinstance(env, dict):
            raise SpecError("env must be an object")
        unknown_env = set(env) - {"pass", "set"}
        if unknown_env:
            raise SpecError(f"unknown env key(s): {', '.join(sorted(unknown_env))}")
        for var, kind_name in (("pass", list), ("set", dict)):
            value = env.get(var, kind_name())
            if not isinstance(value, kind_name):
                raise SpecError(f"env.{var} must be a "
                                f"{'list of strings' if kind_name is list else 'object'}")
        for key in env.get("pass", []):
            if not isinstance(key, str) or not key:
                raise SpecError("env.pass entries must be non-empty strings")
        for key, value in env.get("set", {}).items():
            if not isinstance(key, str) or not isinstance(value, str):
                raise SpecError("env.set must map string to string")

        offline = self.raw.get("offline", {})
        if not isinstance(offline, dict):
            raise SpecError("offline must be an object")
        unknown_off = set(offline) - {"pip", "npm"}
        if unknown_off:
            raise SpecError(f"unknown offline key(s): {', '.join(sorted(unknown_off))}")

        # -- GPU passthrough (ADR-010/ADR-012): opt-in, strict, default off
        gpu = self.raw.get("gpu", {})
        if not isinstance(gpu, dict):
            raise SpecError("gpu must be an object")
        unknown_gpu = set(gpu) - set(GPU_VENDORS)
        if unknown_gpu:
            raise SpecError(f"unknown gpu key(s): {', '.join(sorted(unknown_gpu))}")
        if "gpu" in self.raw and not (set(gpu) & set(GPU_VENDORS)):
            raise SpecError(
                "gpu requires an 'amd' and/or 'nvidia' key (other vendors "
                "are not supported)")
        for vendor in GPU_VENDORS:
            value = gpu.get(vendor)
            if value is True or value is False or value is None:
                continue  # true = default profile (compute); false = off
            if isinstance(value, dict):
                unknown_vendor = set(value) - {"profile"}
                if unknown_vendor:
                    raise SpecError(
                        f"unknown gpu.{vendor} key(s): "
                        f"{', '.join(sorted(unknown_vendor))}")
                profile = value.get("profile", "compute")
                if profile not in GPU_PROFILES:
                    raise SpecError(
                        f"gpu.{vendor}.profile must be one of {GPU_PROFILES}")
            else:
                raise SpecError(
                    f"gpu.{vendor} must be true, false, or an object with "
                    f"an optional 'profile' key")

        # -- Native attribution (ADR-011): opt-in, strict, default off --
        attribution = self.raw.get("attribution", {})
        if not isinstance(attribution, dict):
            raise SpecError("attribution must be an object")
        unknown_attr = set(attribution) - {"native"}
        if unknown_attr:
            raise SpecError(
                f"unknown attribution key(s): {', '.join(sorted(unknown_attr))}")
        native = attribution.get("native")
        if native is not None and not isinstance(native, bool):
            raise SpecError("attribution.native must be a boolean")

        # -- VM boundary (ADR-013): opt-in, strict, default off --
        vm = self.raw.get("vm", {})
        if not isinstance(vm, dict):
            raise SpecError("vm must be an object")
        unknown_vm = set(vm) - set(VM_KEYS)
        if unknown_vm:
            raise SpecError(f"unknown vm key(s): {', '.join(sorted(unknown_vm))}")
        enabled = vm.get("enabled", False)
        if not isinstance(enabled, bool):
            raise SpecError("vm.enabled must be a boolean")
        if not enabled:
            extra = set(vm) - {"enabled"}
            if extra:
                raise SpecError(
                    "vm: only 'enabled' may be set while the VM is disabled "
                    f"(got: {', '.join(sorted(extra))})")
        else:
            self._validate_vm_enabled(vm)

    # -- vm helpers ---------------------------------------------------------

    def _resolve_host_path(self, value: str) -> str:
        if os.path.isabs(value):
            return value
        return os.path.abspath(os.path.join(self.base_dir, value))

    def _validate_vm_enabled(self, vm: dict) -> None:
        """Validate an enabled vm section (ADR-013); fail fast on typos."""
        if "image" not in vm:
            raise SpecError("vm.image is required when vm.enabled is true")

        def need_file(key: str) -> None:
            value = vm.get(key)
            if not isinstance(value, str) or not value:
                raise SpecError(f"vm.{key} must be a non-empty string")
            if not os.path.isfile(self._resolve_host_path(value)):
                raise SpecError(
                    f"vm.{key} does not exist or is not a file: {value}")

        need_file("image")
        for key in ("kernel", "initrd"):
            if key in vm:
                need_file(key)
        if "append" in vm and (not isinstance(vm["append"], str)
                               or not vm["append"]):
            raise SpecError("vm.append must be a non-empty string")

        hypervisor = vm.get("hypervisor", "auto")
        if hypervisor not in VM_HYPERVISORS:
            raise SpecError(f"vm.hypervisor must be one of {VM_HYPERVISORS}")

        cpus = vm.get("cpus", 2)
        if (isinstance(cpus, bool) or not isinstance(cpus, int)
                or not VM_CPU_RANGE[0] <= cpus <= VM_CPU_RANGE[1]):
            raise SpecError(f"vm.cpus must be an integer in {VM_CPU_RANGE}")

        memory = vm.get("memory_mb", 2048)
        if (isinstance(memory, bool) or not isinstance(memory, int)
                or not VM_MEMORY_MB_RANGE[0] <= memory <= VM_MEMORY_MB_RANGE[1]):
            raise SpecError(
                f"vm.memory_mb must be an integer in {VM_MEMORY_MB_RANGE}")

        network = vm.get("network", "none")
        if network not in VM_NETWORK_MODES:
            raise SpecError(f"vm.network must be one of {VM_NETWORK_MODES}")

        if not isinstance(vm.get("allow_emulation", False), bool):
            raise SpecError("vm.allow_emulation must be a boolean")

        if "ssh_port" in vm:
            if network == "none":
                raise SpecError(
                    'vm.ssh_port requires vm.network "user" (the loopback '
                    "port forward only exists in user-mode networking)")
            port = vm["ssh_port"]
            if (isinstance(port, bool) or not isinstance(port, int)
                    or not VM_PORT_RANGE[0] <= port <= VM_PORT_RANGE[1]):
                raise SpecError(f"vm.ssh_port must be an integer in {VM_PORT_RANGE}")

        if "ssh_user" in vm:
            user = vm["ssh_user"]
            if (not isinstance(user, str) or not user
                    or any(c.isspace() or ord(c) < 32 for c in user)):
                raise SpecError(
                    "vm.ssh_user must be a non-empty string without whitespace")
