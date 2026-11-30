"""Sandbox specification: loading, validation, defaults.

A spec is a JSON file (default name ``sandcastle.json``). Unknown keys are
rejected so mistakes fail fast instead of silently changing behavior.
"""
from __future__ import annotations

import json
import os

SPEC_FILENAME = "sandcastle.json"

DEFAULT_ENV_PASS = ("LANG", "LC_ALL", "TERM", "TZ")

NETWORK_MODES = ("off", "loopback")
MOUNT_MODES = ("ro", "rw")

# GPU passthrough vendors (ADR-010 AMD, ADR-012 NVIDIA) and profiles.
# Defined here (not in gpu.py) so spec validation never imports runtime
# modules.
GPU_VENDORS = ("amd", "nvidia")
GPU_PROFILES = ("compute", "full")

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
            Mount(m["host"], m["to"], m["mode"])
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
    def attribution_native(self) -> bool:
        """Opt-in native-code attribution via seccomp user-notify (ADR-011).

        GPU-style: default off; enabling it changes the supervision model
        (the workload runs as a supervised child instead of exec-as-pid-1).
        """
        return bool(self.raw.get("attribution", {}).get("native", False))

    @property
    def cache_dir(self) -> str:
        return os.path.join(self.workdir, ".sandcastle", "cache")

    @property
    def report_dir(self) -> str:
        return os.path.join(self.workdir, ".sandcastle")

    # -- validation ---------------------------------------------------------

    def _validate(self) -> None:
        if not isinstance(self.raw, dict):
            raise SpecError("spec must be a JSON object")
        allowed = {
            "version", "workdir", "network", "filesystem", "limits",
            "env", "offline", "gpu", "attribution",
        }
        unknown = set(self.raw) - allowed
        if unknown:
            raise SpecError(f"unknown spec key(s): {', '.join(sorted(unknown))}")

        if self.raw.get("version") != 1:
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
            if not isinstance(m["to"], str) or not m["to"].startswith("/"):
                raise SpecError(f"filesystem.mounts[{i}].to must be an absolute path inside the sandbox")
            # traversal: ".." segments would escape the new root via join
            if ".." in m["to"].split("/"):
                raise SpecError(f"filesystem.mounts[{i}].to must not contain '..'")
            for reserved in RESERVED_MOUNT_TARGETS:
                if m["to"] == reserved or m["to"].startswith(reserved + "/"):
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
            if not isinstance(value, int) or value < 0:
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
