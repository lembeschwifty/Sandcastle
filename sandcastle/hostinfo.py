"""Live host readings for the dashboard: load, memory, GPU, disk, machines.

Zero dependencies. Windows figures come from kernel32 through ctypes and
from one PowerShell query; Linux figures come from /proc and /sys. Nothing
here changes the host: every query is read-only.

Anything that cannot be read is reported as None (with a note where the
person can do something about it), never as a made-up zero.
"""
from __future__ import annotations

import collections
import glob
import json
import os
import platform
import re
import shutil
import subprocess
import threading
import time

FAST_INTERVAL = 2.0    # seconds between load samples
SLOW_INTERVAL = 15.0   # seconds between machine/GPU inventory queries
HISTORY = 150          # samples kept: five minutes at FAST_INTERVAL

# PowerShell, read-only. CIM classes are used instead of Get-Counter because
# counter names are translated on non-English Windows and class names are not.
_WINDOWS_QUERY = r"""
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [Text.Encoding]::UTF8
$out = @{ gpus = @(); gpu_percent = $null; gpu_memory_bytes = $null; vms = @(); hyperv = 'ok' }
try { $out.gpus = @(Get-CimInstance Win32_VideoController | ForEach-Object { [string]$_.Name }) } catch {}
try {
  $t = @{}
  Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUEngine | ForEach-Object {
    $k = ($_.Name -replace '^pid_\d+_', '')
    $t[$k] = [double]$t[$k] + [double]$_.UtilizationPercentage
  }
  if ($t.Count) { $out.gpu_percent = ($t.Values | Measure-Object -Maximum).Maximum }
} catch {}
try {
  $m = Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUAdapterMemory
  if ($m) { $out.gpu_memory_bytes = ($m | Measure-Object -Property DedicatedUsage -Sum).Sum }
} catch {}
if (Get-Command Get-VM -ErrorAction SilentlyContinue) {
  try {
    $out.vms = @(Get-VM | ForEach-Object { @{
      id = [string]$_.Id; name = [string]$_.Name; state = $_.State.ToString()
      vcpus = [int]$_.ProcessorCount; cpu_percent = [int]$_.CPUUsage
      memory_mb = [math]::Round([math]::Max([double]$_.MemoryAssigned, [double]$_.MemoryStartup) / 1MB)
      uptime_s = [math]::Round($_.Uptime.TotalSeconds) } })
  } catch { $out.hyperv = 'denied' }
} else { $out.hyperv = 'missing' }
$out | ConvertTo-Json -Depth 4 -Compress
"""

_HYPERV_NOTES = {
    "missing": "Hyper-V isn't turned on, so there are no Hyper-V machines "
               "to show.",
    "denied": "Hyper-V is on, but Windows won't let this account list its "
              "machines. Add the account to the Hyper-V Administrators "
              "group, then sign out and back in.",
}


def _run(argv: list, timeout: float, env: "dict | None" = None) -> bytes:
    """Run a query without a console window; returns stdout."""
    flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
    return subprocess.run(argv, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          timeout=timeout, env=env, check=False,
                          creationflags=flags).stdout


def _num(value):
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    return value


# -- parsing (pure, unit tested) --------------------------------------------

def parse_windows_query(raw: bytes) -> dict:
    """Turn the PowerShell JSON into {gpu, machines, notes}."""
    data = json.loads(raw.decode("utf-8-sig", "replace"))
    vms = data.get("vms") or []
    if isinstance(vms, dict):       # one-element arrays may be unwrapped
        vms = [vms]
    machines = []
    for vm in vms:
        state = str(vm.get("state") or "Unknown")
        machines.append({
            "id": "hyperv:" + str(vm.get("id")),
            "name": str(vm.get("name") or "Unnamed"),
            "kind": "Hyper-V",
            "running": state.lower() == "running",
            "state": "Stopped" if state.lower() == "off" else state,
            "vcpus": _num(vm.get("vcpus")),
            "memory_mb": _num(vm.get("memory_mb")),
            "cpu_percent": _num(vm.get("cpu_percent")),
            "uptime_s": _num(vm.get("uptime_s")),
        })
    gpus = data.get("gpus") or []
    if isinstance(gpus, str):
        gpus = [gpus]
    percent = _num(data.get("gpu_percent"))
    note = _HYPERV_NOTES.get(data.get("hyperv"))
    return {
        "gpu": {"names": [str(g) for g in gpus],
                "percent": None if percent is None else
                max(0.0, min(100.0, float(percent))),
                "memory_used": _num(data.get("gpu_memory_bytes")),
                "memory_total": None},
        "machines": machines,
        "notes": [note] if note else [],
    }


def parse_wsl_list(raw: bytes) -> list:
    """Parse `wsl --list --verbose`, which is UTF-16 on most versions."""
    text = raw.decode("utf-16-le" if b"\x00" in raw else "utf-8", "replace")
    machines = []
    for line in text.replace("\ufeff", "").splitlines():
        m = re.match(r"^[\s*]*(\S.*?)\s{2,}(\S+)\s+([12])\s*$", line)
        if not m:
            continue
        name, state, version = m.groups()
        machines.append({
            "id": "wsl:" + name, "name": name, "kind": "WSL " + version,
            "running": state.lower() == "running", "state": state,
            "vcpus": None, "memory_mb": None, "cpu_percent": None,
            "uptime_s": None,
        })
    return machines


def parse_proc_stat(text: str) -> tuple:
    """First line of /proc/stat -> (busy, total) jiffies."""
    fields = [int(x) for x in text.splitlines()[0].split()[1:9]]
    idle = fields[3] + fields[4]
    return sum(fields) - idle, sum(fields)


def parse_meminfo(text: str) -> tuple:
    """/proc/meminfo -> (used, total) bytes."""
    kb = {m.group(1): int(m.group(2)) for m in
          re.finditer(r"^(\w+):\s+(\d+) kB", text, re.M)}
    total = kb["MemTotal"]
    return (total - kb.get("MemAvailable", kb["MemFree"])) * 1024, total * 1024


# -- Windows ----------------------------------------------------------------

class _WindowsSource:
    def __init__(self) -> None:
        import ctypes
        self._ct = ctypes
        self._k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        self._k32.GetTickCount64.restype = ctypes.c_ulonglong

        class MemoryStatus(ctypes.Structure):
            _fields_ = [("length", ctypes.c_ulong), ("load", ctypes.c_ulong)
                        ] + [(n, ctypes.c_ulonglong) for n in (
                            "total", "avail", "page_total", "page_avail",
                            "virt_total", "virt_avail", "ext_avail")]
        self._memory_status = MemoryStatus

    def cpu_times(self) -> tuple:
        ull = self._ct.c_ulonglong
        idle, kernel, user = ull(), ull(), ull()
        ref = self._ct.byref
        if not self._k32.GetSystemTimes(ref(idle), ref(kernel), ref(user)):
            raise OSError("GetSystemTimes failed")
        total = kernel.value + user.value    # kernel time includes idle
        return total - idle.value, total

    def memory(self) -> tuple:
        status = self._memory_status()
        status.length = self._ct.sizeof(status)
        if not self._k32.GlobalMemoryStatusEx(self._ct.byref(status)):
            raise OSError("GlobalMemoryStatusEx failed")
        return status.total - status.avail, status.total

    def uptime(self) -> float:
        return self._k32.GetTickCount64() / 1000.0

    def cpu_name(self) -> str:
        import winreg
        key = r"HARDWARE\DESCRIPTION\System\CentralProcessor\0"
        with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, key) as handle:
            return str(winreg.QueryValueEx(
                handle, "ProcessorNameString")[0]).strip()

    def disk_root(self) -> str:
        return os.environ.get("SystemDrive", "C:") + "\\"

    def gpu_fast(self):
        return None     # only the slow query knows

    def inventory(self) -> dict:
        try:
            result = parse_windows_query(_run(
                ["powershell.exe", "-NoLogo", "-NoProfile",
                 "-NonInteractive", "-Command", _WINDOWS_QUERY], 40))
        except (OSError, ValueError, AttributeError,
                subprocess.SubprocessError):
            result = {"gpu": None, "machines": [],
                      "notes": ["Windows didn't answer the machine query. "
                                "Sandcastle will keep trying."]}
        if shutil.which("wsl.exe"):
            try:
                result["machines"] += parse_wsl_list(
                    _run(["wsl.exe", "--list", "--verbose"], 20))
            except (OSError, subprocess.SubprocessError):
                pass
        return result


# -- Linux ------------------------------------------------------------------

def _read(path: str) -> str:
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        return fh.read()


class _LinuxSource:
    def cpu_times(self) -> tuple:
        return parse_proc_stat(_read("/proc/stat"))

    def memory(self) -> tuple:
        return parse_meminfo(_read("/proc/meminfo"))

    def uptime(self) -> float:
        return float(_read("/proc/uptime").split()[0])

    def cpu_name(self) -> str:
        m = re.search(r"^model name\s*:\s*(.+)$", _read("/proc/cpuinfo"),
                      re.M)
        return m.group(1) if m else platform.machine()

    def disk_root(self) -> str:
        return "/"

    def gpu_fast(self):
        """amdgpu publishes load and VRAM in sysfs; other drivers don't."""
        for path in sorted(glob.glob(
                "/sys/class/drm/card*/device/gpu_busy_percent")):
            base = os.path.dirname(path)
            try:
                return {"names": ["AMD GPU"],
                        "percent": float(_read(path)),
                        "memory_used": int(_read(base + "/mem_info_vram_used")),
                        "memory_total": int(
                            _read(base + "/mem_info_vram_total"))}
            except (OSError, ValueError):
                continue
        return None

    def inventory(self) -> dict:
        return {"gpu": None, "machines": [],
                "notes": ["Sandcastle can't list virtual machines on Linux "
                          "yet."]}


def _default_source():
    system = platform.system()
    if system == "Windows":
        return _WindowsSource()
    if system == "Linux":
        return _LinuxSource()
    return None


# -- monitor ----------------------------------------------------------------

class HostMonitor:
    """Samples the host in the background; snapshot() is always instant."""

    def __init__(self, source=None, start: bool = True) -> None:
        self._source = source if source is not None else _default_source()
        self._lock = threading.Lock()
        self._history = {k: collections.deque(maxlen=HISTORY)
                         for k in ("cpu", "memory", "gpu")}
        self._now: dict = {}
        self._inventory = {"gpu": None, "machines": [], "notes": [],
                           "ready": False}
        self._last_cpu = None
        self._static = {
            "name": platform.node() or "This computer",
            "os": " ".join(x for x in (platform.system(),
                                       platform.release()) if x),
            "cpu_name": self._try("cpu_name"),
            "cpu_count": os.cpu_count(),
        }
        if start and self._source is not None:
            for loop, wait in ((self.sample, FAST_INTERVAL),
                               (self.refresh_inventory, SLOW_INTERVAL)):
                threading.Thread(target=self._forever, args=(loop, wait),
                                 daemon=True).start()

    @staticmethod
    def _forever(step, wait) -> None:
        while True:
            step()
            time.sleep(wait)

    def _try(self, name):
        try:
            return getattr(self._source, name)()
        except Exception:  # one unreadable figure must not stop the rest
            return None

    def sample(self) -> None:
        cpu = None
        times = self._try("cpu_times")
        if times and self._last_cpu and times[1] > self._last_cpu[1]:
            cpu = 100.0 * ((times[0] - self._last_cpu[0])
                           / (times[1] - self._last_cpu[1]))
            cpu = round(max(0.0, min(100.0, cpu)), 1)
        self._last_cpu = times
        memory = self._try("memory")
        gpu_fast = self._try("gpu_fast")
        try:
            disk = shutil.disk_usage(self._source.disk_root())
        except Exception:
            disk = None
        uptime = self._try("uptime")
        with self._lock:
            gpu = gpu_fast or self._inventory["gpu"]
            self._now = {
                "cpu_percent": cpu,
                "memory": memory and {"used": memory[0], "total": memory[1]},
                "gpu": gpu,
                "disk": disk and {"used": disk.used, "total": disk.total},
                "uptime_s": uptime and round(uptime),
            }
            self._history["cpu"].append(cpu)
            self._history["memory"].append(
                round(100.0 * memory[0] / memory[1], 1) if memory else None)
            self._history["gpu"].append(gpu["percent"] if gpu else None)

    def refresh_inventory(self) -> None:
        found = self._try("inventory")
        if found is not None:
            with self._lock:
                self._inventory = dict(found, ready=True)

    def snapshot(self) -> dict:
        with self._lock:
            return {
                "host": dict(self._static, **self._now),
                "history": {"interval_s": FAST_INTERVAL,
                            **{k: list(v) for k, v in self._history.items()}},
                "machines": list(self._inventory["machines"]),
                "machine_notes": list(self._inventory["notes"]),
                "machines_ready": (self._inventory["ready"]
                                   or self._source is None),
            }
