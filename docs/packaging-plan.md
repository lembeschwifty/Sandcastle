# Installable executables — plan (Windows + Linux)

Goal: ship `sandcastle` as a downloadable, double-clickable executable per
platform, built from this zero-dependency codebase. This plan becomes
ADR-014 in `docs/architecture.md` once the owner accepts it.

## 1. Honest per-platform scope

| Feature | Linux exe | Windows exe |
|---|---|---|
| `run` / `shell` sandbox (namespaces + seccomp) | full | **not available** — clean one-line error, exit 2 (the AppContainer/Seatbelt drivers are v2, shipped only after real hardware testing per the standing order "no untested code presented as working") |
| `probes` | full | runs; namespace probes FAIL with explanation, `kvm`/`vm-hypervisor` WARN — never a crash |
| `ui` web dashboard | full | full (incl. the VM card) |
| `vm start/stop/status/console/ssh` | full (KVM or TCG) | trusted guests only, with `vm.allow_emulation` (no KVM on Windows; ADR-017); console attach needs AF_UNIX — supported on Windows 10+, flagged for hardware verification |
| `fetch` / `verify-cache` / `report` | full | full |

The Windows exe never pretends the sandbox works there; `get_driver()`
already raises a clean `DriverError` on non-Linux hosts.

## 2. Code prerequisite: import-safe on Windows

Today the package cannot even be *imported* on Windows:

- `sandcastle/notify.py` does `import fcntl` at module level
- `sandcastle/seccomp.py` and `sandcastle/mounts.py` do
  `ctypes.CDLL(None)` at module level
- `sandcastle/drivers/__init__.py` imports `notify` at module level

Fix: make those Linux-only imports lazy/guarded (e.g. a `_libc()` accessor
loaded on first use, `fcntl` imported inside the functions that need it).
`vm.py` is already portable. After this, the full unit suite runs on
Windows too, and `python -m sandcastle` works everywhere with per-command
fail-fast on unsupported platforms.

Entry point for the exe: the existing `sandcastle/__main__.py`
(`from .cli import main`) — the frozen binary behaves exactly like
`python -m sandcastle`.

## 3. Packager: PyInstaller onefile (decision to record)

- **PyInstaller `--onefile`**, built per OS in CI (a binary is not
  cross-platform). Pinned CPython 3.12 for reproducible builds.
- Resources: `--add-data sandcastle/resources/web:sandcastle/resources/web`
  so `sandcastle ui` serves the dashboard from the frozen binary.
- **Dependency gate (ADR-007):** PyInstaller is a third-party download.
  Before fetching it, the owner's approval must be recorded
  (`pip install pyinstaller` with `--approved-by "<owner>"` semantics /
  scrutiny record), exactly like any other build-phase dependency.
  Alternative packagers (Nuitka) pass through the same gate.
- **Not bundled:** util-linux `unshare` (a Linux system tool, present on
  distros) and QEMU (user-installed; the `vm-hypervisor` probe reports it
  and `vm start` fails fast with an actionable message when absent).
  Bundling QEMU raises size/licensing questions — out of scope for v1.
- onefile ≈ 15–25 MB, extracts to a temp dir at startup; acceptable.
  onedir is the fallback if startup time matters.

## 4. Build & CI (`.github/workflows/`)

New `build` job, matrix: `ubuntu-latest` (x86_64), `ubuntu-24.04-arm`
(aarch64), `windows-latest` (x86_64). Steps: checkout → setup-python 3.12
→ gated `pip install pyinstaller` → `pyinstaller` with a checked-in
`sandcastle.spec` → upload artifact.

New `smoke` job per OS running the produced exe:

- `sandcastle --version`
- `sandcastle probes` — must exit 0/1 with PASS/WARN/FAIL lines, no traceback
- `sandcastle ui` boots; `GET /?token=…` → 200, `/api/spec` with token → 200
- `sandcastle vm status` → exit 1 (enabled, not running) / clean exit 2 without a vm section
- Linux only: `sandcastle run -- echo ok` inside a real sandbox → exit 0
- Windows only: `sandcastle run -- echo ok` → exit 2 with the clean
  "Linux-only" message (assert no traceback)

## 5. Distribution

- GitHub Releases per milestone (v0.5.0): `sandcastle-linux-x86_64`,
  `sandcastle-linux-aarch64`, `sandcastle-windows-x86_64.exe`, plus
  `SHA256SUMS`.
- Install docs: Linux — `chmod +x`, move to PATH. Windows — download and
  run; SmartScreen shows a warning until the binary is code-signed
  (signing certificate is an owner decision with real cost — deferred,
  documented in the release notes).
- Optional later: winget/Chocolatey manifests, snap, sigstore signing.

## 6. Risks / honest limits

- PyInstaller + raw `ctypes` syscalls (seccomp/mounts): the Linux smoke
  test (`run -- echo ok`) proves the frozen binary still installs the
  seccomp filter and pivots root; if freezing breaks `CDLL(None)`, fall
  back to loading libc by name via `ctypes.util.find_library`.
- Windows VM console over AF_UNIX needs one real-hardware verification
  pass (QEMU-for-Windows chardev `unix:` + Python AF_UNIX); until then
  the UI shows the ssh path as primary and console errors are clean.
- TCG-only on Windows means slow guest boot — documented, not hidden.
- The exe embeds a Python interpreter; its own attack surface is the
  same as the source (stdlib only) — ADR-001 unchanged.

## 7. Milestones

1. **DONE** — Import-safe refactor + Windows-runnable unit tests: all modules
   import on Windows; `fcntl`/`resource` guarded, libc bindings lazy in
   `seccomp.py`/`mounts.py`, dead `CDLL(None)` removed from `notify.py`,
   `notify.capable()` returns False without `os.fork`. CLI works on Windows
   (`--version`, `vm …`, `ui`, `probes`, `fetch`…); `run`/`shell` exit 2
   with the clean one-line driver error. Full suite green on Windows
   (253 tests, honest skips), contract locked by
   `tests/unit/test_portability.py`.
2. **DONE** — ADR-014 recorded; frozen re-exec shims landed
   (`sandcastle/_frozen.py`, hidden `__probe`/`__launch`/`__mknod` entry
   points, `_frozen.cli_argv`/`pip_argv`); `sandcastle.spec` + root
   `sandcastle_entry.py` (frozen scripts can't do relative imports);
   `.github/workflows/build.yml`; `tests/smoke_exe.py`. PyInstaller
   6.22.3 installed under the ADR-007 gate with recorded approval
   (approved_by="the mission owner", Dec 2026). Windows exe built and
   smoke-tested on the build host: `SMOKE PASS` (9/9 checks).
   `AMD64` added to the VM arch map so the Windows exe finds
   `qemu-system-x86_64.exe` via PATHEXT.
3. **PARTIAL** — local Windows build + smoke green (274 unit/integration
   tests green too). CI matrix (ubuntu x86_64/arm64 + windows) runs on
   push; Linux smoke adds the real sandboxed `run -- echo` check.
4. v0.5.0 release with Releases artifacts + SHA256SUMS + install docs —
   needs push authorization; not done locally.
