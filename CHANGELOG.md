# Changelog

All notable changes to SandCastle are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project uses
semantic versioning.

## [Unreleased] — a wider moat (ADR-017)

### Security
- A sandboxed program could make the **next** run expose any host folder, by
  leaving a symlink at `.sandcastle/cache` or in place of an extra mount
  folder in the workdir.
- A `json.py` left in the workdir could run on the host when Sandcastle was
  started from there.
- A sandbox started by root could change kernel settings and escape.
- The package cache and manifest could be forged, the attempt report erased,
  and a spec in a subfolder moved aside.
- VMs with `network: "user"` could reach services on the host's 127.0.0.1.
- Added layers: no capabilities, a socket allowlist, no terminal input
  injection, read-only kernel settings and sandbox root.

### Changed
- The package cache and report moved to `~/.local/state/sandcastle`. **Run
  `fetch` again**; the old cache is ignored.
- Sharing Sandcastle's own folder or your whole home folder is refused.
  `init` makes a `workspace/` folder when needed.
- VM `network: "user"` now carries only the ssh login. Use `"internet"` for
  the old behaviour.
- VMs are refused without KVM unless `vm.allow_emulation` is true, because
  software emulation is not a security boundary.
- CI runs the real sandbox tests instead of skipping them.

## [Unreleased] — beach dashboard (ADR-016)

### Added
- `sandcastle desktop` and `Sandcastle.cmd`: the dashboard in its own
  window, with nothing to install beyond Python.
- Live overview: processor, memory, graphics and disk load with five
  minutes of history, and (Windows) Hyper-V machines and WSL distributions.
- View-only sharing on the local network (ADR-016): `ui --lan`, on by
  default in `desktop`, or from the Sharing page. Separate server, QR or
  code pairing, rate-limited.
- The Run page says so when this computer can't run sandboxes (they need
  Linux) instead of failing after the click.
- The opt-in VM (ADR-013) has its own page in the new design and appears on
  the overview as one more sandcastle.

### Changed
- The dashboard has a new responsive beach interface in light and dark:
  the sky follows the clock and the tide follows processor load. It holds
  still in the background and when the system asks for reduced motion.

### Fixed
- Opening the VM console on a host without unix sockets, or after the
  hypervisor's socket went away, returns a clear error.
- The startup link could go missing: the host probes captured standard
  output for the whole process while they ran.
- Any run whose spec lists extra folders (`filesystem.mounts`) crashed
  before starting; it now mounts them.
- The session token is no longer written to the request log.
- A malformed line in `network-attempts.jsonl`, which the workload can
  write to, no longer breaks the report.

## [Unreleased] — League of Robots review fixes (ADR-015)

### Fixed
- **seccomp x32 ABI bypass (High)**: the arch gate passes x32 binaries and
  every deny was an exact JEQ, so `nr | 0x40000000` returned ALLOW (proven
  with a BPF interpreter). The filter now JSETs the x32 bit to
  KILL_PROCESS; new interpreter-based unit tests assert x32
  mount/bpf/ptrace/socket are killed (`tests/unit/test_seccomp.py`).
- **mknod/mknodat/io_uring_setup now denied (High)**: the workload is uid 0
  with CAP_MKNOD in the userns; device-node creation and io_uring setup are
  in `default_denied()` (all sandbox setup mknods happen pre-filter).
- **Spec tampering via the rw workdir closed (Critical)**: the run-spec
  snapshot is written into the private mkdtemp stage dir (not the workdir),
  and the launcher re-binds the original spec file and the offline cache
  READ-ONLY over their `/work` paths (`SANDCASTLE_SPEC_FILE`). `verify-cache`
  now also flags cache files not in the manifest and non-regular entries
  (symlinks). New SANDBOX_ONLY integration tests cover mount visibility,
  spec read-only, cache read-only.
- **Mount bind target fixed (High)**: `launch.py` bound spec mounts to
  `os.path.join(root, m.to)` — absolute `to` discarded the root and bound
  the HOST path pre-pivot. Now `root + to.lstrip("/")`; mount targets are
  normalized (`posixpath.normpath`), `/` and leading `//` rejected, and
  `version`/limits reject booleans.
- **Fetch gate option injection closed (High)**: package strings reached
  the pip/npm argv where options parse anywhere (a demonstrated
  `--index-url=http://attacker/...` "package" redirected downloads into the
  hash manifest). `depcache` now validates plain registry names per tool,
  pins pip's `--index-url` to pypi.org, and rejects the rest as
  DownloadError (exit 1, not a gate denial). A missing npm binary is now a
  DownloadError instead of a gate denial (exit 77).
- **Release integrity**: `tests/smoke_exe.py` asserts the exe's `--version`
  equals the package `__version__`, so a stale binary fails the smoke.
- The seccomp BPF builder tests now run on any x86_64 host (arch gate is
  case-insensitive: Windows reports `AMD64`), so the filter bytes are
  verified on Windows CI too.

## [0.5.0] - 2026-12-10 — installable executables (ADR-014, docs/packaging-plan.md)

### Added
- Frozen-executable support (ADR-014): `sandcastle/_frozen.py` re-exec
  helpers; hidden CLI entry points `__probe`/`__launch`/`__mknod` (frozen
  exes cannot do `python -m`); web-UI run execs and `fetch`'s pip call go
  through `_frozen.cli_argv`/`pip_argv` (frozen: system python3 from PATH
  for pip, clean error when none). `sandcastle.spec` (PyInstaller onefile,
  web assets + sitecustomize bundled, console=True),
  `.github/workflows/build.yml` (build matrix ubuntu x86_64/arm64 +
  windows-latest, pinned CPython 3.12 + pyinstaller==6.22.3 — the
  ADR-007-gated build tool; approval recorded: approved_by="the mission
  owner" (Dec 2026, this session); URL review: PyPI project page — and a
  smoke job),
  `tests/smoke_exe.py` (per-OS smoke: version, probes without traceback,
  vm fail-fast, ui boot + token checks, Linux real sandboxed run /
  Windows clean "No verified driver" exit 2). New
  `tests/unit/test_frozen.py` covers the shims.
- Released as installable executables (GitHub Releases, tag v0.5.0):
  `sandcastle-linux-x86_64`, `sandcastle-linux-aarch64`,
  `sandcastle-windows-x86_64.exe` + SHA256SUMS. Unsigned v1 (SmartScreen
  warning on Windows until a signing cert is bought — owner decision).
- Plan for a non-browser UI added: `docs/tui-plan.md` (`sandcastle tui`,
  stdlib curses, zero new dependencies; ssh/mobile story; Windows exe
  fails fast there until a gated windows-curses wheel is approved).
- User documentation: `docs/user-guide.md` — how SandCastle works, install
  (source + release executables), web-console view-by-view reference,
  CLI reference with exit codes, spec keys, practical examples, and
  troubleshooting; linked from the README, with an animated 10,000 ft
  overview (`docs/img/sandcastle-overview.gif`, made with gif-studio).

## [0.4.0] - 2026-12-07

### Added
- Opt-in VM boundary (ADR-013): a new `vm` spec section plus a
  `sandcastle vm start|stop|status|console|ssh` command family. A VM is a
  real hypervisor-backed guest running ON THE HOST (not inside a sandbox),
  giving a hardware kernel boundary between guest and host that a user or
  an agent can log into for interactive testing and analysis — via the
  serial console (`vm console`, unix socket, Ctrl-] detaches) or via ssh
  through a loopback-only forward (`vm ssh [-- cmd]`, hostfwd
  127.0.0.1:port -> guest:22).
- Spec key `vm` (strictly validated, default off): `enabled`,
  `hypervisor` (`auto`/`qemu`), `image` (required when enabled; optional
  `kernel`/`initrd`/`append` for direct kernel boot), `cpus`,
  `memory_mb`, `network` (`none` default, `user` = QEMU user-mode NAT —
  guest egress through the host, a documented trust decision), `ssh_port`
  (only with `network: user`, 1024-65535, checked free before launch),
  `ssh_user`. Unknown keys, bad ranges, and `ssh_port` without `user`
  network are rejected fail-fast, like every other spec key.
- Hypervisor handling mirrors the `unshare` pattern (ADR-002): an external
  system binary per host arch, looked up on PATH, never a new Python
  dependency. QEMU is the first entry; a registry makes adding
  Firecracker/gVisor later a small change. KVM vs TCG is probed per run by
  opening /dev/kvm read-write (never assumed); startup is fail-closed —
  the hypervisor must create its console socket or the child is killed
  and the run exits 2 with the log tail.
- VM state (pid + full argv, console socket, hypervisor log) lives under
  `~/.local/state/sandcastle/vm/<sha256(spec path)>` (override:
  `SANDCASTLE_VM_STATE_DIR`), deliberately OUTSIDE the workdir: the
  workdir is writable at /work inside sandboxes and a sandboxed workload
  must never reach the VM console socket or pid state. `vm stop` signals
  only a pid whose /proc cmdline equals the recorded argv (tamper guard),
  SIGTERM escalating to SIGKILL, idempotent. No host filesystem sharing
  with the guest in this version (files move via ssh/scp or the console).
- `probes` gains two host-side probes, `kvm` and `vm-hypervisor` (16 total;
  PASS/WARN like the GPU probes, never failing the run; vm specs fail fast
  with a clean one-line error instead).
- Exit codes: `vm status` returns 0 running / 1 not running / 2 on error;
  `vm stop` is 0 when there is nothing to stop and 1 if it refused to
  signal a mismatched pid.
- Tests: 34 new (vm unit tests drive the full lifecycle against a stub
  hypervisor process — start/status/stop, double-start, port-in-use,
  tamper refusal, SIGTERM->SIGKILL escalation, console pump, argv
  construction; spec validation; CLI integration paths; a live-boot test
  that skips honestly unless SANDCASTLE_TEST_VM_IMAGE is set).
- Console (`sandcastle ui`): new **VM** view — start/stop/status card, the
  ssh command, and a live serial-console panel (SSE base64 stream for
  output, POSTed text for input, Ctrl-C/Detach buttons) backed by a
  shared server-side console session; the dashboard gains a VM card and
  quick action. All endpoints keep the existing token + Host-header
  posture; start/stop go through the same `sandcastle.vm` code path as
  the CLI. The spec editor preserves an existing `vm` section as-is when
  saving. New web API tests cover auth, fail-fast 400s, and (on hosts
  with AF_UNIX) the full start → console echo → stop lifecycle against a
  stub hypervisor.
- Portability (packaging milestone 1, docs/packaging-plan.md): the package
  now IMPORTS on Windows and other non-Linux hosts — the Linux-only stdlib
  imports (`fcntl`, `resource`) are guarded and the raw-libc `ctypes`
  bindings in seccomp/mounts load lazily on first use (raising a clean
  `OSError(ENOSYS)` where the syscalls cannot exist). The CLI, `ui`,
  `probes`, `vm`, `fetch`/`verify-cache`/`report` all run on Windows;
  `run`/`shell` fail fast with the existing clean "No verified driver"
  error (exit 2). The full test suite runs green on Windows (260 tests;
  Linux-only tests skip with a stated reason via SANDBOX_ONLY/LINUX_ONLY in
  tests/helpers.py); new tests/unit/test_portability.py locks the contract.
- Console is now mobile-friendly (320–414px phones, touch): no horizontal
  page scroll (wrapping chips/lists/tables, full-width command rows,
  header wraps), 44px tap targets and touch-action on coarse pointers,
  16px inputs on touch (no iOS focus-zoom), sticky nav, hover effects
  gated to hover-capable pointers, safe-area insets, AA-passing contrast,
  and the VM serial console resyncs on SSE reconnect (onopen clear),
  decodes multibyte output stream-safely (TextDecoder), autoscrolls only
  near the bottom, and sends input via a form submit (IME-safe Enter).
  Run output autoscrolls; Enter runs the command. Reviewed by a dedicated
  audit pass (16 findings, all fixed and re-verified).

### Fixed
- Console: the page rendered unstyled with dead JS in a real browser —
  subresource requests for `/style.css`/`/app.js` cannot carry the
  `?token=` query, and the server token-gated every request, so both
  returned 403. The asset subresources (public repo code, no secrets)
  are now exempt from the token requirement but still Host-header
  checked; the page (`/`, `/index.html`) and every API call remain
  token-gated (ADR-009 posture unchanged). Regression tests cover both
  directions.

### Known limitations
- Live VM boots are verified only by the opt-in integration test: the
  build host has no hypervisor/KVM/guest image. Everything else is
  unit-tested; the guest image must provide a serial-console login and,
  for `vm ssh`, an ssh server with your key.

## [0.3.0] - 2026-11-29

### Added
- NVIDIA GPU passthrough (ADR-012), mirroring the AMD design (ADR-010):
  the `gpu` spec key now accepts `amd` and/or `nvidia`, each `true`,
  `false`, or an object with an optional `profile` (`"compute"` default,
  `"full"` for graphics). NVIDIA `compute` exposes `/dev/nvidiactl`,
  every `/dev/nvidia[0-9]*`, and `/dev/nvidia-uvm` (plus
  `nvidia-uvm-tools` when present); `full` adds `/dev/nvidia-modeset`.
  NVIDIA's device majors are assigned dynamically at module load; both
  exposure strategies (mknod on tmpfs /dev, else host bind) read
  major/minor from the host nodes at run time, so dynamic majors are
  handled by construction. A missing `/dev/nvidia-uvm` fails fast with
  the host-side fix (the module loads on first CUDA use; run a CUDA
  workload once or `nvidia-modprobe -u -c=0`) instead of failing deep
  inside libcuda. The DMA tradeoff and guidance are identical to AMD
  (owner sign-off: same condition; GPU on means trusted code only).
- `probes` gains a `gpu-nvidia` probe (14 total; WARN when no NVIDIA GPU
  is present, never fails the run).
- The bind strategy now maps a device group only when the nodes are not
  world-open (NVIDIA ships 0666 root:root, so no `--map-group` there),
  and fails fast with a clear message when the requested devices span
  more than one distinct restricted group (unshare maps one group per
  run; run one vendor at a time on such hosts, or use the mknod
  strategy). Non-GPU specs are byte-identical to before.
- Console: the spec editor gains a second GPU toggle + profile select
  (NVIDIA, ADR-012); the GPU card lists every enabled vendor.

### Fixed
- `sandcastle.__version__` was still `0.2.0` after the 0.2.1 release;
  it now tracks the release version (0.3.0).

## [0.2.1] - 2026-11-29

### Added
- Native-code attribution via seccomp user-notification (ADR-011),
  opt-in per spec, default off: `"attribution": {"native": true}`.
  When enabled, blocked `socket()` calls from ANY code (native binaries
  included, not just Python) suspend in the kernel, the in-sandbox
  supervisor attributes the attempt to the exact executable
  (`/proc/<pid>/exe` + argv) and writes the same-schema jsonl report
  entry (`kind: "socket-create"`, origin suffixed `(native)`), then the
  call is denied with EPERM. Deny-only: the supervisor never CONTINUEs a
  syscall, so the seccomp TOCTOU race cannot occur. The supervisor runs
  as pid 1 (workload as a supervised child) with a keep-alive loop
  (200 ms poll, listener-fd health check each cycle, owner requirement:
  no domino effect on supervisor faults) and fail-closed semantics:
  any fault kills the workload and exits 125. If the supervisor itself
  dies the kernel fails pending notifications with ENOSYS: attribution
  is lost, lockdown never is. Host-side fail-fast: the driver verifies
  real seccomp(2) NEW_LISTENER capability before launch (fork-based
  check, not a version guess) and exits with an actionable `DriverError`
  otherwise. The `probes` command gains a `user-notif` probe (PASS/WARN,
  never fails the run). Console spec editor gains the attribution
  toggle. The in-sandbox supervisor also reaps orphaned grandchildren
  (waitpid drain loop), so reparented workload children cannot
  accumulate as zombies. Tests: 46 new (164 total); the live
  attributed-run tests skip
  honestly with a stated reason on hosts whose sandbox blocks seccomp(2)
  (observed: this build host; expected PASS on GitHub Actions runners).

## [0.2.0] - 2026-11-28

### Added
- AMD GPU support (ADR-010), opt-in per spec, default off:
  `"gpu": {"amd": {"profile": "compute" | "full"}}`. `compute` exposes
  `/dev/kfd` + render nodes (ROCm/HIP/OpenCL); `full` adds `/dev/dri/card*`
  (Vulkan/GL). Two exposure strategies probed per run: mknod on the
  sandbox tmpfs when the host allows it, else host-node bind with a
  `--map-group` GPU-device-group mapping (util-linux 2.38+). GPU requests
  are validated host-side and fail fast (exit 2, clean one-line error)
  when no AMD GPU is present. The `probes` command gains a `gpu-amd`
  probe with a WARN status that never fails the run; the console spec
  editor, dashboard and probe badges surface GPU state. Non-GPU specs are behavior-identical:
  same flags, mounts, and seccomp filter. Known, documented tradeoff:
  GPU DMA can reach host memory (network and filesystem boundaries are
  unaffected); GPU on is for trusted workloads only. No `/sys` bind in
  this version.
- CLI: driver/GPU errors now print a clean one-line message (exit 2)
  instead of a traceback.

### Fixed
- Console API: `POST /api/spec` with a missing or non-object `spec` key
  now returns a clean JSON 400 instead of crashing the request thread
  (unhandled `TypeError` reached `Spec.__init__`; connection reset was
  observed before the fix). `Spec._validate` now also rejects non-object
  specs with `SpecError` (defense in depth), and regression tests cover
  missing keys on all POST endpoints.
- Console: bodyless POSTs to `POST /api/spec` return the same clean 400
  (previously a crash path of the same bug).

### Changed
- BREAKING: the `doctor` command is renamed to `probes` to match what it
  does (capability probes of the host), module
  `sandcastle.doctor` → `sandcastle.probes`, hard rename with no alias
  (owner decision, before the 0.2.0 tag). The console follows: the
  overview payload key `doctor` becomes `probes` and `POST /api/doctor`
  becomes `POST /api/probes`.
- Console nav: the first view is now labeled "Dashboard" (was
  "Overview"); the internal view id, JS keys, and `/api/overview`
  endpoint are unchanged for API stability.

## [0.1.0] - 2026-11-27

Initial release.

### Added
- Locked-down Linux sandboxes via user/mount/pid/net/ipc/uts namespaces,
  unprivileged, with a three-layer network lockdown: network namespace
  (loopback only), hand-built seccomp-BPF filter (AF_INET/AF_INET6/
  AF_PACKET/AF_NETLINK socket() -> EPERM, plus namespace/mount/privilege
  syscalls denied), and a Python sitecustomize tripwire that records every
  blocked attempt with its origin file to network-attempts.jsonl.
- Filesystem isolation: tmpfs root, recursive read-only binds
  (mount_setattr with AT_RECURSIVE so submounts stay read-only), fresh
  /proc, /dev, /tmp, writable workdir at /work, read-only dependency
  cache at /var/cache/sandcastle, pivot_root with the host root detached.
- `sandcastle init/run/shell/report/doctor` commands; specs validated
  strictly (unknown keys, mount traversal, reserved targets rejected);
  rlimit-based resource limits; strict network mode (exit 78 on any
  attempt); loopback network mode (127.x only).
- Pre-Build Dependency Gate: `sandcastle fetch` (pip/npm, host-side only,
  requires recorded owner approval, exit 77 without it), sha256 manifest
  + scrutiny record, tamper detection via `verify-cache`, offline
  pip/npm inside sandboxes.
- SandCastle Console (`sandcastle ui`): zero-dependency local web
  dashboard (stdlib http.server + hand-written HTML/CSS/JS), loopback
  only, per-launch session token, Host-header validation; overview/
  doctor, spec editor, run console, reports, fetch gate.
- Doctor: 11 host probes (namespaces, tmpfs, proc, mknod with
  documented read-only /dev fallback, pivot_root, devpts, loopback,
  egress, seccomp, rlimits).
- 65 tests (1 honest skip on hosts that forbid package operations).

### Security
- Download failures are distinct from gate denials (DownloadError vs
  GateError; exit 1 vs 77).
- Whitespace-only --approved-by values are rejected by the gate.

### Known limitations
- Linux-only in v0.1 (macOS/Windows drivers planned for v2 with hardware
  testing); shared-kernel containment (not kernel 0-day defense);
  non-Python socket() attempts blocked but unattributed until seccomp
  USER_NOTIF (v2).
