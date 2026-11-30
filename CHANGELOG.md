# Changelog

All notable changes to SandCastle are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project uses
semantic versioning.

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
