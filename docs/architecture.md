# SandCastle Architecture — Decision Record

> Rebuilt Nov 27, 2026 after the build environment reset destroyed the
> original docs; content and decisions unchanged, wording reconstructed
> from the mission record. ADR numbering preserved.

## ADR-001: Zero third-party dependencies

SandCastle uses only the Python 3 stdlib plus raw kernel interfaces via
`ctypes`. No pip/apt packages, no setuid helpers, no daemon. Rationale:
the tool whose job is lockdown cannot itself widen the attack surface;
also keeps the Pre-Build Dependency Gate trivially satisfied (nothing to
scrutinize).

**Decision:** stdlib + ctypes only. Status: accepted.

## ADR-002: Unprivileged namespaces via util-linux unshare

The sandbox is created by re-exec'ing through `unshare` with user, mount,
pid, net, ipc, and uts namespaces (`--map-root-user`). No root, no
setuid binary. The LinuxDriver builds a run-spec with absolutized paths
and launches `sandcastle.launch` as stage 2 inside the namespaces.

**Decision:** unshare + two-stage launch. Status: accepted.

## ADR-003: Three-layer network lockdown

Layer 1: a fresh network namespace containing only loopback — no route
out exists. Layer 2: hand-built seccomp-BPF denying `socket()` for
AF_INET/AF_INET6/AF_PACKET/AF_NETLINK (EPERM) plus namespace/mount/
privilege syscalls, `clone3` → ENOSYS, `clone` with CLONE_NEW* → EPERM,
unknown arch → KILL_PROCESS. Layer 3: a `sitecustomize` tripwire shim
inside the sandbox that attributes attempts to origin files and writes
`network-attempts.jsonl`. Rationale: independent layers mean a bug in one
does not silently open the network; the shim adds attribution the kernel
cannot provide.

**Decision:** namespace + seccomp + shim. Status: accepted.

## ADR-004: Filesystem: tmpfs root, recursive RO binds, pivot_root

Fresh tmpfs root; essentials (/usr /bin /sbin /lib /lib64 /etc) bind-
mounted read-only; fresh /proc, /dev, /tmp; workdir at /work read-write;
dep cache at /var/cache/sandcastle read-only; pivot_root then detach
/old. On hosts where unprivileged mknod is blocked, /dev falls back to a
read-only bind of the host /dev (documented LOW exposure).

**Decision:** as above. Status: accepted.

## ADR-005: Read-only enforcement must be recursive (mount_setattr)

Found during build: a plain read-only remount leaves submounts writable
(a probe accidentally appended a byte to the host's /etc/hosts through a
virtiofs submount). Fix: `mount_setattr(2)` (syscall 442) with
`AT_RECURSIVE | MOUNT_ATTR_RDONLY`; SandCastle fails loudly if the kernel
lacks it rather than silently weakening isolation.

**Decision:** mount_setattr or fail loudly. Status: accepted. (Security
fix, URL-audited.)

## ADR-006: rlimits instead of cgroups

cgroups v2 is not writable unprivileged on the target hosts; resource
limits are applied via rlimits (NPROC, NOFILE, FSIZE, CPU, CORE, AS)
from the spec's `limits` block.

**Decision:** rlimits. Status: accepted (v2 may revisit cgroup delegation).

## ADR-007: The Pre-Build Dependency Gate

Owner standing order (Nov 2026): third-party downloads only in the
initial build phase, only with the owner's recorded approval, only after
the security auditor scrutinizes each package. Product embodiment:
`sandcastle fetch` (gated by `--approved-by`, exit 77 without it) writes a
sha256 manifest plus a `dep-scrutiny.json` record; inside sandboxes,
pip/npm run offline against the read-only cache; `verify-cache` detects
tampering. See `docs/scrutiny-protocol.md`.

**Decision:** gate + offline cache + scrutiny record. Status: accepted.

## ADR-008: Spec mounts are trust decisions; validation rejects escapes

Spec mounts are how the owner chooses what a sandbox may see; SandCastle
validates them strictly: exactly host/to/mode, absolute targets, no `..`
segments, reserved targets (/old, /proc, /dev, /tmp, /work, /opt,
/var/cache/sandcastle and their children) rejected so a spec cannot
shadow the sandbox's own construction. Unknown spec keys are rejected
(fail fast, never silently change behavior).

**Decision:** strict validation. Status: accepted. (Santa review + URL
audit fix.)

## ADR-009: Zero-dependency web console (the `ui` command)

Owner decision (Nov 2026): the approved React prototype is the design
reference, but the shipped UI keeps SandCastle's zero-dependency
identity — no npm, no framework, no Node. Implementation: stdlib
`http.server` (ThreadingHTTPServer) plus hand-written HTML/CSS/JS served
from `resources/web/`. Security posture is part of the design, not an
afterthought: loopback-only bind (no bind flag exists on purpose), a
per-launch session token (secrets + constant-time compare) required by
page load and every API call, Host-header allowlist (DNS-rebinding
protection), JSON bodies size-capped, sandbox runs launched through the
same CLI code path a human uses with argument lists (never a shell), and
spec saves validated before writing. Fetch distinguishes gate denial
(exit 77 semantics) from download failure via a separate DownloadError.

**Decision:** stdlib http.server + vanilla JS, loopback + token. Status:
accepted. (v0.2 may revisit live output streaming; v0.1 buffers output
until run completion.)

## ADR-010: AMD GPU passthrough is opt-in, spec-scoped, and honest about DMA

Owner decision (Nov 2026): SandCastle gets AMD GPU support for GPU
compute (ROCm/HIP/OpenCL) and graphics (Vulkan/GL) workloads, opt-in per
spec, default off. A spec opts in with `"gpu": {"amd": {"profile":
"compute" | "full"}}` (or `"amd": true` for the default `compute`
profile). Non-GPU specs are byte-identical in behavior: same namespace
flags, same mounts, same seccomp filter.

Profiles: `compute` exposes `/dev/kfd` plus every `/dev/dri/renderD*`;
`full` additionally exposes every `/dev/dri/card*`. These are the only
read-write device mounts in the sandbox, and only when opted in. The
owner's decision (Nov 2026): NO `/sys` bind ships in v0.2 — if hardware
testing shows the ROCm runtime needs sysfs topology, that surfaces as a
documented follow-up, not a silent widening of host exposure.

Two exposure strategies, probed empirically per run (never assumed):
(1) when `mknod` succeeds inside a user namespace, the sandbox creates
its own 0666 device nodes on its tmpfs `/dev` (the namespace owns the
tmpfs, so permissions are ours to grant; the standard `--map-root-user`
mapping suffices); (2) when `mknod` is blocked (as on some hardened
hosts), the driver bind-mounts the host nodes and replaces
`--map-root-user` with `--map-user=<uid> --map-group=<gid of /dev/kfd>`,
so namespace gid 0 maps onto the GPU device group and the group
permission bits apply. The strategy travels to the stage-2 launcher
through the environment (`SANDCASTLE_GPU_STRATEGY`), never through the
spec (which is strictly validated) and never into the workload
environment (rebuilt from scratch). Requests are validated host-side
before anything is launched: no GPU means a clean one-line failure with
an actionable message, exit 2 — a GPU run must never quietly fall back
to running without the GPU.

Security analysis (owner-approved tradeoff, stated in full): GPU device
nodes grant driver-mediated DMA to host memory. GPU-enabled runs keep
the network boundary (netns + seccomp, zero egress — the property the
owner's security-tooling use case depends on) and the filesystem
boundary (no new mounts, no new syscalls that escape isolation), but
the MEMORY boundary is deliberately relaxed: a GPU-enabled workload can
potentially read host RAM through the driver's DMA machinery (write
access requires a driver bug; on IOMMU-equipped hosts that path is
hardened but not closed). This is inherent to GPU passthrough — the
same property Docker/Kubernetes GPU containers have — and is why the
docs say: GPU on = trusted-code runs; hostile samples and unaudited
third-party code = GPU off. The v2 VM boundary (Firecracker/gVisor
roadmap item) is the answer for hostile code at scale.

The `probes` command gains a `gpu-amd` probe with a WARN status: WARN never fails the
run (hosts without an AMD GPU stay fully supported); it informs. The
console (spec editor, dashboard GPU card, probe badges) surfaces the
same information. util-linux 2.38+ is required for the `--map-group`
fallback path only; the mknod strategy works with any util-linux.

Known limitation (honest): multi-group hosts (e.g. distros where
`card*` is group `video` while `kfd`/`renderD*` are group `render`) are
covered by the mknod strategy, but the bind strategy can map only one
group per run — since v0.3.0 (ADR-012 generalization) such requests
fail fast with a clear error instead of silently mapping one group; a
parent-side gid_map writer remains the deliberate fix if hardware
testing shows a real distro needs two.

**Decision:** opt-in per-spec GPU key, mknod-then-bind strategies,
WARN-capable probes, no `/sys` in v0.2. Status: accepted (owner
prototype review, Nov 2026).

## ADR-011: Native attribution via seccomp USER_NOTIF is deny-only, fail-closed, and keep-alive

**Context.** Since v0.1, the seccomp layer blocks `socket()` calls from
ANY code, but only Python attempts were attributed (the sitecustomize
tripwire). Native binaries were blocked-but-anonymous in the report.
The kernel's seccomp user-notification facility (`SECCOMP_RET_USER_NOTIF`,
kernel >= 5.0) allows the kernel to suspend a matching syscall and hand
it to a listener fd, which can inspect the caller and decide the
verdict. The canonical danger of this facility is TOCTOU: a supervisor
that CONTINUEs syscalls after inspection races the target (the classic
FD-passing attacks). The second danger is supervisor death: a naive
listener that crashes can leave workloads unsupervised.

**Design.** Spec key `"attribution": {"native": true}` — opt-in, default
off, strict validation (GPU-style enablement). When enabled:

1. The seccomp filter's blocked-socket paths return
   `SECCOMP_RET_USER_NOTIF` instead of EPERM. The filter is installed
   with `seccomp(2)` + `SECCOMP_FILTER_FLAG_NEW_LISTENER` (a raw
   syscall: glibc has no wrapper), which returns the listener fd.
2. Stage-2 stays as pid 1 and forks the workload as a supervised child
   (the default exec-as-pid-1 path is unchanged when attribution is
   off). The supervisor (`sandcastle/notify.py`) polls the listener.
3. Per notification, the supervisor resolves the caller pid (the kernel
   notification carries none: `struct seccomp_notif` has no pid field —
   attribution matches the suspended syscall number + instruction
   pointer against `/proc/<pid>/syscall`, falling back to the workload
   pid), reads `/proc/<pid>/exe` and cmdline, appends a jsonl report
   entry in the sitecustomize schema (`kind: "socket-create"`, origin
   suffixed `(native)`), and responds with EPERM.

**Invariants.**

- DENY-ONLY: the supervisor never CONTINUEs a call; there is no
  response form in the code that can permit anything. TOCTOU is
  eliminated by construction, not by vigilance.
- FAIL-CLOSED: any supervisor fault (listener fd invalid, poll error,
  RECV/SEND ioctl error) SIGKILLs the workload, records a
  `supervisor-fault` entry, and exits 125. Never a silent degrade.
- KEEP-ALIVE (owner requirement: no domino effect from supervisor
  crashes): the loop polls on a 200 ms timeout and re-checks the
  listener fd (F_GETFD) every cycle, so a closed or revoked fd cannot
  silently stop attribution.
- LISTENER-DEATH SEMANTICS: if the supervisor process itself dies, the
  kernel fails pending and future notifications with ENOSYS: attempts
  are still blocked (attribution lost, lockdown never lost).
- HOST FAIL-FAST: the driver verifies real capability before launch
  with a fork-based check (`notify.capable()` actually attempts
  `seccomp(2)` NEW_LISTENER in a throwaway child), because containerized
  hosts can mask the syscall even with kernel 5.0+ (observed: build
  hosts returning EINVAL/EOPNOTSUPP for seccomp(2)). The `probes`
  command gains `user-notif` (PASS/WARN, never fails the run).

**Tradeoffs.** With attribution on, the workload is no longer pid 1:
signals and zombie reaping flow through the supervisor (it forwards
SIGTERM/SIGINT and exit codes). The ioctl numbers and struct layouts
are fixed by `include/uapi/linux/seccomp.h` and asserted by unit tests
(`0xc0502100` / `0xc0182101` / `0x80082102`; structs 80/24 bytes; the
notif struct deliberately has no pid field — an extra field shifts the
size and every ioctl fails with EINVAL).

**Decision:** opt-in spec key, deny-only supervisor with keep-alive and
fail-closed semantics, fork-based host capability check, WARN-capable
probe. Status: accepted (owner prototype review with the keep-alive
amendment, Nov 2026).

## ADR-012: NVIDIA GPU passthrough mirrors the AMD design (ADR-010)

**Context.** ADR-010 shipped AMD GPU passthrough. The mission owner
asked for NVIDIA as well before hardware verification, with the same
security posture: opt-in per spec, default off, strict validation,
WARN-capable probe, and the accepted driver-mediated DMA tradeoff
(owner sign-off: "same condition as AMD"; GPU on = trusted code only).

**Options.** (1) A separate nvidia module and spec namespace; (2)
generalize the existing gpu module and `gpu` spec key to a vendor
axis. Option 2 was chosen: the passthrough mechanics (mknod vs bind,
device planning, spec-scoped opt-in) are vendor-independent, so one
code path with per-vendor device sets avoids a parallel implementation
that would drift.

**Decision.** The `gpu` spec key now accepts `amd` and/or `nvidia`,
each `true`/`false`/`{"profile": "compute"|"full"}` (unknown vendors
still rejected). NVIDIA profiles: `compute` = `/dev/nvidiactl` +
every `/dev/nvidia[0-9]*` + `/dev/nvidia-uvm` (plus `nvidia-uvm-tools`
when present); `full` adds `/dev/nvidia-modeset`. Enumeration is
fail-fast and actionable: a missing `nvidia-uvm` (the module loads on
first CUDA use) tells the user to run a CUDA workload once or
`nvidia-modprobe -u -c=0` rather than failing deep inside libcuda.
Unlike AMD's stable DRM majors, NVIDIA majors are assigned dynamically
at module load; both exposure strategies read major/minor from the host
nodes at run time, so dynamic majors are handled by construction.

Strategy selection is generalized: after mknod, the bind strategy now
maps a group only for nodes that are not world-open (NVIDIA ships 0666
root:root, so no `--map-group` is needed there), fails fast when the
requested devices span more than one distinct restricted group (unshare
maps one group per run; run one vendor at a time on such hosts, or use
the mknod strategy), and keeps the same user-in-group precheck
otherwise. Non-GPU specs keep byte-identical flags, mounts, and
seccomp. The `probes` command gains `gpu-nvidia` (14th probe, WARN when
absent, never fails the run); the console spec editor gains a second
GPU toggle + profile select. No `/sys` bind (same deliberate omission
as ADR-010; iterate if real hardware proves it necessary).

**Consequences.** The DMA relaxation on GPU runs now applies per vendor
with identical guidance. The multi-vendor bind limitation is documented
and fails fast rather than silently dropping devices. GPU-present
behavior still awaits hardware verification on the owner's machines
(honest limitation: the build host has no NVIDIA GPU either).

## ADR-013: Opt-in VM boundary — hypervisor-backed loginable VMs on the host

**Context.** The sandbox shares the host kernel (ADR-001..ADR-012 are
namespace/seccomp containment, not 0-day defense). The README already
named "a VM boundary (Firecracker or gVisor)" as the planned next step for
hostile code at scale; the owner now wants spawnable VMs that a user or an
agent can LOG INTO for interactive testing and analysis — a real guest
with a hardware kernel boundary between guest and host, complementing
`run`/`shell` (which lock code into namespaces on the shared kernel).

**Options.** (1) Firecracker microVMs driven over their unix-socket API;
(2) QEMU, the hypervisor present on most Linux dev hosts, with a serial
console on a unix socket plus an optional loopback-only ssh forward; (3)
gVisor (a userspace kernel, not a VM — no login shell semantics). Option 2
was chosen first: it needs no extra daemon, gives a real login console out
of the box (`-serial unix:...`), and QEMU's user-mode networking provides
the agent-friendly ssh path (`hostfwd=tcp:127.0.0.1:PORT-:22`). The
hypervisor is treated exactly like `unshare` (ADR-002): an external system
binary looked up on PATH, probed, and failed fast with an actionable
message when absent — no new Python dependency (ADR-001 holds). A
registry (`vm._ARCH_BINARIES`) maps host arch to binary so Firecracker or
another hypervisor can be added without restructuring.

**Decision.** New opt-in spec key `vm` (strict validation like `gpu`):
`enabled`, `hypervisor` (`auto`/`qemu`), `image` (required when enabled),
optional `kernel`/`initrd`/`append` for direct kernel boot, `cpus`,
`memory_mb`, `network` (`none` default, or `user` = QEMU user-mode NAT),
`ssh_port` (only with `network: user`; hostfwd bound to 127.0.0.1 only,
range 1024-65535, checked free before launch) and `ssh_user`. New CLI
family `sandcastle vm start|stop|status|console|ssh`. Semantics:

- `vm start` spawns the hypervisor as a managed background child (Popen,
  own session, log to `hypervisor.log`), waits for the console socket to
  appear and fails closed (child killed, exit 2, log tail shown) if the
  hypervisor exits or never creates it. KVM vs TCG is probed per run by
  opening /dev/kvm read-write — never assumed; without KVM the VM runs
  under TCG (superseded by ADR-017: refused unless allowed).
- `vm console` attaches stdio to the serial console unix socket (raw tty,
  Ctrl-] detaches) — the user's login path (guest image needs a getty on
  ttyS0 / console=ttyS0). `vm ssh` prints or runs the ssh command through
  the loopback forward — the agent's path. `vm status` (exit 0 running,
  1 not running, 2 error) and `vm stop` (SIGTERM -> SIGKILL, idempotent).
- State (`vm.json` with pid + full argv, console socket, log) lives in
  `~/.local/state/sandcastle/vm/<sha256(spec path)>` (override:
  SANDCASTLE_VM_STATE_DIR) — deliberately OUTSIDE the workdir: the workdir
  is mounted read-write at /work inside sandboxes, and a sandboxed
  workload must never reach the VM console socket or pid state. The
  sandbox's /tmp is a fresh tmpfs, so host state paths are unreachable
  from inside a sandbox by default. `stop` only signals a pid whose
  /proc cmdline equals the recorded argv (tamper guard), so a rewritten
  state file cannot turn `vm stop` into signaling an arbitrary process.
- Networking (superseded by ADR-017): `none` (default) = no NIC; `user` = guest egress through
  the host (a trust decision, like a spec mount — documented) plus the
  loopback-only ssh hostfwd. No host filesystem sharing (no 9p/virtfs)
  in this version; files move via ssh/scp or the console.
- `probes` gains two HOST-side probes (VMs spawn on the host, not in a
  namespace): `kvm` (PASS/WARN) and `vm-hypervisor` (PASS/WARN listing
  the binary + version) — WARN never fails the probes run, matching the
  GPU probes; vm specs fail fast (exit 2) instead. 16 probes total.

**Consequences / honest limits.** The console (`sandcastle ui`) exposes a
VM view (start/stop/status + live serial console over SSE, input via POST)
through the same `sandcastle.vm` code path, keeping the token + Host-header
posture of ADR-009. The VM runs on the host with the
invoking user's privileges — it is a trusted-side tool; the boundary it
provides is guest<->host hardware isolation, and it composes with the
sandbox (run sandboxes inside the VM). `network: user` gives the guest
outbound network through the host. The build host has no
hypervisor/KVM/guest image, so live boots are covered only by the opt-in
integration test (SANDCASTLE_TEST_VM_IMAGE) — everything else (argv
construction, probing, state lifecycle, tamper guard, console pump) is
unit-tested with a stub hypervisor process. Firecracker/gVisor remain
possible later additions behind the same registry.

**Decision:** opt-in `vm` spec key + `sandcastle vm` family, QEMU first,
state outside the workdir, tamper-guarded stop, WARN-capable probes.
Status: accepted (owner request, Dec 2026).

## ADR-014: Installable executables via PyInstaller onefile; frozen re-exec shims

**Context.** The owner wants downloadable executables that run on Windows
and Linux (`docs/packaging-plan.md`). A binary is not cross-platform, so
each target builds its own in CI (ubuntu x86_64 + arm64, windows-latest,
pinned CPython 3.12).

**Decisions.**

1. **Packager: PyInstaller onefile** (`sandcastle.spec`, entry
   `sandcastle/__main__.py`, web assets + sitecustomize bundled as data,
   `console=True`). PyInstaller is a third-party build-phase download, so
   per ADR-007 it is installed only with the owner's recorded approval —
   recorded here: owner approval for pyinstaller==6.22.3 as a build tool,
   pinned in `.github/workflows/build.yml` (v0.5.0, Dec 2026). Not
   bundled: util-linux `unshare` and QEMU stay external system tools
   (probed, fail-fast); the exe does not bundle pip either — `fetch` uses
   a system python3/python from PATH in frozen mode and errors cleanly
   when none exists.
2. **Per-platform scope stays honest:** the Linux exe runs everything
   (sandbox + VM); the Windows exe runs `ui`/`vm`/`probes`/`fetch`/
   `report` and `run`/`shell` fail fast with the existing clean
   "No verified driver" error (exit 2) until the AppContainer driver is
   hardware-tested (v2). The smoke test (`tests/smoke_exe.py`) asserts
   exactly this per OS.
3. **Frozen re-exec shims** (`sandcastle/_frozen.py`): a frozen exe cannot
   do `python -m …`, so module re-execs go through hidden CLI entry
   points routed in `cli.main` — `__probe` → probes.main, `__launch` →
   launch.main, `__mknod` → gpu.mknod_probe_child — while source runs
   keep using `-m`. `webui` run execs and `depcache` pip use
   `_frozen.cli_argv` / `_frozen.pip_argv`. Resource paths
   (`resources/web`, `resources/sitecustomize.py`) resolve inside the
   PyInstaller extraction dir via the usual `__file__`-relative logic.
4. **Unsigned v1:** Windows SmartScreen will warn until a code-signing
   certificate is bought — that is an owner decision with real cost,
   deferred and documented in the release notes. Distribution is GitHub
   Releases artifacts + SHA256SUMS.

**Status:** accepted (owner, Dec 2026 — "commit to main and start the
packaging milestones").

## ADR-015: League review hardening (Dec 2026) — seccomp x32/mknod, spec trust anchors, mount join, fetch names

**Context.** A full League of Robots review of v0.5.0 (seven roles, read-only,
evidence-backed; supervisor report Dec 2026) found one Critical and several
Highs in the enforcement core. All fixes below are in; the ones that touch
the lockdown are covered by new unit tests that run on every OS (the BPF
builder tests now execute on Windows too) and by SANDBOX_ONLY integration
tests that run on Linux CI.

**Decisions.**

1. **x32 ABI is killed, not allowed** (H1). The arch gate reports
   `AUDIT_ARCH_X86_64` for x32 binaries too, and every deny was an exact
   `JEQ`, so `nr | 0x40000000` fell through to ALLOW (proven with a BPF
   interpreter over the assembled program). `build_filter` now emits
   `JSET 0x40000000 -> KILL_PROCESS` right after loading the syscall
   number; `tests/unit/test_seccomp.py` executes the program in a mini
   interpreter and asserts x32 mount/bpf/ptrace/socket are KILLed.
2. **mknod/mknodat/io_uring_setup are denied** (H2). The workload is uid 0
   with CAP_MKNOD inside the userns and the `mknod` probe proves node
   creation works there; on device-cgroup-permissive hosts a raw-disk
   node could then be opened. All of the sandbox's own mknods
   (`_setup_dev`, `_setup_gpu`) happen before the filter is installed,
   so denying them is safe. io_uring is denied because its worker threads
   can execute ops without the submitter's filter.
3. **Spec trust anchors are read-only inside the sandbox** (C1). The
   run-spec snapshot is written into the private `mkdtemp` stage dir
   (never the rw workdir), and the launcher re-binds the original spec
   file and the offline cache READ-ONLY over their `/work` paths when
   they live under the workdir (driver passes the spec path via
   `SANDCASTLE_SPEC_FILE`). A workload therefore cannot rewrite the spec
   that authorizes the next run nor poison the fetch cache through
   `/work`. `verify-cache` additionally flags any cache file not in the
   manifest and any non-regular entry (symlinks).
4. **Spec mounts bind inside the new root** (H3). The bind target was
   `os.path.join(root, m.to)` with absolute `m.to`, which discards `root`
   and binds the HOST path pre-pivot. Fixed to `root + m.to.lstrip("/")`;
   targets are `posixpath.normpath`-normalized in validation, `/` and
   leading `//` are rejected, and `version`/limits reject bools (`True
   == 1`). A SANDBOX_ONLY integration test asserts mounted content is
   visible at the target inside the sandbox.
5. **Fetch accepts plain registry names only** (H4). Package strings
   reached the pip/npm argv where options parse anywhere; a demonstrated
   `--index-url=http://attacker/...` "package" redirected downloads and
   got the artifacts sha256-blessed into the manifest. `depcache` now
   validates names against per-tool allowlists (PEP 508-ish for pip,
   scope/name@version for npm), rejects anything else as a
   `DownloadError` (exit 1, not a gate denial), and pins pip's index to
   `https://pypi.org/simple` explicitly.
6. **The smoke test asserts the exe's version equals the package version**
   (release integrity): a stale `dist/` binary now fails
   `tests/smoke_exe.py` instead of passing.

**Status:** accepted (owner, Dec 2026 — "proceed" on the League top-5).

## ADR-016: Network viewing is a second, view-only server

**Context.** The owner asked for the dashboard to be visible from other
devices on the local network. ADR-009 keeps the console on 127.0.0.1
because it can run commands and rewrite the spec. The project's long-term
goal is sandboxes that cannot be breached through the network, so the
dashboard must not become the way in.

**Decision.** The console stays loopback-only. `lan.py` adds a separate
server whose handler contains no control routes, so read-only is a
property of the code, not of a permission check. Its payload is an
allowlist built by hand: load, machine names and state, run outcomes, and
a count of blocked attempts. The opt-in VM (ADR-013) appears as one more
machine name and state; its console stays on the loopback server. No commands, output, paths, packages or spec.
It binds one private address (never 0.0.0.0), refuses public addresses and
clients, checks Host and Origin, caps connections, and requires pairing
with a random eight-character code (about 39 bits) under a guess limit.
Code and pairings live in memory only.

**Consequences.** Plain HTTP: the standard library cannot issue a
certificate that phones would trust, so someone on the same network could
read the figures or replay a viewer cookie. That exposes the view, never
control. Remote control, if ever wanted, needs its own decision and an
encrypted transport first.

## ADR-017: Nothing the sandbox can write to decides what the host does next

**Context.** The workdir outlives a run, so whatever a workload leaves in it
is input to the next one. Reproduced on the previous code: `.sandcastle/cache`
left as a symlink made the next run mount any host folder; so did an extra
mount folder inside the workdir swapped for a symlink; a `json.py` left in the
workdir ran on the host, before any lockdown, when Sandcastle was started from
there; and a sandbox started by root could rewrite `core_pattern`, which makes
the kernel run a program outside the sandbox.

**Decision.**

1. **Trusted state leaves the workdir.** The package cache, its manifest and
   the attempt report live in `~/.local/state/sandcastle`
   (`SANDCASTLE_STATE_DIR`). An old `.sandcastle/cache` is ignored, not
   migrated: it could be forged.
2. **Planted symlinks are never followed** (`safepath.py`). Host paths are
   resolved with symlinks refused inside any folder the sandbox can write to,
   then re-walked with `O_NOFOLLOW` and mounted by descriptor, so a swap
   between check and use fails. VM disk, kernel and initrd files get the same
   treatment. Symlinks elsewhere are the owner's own and still work.
3. **The host never imports from the workdir.** Child processes start in
   Sandcastle's own folder with only it on `PYTHONPATH`. A run is refused if
   the sandbox could write to a folder Sandcastle runs code from or keeps
   state in, which includes sharing the whole home folder.
4. **The spec cannot be moved aside.** Every folder above it becomes a mount
   point, which the kernel refuses to rename.
5. **Reports go through a one-way pipe.** A workload can add lines but not
   read, edit or erase them; strict mode counts what the host received.
6. **Privileges.** All capabilities are dropped and locked before the
   workload starts. `socket()` is an allowlist (unix; inet in loopback mode),
   which closes AF_VSOCK and AF_XDP. Terminal input injection (TIOCSTI) is
   denied. `/proc/sys` and similar, and the sandbox root, are read-only. Root's
   password and key files under `/etc` are covered. A host root that cannot be
   detached now stops the run.
7. **VM network `user` is sealed** (`restrict=on`): only the ssh login gets
   through. The old behaviour, which also reached services on the host's own
   127.0.0.1, is the explicit `internet`.
8. **No VM on software emulation by default.** QEMU's
   [security policy](https://github.com/qemu/qemu/blob/master/docs/system/security.rst)
   covers guests only under hardware virtualization, so ADR-013's claim of the
   same isolation under TCG was wrong. `vm.allow_emulation` permits it for a
   guest you trust.

**Consequences.** Packages must be fetched again. `init` creates a separate
`workspace/` when the current folder is one Python imports from. Windows has
no KVM, so VMs there need `allow_emulation`. Still open: running
`python -m sandcastle.cli` from inside a workdir imports from that folder
before our code can object, so start it elsewhere (the executable is not
affected); strict mode sees only attempts that were reported, and a program
that bypasses the Python shim is blocked but not counted; native attribution
(ADR-011) still does not work; the kernel is still shared.

**Status:** proposed, in the pull request that adds it.

## Known limitations (honest, by standing order)

- Shared kernel: sandbox containment is not 0-day defense. The opt-in
  `vm` boundary (ADR-013) is the stronger answer for interactive or
  hostile-at-scale work; the sandbox itself still shares the host kernel.
- Native attribution requires a seccomp(2)-capable host; elsewhere the
  default (Python-level tripwire) applies and attribution specs fail fast.
- macOS/Windows drivers deferred to v2 with hardware testing.
- The UI prototype (SandCastle Console) is a React design artifact; the
  shipped in-repo UI is the zero-dependency local web dashboard
  (`sandcastle ui`, ADR-009).
