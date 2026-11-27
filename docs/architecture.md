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

## Known limitations (honest, by standing order)

- Shared kernel: containment, not 0-day defense.
- Non-Python socket() attempts are blocked but unattributed until seccomp
  USER_NOTIF (v2).
- macOS/Windows drivers deferred to v2 with hardware testing.
- The UI prototype (SandCastle Console) is a React design artifact; a
  zero-dependency local web dashboard is the planned in-repo form.
