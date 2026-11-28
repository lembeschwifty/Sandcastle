# SandCastle

Locked-down sandboxes for AI development and testing. Zero dependencies:
Python 3 stdlib plus Linux kernel primitives only — no root, no setuid, no
daemon.

Every network attempt from inside a sandbox — including attempts made by
third-party dependencies — is **blocked** and **reported** for owner
scrutiny, with the origin file that made the attempt.

    python3 -m sandcastle.cli doctor
    python3 -m sandcastle.cli init
    python3 -m sandcastle.cli run -- python3 build_script.py
    python3 -m sandcastle.cli report

## What it does

SandCastle runs an untrusted command inside three independent lockdown
layers:

1. **Network namespace** with only loopback — no route out exists.
2. **seccomp-BPF filter** (hand-assembled, stdlib ctypes): `socket()` calls
   for AF_INET / AF_INET6 / AF_PACKET / AF_NETLINK return EPERM at the
   kernel level, plus namespace, mount, and privilege syscalls are denied
   outright.
3. **Python tripwire shim** inside the sandbox: catches and records what
   made the attempt (origin file, target, kind) into
   `network-attempts.jsonl` for the `report` command.

Filesystem isolation: a fresh tmpfs root, recursive read-only binds of
/usr /bin /sbin /lib /lib64 /etc, fresh /proc and /dev, ephemeral /tmp,
the spec's workdir writable at /work, the offline dependency cache
read-only at /var/cache/sandcastle. Mounts are made read-only with
`mount_setattr(AT_RECURSIVE)` so submounts cannot stay writable. Resource
limits are applied via rlimits.

## The Pre-Build Dependency Gate

Third-party dependencies are downloaded **only** before a sandboxed build,
only on the host side, and only with the owner's recorded approval:

    python3 -m sandcastle.cli fetch pip <pkg> --approved-by "<owner name>"

Each fetch writes a sha256 manifest plus a scrutiny record the security
auditor reviews before the artifacts are used. Inside the sandbox, pip and
npm run offline (`--no-index` against the cache) and fail fast on anything
not pre-fetched. `verify-cache` re-hashes the cache to detect tampering.

## Commands

| Command | What it does |
|---|---|
| `doctor` | probe host sandbox capabilities (11 checks) |
| `init` | write a starter `sandcastle.json` spec |
| `run -- <cmd>` | run a command inside the sandbox |
| `shell` | interactive shell inside the sandbox |
| `ui` | launch the local web dashboard (loopback only) |
| `fetch` | gated, host-side dependency download |
| `verify-cache` | re-hash the offline cache against the manifest |
| `report` | show blocked network attempts + scrutiny advice |

Exit codes: `0` clean · `77` dependency gate not satisfied · `78` strict
mode saw a network attempt.

## The SandCastle Console (`sandcastle ui`)

A zero-dependency local web dashboard for the same five jobs the CLI
does: doctor status, spec editing (validated before saving), sandbox
runs through the exact CLI code path, the network-attempt report, and
the Pre-Build Dependency Gate. It binds to 127.0.0.1 only; a per-launch
session token (printed on startup) authorizes every request, and the
Host header is validated against DNS-rebinding. No framework, no npm
packages: Python stdlib `http.server` plus hand-written HTML/CSS/JS.

## Specs

A spec is a `sandcastle.json` file: `workdir`, `network.mode`
(`off` default, or `loopback` for 127.x-only), `network.strict`,
`filesystem.mounts` (host → target, `ro`/`rw`; `..` traversal and reserved
targets are rejected), `limits`, `env` allow/set, `offline` pip/npm
flags, and an opt-in `gpu` key. Unknown keys are rejected so mistakes
fail fast.

## AMD GPU support (opt-in)

Add `"gpu": {"amd": {"profile": "compute"}}` to a spec (or
`"gpu": {"amd": true}`; omit the key entirely for the default: off).

- `compute`: `/dev/kfd` + render nodes — ROCm/HIP/OpenCL workloads
- `full`: additionally `/dev/dri/card*` — Vulkan/GL graphics

GPU-enabled runs keep the network lockdown (zero egress, seccomp
unchanged) and the filesystem isolation; the **memory** boundary is
deliberately relaxed: GPU DMA can reach host RAM through the kernel
driver. GPU on = trusted code only; hostile or unaudited samples must
run with the key omitted. See ADR-010 in `docs/architecture.md` for the
full analysis. `sandcastle doctor` reports GPU presence (a WARN never
fails the run); a GPU spec on a host without an AMD GPU fails fast with
an actionable error (exit 2). No `/sys` bind ships in v0.2.

## Security notes and honest limitations

- **Shared kernel**: SandCastle contains workloads against accidental and
  opportunistic network access, not against kernel 0-days. A VM boundary
  (Firecracker, gVisor) is the next step for hostile code at scale.
- **Non-Python attribution**: native code calling `socket()` directly is
  blocked by seccomp but not attributed in the report; v2 plans seccomp
  `USER_NOTIF` for that.
- **/dev fallback (LOW exposure)**: on hosts where unprivileged `mknod` is
  blocked, /dev falls back to a read-only bind of the host's /dev; host
  sockets reachable through it (e.g. /dev/log) remain reachable as a
  data-only channel. `doctor` reports this as `degraded OK`.
- **Spec mounts are owner trust decisions**: a spec may bind any host path
  read-write into the sandbox; validation rejects `..` traversal and
  reserved targets, but what you choose to mount is on you.
- **Loopback mode** allows AF_INET sockets inside the namespace
  (127.x only): local sandbox services become reachable from the workload.
- **The console is local-surface, not hardened for exposure**: `sandcastle ui` is for the owner's own machine, bound to loopback with a session token; it is not designed to be exposed to other users or networks.
- v0.1 is **Linux-only**. macOS (Seatbelt) and Windows (AppContainer)
  drivers are planned for v2 with hardware testing, deliberately not
  shipped unverified.

## Development

    python3 -m unittest discover -s tests
    python3 -m sandcastle.doctor

See `docs/architecture.md` for the ADRs and
`docs/scrutiny-protocol.md` for the dependency-gate protocol.

---

Built by the League of Robots (Nov 2026). MIT license.
