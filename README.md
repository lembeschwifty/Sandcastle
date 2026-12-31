# SandCastle

SandCastle runs code you don't fully trust inside a locked-down Linux
sandbox. It is built for one job: **nothing inside the sandbox can reach
the network** — not your code, and not the third-party libraries it
pulls in. Every attempt to get out is blocked and written to a report,
including the file that made the attempt.

It has zero dependencies: just Python 3 and the Linux kernel. No root,
no setuid helpers, nothing running in the background.

## Try it in four commands

```bash
python3 -m sandcastle.cli probes      # check your host can run sandboxes
python3 -m sandcastle.cli init        # create sandcastle.json and workspace/
# put build_script.py in workspace/, the only folder the sandbox gets
python3 -m sandcastle.cli run -- python3 build_script.py
python3 -m sandcastle.cli report      # see what tried to reach the network
```

New here? The [user guide](docs/user-guide.md) walks through how
SandCastle works, every web-console view, every CLI command, and
practical examples — with an animated overview at the top.

## How the lockdown works

Three independent layers, so a bug in one is not an escape:

1. **No route out.** Each sandbox gets its own network namespace with
   only loopback inside. There is no route to the internet at all.
2. **The kernel says no.** A hand-built seccomp filter makes `socket()`
   calls for internet, packet, and netlink families fail at the kernel
   level, and blocks the syscalls that could dismantle the sandbox
   itself (namespaces, mounts, privileges).
3. **A tripwire records who tried.** A small shim inside the sandbox
   catches the attempt in Python and logs the origin file, the target,
   and the kind of attempt to `network-attempts.jsonl`, which the
   `report` command turns into a readable summary.

<p align="center">
  <img src="docs/img/network-lockdown.svg"
       alt="A network attempt from the workload passes through three lockdown layers: no route out (network namespace), the kernel denies the socket() call (seccomp), and the tripwire records which file tried. The result lands in network-attempts.jsonl, read with sandcastle report."
       width="760">
</p>

The filesystem is isolated too: the sandbox gets a fresh temporary
root, system directories are bound in read-only (recursively, so
submounts can't sneak around it), `/proc`, `/dev`, and `/tmp` are fresh,
your spec's workdir is the one writable place (mounted at `/work`), and
resource limits are applied with rlimits.

## Installing third-party dependencies safely

Dependencies are the classic escape hatch, so SandCastle flips the
order of operations: packages are downloaded **before** the sandbox run,
on the host, and only with your recorded approval:

```bash
python3 -m sandcastle.cli fetch pip <package> --approved-by "<your name>"
```

Each download is hashed into a manifest and logged for review. Only plain package names are accepted (options/URLs are rejected). Inside
the sandbox, pip and npm run offline against that cache and fail fast
on anything you didn't pre-approve. `verify-cache` re-hashes the cache
so tampering is detectable.

## Commands

| Command | What it does |
|---|---|
| `probes` | check the host can run sandboxes (16 checks) |
| `init` | write a starter `sandcastle.json` |
| `run -- <cmd>` | run a command inside the sandbox |
| `shell` | open an interactive shell inside the sandbox |
| `vm start/status/stop` | manage the opt-in virtual machine (see below) |
| `vm console` / `vm ssh` | log into the VM: serial console, or ssh via loopback |
| `desktop` | open the dashboard in its own window, shared view-only on your network |
| `ui` | serve the dashboard for your browser (`--lan` also shares it) |
| `fetch` | download a dependency, with your approval recorded |
| `verify-cache` | re-check the dependency cache against its manifest |
| `report` | show blocked network attempts and what to do about them |

Exit codes worth knowing: `0` clean run · `77` a dependency was not
pre-approved · `78` strict mode saw a network attempt.

## The dashboard

On Windows, double-click `Sandcastle.cmd`. Anywhere else:

```bash
python3 -m sandcastle.cli desktop
```

It opens in its own window (Edge or Chrome without the browser frame; a
normal tab if neither is installed) and shows live processor, memory,
graphics and disk load, plus your Hyper-V machines and WSL distributions
on Windows. The other pages do what the CLI does: run a command, read the
report, approve packages, edit the spec, and start, stop and log into the
opt-in VM (ADR-013) through a live serial console. Running sandboxes still
needs Linux; on Windows that page says so. If there is no
`sandcastle.json` in the current folder, one is created in
`~/.sandcastle`. `ui` serves the same dashboard without the window.

It keeps the zero-dependency rule: Python's built-in HTTP server plus
hand-written HTML, CSS, and JavaScript.

### Watching from a phone or another computer

`desktop` also shares a **view-only** page on your local network (use
`--no-lan` to skip it; with `ui`, ask for it with `--lan`). Open
**Sharing** and scan the code, or type the address and the eight-character
code. A paired device sees load, machine names and state, and how runs
ended. It never sees commands, output, folders, packages, or the spec.

- The console that can change things still answers only to this computer.
  The shared page is a separate server with no control routes in it.
- It listens on one private address, refuses public ones, limits wrong
  codes, and forgets every device when you stop sharing or close
  Sandcastle.
- It is plain HTTP, so someone else on the same network could read the
  figures in transit. Share only on a network you trust.
- Windows asks about its firewall the first time. Allow private networks
  only.

## Writing a spec

Runs are configured by a `sandcastle.json` file. The keys you'll use:

- `version` — spec format version; must be `1`
- `workdir` — the directory the sandbox runs in (writable at `/work`; the spec file is read-only inside the sandbox). Don't share Sandcastle's own folder or your whole home folder; it refuses
- `network.mode` — `off` (the default) or `loopback` (127.x only)
- `network.strict` — fail the run on any network attempt
- `filesystem.mounts` — extra host paths to bind in, each read-only or
  read-write; `..` escapes and reserved targets are rejected
- `limits`, `env` — resource limits and environment variables
- `offline` — offline pip/npm flags
- `gpu` — opt-in AMD and/or NVIDIA GPU access (see below)
- `attribution` — opt-in native-code network attribution (see below)
- `vm` — opt-in virtual machine you can log into (see below)

Unknown keys are rejected on purpose, so typos fail loudly instead of
being silently ignored.

## Using a GPU (opt-in, off by default)

GPU workloads like ROCm, CUDA, or Vulkan need device access, which
SandCastle grants only when you ask for it:

```json
"gpu": { "nvidia": { "profile": "compute" } }
```

AMD (`"amd"`) and NVIDIA (`"nvidia"`) can each be `true`, `false`, or an
object with a `profile`; both may appear in one spec.

AMD profiles:

- `compute` — `/dev/kfd` plus render nodes, for ROCm/HIP/OpenCL
- `full` — additionally `/dev/dri/card*`, for Vulkan/OpenGL graphics

NVIDIA profiles:

- `compute` — `/dev/nvidiactl`, `/dev/nvidia[0-9]*`, and
  `/dev/nvidia-uvm` (plus `-tools` when present), for CUDA/OpenCL
- `full` — additionally `/dev/nvidia-modeset`, for graphics

Omit the key entirely to keep the default: off.

One honest tradeoff: the kernel's GPU driver can DMA into host memory,
so the memory boundary is relaxed on GPU runs. The network and
filesystem boundaries are not. **GPU on means trusted code only** — run
unknown samples with the key omitted. `probes` warns when a vendor has
no GPU present, and a GPU spec on a host without that GPU fails fast
with a clear message (exit 2). There is no `/sys` bind; if real hardware
shows it's needed, it will be added deliberately. One more honest limit:
when the host forbids device-mknod, the bind strategy can map only one
device group per run, so two vendors with different restricted groups
on such a host fail fast (run one vendor at a time there).

## Native-code attribution (opt-in)

Add `"attribution": { "native": true }` to a spec. Blocked `socket()`
attempts from any code, including native binaries, are then attributed
to the exact executable and denied with EPERM (seccomp `USER_NOTIF`,
deny-only). The report entry names the file and argv, with the origin
suffixed `(native)`. Attribution is opt-in and adds a supervisor process
(as pid 1) inside the sandbox; the default spec behavior is unchanged.
Hosts whose kernel or outer sandbox blocks `seccomp(2)` report this via
the `user-notif` probe (WARN) and attribution specs fail fast with an
actionable error, so nothing silently degrades.

## Virtual machines (opt-in VM boundary)

The sandbox shares the host kernel; a VM does not. Add a `vm` section to
the spec to spawn a real virtual machine **on the host** (via an external
hypervisor binary such as `qemu-system-x86_64` — probed on PATH, like
`unshare`, and failing fast with a clear message when missing) that you or
an agent can log into for interactive testing and analysis:

```json
"vm": {
  "enabled": true,
  "image": "vm/disk.img",
  "cpus": 2,
  "memory_mb": 2048,
  "network": "user",
  "ssh_port": 2222,
  "ssh_user": "agent"
}
```

- `image` (required when enabled) — a bootable disk image; `kernel`,
  `initrd`, `append` optionally boot a kernel directly.
- `network` — `none` (default: the guest has no network), `user` (sealed: only
  the ssh login gets in, nothing gets out) or `internet` (the guest can
  reach the internet, your local network **and services on this
  computer**, a trust decision). With the last two, `ssh_port` forwards
  `127.0.0.1:<port>` on the host to guest port 22, loopback only.
- KVM is probed per run (`/dev/kvm`); without it the VM is refused,
  because software emulation is slow and not a security boundary. For a
  guest you trust, `"allow_emulation": true` permits it.

```bash
python3 -m sandcastle.cli vm start     # spawn in the background
python3 -m sandcastle.cli vm console   # attach to the serial console (Ctrl-] detaches)
python3 -m sandcastle.cli vm ssh       # print the ssh command…
python3 -m sandcastle.cli vm ssh -- uname -a   # …or run a command over ssh
python3 -m sandcastle.cli vm status    # exit 0 running, 1 not running
python3 -m sandcastle.cli vm stop
```

The guest image needs a login on the serial console (e.g. `console=ttyS0`
with a getty on `ttyS0`) for `vm console`, and an ssh server plus your key
for `vm ssh`. VM state (pid, console socket, log) lives under
`~/.local/state/sandcastle/vm/`, deliberately **outside** the workdir so a
sandboxed workload can never reach the VM console or pid file; `vm stop`
only signals a pid whose cmdline matches the recorded hypervisor argv.
No host filesystem is shared with the guest — files move via ssh/scp or
the console. `probes` gains `kvm` and `vm-hypervisor` checks (WARN when
absent; they never fail the run). See ADR-013 in `docs/architecture.md`.

## What SandCastle does not protect against

Being honest about limits is part of the design:

- **The sandbox shares the host kernel.** Containment is against
  accidental and opportunistic access, not kernel 0-days. For hostile
  code at scale or interactive login sessions, use the opt-in `vm`
  boundary (ADR-013) — a real hypervisor-backed VM.
- **Native attribution needs host support.** Without the opt-in
  `attribution` key, native binaries are blocked but not named. With it
  on, attribution requires a host that allows `seccomp(2)` with
  `USER_NOTIF`; `probes` reports `user-notif` as WARN otherwise, and
  lockdown itself never depends on the supervisor.
- **The /dev fallback.** On hosts where unprivileged `mknod` is
  blocked, `/dev` falls back to a read-only bind of the host's `/dev`,
  which leaves data-only channels like `/dev/log` reachable. `probes`
  reports this as `degraded OK`.
- **Mounts are your call.** A spec can bind any host path into the
  sandbox. Validation rejects `..` escapes and reserved targets, but
  what you choose to expose is your decision.
- **Loopback mode loosens one thing.** In `loopback` mode the workload
  can open AF_INET sockets, but only to 127.x, so local services become
  reachable from inside.
- **Sandbox runs are Linux only.** macOS and Windows sandbox drivers are
  planned for v2, with real hardware testing, and deliberately not shipped
  unverified. The CLI, web dashboard, and `vm` commands themselves run on
  Windows too (the `run`/`shell` commands fail fast there with a clean
  one-line error); see `docs/packaging-plan.md` for the installable
  executables.

## Development

```bash
python3 -m unittest discover -s tests
python3 -m sandcastle.probes
```

See `docs/user-guide.md` for the end-to-end user guide (install, web
console, CLI, spec, examples), `docs/architecture.md` for the decision
record behind the design,
`docs/scrutiny-protocol.md` for the dependency-gate protocol,
`docs/packaging-plan.md` for the installable executables (Windows +
Linux, shipped as v0.5.0), and `docs/tui-plan.md` for the planned
non-browser terminal UI (`sandcastle tui`).

---

MIT license — see [LICENSE](LICENSE).
