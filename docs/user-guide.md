# SandCastle user guide

SandCastle runs code you don't fully trust inside a locked-down Linux
sandbox. Nothing inside the sandbox can reach the network — not your
code, and not the third-party libraries it pulls in. Every attempt to
get out is blocked and written to a report, including the file that made
the attempt.

<p align="center">
  <img src="img/sandcastle-overview.gif"
       alt="Animated overview of SandCastle: the three-layer network lockdown, the sandbox spec, running a command, the dependency gate, the opt-in VM, and the web console."
       width="800">
</p>

This guide covers how SandCastle works, how to install it, the web
console view by view, the CLI command by command, the spec file, and
practical examples. For the design decisions behind it, see
`docs/architecture.md`; for the dependency-gate protocol,
`docs/scrutiny-protocol.md`.

## Installing

SandCastle has **zero dependencies**: Python 3 and the Linux kernel.
No root, no setuid helpers, nothing running in the background.

**From source** (any OS for the CLI/console; sandbox runs need Linux):

```bash
git clone https://github.com/lembeschwifty/Sandcastle.git
cd Sandcastle
python3 -m sandcastle.cli --version
```

**As an installable executable** — single-file binaries are attached to
each release (Linux x86_64/aarch64, Windows x86_64), with a
`SHA256SUMS` file:

```bash
# Linux
curl -LO https://github.com/lembeschwifty/Sandcastle/releases/download/v0.5.0/sandcastle-linux-x86_64
sha256sum -c SHA256SUMS
chmod +x sandcastle-linux-x86_64
./sandcastle-linux-x86_64 probes

# Windows (PowerShell)
Invoke-WebRequest -Uri https://github.com/lembeschwifty/Sandcastle/releases/download/v0.5.0/sandcastle-windows-x86_64.exe -OutFile sandcastle.exe
.\sandcastle.exe probes
```

On Windows the CLI, web console, and `vm` commands all work; only
`run`/`shell` fail fast with a clean one-line error, because sandbox
drivers are Linux-only for now (see
[docs/packaging-plan.md](packaging-plan.md)).

## Quickstart

```bash
python3 -m sandcastle.cli probes      # check your host can run sandboxes
python3 -m sandcastle.cli init        # create sandcastle.json and workspace/
# put build_script.py in workspace/, the only folder the sandbox gets
python3 -m sandcastle.cli run -- python3 build_script.py
python3 -m sandcastle.cli report      # see what tried to reach the network
```

Or open the web console instead:

```bash
python3 -m sandcastle.cli ui          # prints http://127.0.0.1:8642/?token=…
```

Open that URL in a browser on the same machine. The console is the same
jobs as the CLI, in a mobile-friendly UI — see
[The web console](#the-web-console) below.

## How SandCastle works

### The network lockdown (three independent layers)

1. **No route out.** Each sandbox gets its own network namespace with
   only loopback inside. There is no route to the internet at all.
2. **The kernel says no.** A hand-built seccomp filter makes `socket()`
   calls for internet, packet, and netlink families fail at the kernel
   level, and blocks the syscalls that could dismantle the sandbox
   itself (namespaces, mounts, privileges).
3. **A tripwire records who tried.** A shim inside the sandbox catches
   the attempt in Python and logs the origin file, the target, and the
   kind of attempt to `network-attempts.jsonl`, kept outside the workdir, which
   `report` turns into a readable summary.

<p align="center">
  <img src="img/network-lockdown.svg"
       alt="A network attempt from the workload passes through three lockdown layers: no route out (network namespace), the kernel denies the socket() call (seccomp), and the tripwire records which file tried."
       width="760">
</p>

### Filesystem isolation and resource limits

The sandbox gets a fresh temporary root. System directories are bound
in read-only (recursively, so submounts can't sneak around it);
`/proc`, `/dev`, and `/tmp` are fresh; your spec's workdir is the one
writable place (mounted at `/work`); rlimits cap CPU, memory, file
size, and process count.

### The dependency gate

Dependencies are the classic escape hatch, so SandCastle flips the
order of operations: packages are downloaded **before** the sandbox
run, on the host, and only with your recorded approval:

```bash
python3 -m sandcastle.cli fetch pip requests --approved-by "you"
```

Each download is hashed into a manifest and logged for review. Package arguments must be plain registry names (optionally `==<version>` for pip, `@<version>` for npm) — options and URLs are rejected before any subprocess runs, and pip's index is pinned to pypi.org. Inside
the sandbox, pip and npm run offline against that cache and fail fast
(exit 77) on anything you didn't pre-approve. `verify-cache` re-hashes
the cache so tampering is detectable. See
[docs/scrutiny-protocol.md](scrutiny-protocol.md).

### The opt-in VM boundary

The sandbox shares the host kernel; a VM does not. Add a `vm` section
to the spec to spawn a real hypervisor-backed virtual machine **on the
host** that you or an agent can log into for interactive testing and
analysis — serial console in the terminal or the web console, or ssh
via a loopback-only forward. See [ADR-013](architecture.md) and the
[vm examples](#virtual-machine-vm) below.

### Host probes

`probes` runs 16 capability checks so you know before a run whether the
host can deliver the lockdown:

```
unshare-binary  userns  tmpfs  proc  mknod  pivot  devpts  lo-up
egress  seccomp  rlimit  gpu-amd  gpu-nvidia  user-notif  kvm  vm-hypervisor
```

- `PASS` — capability present.
- `DEGRADED` — present with a fallback (e.g. `mknod` blocked → `/dev`
  is a read-only bind of the host's `/dev`; lockdown still holds, but
  data-only channels like `/dev/log` stay reachable).
- `WARN` — optional capability absent (GPU vendor not present, no
  `/dev/kvm`, no hypervisor binary, `seccomp(USER_NOTIF)` unavailable).
  WARNs never fail a run unless the spec asks for that feature.
- `FAIL` — a required capability is missing; sandbox runs will refuse
  to start rather than run without the lockdown.

## The web console

```bash
python3 -m sandcastle.cli ui                    # http://127.0.0.1:8642/?token=…
python3 -m sandcastle.cli ui --port 9000 --token-file /tmp/sc.token
```

- **Loopback only.** The console binds `127.0.0.1` and never accepts
  remote connections (sharing with `--lan` is a separate, view-only
  server; see **Sharing** below), and it validates the `Host` header to block
  DNS-rebinding tricks.
- **Token.** A random session token is printed at startup and must be
  passed as `?token=…` in the URL. With `--token-file PATH`, the token
  is written to that file with `0600` permissions instead of relying on
  stdout (useful for the frozen executable, whose banner stays buffered
  when piped). Treat the token like a password: anyone with the URL can
  drive the console.
- **Mobile-friendly.** Works on phone viewports (320px+) with
  touch-sized controls, a sticky nav, and a console that survives
  reconnects.
- **Zero-dependency.** Python's built-in HTTP server plus hand-written
  HTML/CSS/JS — same rule as the rest of the project.

It is a tool for your own machine, not a service to expose to others.

### Views

| Nav button | What it does |
|---|---|
| **Overview** | Live processor, memory, graphics and disk load, this computer's machines (the opt-in VM included), recent runs, and how many network attempts the last run made. |
| **Run** | Type a command (or pick an example) and press **Run in sandbox**. Output streams in; the result says whether it finished, failed, or was stopped for a network attempt. Same code path as the CLI. |
| **Virtual machine** | The opt-in VM (ADR-013): **Start** / **Stop**, its size and state, the ready-to-copy ssh command, and a live serial console. **Open console** attaches; the input box types into the guest; **Send Ctrl-C** interrupts. |
| **Blocked attempts** | The `report` output: where attempts came from, their kind, what they tried to reach, and what to do instead. The raw record is `network-attempts.jsonl` under `~/.local/state/sandcastle/reports/`. |
| **Packages** | The dependency gate: pick pip or npm, list packages, enter your name, and press **Approve and download**. **Check files** re-hashes the cache against its manifest. |
| **Rules** | A form for `sandcastle.json`: folders, network, graphics, limits. Validated before saving; keys the form doesn't show, such as `vm`, are kept. |
| **Sandbox checks** | The probe results for this computer, with **Check again**. |
| **Sharing** | Turns the view-only network page on or off, shows its QR code and pairing code, and lists paired devices (ADR-016). |

## CLI reference

Run as `python3 -m sandcastle.cli <command>` or `./sandcastle <command>`
with the executable.

| Command | What it does |
|---|---|
| `probes` | Run the 16 host capability checks (see above). |
| `init [--spec PATH] [--force]` | Write a starter `sandcastle.json`. |
| `run [--spec PATH] -- <cmd…>` | Run a command inside the sandbox. |
| `shell [--spec PATH]` | Open an interactive shell inside the sandbox. |
| `fetch pip\|npm <pkg…> [--no-deps] --approved-by NAME` | Download dependencies on the host through the gate, approval recorded. |
| `verify-cache` | Re-hash the dependency cache against its manifest. |
| `report [--json]` | Summarize blocked network attempts and what to do about them. |
| `desktop [--port N] [--no-lan]` | Open the dashboard in its own window and share the view-only page. |
| `ui [--port N] [--token-file PATH] [--lan]` | Launch the web console (loopback only); `--lan` adds the view-only page. |
| `vm start\|stop\|status [--json]\|console\|ssh [-- cmd…]` | Manage and log into the opt-in VM. |

**Exit codes**

| Code | Meaning |
|---|---|
| `0` | Success (for `vm status`: the VM is running). |
| `1` | `vm status` only: the VM is not running. |
| `2` | Clean, actionable error: bad spec, missing driver/hypervisor/GPU (`No verified driver` on Windows for `run`/`shell`), or the environment can't satisfy the request. Never a traceback. |
| `77` | A dependency was used inside the sandbox without being pre-approved through the gate. |
| `78` | Strict mode (`network.strict: true`) saw a network attempt. |

## The spec file (`sandcastle.json`)

| Key | Meaning |
|---|---|
| `version` | Spec format version; must be `1` (written by `init`). Required. |
| `workdir` | Host directory the sandbox runs in; mounted writable at `/work`. The spec file itself is read-only inside the sandbox, and packages and reports are kept outside it. Sandcastle's own folder and your whole home folder are refused. |
| `network.mode` | `off` (default: no network at all) or `loopback` (AF_INET allowed to 127.x only — local services become reachable from inside). |
| `network.strict` | `true` fails the run (exit 78) on any network attempt. |
| `filesystem.mounts` | Extra host paths to bind in, each read-only or read-write. `..` escapes and reserved targets are rejected. |
| `limits` | rlimits: CPU seconds, memory, file size, process count, … |
| `env` | Environment variables for the workload. |
| `offline` | Offline pip/npm flags for the run. |
| `gpu` | Opt-in AMD (`"amd"`) and/or NVIDIA (`"nvidia"`) access, `true`/`false` or `{"profile": "compute"\|"full"}`. GPU on = trusted code only (driver DMA relaxes the memory boundary; network and filesystem lockdown are unaffected). |
| `attribution` | `{"native": true}` attributes blocked `socket()` calls from native binaries to the exact executable (seccomp `USER_NOTIF`, deny-only). |
| `vm` | Opt-in VM boundary (below). |

Unknown keys are rejected on purpose, so typos fail loudly.

### The `vm` section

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

- `image` (required when enabled) — bootable disk image; `kernel`,
  `initrd`, `append` optionally boot a kernel directly.
- `network` — `none` (default: the guest has no network), `user` (sealed: only
  the ssh login) or `internet` (reaches the internet, your local network
  and services on this computer, a trust decision). With the last two,
  `ssh_port` forwards `127.0.0.1:<port>` on the host to guest port 22.
- KVM is probed per run; without it (Windows included) the VM is refused,
  because software emulation is slow and not a security boundary. For a
  guest you trust, `"allow_emulation": true` permits it.
- VM state lives under `~/.local/state/sandcastle/vm/`, outside the
  workdir, so a sandboxed workload can never reach it. No host
  filesystem is shared with the guest — files move via ssh/scp or the
  console.

## Practical examples

### Run untrusted code and see the tripwire

```bash
python3 -m sandcastle.cli init
python3 -m sandcastle.cli run -- python3 -c "import urllib.request; urllib.request.urlopen('https://example.com')"
# -> blocked; the attempt is logged with the file that made it
python3 -m sandcastle.cli report
```

### Approve a dependency, then use it

```bash
python3 -m sandcastle.cli fetch pip requests --approved-by "you"
python3 -m sandcastle.cli run -- python3 -c "import requests; print('ok')"
python3 -m sandcastle.cli verify-cache     # re-check the cache hashes
# using something NOT fetched:
python3 -m sandcastle.cli run -- python3 -c "import flask"   # -> exit 77
```

### Strict mode

```json
"network": { "mode": "off", "strict": true }
```

Any network attempt now fails the whole run with exit 78.

### Interactive work inside the sandbox

```bash
python3 -m sandcastle.cli shell
# …inside the sandbox: everything you run is locked down…
```

### Virtual machine: spawn, log in, analyze

```bash
# add a "vm" section to sandcastle.json (see above), then:
python3 -m sandcastle.cli vm start                 # spawn in the background
python3 -m sandcastle.cli vm status                # exit 0 running / 1 not
python3 -m sandcastle.cli vm console               # serial console; Ctrl-] detaches
python3 -m sandcastle.cli vm ssh                   # print the ssh command
python3 -m sandcastle.cli vm ssh -- uname -a       # run a command over ssh
python3 -m sandcastle.cli vm stop
```

The guest image needs a login on the serial console (e.g.
`console=ttyS0` with a getty on `ttyS0`) for `vm console`, and an ssh
server plus your key for `vm ssh`. The same VM is controllable from the
web console's **Virtual machine** page, including a browser-based serial console.

### Drive everything from the browser

```bash
python3 -m sandcastle.cli ui --token-file ~/.sandcastle-token
# open the printed http://127.0.0.1:8642/?token=… URL
# (or read the token from ~/.sandcastle-token)
```

## Troubleshooting

- **`probes` shows FAIL on `userns`/`mknod`/… and `run` exits 2.** The
  host (or an outer container) blocks unprivileged user namespaces.
  SandCastle refuses to run without the lockdown rather than running
  degraded. On GitHub-hosted runners this is expected — run on a normal
  Linux host or VM.
- **`run`/`shell` on Windows exit 2 with `No verified driver`.** Sandbox
  drivers are Linux-only for now; the CLI, `ui`, and `vm` work on
  Windows.
- **`mknod` DEGRADED.** `/dev` falls back to a read-only bind of the
  host's `/dev`; lockdown still holds, but data-only channels like
  `/dev/log` stay reachable.
- **`user-notif` WARN.** The kernel/outer sandbox blocks
  `seccomp(USER_NOTIF)`; specs with `"attribution": {"native": true}`
  fail fast with an actionable error. Default runs are unaffected.
- **`kvm` / `vm-hypervisor` WARN.** No `/dev/kvm` (VMs need `allow_emulation`,
  slower) or no hypervisor binary on PATH (`vm start` fails fast with a
  clear message). Neither affects sandbox runs.
- **`gpu-amd` / `gpu-nvidia` WARN.** No GPU of that vendor present; a
  spec asking for it fails fast with exit 2.
- **`fetch` says a package is already cached / `verify-cache` fails.**
  The manifest hash mismatch means the cache was modified outside the
  gate — treat it as tampering: clear the cache directory and re-fetch
  with approval.
- **Console URL doesn't load.** The console binds loopback only, so open
  it on the same machine, and include the full `?token=…`. With
  `--token-file`, read the token from that file.

## Honest limits

- The sandbox shares the host kernel — containment is against
  accidental and opportunistic access, not kernel 0-days. For hostile
  code at scale or interactive login sessions, use the opt-in `vm`
  boundary.
- Mounts are your call: the spec can bind any host path in; validation
  rejects `..` escapes and reserved targets, but what you expose is your
  decision.
- See the README's *What SandCastle does not protect against* for the
  full list.
