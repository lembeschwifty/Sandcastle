# Changelog

All notable changes to SandCastle are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); the project uses
semantic versioning.

## [Unreleased]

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
