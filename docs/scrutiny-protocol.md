# SandCastle Dependency Scrutiny Protocol

The product-side embodiment of the owner's Pre-Build Dependency Gate
standing order: *third-party dependency downloads are allowed only in
the initial build phase, only with the mission owner's explicit approval
for each package, and only after the Security Auditor (URL) scrutinizes
the package. Every approved dependency is recorded with name, version,
source, and hash.*

## The rule

1. **Never inside a sandbox.** Downloads happen host-side, before any
   sandboxed build. Sandboxes are offline by construction.
2. **Never without approval.** `sandcastle fetch` requires
   `--approved-by '<owner>'`; the name is recorded. Without it: exit 77.
   A whitespace-only approver is rejected.
3. **Always recorded.** Each fetch writes:
   - `manifest.json` — every artifact with sha256, size, requested
     packages, fetch time, and the approver.
   - `dep-scrutiny.json` — a scrutiny record per fetch: tool, packages,
     approver, and status `pending URL review`.

## The review (URL, Security Auditor)

Before fetched artifacts are used in a build, each package is scrutinized
for:

- **Known vulnerabilities** (CVE history, severity, exposure relevant to
  the intended use)
- **Maintainership** (abandoned? single maintainer? recent releases?)
- **Necessity** (is the dependency actually needed, or is stdlib enough?)
- **Safer alternatives** (smaller, better-maintained equivalents)

Findings are filed to the mission owner, who decides: accept, substitute,
or reject. Nothing is used until the record's status moves from `pending URL review` to `reviewed`.

## In-sandbox enforcement

Inside a sandbox, pip runs with `--no-index` against the read-only cache
(`PIP_FIND_LINKS=/var/cache/sandcastle`); npm runs with
`offline=true` and `fetch_retries=0`. Anything not pre-fetched fails
fast. `sandcastle verify-cache` re-hashes the cache against the
manifest; any mismatch (tampering) is reported as a problem, exit 1.

## Exit codes

- `0` — cache intact
- `1` — verification problems found
- `77` — gate not satisfied (no owner approval recorded)
