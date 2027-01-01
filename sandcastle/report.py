"""Network-attempt report: aggregation, rendering, scrutiny guidance.

Entries are written by the in-sandbox tripwire shim as JSON lines; this
module aggregates them into a summary the mission owner (and the League's
scrutiny round) can act on.
"""
from __future__ import annotations

import json
import os

REPORT_FILENAME = "network-attempts.jsonl"


def read_entries(report_dir: str) -> list:
    path = os.path.join(report_dir, REPORT_FILENAME)
    entries = []
    if not os.path.exists(path):
        return entries
    with open(path, "r", encoding="utf-8", errors="replace") as fh:
        for line in fh:
            line = line.strip()
            if not line:
                continue
            try:
                entry = json.loads(line)
            except (ValueError, RecursionError):
                continue
            # the workload can write to this file: keep only real entries
            if isinstance(entry, dict):
                entries.append(entry)
    return entries


def aggregate(entries: list) -> dict:
    by_kind: dict = {}
    by_origin: dict = {}
    for entry in entries:
        kind = str(entry.get("kind", "unknown"))
        by_kind[kind] = by_kind.get(kind, 0) + 1
        origin = str(entry.get("origin", "unknown"))
        by_origin[origin] = by_origin.get(origin, 0) + 1
    return {
        "count": len(entries),
        "by_kind": by_kind,
        "by_origin": by_origin,
        "targets": sorted({str(e.get("detail", "?")) for e in entries}),
    }


def scrutiny_advice(summary: dict) -> list:
    """Alternatives the League scrutiny round evaluates, in order."""
    return [
        "pre-fetch: add the dependency to the offline cache (sandcastle fetch)",
        "vendor: copy the needed data/module into the workdir",
        "stub: provide a local-only mock of the service",
        "allowlist: an explicit owner-approved network exception (v2 feature)",
    ]


def render(summary: dict) -> str:
    lines = []
    count = summary["count"]
    if count == 0:
        return "SandCastle report: no network attempts. The sandbox stayed air-gapped."
    lines.append(f"SandCastle report: {count} network attempt(s) blocked and reported.")
    for kind, n in sorted(summary["by_kind"].items()):
        lines.append(f"  {kind}: {n}")
    targets = summary["targets"]
    if targets:
        shown = ", ".join(targets[:10]) + ("..." if len(targets) > 10 else "")
        lines.append(f"  targets: {shown}")
    origins = sorted(summary["by_origin"].items(), key=lambda kv: -kv[1])
    for origin, n in origins[:5]:
        lines.append(f"  origin: {origin} ({n})")
    lines.append("Scrutiny alternatives to evaluate:")
    for i, item in enumerate(scrutiny_advice(summary), 1):
        lines.append(f"  {i}. {item}")
    return "\n".join(lines)
