"""CI gate for Topos (see CLAUDE.md): every file must pass all four pillars.

    topos evaluate . -r --json > topos.json
    python .github/scripts/topos_gate.py topos.json

The Topos CLI reports raw verdicts; only its MCP evaluator applies the `[[secure.allow]]`
entries in .topos.toml. This script applies them the same way for CI: a SECURE failure
passes only when the file is an allow entry's scope, every allowed pattern still appears
in it, and it has no more dangerous calls than it has allow entries. A new dangerous call
in that file, or any other failure, fails the build.
"""
from __future__ import annotations

import json
import sys
import tomllib
from collections import defaultdict
from pathlib import Path

PILLARS = ("simple", "secure", "navigable", "composable")


def allow_entries(path: Path = Path(".topos.toml")) -> dict[str, list[str]]:
    """Allowed patterns per file scope."""
    cfg = tomllib.loads(path.read_text()) if path.exists() else {}
    out: dict[str, list[str]] = defaultdict(list)
    for entry in cfg.get("secure", {}).get("allow", []):
        out[entry["scope"]].append(entry["pattern"])
    return out


def _allowed(rel: str, result: dict, allow: dict[str, list[str]]) -> bool:
    patterns = allow.get(rel, [])
    calls = result.get("raw_metrics", {}).get("cpg.dangerous_calls", 0)
    text = Path(rel).read_text() if patterns else ""
    return bool(patterns) and calls <= len(patterns) and all(p in text for p in patterns)


def problems(result: dict, allow: dict[str, list[str]]) -> list[str]:
    """Why one file fails the gate (empty when it passes)."""
    rel = result["file"].removeprefix("./")
    if not result.get("is_parseable", True):
        return [f"{rel}: could not be parsed"]
    dims = result.get("dimensions", {})
    failed = [p for p in PILLARS if dims.get(p) != p.upper()]
    if "secure" in failed and _allowed(rel, result, allow):
        failed.remove("secure")
    return [f"{rel}: fails {p.upper()} ({dims.get(p, 'not scored')})" for p in failed]


def main(argv: list[str]) -> int:
    report = json.loads(Path(argv[1]).read_text())
    allow = allow_entries()
    bad = [msg for r in report["results"] for msg in problems(r, allow)]
    print("\n".join(bad) or f"Topos gate: all {len(report['results'])} files pass every pillar.")
    return 1 if bad else 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
