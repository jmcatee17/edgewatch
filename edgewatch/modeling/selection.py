"""Pick, freeze and finally test the production model.

    edgewatch select   apply the selection rule to the rolling evaluation (no side effects
                       beyond storing the decision)
    edgewatch freeze   record the winner (active) and runner-up (shadow) as specific model
                       runs, with checksums of their weights
    edgewatch final    score the TEST split once for the frozen models and the baselines

The rule (project plan, fixed before training; rolling evaluation added in Week 4
because validation alone has 14 exploited CVEs):
 1. Primary: pooled recall at a 10% review budget across the rolling folds.
 2. Tie-break, within 2 points of the best: median days of warning, then average precision.
 3. Must beat EPSS by the PAIRED check: the 90% range of (model - EPSS), from
    resampling the same weeks, lies above zero. Otherwise production stays on the
    best baseline and the best learned model runs in shadow.
 4. Practical: scores a day's new CVEs (200) in under 10 minutes on the Mac.
"""
from __future__ import annotations

import json

from ..db import connect, set_state, utcnow
from .rolling import stored_report

TIE_MARGIN = 0.02
DAILY_CVES, DAILY_LIMIT_S = 200, 600


def _order(rows: list[dict]) -> list[dict]:
    """Rule 1 + 2: best primary first; within TIE_MARGIN of the leader, more warning then AP."""
    rows = sorted(rows, key=lambda r: -r["recall"])
    if not rows:
        return rows
    top = rows[0]["recall"]
    tied = [r for r in rows if r["recall"] >= top - TIE_MARGIN - 1e-9]
    rest = [r for r in rows if r not in tied]
    tied.sort(key=lambda r: (-(r["warning"] if r["warning"] is not None else -1), -r["ap"]))
    return tied + rest


def _leaf_models(report: dict, name: str) -> list[str]:
    """The non-ensemble models underneath `name` (itself, unless it's an ensemble)."""
    models = report["models"]
    if models[name]["family"] != "ensemble":
        return [name]
    leaves, stack = [], list(models[name]["members"] or [])
    while stack:
        x = stack.pop()
        if x in models and models[x]["family"] == "ensemble":
            stack += models[x]["members"] or []
        else:
            leaves.append(x)
    return leaves


def _daily_seconds(report: dict, name: str) -> float | None:
    """Projected seconds to score DAILY_CVES with this model (members add up)."""
    total = 0.0
    for leaf in set(_leaf_models(report, name)):
        t = (report["models"].get(leaf) or {}).get("timing")
        if t and t["scored_rows"]:
            total += t["score_seconds"] / t["scored_rows"] * DAILY_CVES
    return total


def _row(report: dict, name: str, m: dict) -> dict:
    p = m["pooled"] or {}
    vs = m.get("vs_epss")
    secs = _daily_seconds(report, name)
    return {
        "model": name, "family": m["family"], "recall": p.get("recall_at_10pct") or 0.0,
        "ap": p.get("avg_precision") or 0.0, "warning": (p.get("lead") or {}).get("median_days_warning"),
        "vs_epss": vs, "beats_epss_paired": bool(vs and vs["range"][0] > 0),
        "beats_epss_plain": bool(vs and vs["diff"] > 0),
        "daily_seconds": secs, "fast_enough": secs is None or secs < DAILY_LIMIT_S,
    }


def _range_text(vs: dict) -> str:
    return f"{vs['range'][0] * 100:+.0f} to {vs['range'][1] * 100:+.0f}"


def _learned_wins(eligible: list[dict], learned: list[dict], baselines: list[dict]):
    active = eligible[0]
    shadow = next((r for r in learned if r is not active), baselines[0] if baselines else None)
    reason = (f"{active['model']} leads the learned models that beat EPSS on the paired check "
              f"(+{active['vs_epss']['diff'] * 100:.1f} pts, 90% range {_range_text(active['vs_epss'])})")
    return active, shadow, [reason]


def _baseline_stays(learned: list[dict], baselines: list[dict]):
    active = baselines[0] if baselines else None
    shadow = learned[0] if learned else None
    reasons = []
    if shadow and shadow["vs_epss"]:
        reasons.append(f"no learned model clears the paired check: the best, {shadow['model']}, is "
                       f"{shadow['vs_epss']['diff'] * 100:+.1f} pts vs EPSS with a 90% range of "
                       f"{_range_text(shadow['vs_epss'])}")
    reasons.append(f"rule 3: production stays on the best baseline ({active['model'] if active else 'none'}); "
                   f"{shadow['model'] if shadow else 'no model'} runs in shadow to keep collecting live evidence")
    return active, shadow, reasons


def _pool_summary(folds: list[dict]) -> str:
    return (f"pooled over {len(folds)} folds ({', '.join(f['name'] for f in folds)}): "
            f"{sum(f['positives'] for f in folds)} exploited of {sum(f['n'] for f in folds):,} core edge CVEs")


def _load_report(report: dict | None) -> dict:
    if report is None:
        with connect(readonly=True) as conn:
            report = stored_report(conn)
    if not report or not report.get("models"):
        raise RuntimeError("no rolling evaluation yet: run `edgewatch rolling run` first")
    return report


def _ranked(rows: list[dict]) -> tuple[list[dict], list[dict], list[dict]]:
    """(learned, baselines, eligible learned), each in rule order."""
    learned = _order([r for r in rows if r["family"] != "baseline"])
    baselines = _order([r for r in rows if r["family"] == "baseline"])
    # The tie-break applies among the models that clear the bar, not against ones that don't.
    eligible = _order([r for r in learned if r["beats_epss_paired"] and r["fast_enough"]])
    return learned, baselines, eligible


def _primary_line(active: dict | None, shadow: dict | None) -> list[str]:
    if not (active and active["recall"] and shadow):
        return []
    return [f"primary metric: {active['model']} {active['recall'] * 100:.1f}% vs "
            f"{shadow['model']} {shadow['recall'] * 100:.1f}% recall at 10% reviewed"]


def select(report: dict | None = None) -> dict:
    report = _load_report(report)
    learned, baselines, eligible = _ranked([_row(report, name, m) for name, m in report["models"].items()])
    active, shadow, why = (_learned_wins(eligible, learned, baselines) if eligible
                           else _baseline_stays(learned, baselines))
    reasons = [_pool_summary(report["folds"])] + why + _primary_line(active, shadow)
    decision = {"created_at": utcnow(), "rule": "paired", "active": active and active["model"],
                "shadow": shadow and shadow["model"], "reasons": reasons,
                "table": learned + baselines, "report_created_at": report["created_at"]}
    with connect() as conn:
        set_state(conn, "selection", json.dumps(decision, default=float))
    return decision
