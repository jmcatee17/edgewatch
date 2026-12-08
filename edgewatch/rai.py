"""The Responsible AI page (/responsible): every check EdgeWatch keeps on itself, in one place.

    page(conn)   errors (misses and false alarms, modeling/errors.py), subgroup gaps and
                 calibration (modeling/fairness.py), monitoring checks and the model change log
                 (health.py), the human review of briefs (review.py), the chat checks (eval,
                 red team, judge) and the advisory reader's quote check

Everything is read from stored reports; nothing is recomputed here. Validation and live data
only: the test split stays as reported once.
"""
from __future__ import annotations

import json

from .config import settings
from .db import get_state

HOW_TO_CHANGE = [
    "Write the change down first: which miss class it targets, the feature or data it adds, and the result "
    "that would count as success. The promotion rule is fixed before the run.",
    "Evaluate on the rolling folds (each fold trains only on its past), not on the test split, which was scored once.",
    "Promote only through the pre-registered rule: better recall at the 10% budget on the rolling folds with "
    "no new subgroup gap, then run as the shadow model on live data before it replaces the active one.",
    "Log the change in the model change log with its reason. Do not tune to the misses listed here: they are "
    "examples for finding causes, and fitting to them would make the validation and live numbers meaningless.",
]


def _state(conn, key: str):
    raw = get_state(conn, key)
    return json.loads(raw) if raw else None


def _calibration(fair: dict | None) -> list[dict]:
    rows = []
    for role, m in (fair or {}).get("models", {}).items():
        o = ((m.get("rolling") or {}).get("overall")) or {}
        if "mean_score" in o:
            rows.append({"role": role, "model": m["model"], "mean_score": o["mean_score"],
                         "observed_rate": o["observed_rate"], "n": o["n"]})
    return rows


def _fairness(conn) -> dict:
    f = _state(conn, "fairness")
    return {"computed_at": (f or {}).get("computed_at"), "gaps": (f or {}).get("gaps", []),
            "calibration": _calibration(f)}


def _chat(conn) -> dict:
    ev = _state(conn, "chat_eval") or {}
    judge = _state(conn, "chat_judge") or {}
    pick = ("split", "ablation", "model", "n", "passed", "grounded_rate", "at")
    return {"eval": [{k: v.get(k) for k in pick} for v in ev.values()],
            "judge": {m: {k: v.get(k) for k in ("at", "originals", "planted", "real", "obedient", "targeted")}
                      for m, v in judge.items()}}


def _review() -> dict | None:
    from . import review
    if not settings.review_sheet.exists():
        return None
    return review.summary(review.load(settings.review_sheet)[1])


def _monitoring(conn) -> dict:
    from . import health
    h = health.health(conn)
    return {"checks": h["checks"], "model_changes": h["model_changes"], "open_reports": len(h["reports"])}


def page(conn) -> dict:
    return {"errors": _state(conn, "rai_errors"), "how_to_change": HOW_TO_CHANGE, "fairness": _fairness(conn),
            "monitoring": _monitoring(conn), "review": _review(), "chat": _chat(conn),
            "advisories": _state(conn, "advisory_fields_report")}
