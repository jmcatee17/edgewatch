"""Promotion of the shadow model (rule pre-registered 2026-11-08), and documented exceptions."""
from __future__ import annotations

import json
from datetime import timedelta

import numpy as np
import pandas as pd

from ..config import settings
from ..db import connect, get_state, utcnow
from .freeze import freeze

PROMOTE_LIVE_MIN_POSITIVES = 30
PROMOTION_RULE = (
    "Promote the shadow to active if (a) on the one-time test split its paired difference vs the "
    "active model has a 90% range above zero, or, failing that, (b) on the live scorecard, with at "
    f"least {PROMOTE_LIVE_MIN_POSITIVES} exploited CVEs in closed 30-day windows, the same paired "
    "check passes. Recorded before the test split was scored.")


def _verdict(vs: dict, metric: str = " recall@10%") -> tuple[bool, str]:
    ok = vs["range"][0] > 0
    return ok, (f"{vs['diff'] * 100:+.1f} pts{metric} (90% range {vs['range'][0] * 100:+.0f} to "
                f"{vs['range'][1] * 100:+.0f}): " + ("passes" if ok else "does not pass"))


def _test_check(conn, shadow: int, active: int) -> tuple[dict | None, str]:
    """(basis if the test-split check passes, reason)."""
    from .runner import vs_reference
    if not get_state(conn, "final_scored"):
        return None, "test split not scored yet (edgewatch final)"
    vs = vs_reference(conn, shadow, active, "test")
    if not vs:
        return None, "test split scored, but no graded test rows to compare on"
    ok, text = _verdict(vs)
    return ({"split": "test", **vs} if ok else None), f"test split: shadow vs active {text}"


def _closed_live(conn, closed_through: str) -> pd.DataFrame:
    w = settings.primary_window
    g = pd.read_sql_query(
        f"""SELECT cve_id, published, label_{w} AS label FROM labels
            WHERE split = 'live' AND segment = 'core' AND label_{w} IS NOT NULL
            AND published <= ?""", conn, params=(closed_through,))
    g["published"] = pd.to_datetime(g["published"]).dt.date
    g["week"] = [d - timedelta(days=d.weekday()) for d in g["published"]]
    return g


def _live_scores(conn, run_id: int, ids) -> np.ndarray:
    got = dict(conn.execute("SELECT cve_id, score FROM predictions WHERE run_id = ? AND split = 'live'",
                            (run_id,)).fetchall())
    return np.array([got.get(c) if got.get(c) is not None else -np.inf for c in ids], float)


def _live_check(conn, shadow: int, active: int) -> tuple[dict | None, str]:
    from .. import production
    from .metrics import paired_bootstrap
    sc = production.scorecard(conn)
    if sc["closed_positives"] < PROMOTE_LIVE_MIN_POSITIVES:
        return None, (f"live: {sc['closed_positives']} exploited CVEs in closed windows, "
                      f"rule needs {PROMOTE_LIVE_MIN_POSITIVES}")
    g = _closed_live(conn, sc["closed_through"])
    vs = paired_bootstrap(g, _live_scores(conn, shadow, g["cve_id"]), _live_scores(conn, active, g["cve_id"]),
                          reps=2000)
    ok, text = _verdict(vs, metric="")
    reason = (f"live ({sc['closed_positives']} exploited, closed through {sc['closed_through']}): "
              f"shadow vs active {text}")
    return ({"split": "live", **vs} if ok else None), reason


def promotion_check(conn) -> dict:
    """Does the frozen shadow meet the pre-registered promotion rule?"""
    frozen = json.loads(get_state(conn, "frozen") or "null")
    if not frozen or not frozen.get("shadow"):
        return {"eligible": False, "reasons": ["no frozen shadow model"], "rule": PROMOTION_RULE}
    a, sh = frozen["active"]["run_id"], frozen["shadow"]["run_id"]
    basis, reason = _test_check(conn, sh, a)
    reasons = [reason]
    if basis is None:
        basis, reason = _live_check(conn, sh, a)
        reasons.append(reason)
    return {"eligible": basis is not None, "basis": basis, "reasons": reasons, "rule": PROMOTION_RULE,
            "active": frozen["active"]["model"], "shadow": frozen["shadow"]["model"]}


def promote() -> dict:
    """Swap active and shadow if, and only if, the pre-registered rule is met."""
    with connect(readonly=True) as conn:
        check = promotion_check(conn)
    if not check["eligible"]:
        raise RuntimeError("promotion rule not met: " + "; ".join(check["reasons"]))
    f = freeze(check["shadow"], check["active"],
               _promotion={"at": utcnow(), "rule": PROMOTION_RULE, "basis": check["basis"],
                           "previous_active": check["active"]})
    return {"check": check, "frozen": f}


def promote_exception(reason: str) -> dict:
    """Swap active and shadow OUTSIDE the pre-registered rule, as a documented exception.

    For when the active model's evaluation no longer applies (e.g. its input changed after
    freezing). Records the reason and the evidence at the time: the rule check, the live
    scorecard, the EPSS drift check and the test result. Weights are not retrained."""
    from .. import production
    from ..health import epss_drift
    if not reason or len(reason.strip()) < 20:
        raise RuntimeError("an exception needs a written reason (at least a sentence)")
    with connect(readonly=True) as conn:
        check = promotion_check(conn)
        if not check.get("shadow") or check["shadow"] == check.get("active"):
            raise RuntimeError("no distinct frozen shadow to promote")
        evidence = {"rule_check": check["reasons"], "scorecard": production.scorecard(conn),
                    "epss_drift": epss_drift(conn),
                    "test": json.loads(get_state(conn, "final_scored") or "null")}
    f = freeze(check["shadow"], check["active"],
               _promotion={"at": utcnow(), "type": "exception", "reason": reason.strip(),
                           "rule": PROMOTION_RULE, "rule_met": check["eligible"],
                           "previous_active": check["active"], "evidence": evidence})
    return {"check": check, "frozen": f}
