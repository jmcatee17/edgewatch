"""The one-time TEST split scoring for the frozen models.

    edgewatch final    score the TEST split once for the frozen models and the baselines

Refuses to run twice (the stored result is returned instead), and `freeze` refuses
to re-freeze afterwards, so the test result stays a genuine held-out estimate.
"""
from __future__ import annotations

import json

from ..db import connect, get_state, set_state, utcnow
from .freeze import descendants, verify_frozen
from .stored import score_missing_test


def _frozen_runs() -> tuple[dict, list[int]]:
    """(frozen record, every run to score in member-first order), after the integrity check."""
    with connect(readonly=True) as conn:
        frozen = json.loads(get_state(conn, "frozen") or "null")
        if not frozen:
            raise RuntimeError("freeze a model first: `edgewatch select` then `edgewatch freeze`")
        problems = verify_frozen(conn)
        if problems:
            raise RuntimeError("; ".join(problems))
        targets = [frozen["active"]["run_id"]] + ([frozen["shadow"]["run_id"]] if frozen.get("shadow") else [])
        targets += [r for r in frozen["references"].values() if r]
        # Every run involved, members included. Members always have smaller run ids
        # than the ensembles built from them, so ascending order scores members first.
        return frozen, sorted(set(targets) | set(descendants(conn, targets)))


def _result_row(conn, rid: int, epss: int | None, graded_n: int) -> dict:
    from .runner import vs_reference
    r = conn.execute("SELECT model, metrics FROM model_runs WHERE run_id = ?", (rid,)).fetchone()
    t = json.loads(r["metrics"])["test"] or {}
    compare = epss and rid != epss and graded_n
    return {
        "model": r["model"], "run_id": rid, "n": t.get("n"), "positives": t.get("positives"),
        "recall_at_10pct": t.get("recall_at_10pct"), "recall_at_20pct": t.get("recall_at_20pct"),
        "avg_precision": t.get("avg_precision"), "ci": (t.get("ci") or {}).get("recall_at_10pct"),
        "median_days_warning": (t.get("lead") or {}).get("median_days_warning"),
        "vs_epss": vs_reference(conn, rid, epss, "test") if compare else None,
    }


def _results(frozen: dict) -> dict:
    from .runner import graded_frame
    out = {"scored_at": utcnow(), "rows": {}}
    refs = frozen["references"]
    roles = [("active", frozen["active"]["run_id"]), ("shadow", (frozen.get("shadow") or {}).get("run_id")),
             ("epss", refs.get("epss")), ("cvss", refs.get("cvss"))]
    with connect(readonly=True) as conn:
        n = len(graded_frame(conn, "test"))
        out["rows"] = {role: _result_row(conn, rid, refs.get("epss"), n) for role, rid in roles if rid}
    return out


def final(df=None) -> dict:
    """Score the test split ONCE for the frozen active/shadow models and EPSS/CVSS."""
    from .runner import load_dataset
    with connect(readonly=True) as conn:
        done = get_state(conn, "final_scored")
    if done:
        return json.loads(done)
    frozen, order = _frozen_runs()
    score_missing_test(order, df if df is not None else load_dataset()[0])
    out = _results(frozen)
    with connect() as conn:
        set_state(conn, "final_scored", json.dumps(out, default=float))
    return out
