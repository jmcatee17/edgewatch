"""Train, score and register models. `edgewatch evaluate` calls run_models().

Discipline (from the project plan):
* Models are compared on the VALIDATION split.
* The TEST split is scored only with final=True, once, for the final report.
"""
from __future__ import annotations

import json
import logging
import sqlite3

from datetime import timedelta

import numpy as np
import pandas as pd

from ..config import settings
from ..db import connect, utcnow
from .baselines import BASELINES
from .data import coverage, load_frame
from .metrics import evaluate, paired_bootstrap

log = logging.getLogger(__name__)


def register(conn: sqlite3.Connection, model, metrics: dict, data_info: dict,
             preds: dict[str, tuple], final: bool, notes: str | None = None) -> int:
    run_id = conn.execute(
        """INSERT INTO model_runs (model, family, label_days, created_at, params, data, metrics, final, notes)
           VALUES (?,?,?,?,?,?,?,?,?)""",
        (model.name, model.family, settings.primary_window, utcnow(), json.dumps(model.params),
         json.dumps(data_info), json.dumps(metrics, default=float), int(final), notes)).lastrowid
    now = utcnow()
    rows = [(run_id, cid, split, None if np.isnan(s) else float(s), now)
            for split, (ids, scores) in preds.items() for cid, s in zip(ids, scores)]
    conn.executemany("INSERT INTO predictions VALUES (?,?,?,?,?)", rows)
    return run_id


def load_dataset() -> tuple:
    with connect(readonly=True) as conn:
        df = load_frame(conn)
    if df.empty:
        raise RuntimeError("no labeled data: run `edgewatch labels` first")
    info = {"coverage": coverage(df), "neg_sample_rate": settings.neg_sample_rate}
    return df, info


def fit_and_register(model, df, info: dict, final: bool = False) -> dict:
    """Fit on train, grade on val (and test if final), store metrics and scores."""
    train = df[df["split"] == "train"]
    log.info("%s: fitting on %d training rows", model.name, len(train))
    model.fit(train)
    metrics, preds = {"val": None, "test": None}, {}
    for split in (["val", "test"] if final else ["val"]):
        part = df[df["split"] == split].reset_index(drop=True)
        if getattr(model, "core_only", False):
            # Slow or rank-based models score only the graded rows; the rest are NaN.
            scores = np.full(len(part), np.nan)
            core = (part["segment"] == "core").to_numpy()
            scores[core] = model.score(part[core].reset_index(drop=True))
        else:
            scores = model.score(part)
        metrics[split] = evaluate(part, scores, probabilistic=model.probabilistic)
        preds[split] = (part["cve_id"].tolist(), scores)
    if hasattr(model, "top_features"):
        metrics["top_features"] = model.top_features(df[df["split"] == "val"])
    if getattr(model, "train_log", None):
        metrics["train_log"] = model.train_log
    with connect() as conn:
        run_id = register(conn, model, metrics, info, preds, final)
    if hasattr(model, "after_register"):
        model.after_register(run_id)
    return {"run_id": run_id, "model": model.name, "coverage": info["coverage"],
            **{k: metrics[k] for k in ("val", "test")}}


def run_models(names: list[str], final: bool = False) -> list[dict]:
    df, info = load_dataset()
    return [fit_and_register(BASELINES[name](), df, info, final) for name in names]


def graded_frame(conn: sqlite3.Connection, split: str) -> pd.DataFrame:
    """Core edge CVEs in a split whose primary label window has closed (what metrics grade)."""
    w = settings.primary_window
    g = pd.read_sql_query(
        f"SELECT cve_id, published, label_{w} AS label FROM labels "
        f"WHERE split = ? AND segment = 'core' AND label_{w} IS NOT NULL ORDER BY cve_id",
        conn, params=(split,))
    pub = pd.to_datetime(g["published"]).dt.date
    g["week"] = [d - timedelta(days=d.weekday()) for d in pub]
    return g


def _run_scores(conn, run_id: int, split: str, ids: pd.Series) -> np.ndarray:
    got = dict(conn.execute("SELECT cve_id, score FROM predictions WHERE run_id = ? AND split = ?",
                            (run_id, split)).fetchall())
    s = np.array([np.nan if got.get(c) is None else got[c] for c in ids], float)
    return np.where(np.isnan(s), -np.inf, s)


_paired_cache: dict = {}


def vs_reference(conn, run_id: int, ref_run_id: int, split: str) -> dict | None:
    key = (run_id, ref_run_id, split)
    if key not in _paired_cache:
        g = graded_frame(conn, split)
        if g.empty or g["label"].sum() == 0:
            return None
        a, b = _run_scores(conn, run_id, split, g.cve_id), _run_scores(conn, ref_run_id, split, g.cve_id)
        _paired_cache[key] = paired_bootstrap(g, a, b, reps=500)
    return _paired_cache[key]


def _vs_epss(conn, r, epss: int | None, split: str, has_split: bool) -> dict | None:
    if not (epss and r["model"] != "epss" and has_split):
        return None
    try:
        return vs_reference(conn, r["run_id"], epss, split)
    except Exception:   # never let the comparison break the leaderboard
        log.exception("paired comparison failed for run %s", r["run_id"])
        return None


def _board_row(conn, r, epss: int | None, split: str) -> dict:
    m = json.loads(r["metrics"] or "{}")
    return {"run_id": r["run_id"], "model": r["model"], "family": r["family"],
            "created_at": r["created_at"], "final": bool(r["final"]),
            "params": json.loads(r["params"] or "{}"), "data": json.loads(r["data"] or "{}"),
            "metrics": m.get(split), "top_features": m.get("top_features"),
            "vs_epss": _vs_epss(conn, r, epss, split, bool(m.get(split)))}


def leaderboard(conn: sqlite3.Connection, split: str = "val") -> list[dict]:
    """Latest run of each model, ranked by the main metric."""
    rows = conn.execute(
        """SELECT r.* FROM model_runs r
           JOIN (SELECT model, MAX(run_id) AS run_id FROM model_runs
                 WHERE label_days = ? GROUP BY model) latest ON latest.run_id = r.run_id""",
        (settings.primary_window,)).fetchall()
    epss = next((r["run_id"] for r in rows if r["model"] == "epss"), None)
    out = [_board_row(conn, r, epss, split) for r in rows]
    key = lambda x: -((x["metrics"] or {}).get("recall_at_10pct") or -1)  # noqa: E731
    return sorted(out, key=key)
