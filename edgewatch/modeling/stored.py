"""Score a stored model run on new rows, from its saved weights or its definition.

Used by the one-time test scoring (finaltest) and by live scoring (production);
score_missing_test also stores the test predictions and metrics for finaltest.
"""
from __future__ import annotations

import json
import logging

import numpy as np

from ..config import ROOT
from ..db import connect, utcnow

log = logging.getLogger(__name__)


def _score_baseline(row, test, train):
    from .baselines import BASELINES
    m = BASELINES[row["model"]]()   # deterministic: refit on train, score test
    m.fit(train)
    return m.score(test), m.probabilistic


def _score_encoder(row, run_id: int):
    from .encoder import EncoderModel
    return EncoderModel.load(ROOT / "models" / f"{row['model']}-run{run_id}")


def _score_ensemble(row):
    from .ensemble import EnsembleModel
    p = json.loads(row["params"])
    return EnsembleModel(row["model"], [str(r) for r in p["members"].values()], p["weights"], p["method"])


def score_run(conn, run_id: int, test, train):
    """Test scores for one stored run, from its saved weights or its definition."""
    row = conn.execute("SELECT model, family, params FROM model_runs WHERE run_id = ?", (run_id,)).fetchone()
    if row["family"] in ("baseline", "tabular", "logit"):
        return _score_baseline(row, test, train)
    if row["family"] == "encoder":
        m, prob = _score_encoder(row, run_id), True
    elif row["family"] == "ensemble":
        m = _score_ensemble(row)
        prob = m.probabilistic
    else:
        raise RuntimeError(f"run #{run_id} ({row['family']}) can't be scored on test here")
    core = (test["segment"] == "core").to_numpy()
    scores = np.full(len(test), np.nan)
    scores[core] = m.score(test[core].reset_index(drop=True))
    return scores, prob


def _has_test(conn, run_id: int) -> bool:
    return conn.execute("SELECT 1 FROM predictions WHERE run_id = ? AND split = 'test' LIMIT 1",
                        (run_id,)).fetchone() is not None


def _store_test(rid: int, test, scores, metrics: dict) -> None:
    with connect() as conn:
        m = json.loads(conn.execute("SELECT metrics FROM model_runs WHERE run_id = ?", (rid,)).fetchone()[0] or "{}")
        m["test"] = metrics
        conn.execute("UPDATE model_runs SET metrics = ?, final = 1 WHERE run_id = ?",
                     (json.dumps(m, default=float), rid))
        now = utcnow()
        conn.executemany("INSERT OR REPLACE INTO predictions VALUES (?,?,?,?,?)",
                         [(rid, c, "test", None if not np.isfinite(s) else float(s), now)
                          for c, s in zip(test["cve_id"], scores)])


def score_missing_test(order: list[int], df) -> None:
    """Score and store the test split for each run in `order` that has no test predictions yet."""
    from .metrics import evaluate
    test = df[df["split"] == "test"].reset_index(drop=True)
    train = df[df["split"] == "train"]
    if test.empty:
        raise RuntimeError("no test rows")
    for rid in order:
        with connect(readonly=True) as conn:
            if _has_test(conn, rid):
                continue
            log.info("scoring test for run #%d", rid)
            scores, prob = score_run(conn, rid, test, train)
        _store_test(rid, test, scores, evaluate(test, scores, probabilistic=prob))
