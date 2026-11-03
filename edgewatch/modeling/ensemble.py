"""Ensembles and combinations of models that are already trained.

No training: an ensemble reads its members' stored scores from the
`predictions` table and combines them. Because members are on different
scales (CVSS 0–10, EPSS probabilities, encoder probabilities), the default
combines **percentile ranks**: each member's scores become their rank within
the split (0..1), and the ensemble score is the (weighted) mean rank.

Examples
    encoder seeds:        members = encoder-lr1e5, encoder-lr1e5-s1, encoder-lr1e5-s2
    text + EPSS:          members = encoder-ens, epss
Members can themselves be ensembles (scores are stored like any model's).
Unscored rows (e.g. a CVE EPSS never scored) get the lowest rank.
"""
from __future__ import annotations

import sqlite3

import numpy as np
import pandas as pd

from ..db import connect


def resolve_members(conn: sqlite3.Connection, members: list[str]) -> dict[str, int]:
    """Model names (latest run) or numeric run ids -> {label: run_id}."""
    out = {}
    for m in members:
        m = m.strip()
        if m.isdigit():
            row = conn.execute("SELECT model, run_id FROM model_runs WHERE run_id = ?", (int(m),)).fetchone()
        else:
            row = conn.execute("SELECT model, MAX(run_id) FROM model_runs WHERE model = ? GROUP BY model", (m,)).fetchone()
        if not row:
            raise RuntimeError(f"no model run named or numbered {m!r}; see the Model performance page")
        out[f"{row[0]}#{row[1]}"] = int(row[1])
    return out


def pct_rank(x: np.ndarray) -> np.ndarray:
    r = pd.Series(x).rank(pct=True, method="average").to_numpy()
    return np.nan_to_num(r, nan=0.0)


class EnsembleModel:
    family, probabilistic = "ensemble", False
    core_only = True   # members are ranked among the graded (core edge) rows only

    def __init__(self, name: str, members: list[str], weights: list[float] | None = None,
                 method: str = "rank"):
        if method not in ("rank", "mean"):
            raise ValueError("method must be 'rank' or 'mean'")
        with connect(readonly=True) as conn:
            self.members = resolve_members(conn, members)
        self.weights = np.asarray(weights or [1.0] * len(self.members), float)
        if len(self.weights) != len(self.members):
            raise ValueError("one weight per member")
        self.name, self.method = name, method
        self.probabilistic = method == "mean"
        self.params = {"members": self.members, "weights": self.weights.tolist(), "method": method}

    def fit(self, train: pd.DataFrame) -> "EnsembleModel":
        return self

    def _member_scores(self, df: pd.DataFrame, run_id: int) -> np.ndarray:
        split = df["split"].iloc[0]
        with connect(readonly=True) as conn:
            got = dict(conn.execute("SELECT cve_id, score FROM predictions WHERE run_id = ? AND split = ?",
                                    (run_id, split)).fetchall())
        if not got:
            raise RuntimeError(f"run #{run_id} has no {split} predictions "
                               f"({'re-run it with --final' if split == 'test' else 'train it first'})")
        return np.array([np.nan if got.get(c) is None else got[c] for c in df["cve_id"]], float)

    def score(self, df: pd.DataFrame) -> np.ndarray:
        cols = [self._member_scores(df, rid) for rid in self.members.values()]
        if self.method == "rank":
            cols = [pct_rank(c) for c in cols]
        else:
            cols = [np.nan_to_num(c, nan=0.0) for c in cols]
        return np.average(np.vstack(cols), axis=0, weights=self.weights)
