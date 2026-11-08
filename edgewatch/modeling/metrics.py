"""The scoring code: one function every model is graded by.

Graded population: core-edge CVEs in one split whose label window has closed.

Main metric: recall at a 10% review budget. Rank the period's core-edge CVEs by
score; an analyst reviews the top 10%; what share of the CVEs that were
exploited within the window did that review catch? (Core edge arrives at only
5-7 CVEs a week, so a fixed "top 10 per week" would cover nearly everything.)

Ties are handled fairly: when the budget cuts through a group of equal scores
(common for CVSS, where many CVEs are 9.8), the group counts fractionally, as
if picked at random. A model never gains from lucky tie-breaking.
"""
from __future__ import annotations

from datetime import timedelta

import numpy as np
import pandas as pd

BUDGETS = (0.05, 0.10, 0.20)
MAIN_BUDGET = 0.10


def _ranked(scores) -> np.ndarray:
    """Scores ready to rank: a missing or broken (NaN) score ranks last.

    NaN never equals itself, so the tie-grouping loops below would stall on it."""
    s = np.asarray(scores, float).copy()
    s[~np.isfinite(s) & ~np.isposinf(s)] = -np.inf
    return s


def _expected_hits(scores: np.ndarray, labels: np.ndarray, k: float) -> float:
    """Expected exploited CVEs in the top-k, splitting tied groups at the cutoff."""
    scores = _ranked(scores)
    order = np.argsort(-scores, kind="mergesort")
    s, y = scores[order], labels[order]
    hits, taken, i, n = 0.0, 0.0, 0, len(s)
    while i < n and taken < k:
        j = i
        while j < n and s[j] == s[i]:
            j += 1
        group = j - i
        room = k - taken
        if group <= room:
            hits += y[i:j].sum()
            taken += group
        else:
            hits += y[i:j].sum() * room / group
            taken = k
        i = j
    return float(hits)


def recall_at_budget(scores, labels, budget: float) -> tuple[float | None, float | None]:
    """(recall, precision) when reviewing the top `budget` share."""
    scores, labels = np.asarray(scores, float), np.asarray(labels, float)
    pos = labels.sum()
    if len(scores) == 0:
        return None, None
    k = max(1.0, budget * len(scores))
    hits = _expected_hits(scores, labels, k)
    return (hits / pos if pos else None), hits / k


def average_precision(scores, labels) -> float | None:
    """Area under the precision-recall curve, with tied scores handled as groups."""
    scores, labels = np.asarray(scores, float), np.asarray(labels, float)
    pos = labels.sum()
    if not pos:
        return None
    scores = _ranked(scores)
    order = np.argsort(-scores, kind="mergesort")
    s, y = scores[order], labels[order]
    ap, tp, seen, i, n = 0.0, 0.0, 0, 0, len(s)
    while i < n:
        j = i
        while j < n and s[j] == s[i]:
            j += 1
        g_tp = y[i:j].sum()
        tp += g_tp
        seen += j - i
        ap += (g_tp / pos) * (tp / seen)
        i = j
    return float(ap)


def pr_curve(scores, labels, points: int = 60) -> list[dict]:
    scores, labels = np.asarray(scores, float), np.asarray(labels, float)
    pos = labels.sum()
    if not pos:
        return []
    out = []
    for frac in np.linspace(0.01, 1.0, points):
        k = max(1.0, frac * len(scores))
        h = _expected_hits(scores, labels, k)
        out.append({"budget": round(float(frac), 3), "recall": h / pos, "precision": h / k})
    return out


def calibration(probs, labels, bins: int = 5) -> dict | None:
    """Brier score and a reliability table, for models whose scores are probabilities."""
    p, y = np.asarray(probs, float), np.asarray(labels, float)
    if len(p) == 0 or np.nanmax(p) > 1 or np.nanmin(p) < 0:
        return None
    edges = np.quantile(p, np.linspace(0, 1, bins + 1))
    table = []
    for lo, hi in zip(edges[:-1], edges[1:]):
        m = (p >= lo) & (p <= hi)
        if m.any():
            table.append({"predicted": float(p[m].mean()), "observed": float(y[m].mean()), "n": int(m.sum())})
    return {"brier": float(np.mean((p - y) ** 2)), "bins": table}


def lead_times(df: pd.DataFrame, scores: np.ndarray, budget: float = MAIN_BUDGET) -> dict:
    """Days of warning for exploited CVEs the model put in its review budget.

    We'd flag a CVE the day after publication; warning = KEV date - that day.
    Negative means CISA listed it before we could have flagged it (zero-day).
    """
    k = max(1, int(round(budget * len(df))))
    top = set(np.argsort(-np.asarray(scores, float), kind="mergesort")[:k])
    days = []
    for i, (lab, pub, kev) in enumerate(zip(df["label"], df["published"], df["kev_date_added"])):
        if i in top and lab == 1 and kev:
            flagged = pub + timedelta(days=1)
            days.append((pd.Timestamp(kev).date() - flagged).days)
    pos_warn = [d for d in days if d > 0]
    return {
        "caught": len(days),
        "with_warning": len(pos_warn),
        "median_days_warning": float(np.median(pos_warn)) if pos_warn else None,
        "zero_day": sum(d <= 0 for d in days),
        "days": days,
    }


def bootstrap(df: pd.DataFrame, scores: np.ndarray, reps: int = 500, seed: int = 7) -> dict:
    """90% ranges by resampling whole weeks (keeps each week's CVEs together)."""
    rng = np.random.default_rng(seed)
    weeks = df["week"].to_numpy()
    uniq = np.unique(weeks)
    idx_by_week = {w: np.flatnonzero(weeks == w) for w in uniq}
    labels = df["label"].to_numpy(float)
    rec, ap = [], []
    for _ in range(reps):
        pick = rng.choice(uniq, size=len(uniq), replace=True)
        idx = np.concatenate([idx_by_week[w] for w in pick])
        if labels[idx].sum() == 0:
            continue
        r, _ = recall_at_budget(scores[idx], labels[idx], MAIN_BUDGET)
        rec.append(r)
        ap.append(average_precision(scores[idx], labels[idx]))
    q = lambda xs: [float(np.quantile(xs, 0.05)), float(np.quantile(xs, 0.95))] if xs else None  # noqa: E731
    return {"recall_at_10pct": q(rec), "avg_precision": q(ap)}


def paired_bootstrap(g: pd.DataFrame, a: np.ndarray, b: np.ndarray, reps: int = 1000,
                     seed: int = 7, budget: float = MAIN_BUDGET) -> dict:
    """Model A vs model B on the SAME resampled weeks: the range of their
    difference in recall at `budget`. Models graded on the same CVEs make
    correlated errors, so this is more sensitive than comparing two ranges.
    `g` is the graded frame (label, week); a, b are aligned score arrays."""
    rng = np.random.default_rng(seed)
    y, weeks = g["label"].to_numpy(float), g["week"].to_numpy()
    uniq = np.unique(weeks)
    idx_by_week = {w: np.flatnonzero(weeks == w) for w in uniq}
    point = recall_at_budget(a, y, budget)[0] - recall_at_budget(b, y, budget)[0]
    diffs = []
    for _ in range(reps):
        idx = np.concatenate([idx_by_week[w] for w in rng.choice(uniq, size=len(uniq), replace=True)])
        if y[idx].sum() == 0:
            continue
        diffs.append(recall_at_budget(a[idx], y[idx], budget)[0] - recall_at_budget(b[idx], y[idx], budget)[0])
    diffs = np.asarray(diffs)
    return {"diff": float(point), "range": [float(np.quantile(diffs, 0.05)), float(np.quantile(diffs, 0.95))],
            "p_better": float((diffs > 0).mean()), "p_worse": float((diffs < 0).mean()), "reps": int(len(diffs))}


def evaluate(df: pd.DataFrame, scores, probabilistic: bool = False, with_ci: bool = True) -> dict | None:
    """Grade one model on one split. `df` must be that split; core edge is selected here."""
    mask = (df["segment"] == "core") & df["label"].notna()
    g = df[mask].reset_index(drop=True)
    s = np.asarray(scores, float)[mask.to_numpy()]
    s = np.where(np.isnan(s), -np.inf, s)          # unscored rows rank last
    if g.empty:
        return None
    y = g["label"].to_numpy(float)
    out = {
        "n": int(len(g)),
        "positives": int(y.sum()),
        "base_rate": float(y.mean()),
        "avg_precision": average_precision(s, y),
    }
    for b in BUDGETS:
        r, p = recall_at_budget(s, y, b)
        out[f"recall_at_{int(b * 100)}pct"] = r
        out[f"precision_at_{int(b * 100)}pct"] = p
    out["lead"] = lead_times(g, s)
    out["pr_curve"] = pr_curve(s, y)
    finite = np.isfinite(s)
    out["calibration"] = calibration(s[finite], y[finite]) if probabilistic and finite.any() else None
    out["ci"] = bootstrap(g, s) if with_ci and y.sum() else None
    return out
