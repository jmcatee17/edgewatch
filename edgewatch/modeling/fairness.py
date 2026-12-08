"""Subgroup checks (Responsible AI, item 2): does the ranking serve every kind of edge CVE?

    edgewatch fairness    recall at the 10% budget, flag share and calibration by group

For the frozen active and shadow models, on the test split and on the rolling folds
(pooled; each fold ranks only its own CVEs). Groups:

    vendor_size   the vendor's core edge CVEs in the training split: small (< 50) or large
    kev_history   the vendor had a KEV entry in the year before publication, or not
    category      device category (firewall/VPN, router, ADC, ...)
    text_source   day-one text from the CNA record or from NVD history (rolling only:
                  the test split is all NVD history)

"Caught" means the CVE falls inside the OVERALL top 10% (the queue a defender
reviews), not a per-group top 10%. Recall ranges are 90% Wilson intervals. A gap
is reported when a group's range lies wholly above or below the overall recall.
"""
from __future__ import annotations

import json

import numpy as np
import pandas as pd

from ..db import connect, get_state, set_state, utcnow
from .data import load_frame
from .rolling import default_folds, fold_frames

BUDGET = 0.10
LARGE_VENDOR = 50
Z90 = 1.645
TEXT = {"cna_record": "CNA record", "nvd_history_cna_desc": "CNA record", "nvd_history": "NVD history"}


# ------------------------------------------------------------------ per-CVE pieces

def flag_share(scores, budget: float = BUDGET) -> np.ndarray:
    """Each CVE's share of a review slot in the top `budget` (tied scores share the last slots)."""
    s = np.where(np.isfinite(np.asarray(scores, float)), scores, -np.inf)
    k = max(1.0, budget * len(s))
    desc = -np.sort(s)[::-1]                         # ascending copy of -score
    above = np.searchsorted(desc, -s, side="left")   # CVEs ranked strictly higher
    tied = np.searchsorted(desc, -s, side="right") - above
    return np.clip((k - above) / tied, 0.0, 1.0)


def wilson(hits: float, n: float, z: float = Z90) -> list[float] | None:
    if not n:
        return None
    p, d = hits / n, 1 + z * z / n
    mid = (p + z * z / (2 * n)) / d
    half = z * np.sqrt(p * (1 - p) / n + z * z / (4 * n * n)) / d
    return [round(float(max(0.0, mid - half)), 4), round(float(min(1.0, mid + half)), 4)]


def _groups(g: pd.DataFrame, sizes: pd.Series) -> pd.DataFrame:
    n_train = g["vendor_key"].map(sizes).fillna(0)
    return pd.DataFrame({
        "vendor_size": np.where(n_train >= LARGE_VENDOR, "large vendor", "small vendor"),
        "kev_history": np.where(g["vendor_prior_kev_365d"] > 0, "KEV entry in past year", "no KEV in past year"),
        "category": g["edge_category"].fillna("unknown"),
        "text_source": g["snapshot_source"].map(TEXT).fillna("other"),
    }, index=g.index)


# ------------------------------------------------------------------ tables

def _row(name: str, part: pd.DataFrame, probabilistic: bool) -> dict:
    pos = part[part["label"] == 1]
    caught = float(pos["flag"].sum())
    row = {"group": name, "n": int(len(part)), "exploited": int(len(pos)), "caught": round(caught, 2),
           "recall": round(caught / len(pos), 4) if len(pos) else None, "range": wilson(caught, len(pos)),
           "flag_share": round(float(part["flag"].mean()), 4) if len(part) else None}
    if probabilistic:
        row["mean_score"] = round(float(part["score"].mean()), 4)
        row["observed_rate"] = round(float(part["label"].mean()), 4)
    return row


def _gap(row: dict, overall: float | None) -> str | None:
    lo_hi = row["range"]
    if overall is None or not lo_hi or row["exploited"] < 3:
        return None
    if lo_hi[1] < overall:
        return "below"
    return "above" if lo_hi[0] > overall else None


def _dimension(frame: pd.DataFrame, dim: str, probabilistic: bool, overall: float | None) -> list[dict]:
    rows = []
    for name, part in frame.groupby(dim, sort=True):
        row = _row(str(name), part, probabilistic)
        row["gap"] = _gap(row, overall)
        rows.append(row)
    return rows


def table(frame: pd.DataFrame, probabilistic: bool) -> dict:
    """Overall row plus one list of group rows per dimension (frame has score, flag, label, groups)."""
    overall = _row("all", frame, probabilistic)
    dims = [d for d in ("vendor_size", "kev_history", "category", "text_source") if frame[d].nunique() > 1]
    return {"overall": overall,
            "groups": {d: _dimension(frame, d, probabilistic, overall["recall"]) for d in dims}}


# ------------------------------------------------------------------ data

def _vendor_sizes(df: pd.DataFrame) -> pd.Series:
    tr = df[(df["split"] == "train") & (df["segment"] == "core")]
    return tr.groupby("vendor_key").size()


def _scored(g: pd.DataFrame, scores: dict, sizes: pd.Series) -> pd.DataFrame:
    g = g.reset_index(drop=True)
    s = np.array([scores.get(c, np.nan) for c in g["cve_id"]], float)
    out = _groups(g, sizes)
    out["label"], out["score"], out["flag"] = g["label"].to_numpy(), s, flag_share(s)
    return out


def _test_frame(conn, df: pd.DataFrame, run_id: int, sizes: pd.Series) -> pd.DataFrame:
    g = df[(df["split"] == "test") & (df["segment"] == "core") & df["label"].notna()]
    scores = dict(conn.execute("SELECT cve_id, score FROM predictions WHERE run_id = ? AND split = 'test'",
                               (run_id,)).fetchall())
    return _scored(g, scores, sizes)


def _rolling_frame(conn, df: pd.DataFrame, model: str, sizes: pd.Series) -> pd.DataFrame | None:
    parts = []
    for fold in default_folds():
        scores = dict(conn.execute("SELECT cve_id, score FROM rolling_predictions WHERE fold = ? AND model = ?",
                                   (fold.name, model)).fetchall())
        if scores:
            parts.append(_scored(fold_frames(df, fold)[1], scores, sizes))
    return pd.concat(parts, ignore_index=True) if parts else None


def _probabilistic(conn, run_id: int) -> bool:
    """Scores are probabilities (so calibration means something): not CVSS, not rank-averaged ensembles."""
    model, fam = conn.execute("SELECT model, family FROM model_runs WHERE run_id = ?", (run_id,)).fetchone()
    return fam in ("logit", "tabular", "encoder") or model in ("epss", "tabular")


def _coefficients(conn, run_id: int) -> dict | None:
    p = json.loads(conn.execute("SELECT params FROM model_runs WHERE run_id = ?", (run_id,)).fetchone()[0] or "{}")
    coef = p.get("coef")
    return dict(sorted(coef.items(), key=lambda kv: -abs(kv[1]))) if coef else None


# ------------------------------------------------------------------ entry point

def _roles(frozen: dict) -> list[tuple[str, dict]]:
    return [(r, frozen[r]) for r in ("active", "shadow") if frozen.get(r)]


def _model_report(conn, df, sizes, role: dict) -> dict:
    prob = _probabilistic(conn, role["run_id"])
    out = {"model": role["model"], "run_id": role["run_id"],
           "test": table(_test_frame(conn, df, role["run_id"], sizes), prob)}
    roll = _rolling_frame(conn, df, role.get("rolling_name") or role["model"], sizes)
    out["rolling"] = table(roll, prob) if roll is not None else None
    out["coefficients"] = _coefficients(conn, role["run_id"])
    return out


def gaps(report: dict) -> list[str]:
    """One line per group whose recall range lies wholly off the overall recall."""
    lines = []
    for role, m in report["models"].items():
        for view in ("test", "rolling"):
            for dim, rows in ((m.get(view) or {}).get("groups") or {}).items():
                lines += [f"{role} {m['model']} ({view}): {dim} = {r['group']} is {r['gap']} overall "
                          f"({r['caught']:.1f}/{r['exploited']} vs {m[view]['overall']['recall']:.0%})"
                          for r in rows if r["gap"]]
    return lines


def fairness() -> dict:
    """Compute the subgroup report for the frozen models and store it (state key `fairness`)."""
    with connect(readonly=True) as conn:
        frozen = json.loads(get_state(conn, "frozen") or "null")
        if not frozen:
            raise RuntimeError("freeze a model first")
        df = load_frame(conn)
        sizes = _vendor_sizes(df)
        report = {"computed_at": utcnow(), "budget": BUDGET, "large_vendor": LARGE_VENDOR,
                  "models": {r: _model_report(conn, df, sizes, x) for r, x in _roles(frozen)}}
    report["gaps"] = gaps(report)
    with connect() as conn:
        set_state(conn, "fairness", json.dumps(report, default=float))
    return report
