"""Error analysis for the Responsible AI page: which exploited CVEs the production model missed
and why, and what its false alarms look like.

    analyse()   the report (stored as state `rai_errors`; `edgewatch rai-errors`)

Two views, both scored by the frozen production model (lr-small, fitted on the train split):

    validation  the val split, as stored when the model was selected
    live        live core CVEs whose 30-day window has closed

The test split is left as reported (scored once, never re-analysed here). In each view a CVE is
"flagged" when it falls in the top 10% of that view's core CVEs, as in the evaluation.

Why a miss was missed: the feature that pulled its score down most, compared with the average
core edge CVE in training (the same contributions `explain_score` shows in Ask EdgeWatch). Each
feature maps to a reason class with a note on what could address it (MISS_CLASSES). None of this
retrains anything: a change would have to go through the rolling evaluation and the
pre-registered promotion rule like any other.
"""
from __future__ import annotations

import json
from collections import Counter

import numpy as np
import pandas as pd

from ..db import connect, get_state, set_state, utcnow
from .fairness import flag_share, wilson

MAX_FP = 15

# feature that pulled the score down most -> (reason class, what could address it)
MISS_CLASSES = {
    "epss_logit": ("Low EPSS at publication",
                   "EPSS starts low for most new CVEs and rises once exploitation activity appears; a day-one "
                   "model inherits that lag. Candidates: vendor-reported exploitation from advisories fetched on "
                   "day one (Part 3), or a re-score after 7 days (a second, later ranking)."),
    "epss_missing": ("No EPSS score yet",
                     "EPSS had not scored the CVE within the 7-day wait. Candidate: a text-only fallback (the "
                     "encoder) for CVEs without EPSS, tested on the rolling folds."),
    "sib_vendor_log": ("Published in a large vendor batch",
                       "Batch releases are mostly low-risk fixes, so the model discounts them; a severe flaw in a "
                       "big batch loses out. Candidate: interaction of batch size with severity or attack vector."),
    "sib_x_core": ("Published in a large vendor batch",
                   "As above: the edge-bundle feature pulls every CVE in a big same-vendor release down."),
    "vendor_kev_365d_log": ("Vendor KEV history below average",
                            "The model leans on a vendor's past year of KEV entries, so vendors with fewer recent "
                            "entries rank low (the fairness check measures this). Candidate: a longer, shrunk vendor history."),
    "net_noauth": ("Needs a login or local access",
                   "Authenticated flaws rank low, but attackers chain them with stolen credentials. Candidate: "
                   "keyword features for post-authentication RCE on management interfaces."),
    "cvss10": ("Lower CVSS than usual",
               "Medium-severity CVEs are exploited too (often chained). CVSS alone is a weak signal; do not "
               "raise its weight without rolling-fold evidence."),
    "self_auth_bypass": ("Not an authentication bypass", "Auth bypasses rank high; other bug types lose relative "
                         "ground. Candidate: more bug-type keywords (path traversal, deserialization, SSRF)."),
    "kw_rce": ("No code execution in the description", "Vague descriptions hide impact. Candidate: advisory text "
               "read on day one, or CWE-based features."),
    "kw_memory": ("No memory corruption in the description", "As above: vague day-one text."),
    "kw_cmd_injection": ("No command injection in the description", "As above: vague day-one text."),
    "seg_core": ("Edge-device signal", "Rare: the segment feature should not lower a core CVE."),
}


def _model():
    """The frozen lr-small, its dataset and the reference point for contributions."""
    from ..chat.tools import _lr_small
    return _lr_small()


def _contributions(m, ref, rows: pd.DataFrame) -> pd.DataFrame:
    """Log-odds contribution of each feature per CVE, against the average core edge CVE."""
    X = m._X(rows).fillna(m.fill)
    z = (X - ref) / m.sd
    return z * pd.Series(dict(zip(m.COLS, m.clf.coef_[0])))


def _view(df: pd.DataFrame, scores: dict, split: str) -> pd.DataFrame:
    g = df[(df["split"] == split) & (df["segment"] == "core") & df["label"].notna()].copy()
    g["score"] = g["cve_id"].map(scores).astype(float)
    g = g[g["score"].notna()].reset_index(drop=True)
    g["flag"] = flag_share(g["score"].to_numpy())
    g["rank_top_pct"] = (100 * (1 - g["score"].rank(pct=True, method="max")) + 100 / len(g)).round(1) if len(g) else []
    return g


def _reasons(row: pd.Series, contrib: pd.Series) -> dict:
    low = contrib.sort_values()
    worst = low.index[0]
    cls, fix = MISS_CLASSES.get(worst, (worst, ""))
    return {"reason": cls, "what_could_help": fix,
            "pulled_down_by": [{"feature": f, "log_odds": round(float(v), 2)} for f, v in low.items() if v < -0.05][:3]}


def _num(v):
    return None if v is None or (isinstance(v, float) and np.isnan(v)) else (round(float(v), 4) if isinstance(v, float) else v)


def _cve(row: pd.Series) -> dict:
    keys = ("cve_id", "edge_vendor", "product", "edge_category", "cvss_day1", "epss", "rank_top_pct", "days_to_kev")
    return {k: _num(row.get(k)) for k in keys} | {"published": str(row["published"])[:10]}


def _misses(g: pd.DataFrame, contrib: pd.DataFrame) -> list[dict]:
    fn = g[(g["label"] == 1) & (g["flag"] < 0.5)].sort_values("rank_top_pct")
    return [_cve(r) | _reasons(r, contrib.loc[i]) for i, r in fn.iterrows()]


def _late_kev(row: pd.Series) -> str | None:
    d = row.get("kev_date_added")
    return None if d is None or (isinstance(d, float) and np.isnan(d)) else str(d)[:10]


def _false_alarms(g: pd.DataFrame, exploited_reported: set[str]) -> tuple[int, list[dict]]:
    fp = g[(g["label"] == 0) & (g["flag"] >= 0.5)].sort_values("rank_top_pct")
    rows = [_cve(r) | {"kev_listed_later": _late_kev(r), "vendor_reports_exploitation": r["cve_id"] in exploited_reported}
            for _, r in fp.iterrows()]
    rows.sort(key=lambda x: (not (x["kev_listed_later"] or x["vendor_reports_exploitation"]), x["rank_top_pct"]))
    return len(rows), rows[:MAX_FP]


def _exploited_per_advisories(conn) -> set[str]:
    """CVEs whose vendor advisory (read by intel/advisories.py) says they were exploited."""
    rows = conn.execute("""SELECT a.cve_ids FROM advisories a JOIN advisory_fields f ON f.url = a.url
                           WHERE json_extract(f.fields, '$.exploitation.status') = 'exploited'""").fetchall()
    return {c for r in rows for c in json.loads(r[0])}


def _summary(g: pd.DataFrame, misses: list[dict], n_fp: int) -> dict:
    pos = int((g["label"] == 1).sum())
    caught = float(g.loc[g["label"] == 1, "flag"].sum())
    return {"cves": len(g), "exploited": pos, "caught": round(caught, 1),
            "recall": round(caught / pos, 3) if pos else None, "range": wilson(caught, pos),
            "flagged": round(float(g["flag"].sum()), 1), "false_alarms": n_fp, "missed": len(misses),
            "miss_reasons": dict(Counter(m["reason"] for m in misses).most_common())}


def _analyse_view(conn, df, m, ref, split: str, run_id: int, reported: set[str]) -> dict:
    scores = dict(conn.execute("SELECT cve_id, score FROM predictions WHERE run_id = ? AND split = ?",
                               (run_id, split)).fetchall())
    g = _view(df, scores, split)
    if g.empty:
        return {"summary": None, "misses": [], "false_alarms": []}
    contrib = _contributions(m, ref, g)
    misses = _misses(g, contrib)
    n_fp, fps = _false_alarms(g, reported)
    return {"summary": _summary(g, misses, n_fp), "misses": misses, "false_alarms": fps}


def analyse() -> dict:
    m, df, ref = _model()
    with connect(readonly=True) as conn:
        frozen = json.loads(get_state(conn, "frozen") or "null")
        if not frozen:
            raise RuntimeError("freeze a model first")
        rid, reported = frozen["active"]["run_id"], _exploited_per_advisories(conn)
        views = {name: _analyse_view(conn, df, m, ref, split, rid, reported)
                 for name, split in (("validation", "val"), ("live", "live"))}
    rep = {"computed_at": utcnow(), "model": frozen["active"]["model"], "views": views,
           "classes": {cls: fix for cls, fix in MISS_CLASSES.values()}}
    with connect() as conn:
        set_state(conn, "rai_errors", json.dumps(rep, default=str))
    return rep
