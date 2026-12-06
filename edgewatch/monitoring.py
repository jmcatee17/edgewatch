"""Monitoring checks for the System health page (Responsible AI, item 6).

    input_drift       have the day-one inputs moved since the test period? Population
                      stability index (PSI) of CVSS, EPSS and the device-category mix,
                      live core CVEs from the last 60 days vs the test split
    vendor_flag_drift is the active model flagging some vendor much more or less often
                      than it did on the test split? Per vendor flag rate, live (trailing
                      180 days) vs test, with 90% ranges; a vendor is reported when the
                      two ranges don't overlap

PSI above 0.25 is the usual "shifted" line; 0.1-0.25 is a mild shift, shown but passing.
The EPSS scale check (production.epss_drift) stays separate: it watches the one input
whose provider has changed it before.
"""
from __future__ import annotations

from datetime import date, timedelta

import numpy as np
import pandas as pd

from .config import settings
from .modeling.fairness import wilson

DRIFT_DAYS = 60
PSI_FAIL = 0.25
MIN_ROWS = 30
MIN_VENDOR = 10
TEST_BUDGET = 0.10
CVSS_BINS = [-np.inf, 4, 7, 9, np.inf]
EPSS_BINS = [-np.inf, 0.001, 0.01, 0.1, np.inf]


def psi(ref: pd.Series, cur: pd.Series) -> float:
    """Population stability index between two categorical samples (missing is its own bin)."""
    a = ref.fillna("missing").astype(str).value_counts(normalize=True)
    b = cur.fillna("missing").astype(str).value_counts(normalize=True)
    keys = a.index.union(b.index)
    p, q = a.reindex(keys, fill_value=0) + 1e-4, b.reindex(keys, fill_value=0) + 1e-4
    return float(((q - p) * np.log(q / p)).sum())


def _binned(x: pd.Series, edges: list[float]) -> pd.Series:
    return pd.cut(x.astype(float), edges, right=False).astype(str).where(x.notna(), None)


def _inputs(conn, split: str, since: str | None) -> pd.DataFrame:
    q = """SELECT c.cvss_score, e.epss, c.edge_category FROM labels l JOIN cves c USING (cve_id)
           LEFT JOIN epss_at_publication e USING (cve_id) WHERE l.segment = 'core' AND l.split = ?"""
    args = (split,) if since is None else (split, since)
    return pd.read_sql_query(q + ("" if since is None else " AND l.published >= ?"), conn, params=args)


def _check(name: str, ok: bool, detail: str) -> dict:
    return {"check": name, "ok": ok, "detail": detail}


def input_drift(conn, today: date | None = None) -> list[dict]:
    today = today or date.today()
    ref = _inputs(conn, "test", None)
    cur = _inputs(conn, "live", (today - timedelta(days=DRIFT_DAYS)).isoformat())
    if len(ref) < MIN_ROWS or len(cur) < MIN_ROWS:
        return []
    scores = {"CVSS": psi(_binned(ref["cvss_score"], CVSS_BINS), _binned(cur["cvss_score"], CVSS_BINS)),
              "EPSS": psi(_binned(ref["epss"], EPSS_BINS), _binned(cur["epss"], EPSS_BINS)),
              "device mix": psi(ref["edge_category"], cur["edge_category"])}
    worst = max(scores, key=scores.get)
    return [_check("day-one inputs stable", scores[worst] <= PSI_FAIL,
                   ", ".join(f"{k} PSI {v:.2f}" for k, v in scores.items())
                   + f" (last {DRIFT_DAYS} days vs test split, {len(cur)} CVEs; fails above {PSI_FAIL})")]


# ------------------------------------------------------------------ vendor flag rates

def _test_flags(conn, run_id: int) -> pd.DataFrame:
    w = settings.primary_window
    g = pd.read_sql_query(
        f"""SELECT p.score, c.edge_vendor AS vendor FROM predictions p JOIN labels l USING (cve_id)
            JOIN cves c USING (cve_id) WHERE p.run_id = ? AND p.split = 'test' AND l.segment = 'core'
            AND l.label_{w} IS NOT NULL""", conn, params=(run_id,))
    g["flagged"] = g["score"].astype(float).fillna(-np.inf).rank(pct=True, method="max") > 1 - TEST_BUDGET
    return g


def _live_flags(conn, run_id: int, today: date) -> pd.DataFrame:
    from .production import flagged_live
    g = flagged_live(conn, run_id, today)
    if g.empty:
        return g.assign(vendor=[])
    vend = dict(conn.execute(f"SELECT cve_id, edge_vendor FROM cves WHERE cve_id IN ({','.join('?' * len(g))})",
                             g["cve_id"].tolist()).fetchall())
    return g.assign(vendor=g["cve_id"].map(vend))


def _rates(g: pd.DataFrame) -> pd.DataFrame:
    return g.groupby(g["vendor"].fillna("unknown"))["flagged"].agg(["sum", "size"])


def _moved(vendor: str, live: pd.Series, test: pd.Series) -> str | None:
    a, b = wilson(live["sum"], live["size"]), wilson(test["sum"], test["size"])
    if a[0] > b[1] or a[1] < b[0]:
        return (f"{vendor} {live['sum']:.0f}/{live['size']:.0f} flagged live vs "
                f"{test['sum']:.0f}/{test['size']:.0f} on test")
    return None


def vendor_flag_drift(conn, run_id: int | None, today: date | None = None) -> list[dict]:
    if not run_id:
        return []
    live = _rates(_live_flags(conn, run_id, today or date.today()))
    test = _rates(_test_flags(conn, run_id))
    both = [v for v in live.index.intersection(test.index)
            if live.loc[v, "size"] >= MIN_VENDOR and test.loc[v, "size"] >= MIN_VENDOR]
    if not both:
        return []
    moved = [m for v in both if (m := _moved(v, live.loc[v], test.loc[v]))]
    return [_check("flag rate per vendor stable", not moved,
                   "; ".join(moved) or f"{len(both)} vendors with {MIN_VENDOR}+ CVEs in both periods: "
                                       "live flag rates within the test-split ranges")]


def checks(conn, active_run: int | None, today: date | None = None) -> list[dict]:
    return input_drift(conn, today) + vendor_flag_drift(conn, active_run, today)
