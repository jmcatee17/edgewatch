"""Week 5: the frozen models in daily use.

    score_live    score new live CVEs with the frozen active and shadow models
                  (and the EPSS / CVSS references), once each, from day-one facts
    explain_live  write briefs for the active model's newly flagged CVEs
    brief         what the Today's brief page shows
    scorecard     live accuracy: active vs shadow vs references, on CVEs whose
                  30-day window has closed

Scoring rules:
* A live CVE is scored once its day-one snapshot exists (publication + 1 day).
  Its score is never recomputed later with newer data: the brief shows what
  the model said on day one.
* EPSS-based scores wait up to 7 days for EPSS's first score, the same window
  the evaluation used. After that a missing EPSS is stored as unscored.
* The live scorecard counts a CVE only once its 30-day window ended before the last
  KEV refresh, so recent CVEs don't enter early just because they were exploited.
* "Flagged" = in the top 10% of live core edge CVEs scored by the same model in the
  trailing 180 days. That's the same review budget as the evaluation, applied to a
  rolling window instead of a half-year.
"""
from __future__ import annotations

import json
import logging
from datetime import date, timedelta

import numpy as np
import pandas as pd

from .config import settings
from .db import connect, get_state, set_state, utcnow

log = logging.getLogger(__name__)

BUDGET = 0.10
TRAILING_DAYS = 180
EPSS_WAIT_DAYS = 7
EPSS_FAMILIES = ("epss", "tab-epss", "lr-small")   # models whose score needs EPSS


def frozen(conn) -> dict | None:
    return json.loads(get_state(conn, "frozen") or "null")


def roles(conn) -> dict[str, int]:
    """role -> run id, for the frozen active and shadow plus the references."""
    f = frozen(conn)
    if not f:
        return {}
    out = {"active": f["active"]["run_id"]}
    if f.get("shadow"):
        out["shadow"] = f["shadow"]["run_id"]
    for k, v in (f.get("references") or {}).items():
        if v and v not in out.values():
            out[k] = v
    return out


def _needs_epss(conn, run_id: int) -> bool:
    from .modeling.freeze import leaves
    names = [conn.execute("SELECT model FROM model_runs WHERE run_id = ?", (r,)).fetchone()[0]
             for r in leaves(conn, run_id)]
    return any(n in EPSS_FAMILIES for n in names)


# ------------------------------------------------------------------ scoring

def _live_inputs(df: pd.DataFrame | None):
    """(runs to score, members first; training rows; live core rows with a snapshot)."""
    from .modeling.data import load_frame
    from .modeling.freeze import descendants
    with connect(readonly=True) as conn:
        r = roles(conn)
        if not r:
            raise RuntimeError("nothing frozen: run `edgewatch select` and `edgewatch freeze` first")
        order = sorted(set(r.values()) | set(descendants(conn, list(r.values()))))
        if df is None:
            df = load_frame(conn, splits=("train", "live"))
    train = df[df["split"] == "train"]
    live = df[(df["split"] == "live") & (df["segment"] == "core")
              & (df["snapshot_source"] != "none")].reset_index(drop=True)
    return order, train, live


def _unscored(rid: int, live: pd.DataFrame) -> tuple[pd.DataFrame, bool]:
    """(rows this run still has to score, whether it waits for EPSS)."""
    with connect(readonly=True) as conn:
        done = {c for (c,) in conn.execute(
            "SELECT cve_id FROM predictions WHERE run_id = ? AND split = 'live'", (rid,))}
        family = conn.execute("SELECT family FROM model_runs WHERE run_id = ?", (rid,)).fetchone()[0]
        wait = _needs_epss(conn, rid)
    # ensembles rank within the live population, so they're recomputed for every live row
    todo = live if family == "ensemble" else live[~live["cve_id"].isin(done)].reset_index(drop=True)
    return todo, wait


def _score_live_run(rid: int, live: pd.DataFrame, train: pd.DataFrame, today: date) -> int:
    from .modeling.stored import score_run
    todo, wait = _unscored(rid, live)
    if todo.empty:
        return 0
    with connect(readonly=True) as conn:
        scores, _ = score_run(conn, rid, todo, train)
    scores = np.asarray(scores, float)
    age = np.array([(today - p).days for p in todo["published"]])
    keep = np.isfinite(scores) | (not wait) | (age > EPSS_WAIT_DAYS)   # wait for EPSS's first score
    now = utcnow()
    with connect() as conn:
        conn.executemany("INSERT OR REPLACE INTO predictions VALUES (?,?,?,?,?)",
                         [(rid, c, "live", float(s) if np.isfinite(s) else None, now)
                          for c, s, k in zip(todo["cve_id"], scores, keep) if k])
    log.info("live: run #%d scored %d CVEs (%d waiting for EPSS)", rid, keep.sum(), (~keep).sum())
    return int(keep.sum())


def score_live(df: pd.DataFrame | None = None, today: date | None = None) -> dict:
    """Score unscored live core CVEs for every frozen run (members before ensembles)."""
    today = today or date.today()
    order, train, live = _live_inputs(df)
    counts = {rid: _score_live_run(rid, live, train, today) for rid in order}
    with connect() as conn:
        set_state(conn, "live_scored", json.dumps({"at": utcnow(), "scored": counts, "live_core": int(len(live))}))
    return counts


def flagged_live(conn, run_id: int, today: date | None = None) -> pd.DataFrame:
    """Live core CVEs scored by `run_id` in the trailing window, with percentile and flag."""
    today = today or date.today()
    since = (today - timedelta(days=TRAILING_DAYS)).isoformat()
    g = pd.read_sql_query(
        """SELECT p.cve_id, p.score, l.published FROM predictions p JOIN labels l USING (cve_id)
           WHERE p.run_id = ? AND p.split = 'live' AND l.published >= ?""", conn, params=(run_id, since))
    if g.empty:
        return g.assign(pct=[], flagged=[])
    s = g["score"].astype(float).fillna(-np.inf)
    g["pct"] = s.rank(pct=True, method="max")              # 1.0 = highest
    g["flagged"] = g["pct"] > 1 - BUDGET
    return g


def explain_live(explainer=None, df: pd.DataFrame | None = None) -> int:
    """Briefs for the active model's flagged live CVEs that don't have one yet."""
    from .modeling import explain
    with connect(readonly=True) as conn:
        r = roles(conn)
        if not r:
            return 0
        g = flagged_live(conn, r["active"])
    ids = g.loc[g["flagged"], "cve_id"].tolist()
    if not ids:
        return 0
    out = explain.explain_run(r["active"], "live", 1.0, cve_ids=ids, explainer=explainer, df=df)
    return len(out)


# ------------------------------------------------------------------ dashboard data

def _brief_base(conn, since: str) -> pd.DataFrame:
    return pd.read_sql_query(
        """SELECT l.cve_id, l.published, l.kev_date_added, l.days_to_kev,
                  c.edge_vendor, c.product, c.edge_category, c.assigner,
                  COALESCE(s.description, c.description_current) AS description,
                  s.cvss_vector, c.cvss_score AS cvss_base, e.epss
           FROM labels l JOIN cves c USING (cve_id)
           LEFT JOIN cve_snapshots s USING (cve_id)
           LEFT JOIN epss_at_publication e USING (cve_id)
           WHERE l.split = 'live' AND l.segment = 'core' AND l.published >= ?""", conn, params=(since,))


def _latest_briefs(conn, run_id: int) -> pd.DataFrame:
    ex = pd.read_sql_query(
        "SELECT cve_id, text AS brief, flags AS brief_flags, prompt_version FROM explanations "
        "WHERE run_id = ? AND split = 'live'", conn, params=(run_id,))
    ex["v"] = pd.to_numeric(ex["prompt_version"], errors="coerce")   # newest prompt wins
    return ex.sort_values(["cve_id", "v"]).drop_duplicates("cve_id", keep="last").drop(columns=["v", "prompt_version"])


def _brief_row(x: dict) -> dict:
    row = {k: (None if isinstance(v, float) and np.isnan(v) else v) for k, v in x.items()}
    row["brief_flags"] = json.loads(row["brief_flags"]) if row.get("brief_flags") else []
    row["description"] = (row.get("description") or "")[:600]
    return row


def _frozen_summary(f: dict) -> dict:
    return {"active": f["active"]["model"], "shadow": (f.get("shadow") or {}).get("model"),
            "frozen_at": f["frozen_at"]}


def brief(conn, days: int = 14, today: date | None = None) -> dict:
    """Live core CVEs published in the last `days`, ranked by the active model."""
    today = today or date.today()
    r = roles(conn)
    if not r:
        return {"frozen": None, "rows": []}
    base = _brief_base(conn, (today - timedelta(days=days)).isoformat())
    for role, rid in r.items():
        g = flagged_live(conn, rid, today)[["cve_id", "score", "pct", "flagged"]].rename(columns={
            "score": f"{role}_score", "pct": f"{role}_pct", "flagged": f"{role}_flagged"})
        base = base.merge(g, on="cve_id", how="left")
    base = base.merge(_latest_briefs(conn, r["active"]), on="cve_id", how="left")
    base = base.sort_values(["active_pct", "published"], ascending=[False, False], na_position="last")
    return {"frozen": _frozen_summary(frozen(conn)),
            "roles": list(r), "days": days, "budget": BUDGET, "trailing_days": TRAILING_DAYS,
            "rows": [_brief_row(x) for x in base.to_dict("records")],
            "scored_at": json.loads(get_state(conn, "live_scored") or "{}").get("at")}


def _live_labels(conn, w: int) -> pd.DataFrame:
    lab = pd.read_sql_query(
        f"""SELECT cve_id, published, label_{w} AS label, kev_date_added FROM labels
            WHERE split = 'live' AND segment = 'core'""", conn)
    lab["published"] = pd.to_datetime(lab["published"]).dt.date
    lab["week"] = [d - timedelta(days=d.weekday()) for d in lab["published"]]
    lab["segment"] = "core"
    return lab


def _kev_reference_day(conn, today: date) -> date:
    """The day KEV was last refreshed (capped at today). A window is closed only if it ended
    before then: a label of 1 is set as soon as KEV lists a CVE, so "label known" alone would
    admit recent CVEs only when they're exploited and inflate the live base rate."""
    kev_at = conn.execute("SELECT MAX(finished_at) FROM pipeline_runs WHERE job = 'kev' AND status = 'ok'").fetchone()[0]
    return min(date.fromisoformat(kev_at[:10]), today) if kev_at else today


def _closed_metrics(closed: pd.DataFrame, got: dict) -> dict:
    from .modeling.metrics import evaluate
    s = np.array([got.get(c) if got.get(c) is not None else -np.inf for c in closed["cve_id"]], float)
    m = evaluate(closed, s, probabilistic=False, with_ci=len(closed) > 50)
    out = {k: m.get(k) for k in ("n", "positives", "recall_at_10pct", "avg_precision")}
    out["ci"] = (m.get("ci") or {}).get("recall_at_10pct")
    out["lead"] = {k: (m.get("lead") or {}).get(k) for k in ("caught", "with_warning", "median_days_warning")}
    return out


def _role_card(conn, role: str, rid: int, closed: pd.DataFrame, in_kev: set, today: date) -> dict:
    got = dict(conn.execute("SELECT cve_id, score FROM predictions WHERE run_id = ? AND split = 'live'",
                            (rid,)).fetchall())
    name = conn.execute("SELECT model FROM model_runs WHERE run_id = ?", (rid,)).fetchone()[0]
    row = {"role": role, "model": name, "run_id": rid, "scored": len(got)}
    if len(closed) and closed["label"].sum():
        row.update(_closed_metrics(closed, got))
    # open window: flagged CVEs already added to KEV
    g = flagged_live(conn, rid, today)
    row["flagged_now"] = int(g["flagged"].sum()) if len(g) else 0
    row["flagged_in_kev"] = sorted(set(g.loc[g["flagged"], "cve_id"]) & in_kev)
    return row


def scorecard(conn, today: date | None = None) -> dict:
    """Live accuracy on CVEs whose 30-day window has closed, plus early hits on open ones."""
    today = today or date.today()
    w = settings.primary_window
    r = roles(conn)
    if not r:
        return {"rows": [], "closed": 0}
    lab = _live_labels(conn, w)
    ref = _kev_reference_day(conn, today)
    cutoff = ref - timedelta(days=w)
    closed = lab[lab["label"].notna() & (lab["published"] <= cutoff)].reset_index(drop=True)
    in_kev = set(lab.loc[lab["kev_date_added"].notna(), "cve_id"])
    out = [_role_card(conn, role, rid, closed, in_kev, today) for role, rid in r.items()]
    return {"rows": out, "closed": int(len(closed)), "closed_positives": int(closed["label"].sum()),
            "open": int(len(lab) - len(closed)), "window": w, "closed_through": cutoff.isoformat(),
            "kev_refreshed": ref.isoformat()}
