"""Week 5: the frozen models in daily use.

    score_live    score new live CVEs with the frozen active and shadow models
                  (and the EPSS / CVSS references), once each, from day-one facts
    explain_live  write briefs for the active model's newly flagged CVEs
    brief         what the Today's brief page shows
    scorecard     live accuracy: active vs shadow vs references, on CVEs whose
                  30-day window has closed
    health        freshness, coverage and integrity checks for the System health page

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

from .config import ROOT, settings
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
    from .modeling.selection import leaves
    names = [conn.execute("SELECT model FROM model_runs WHERE run_id = ?", (r,)).fetchone()[0]
             for r in leaves(conn, run_id)]
    return any(n in EPSS_FAMILIES for n in names)


# ------------------------------------------------------------------ scoring

def score_live(df: pd.DataFrame | None = None, today: date | None = None) -> dict:
    """Score unscored live core CVEs for every frozen run (members before ensembles)."""
    from .modeling.data import load_frame
    from .modeling.selection import _descendants, _score_run
    today = today or date.today()
    with connect(readonly=True) as conn:
        r = roles(conn)
        if not r:
            raise RuntimeError("nothing frozen: run `edgewatch select` and `edgewatch freeze` first")
        order = sorted(set(r.values()) | set(_descendants(conn, list(r.values()))))
        if df is None:
            df = load_frame(conn, splits=("train", "live"))
    train = df[df["split"] == "train"]
    live = df[(df["split"] == "live") & (df["segment"] == "core")
              & (df["snapshot_source"] != "none")].reset_index(drop=True)
    counts = {}
    for rid in order:
        with connect(readonly=True) as conn:
            done = {c for (c,) in conn.execute(
                "SELECT cve_id FROM predictions WHERE run_id = ? AND split = 'live'", (rid,))}
            family = conn.execute("SELECT family FROM model_runs WHERE run_id = ?", (rid,)).fetchone()[0]
            wait = _needs_epss(conn, rid)
        # ensembles rank within the live population, so they're recomputed for every live row
        todo = live if family == "ensemble" else live[~live["cve_id"].isin(done)].reset_index(drop=True)
        if todo.empty:
            counts[rid] = 0
            continue
        with connect(readonly=True) as conn:
            scores, _ = _score_run(conn, rid, todo, train)
        scores = np.asarray(scores, float)
        age = np.array([(today - p).days for p in todo["published"]])
        keep = np.isfinite(scores) | (not wait) | (age > EPSS_WAIT_DAYS)   # wait for EPSS's first score
        now = utcnow()
        with connect() as conn:
            conn.executemany("INSERT OR REPLACE INTO predictions VALUES (?,?,?,?,?)",
                             [(rid, c, "live", float(s) if np.isfinite(s) else None, now)
                              for c, s, k in zip(todo["cve_id"], scores, keep) if k])
        counts[rid] = int(keep.sum())
        log.info("live: run #%d scored %d CVEs (%d waiting for EPSS)", rid, keep.sum(), (~keep).sum())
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

def brief(conn, days: int = 14, today: date | None = None) -> dict:
    """Live core CVEs published in the last `days`, ranked by the active model."""
    today = today or date.today()
    r = roles(conn)
    if not r:
        return {"frozen": None, "rows": []}
    f = frozen(conn)
    since = (today - timedelta(days=days)).isoformat()
    base = pd.read_sql_query(
        """SELECT l.cve_id, l.published, l.kev_date_added, l.days_to_kev,
                  c.edge_vendor, c.product, c.edge_category, c.assigner,
                  COALESCE(s.description, c.description_current) AS description,
                  s.cvss_vector, c.cvss_score AS cvss_base, e.epss
           FROM labels l JOIN cves c USING (cve_id)
           LEFT JOIN cve_snapshots s USING (cve_id)
           LEFT JOIN epss_at_publication e USING (cve_id)
           WHERE l.split = 'live' AND l.segment = 'core' AND l.published >= ?""", conn, params=(since,))
    for role, rid in r.items():
        g = flagged_live(conn, rid, today)
        g = g[["cve_id", "score", "pct", "flagged"]].rename(columns={
            "score": f"{role}_score", "pct": f"{role}_pct", "flagged": f"{role}_flagged"})
        base = base.merge(g, on="cve_id", how="left")
    ex = pd.read_sql_query(
        "SELECT cve_id, text AS brief, flags AS brief_flags, prompt_version FROM explanations "
        "WHERE run_id = ? AND split = 'live'", conn, params=(r["active"],))
    ex["v"] = pd.to_numeric(ex["prompt_version"], errors="coerce")   # newest prompt wins
    ex = ex.sort_values(["cve_id", "v"]).drop_duplicates("cve_id", keep="last").drop(columns=["v", "prompt_version"])
    base = base.merge(ex, on="cve_id", how="left")
    base = base.sort_values(["active_pct", "published"], ascending=[False, False], na_position="last")
    rows = []
    for x in base.to_dict("records"):
        rows.append({k: (None if isinstance(v, float) and np.isnan(v) else v) for k, v in x.items()})
    for x in rows:
        x["brief_flags"] = json.loads(x["brief_flags"]) if x.get("brief_flags") else []
        x["description"] = (x.get("description") or "")[:600]
    return {"frozen": {"active": f["active"]["model"], "shadow": (f.get("shadow") or {}).get("model"),
                       "frozen_at": f["frozen_at"]},
            "roles": list(r), "days": days, "budget": BUDGET, "trailing_days": TRAILING_DAYS, "rows": rows,
            "scored_at": json.loads(get_state(conn, "live_scored") or "{}").get("at")}


def scorecard(conn, today: date | None = None) -> dict:
    """Live accuracy on CVEs whose 30-day window has closed, plus early hits on open ones."""
    from .modeling.metrics import evaluate
    today = today or date.today()
    w = settings.primary_window
    r = roles(conn)
    if not r:
        return {"rows": [], "closed": 0}
    lab = pd.read_sql_query(
        f"""SELECT cve_id, published, label_{w} AS label, kev_date_added FROM labels
            WHERE split = 'live' AND segment = 'core'""", conn)
    lab["published"] = pd.to_datetime(lab["published"]).dt.date
    lab["week"] = [d - timedelta(days=d.weekday()) for d in lab["published"]]
    lab["segment"] = "core"
    # A window is closed only if it ended before the last KEV refresh. (A label of 1 is
    # set as soon as KEV lists a CVE, so "label known" alone would admit recent CVEs only
    # when they're exploited and inflate the live base rate.)
    kev_at = conn.execute("SELECT MAX(finished_at) FROM pipeline_runs WHERE job = 'kev' AND status = 'ok'").fetchone()[0]
    ref = min(date.fromisoformat(kev_at[:10]), today) if kev_at else today
    cutoff = ref - timedelta(days=w)
    closed = lab[lab["label"].notna() & (lab["published"] <= cutoff)].reset_index(drop=True)
    names = {rid: conn.execute("SELECT model FROM model_runs WHERE run_id = ?", (rid,)).fetchone()[0]
             for rid in r.values()}
    out = []
    for role, rid in r.items():
        got = dict(conn.execute("SELECT cve_id, score FROM predictions WHERE run_id = ? AND split = 'live'",
                                (rid,)).fetchall())
        row = {"role": role, "model": names[rid], "run_id": rid, "scored": len(got)}
        if len(closed) and closed["label"].sum():
            s = np.array([got.get(c) if got.get(c) is not None else -np.inf for c in closed["cve_id"]], float)
            m = evaluate(closed, s, probabilistic=False, with_ci=len(closed) > 50)
            row.update({k: m.get(k) for k in ("n", "positives", "recall_at_10pct", "avg_precision")})
            row["ci"] = (m.get("ci") or {}).get("recall_at_10pct")
            row["lead"] = {k: (m.get("lead") or {}).get(k) for k in ("caught", "with_warning", "median_days_warning")}
        # open window: flagged CVEs already added to KEV
        g = flagged_live(conn, rid, today)
        hits = set(g.loc[g["flagged"], "cve_id"]) & set(lab.loc[lab["kev_date_added"].notna(), "cve_id"])
        row["flagged_now"] = int(g["flagged"].sum()) if len(g) else 0
        row["flagged_in_kev"] = sorted(hits)
        out.append(row)
    return {"rows": out, "closed": int(len(closed)), "closed_positives": int(closed["label"].sum()),
            "open": int(len(lab) - len(closed)), "window": w, "closed_through": cutoff.isoformat(),
            "kev_refreshed": ref.isoformat()}


def health(conn, today: date | None = None) -> dict:
    """Freshness, coverage and integrity for the System health page."""
    today = today or date.today()
    jobs = [dict(x) for x in conn.execute(
        """SELECT p.job, p.status, p.started_at, p.finished_at, p.records, p.message
           FROM pipeline_runs p JOIN (SELECT job, MAX(run_id) AS run_id FROM pipeline_runs GROUP BY job) m
           USING (job, run_id) ORDER BY p.job""")]
    last_ok = {x["job"]: x["at"] for x in conn.execute(
        "SELECT job, MAX(finished_at) AS at FROM pipeline_runs WHERE status = 'ok' GROUP BY job")}
    cov = dict(conn.execute(
        """SELECT 'live_core', COUNT(*) FROM labels WHERE split = 'live' AND segment = 'core'
           UNION ALL SELECT 'with_snapshot', COUNT(*) FROM labels l JOIN cve_snapshots s USING (cve_id)
                     WHERE l.split = 'live' AND l.segment = 'core'
           UNION ALL SELECT 'with_epss', COUNT(*) FROM labels l JOIN epss_at_publication e USING (cve_id)
                     WHERE l.split = 'live' AND l.segment = 'core'""").fetchall())
    r = roles(conn)
    for role, rid in r.items():
        cov[f"scored_{role}"] = conn.execute(
            "SELECT COUNT(*) FROM predictions WHERE run_id = ? AND split = 'live'", (rid,)).fetchone()[0]
    if r:
        cov["explained"] = conn.execute(
            "SELECT COUNT(DISTINCT cve_id) FROM explanations WHERE run_id = ? AND split = 'live'",
            (r["active"],)).fetchone()[0]
    newest = dict(conn.execute(
        """SELECT 'nvd_published', MAX(date(published)) FROM cves WHERE source = 'nvd'
           UNION ALL SELECT 'kev_added', MAX(date_added) FROM kev
           UNION ALL SELECT 'epss_scored', MAX(score_date) FROM epss_at_publication""").fetchall())
    checks = []

    def add(name, ok, detail):
        checks.append({"check": name, "ok": ok, "detail": detail})

    for job, limit in (("kev", 2), ("nvd_update", 2), ("epss", 3), ("score_live", 2)):
        at = last_ok.get(job)
        age = (today - date.fromisoformat(at[:10])).days if at else None
        add(f"{job} fresh", age is not None and age <= limit,
            f"last success {at[:16].replace('T', ' ')}Z ({age} d ago)" if at else "never succeeded")
    errors = [x for x in jobs if x["status"] == "error"]
    add("no failing jobs", not errors, ", ".join(f"{x['job']}: {x['message'][:80]}" for x in errors) or "all latest runs ok")
    if cov.get("live_core"):
        share = cov.get("with_snapshot", 0) / cov["live_core"]
        add("day-one snapshots", share >= 0.9, f"{share:.0%} of live core CVEs")
    drift = epss_drift(conn, today)
    if drift:
        add("EPSS input stable", drift["ok"],
            f"median EPSS of non-exploited live CVEs, last {drift['days']} days: {drift['recent']:.4f} vs "
            f"{drift['reference']:.4f} in the test period ({drift['ratio']:.1f}x; fails beyond "
            f"{DRIFT_MAX_RATIO:g}x either way)")
    integ = json.loads(get_state(conn, "frozen_integrity") or "null")
    add("frozen weights unchanged", bool(integ and not integ["problems"]),
        (("checked " + integ["at"][:10] + ": " + ("; ".join(integ["problems"]) or "checksums match")) if integ
         else "not checked yet (runs with the daily job)"))
    f = frozen(conn)
    final = json.loads(get_state(conn, "final_scored") or "null")
    return {"today": today.isoformat(), "jobs": jobs, "coverage": cov, "newest": newest, "checks": checks,
            "frozen": f and {"active": f["active"]["model"], "shadow": (f.get("shadow") or {}).get("model"),
                             "frozen_at": f["frozen_at"]},
            "final_scored_at": final and final["scored_at"]}


DRIFT_DAYS, DRIFT_MAX_RATIO = 60, 3.0


def epss_drift(conn, today: date | None = None) -> dict | None:
    """Has EPSS's scale moved since the evaluation? (It did in June 2026: the median for
    non-exploited edge CVEs rose ~8x and exploited ones stopped standing out, coinciding
    with an EPSS model release.) Compares the median EPSS of non-exploited live core CVEs
    from the last 60 days with the median over the test split."""
    today = today or date.today()
    w = settings.primary_window
    q = f"""SELECT e.epss FROM labels l JOIN epss_at_publication e USING (cve_id)
            WHERE l.segment = 'core' AND l.split = ? AND COALESCE(l.label_{w}, 0) = 0 AND e.epss IS NOT NULL"""
    ref = [x for (x,) in conn.execute(q, ("test",))]
    rec = [x for (x,) in conn.execute(q + " AND l.published >= ?",
                                      ("live", (today - timedelta(days=DRIFT_DAYS)).isoformat()))]
    if len(ref) < 20 or len(rec) < 20:
        return None
    a, b = float(np.median(ref)), float(np.median(rec))
    ratio = b / a if a > 0 else float("inf")
    return {"reference": a, "recent": b, "ratio": ratio, "days": DRIFT_DAYS,
            "ok": 1 / DRIFT_MAX_RATIO <= ratio <= DRIFT_MAX_RATIO}


def check_integrity() -> list[str]:
    from .modeling.selection import verify_frozen
    with connect(readonly=True) as conn:
        problems = verify_frozen(conn) if frozen(conn) else []
    with connect() as conn:
        set_state(conn, "frozen_integrity", json.dumps({"at": utcnow(), "problems": problems}))
    return problems
