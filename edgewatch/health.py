"""System health: freshness, coverage, drift and integrity checks, and the model change log.

    health           everything the System health page shows (/api/health/detail)
    epss_drift       has EPSS's scale moved since the evaluation?
    check_integrity  re-verify the frozen weights' checksums (the daily job runs it)

Drift in the other inputs and in per-vendor flag rates is in monitoring.py.
"""
from __future__ import annotations

import json
from datetime import date, timedelta

import numpy as np

from . import changelog, feedback, monitoring
from .config import settings
from .db import connect, get_state, set_state, utcnow
from .production import _frozen_summary, frozen, roles


def _latest_jobs(conn) -> list[dict]:
    return [dict(x) for x in conn.execute(
        """SELECT p.job, p.status, p.started_at, p.finished_at, p.records, p.message
           FROM pipeline_runs p JOIN (SELECT job, MAX(run_id) AS run_id FROM pipeline_runs GROUP BY job) m
           USING (job, run_id) ORDER BY p.job""")]


def _coverage(conn, r: dict) -> dict:
    cov = dict(conn.execute(
        """SELECT 'live_core', COUNT(*) FROM labels WHERE split = 'live' AND segment = 'core'
           UNION ALL SELECT 'with_snapshot', COUNT(*) FROM labels l JOIN cve_snapshots s USING (cve_id)
                     WHERE l.split = 'live' AND l.segment = 'core'
           UNION ALL SELECT 'with_epss', COUNT(*) FROM labels l JOIN epss_at_publication e USING (cve_id)
                     WHERE l.split = 'live' AND l.segment = 'core'""").fetchall())
    for role, rid in r.items():
        cov[f"scored_{role}"] = conn.execute(
            "SELECT COUNT(*) FROM predictions WHERE run_id = ? AND split = 'live'", (rid,)).fetchone()[0]
    if r:
        cov["explained"] = conn.execute(
            "SELECT COUNT(DISTINCT cve_id) FROM explanations WHERE run_id = ? AND split = 'live'",
            (r["active"],)).fetchone()[0]
    return cov


def _newest(conn) -> dict:
    return dict(conn.execute(
        """SELECT 'nvd_published', MAX(date(published)) FROM cves WHERE source = 'nvd'
           UNION ALL SELECT 'kev_added', MAX(date_added) FROM kev
           UNION ALL SELECT 'epss_scored', MAX(score_date) FROM epss_at_publication""").fetchall())


def _check(name: str, ok: bool, detail: str) -> dict:
    return {"check": name, "ok": ok, "detail": detail}


FRESHNESS_DAYS = (("kev", 2), ("nvd_update", 2), ("epss", 3), ("score_live", 2))


def _freshness_checks(conn, today: date) -> list[dict]:
    last_ok = {x["job"]: x["at"] for x in conn.execute(
        "SELECT job, MAX(finished_at) AS at FROM pipeline_runs WHERE status = 'ok' GROUP BY job")}
    out = []
    for job, limit in FRESHNESS_DAYS:
        at = last_ok.get(job)
        age = (today - date.fromisoformat(at[:10])).days if at else None
        out.append(_check(f"{job} fresh", age is not None and age <= limit,
                          f"last success {at[:16].replace('T', ' ')}Z ({age} d ago)" if at else "never succeeded"))
    return out


def _snapshot_check(cov: dict) -> list[dict]:
    if not cov.get("live_core"):
        return []
    share = cov.get("with_snapshot", 0) / cov["live_core"]
    return [_check("day-one snapshots", share >= 0.9, f"{share:.0%} of live core CVEs")]


def _drift_check(conn, today: date) -> list[dict]:
    drift = epss_drift(conn, today)
    if not drift:
        return []
    return [_check("EPSS input stable", drift["ok"],
                   f"median EPSS of non-exploited live CVEs, last {drift['days']} days: {drift['recent']:.4f} vs "
                   f"{drift['reference']:.4f} in the test period ({drift['ratio']:.1f}x; fails beyond "
                   f"{DRIFT_MAX_RATIO:g}x either way)")]


def _integrity_check(conn) -> dict:
    integ = json.loads(get_state(conn, "frozen_integrity") or "null")
    if not integ:
        return _check("frozen weights unchanged", False, "not checked yet (runs with the daily job)")
    return _check("frozen weights unchanged", not integ["problems"],
                  "checked " + integ["at"][:10] + ": " + ("; ".join(integ["problems"]) or "checksums match"))


def health(conn, today: date | None = None) -> dict:
    """Freshness, coverage and integrity for the System health page."""
    today = today or date.today()
    jobs = _latest_jobs(conn)
    r = roles(conn)
    cov = _coverage(conn, r)
    errors = [x for x in jobs if x["status"] == "error"]
    checks = (_freshness_checks(conn, today)
              + [_check("no failing jobs", not errors,
                        ", ".join(f"{x['job']}: {x['message'][:80]}" for x in errors) or "all latest runs ok")]
              + _snapshot_check(cov) + _drift_check(conn, today) + monitoring.checks(conn, r.get("active"), today)
              + [_integrity_check(conn)])
    f = frozen(conn)
    final = json.loads(get_state(conn, "final_scored") or "null")
    return {"today": today.isoformat(), "jobs": jobs, "coverage": cov, "newest": _newest(conn), "checks": checks,
            "frozen": f and _frozen_summary(f), "model_changes": changelog.changes(conn),
            "reports": feedback.open_reports(conn),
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
    from .modeling.freeze import verify_frozen
    with connect(readonly=True) as conn:
        problems = verify_frozen(conn) if frozen(conn) else []
    with connect() as conn:
        set_state(conn, "frozen_integrity", json.dumps({"at": utcnow(), "problems": problems}))
    return problems
