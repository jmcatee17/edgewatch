"""The facts behind the weekly threat summary, computed by EdgeWatch itself (no model involved).

    week_of(d)          the Monday-Sunday week containing d
    facts(conn, start)  new KEV entries for edge devices (with what the production model said about
                        each), what the model flagged among the week's new core edge CVEs, vendors
                        trending against the previous four weeks, and live accuracy

The summary model (weekly.py) may only use these facts; the checks compare its text with them.
"""
from __future__ import annotations

from collections import Counter
from datetime import date, timedelta

from .. import production

PRIOR_WEEKS = 4
TRENDING_MIN = 2             # a vendor trends with at least this many this week ...
TRENDING_RATIO = 2.0         # ... and at least this multiple of its weekly average before
MAX_LISTED = 8


def week_of(d: date) -> tuple[date, date]:
    start = d - timedelta(days=d.weekday())
    return start, start + timedelta(days=6)


def _model_view(flags: dict, cve_id: str) -> dict:
    """What the production model said about one CVE on day one."""
    f = flags.get(cve_id)
    if f is None:
        return {"scored": False}
    return {"scored": True, "flagged": bool(f["flagged"]), "rank_top_pct": round((1 - f["pct"]) * 100, 1)}


def _new_kev(conn, start: date, end: date, flags: dict) -> list[dict]:
    rows = conn.execute(
        """SELECT k.cve_id, COALESCE(k.edge_vendor, k.vendor_project) AS vendor, k.product, k.vulnerability_name,
                  k.date_added, k.known_ransomware, substr(c.published, 1, 10) AS published
           FROM kev k LEFT JOIN cves c USING (cve_id)
           WHERE k.is_edge = 1 AND k.date_added BETWEEN ? AND ? ORDER BY k.date_added""",
        (start.isoformat(), end.isoformat())).fetchall()
    return [{**dict(r), "days_after_publication": _days(r["published"], r["date_added"]),
             "edgewatch": _model_view(flags, r["cve_id"])} for r in rows]


def _days(published: str | None, added: str) -> int | None:
    return (date.fromisoformat(added) - date.fromisoformat(published)).days if published else None


def _core_published(conn, start: date, end: date) -> list[dict]:
    return [dict(r) for r in conn.execute(
        """SELECT l.cve_id, c.edge_vendor AS vendor, c.product, c.cvss_score, substr(l.published, 1, 10) AS published
           FROM labels l JOIN cves c USING (cve_id)
           WHERE l.segment = 'core' AND substr(l.published, 1, 10) BETWEEN ? AND ?""",
        (start.isoformat(), end.isoformat()))]


def _flagged_this_week(new: list[dict], flags: dict) -> dict:
    scored = [{**c, **_model_view(flags, c["cve_id"])} for c in new]
    flagged = sorted((c for c in scored if c.get("flagged")), key=lambda c: c["rank_top_pct"])
    return {"core_edge_cves_published_this_week": len(new),
            "scored_by_production_model": sum(c["scored"] for c in scored),
            "flagged_by_production_model": len(flagged), "top_flagged": flagged[:MAX_LISTED]}


def _weekly_counts(conn, sql: str, start: date) -> tuple[Counter, Counter]:
    """(this week's count per vendor, the previous PRIOR_WEEKS weeks' count per vendor)."""
    before = start - timedelta(weeks=PRIOR_WEEKS)
    end = start + timedelta(days=6)
    rows = conn.execute(sql, (before.isoformat(), end.isoformat())).fetchall()
    now = Counter(r["vendor"] for r in rows if r["d"] >= start.isoformat())
    prior = Counter(r["vendor"] for r in rows if r["d"] < start.isoformat())
    return now, prior


def _trending(now: Counter, prior: Counter) -> list[dict]:
    out = [{"vendor": v, "this_week": n, "weekly_average_before": round(prior[v] / PRIOR_WEEKS, 2)}
           for v, n in now.items() if v and n >= TRENDING_MIN and n >= TRENDING_RATIO * prior[v] / PRIOR_WEEKS]
    return sorted(out, key=lambda x: -x["this_week"])[:MAX_LISTED]


CVES_BY_VENDOR = """SELECT c.edge_vendor AS vendor, substr(l.published, 1, 10) AS d FROM labels l JOIN cves c USING (cve_id)
                    WHERE l.segment = 'core' AND substr(l.published, 1, 10) BETWEEN ? AND ?"""
KEV_BY_VENDOR = """SELECT COALESCE(edge_vendor, vendor_project) AS vendor, date_added AS d FROM kev
                   WHERE is_edge = 1 AND date_added BETWEEN ? AND ?"""


def _accuracy(conn, end: date) -> dict | None:
    card = production.scorecard(conn, today=end)
    a = next((r for r in card.get("rows", []) if r["role"] == "active"), None)
    if not a or a.get("recall_at_10pct") is None:
        return None
    ci = [round(float(x), 3) for x in a["ci"]] if a.get("ci") else None
    return {"production_model": a["model"], "live_recall_at_10pct": round(float(a["recall_at_10pct"]), 3), "range_90pct": ci,
            "closed_cves": card["closed"]}


def _active_flags(conn, end: date) -> dict:
    r = production.roles(conn)
    if "active" not in r:
        return {}
    g = production.flagged_live(conn, r["active"], end)
    return {row["cve_id"]: row for row in g.to_dict("records")}


def facts(conn, start: date) -> dict:
    start, end = week_of(start)
    flags = _active_flags(conn, end)
    kev = _new_kev(conn, start, end, flags)
    scored_kev = [k for k in kev if k["edgewatch"]["scored"]]
    return {
        "week": f"{start.isocalendar().year}-W{start.isocalendar().week:02d}",
        "start": start.isoformat(), "end": end.isoformat(),
        "new_kev_edge": kev,
        "kev_model_hits": [k["cve_id"] for k in scored_kev if k["edgewatch"]["flagged"]],
        "kev_model_misses": [k["cve_id"] for k in scored_kev if not k["edgewatch"]["flagged"]],
        "published_this_week": _flagged_this_week(_core_published(conn, start, end), flags),
        "vendors_trending_new_cves": _trending(*_weekly_counts(conn, CVES_BY_VENDOR, start)),
        "vendors_trending_kev": _trending(*_weekly_counts(conn, KEV_BY_VENDOR, start)),
        "production_model_accuracy": _accuracy(conn, end),
    }
