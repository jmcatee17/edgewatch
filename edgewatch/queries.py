"""Read-only queries behind the dashboard. Every function takes an open connection."""
from __future__ import annotations

import sqlite3
from statistics import median

from .config import settings
from .edge import rules_version
from .labels import label_summary

# Publication -> KEV buckets (days). <= 0 means listed on or before publication.
BUCKETS = [("Zero-day (≤0)", None, 0), ("1–7", 1, 7), ("8–30", 8, 30),
           ("31–90", 31, 90), ("91–365", 91, 365), ("Over 1 year", 366, None)]


def _since_clause(since: str | None, col: str = "k.date_added") -> tuple[str, list]:
    return (f" AND {col} >= ?", [since]) if since else ("", [])


def last_updated(conn: sqlite3.Connection) -> dict:
    rows = conn.execute(
        "SELECT job, MAX(finished_at) AS at FROM pipeline_runs WHERE status='ok' GROUP BY job").fetchall()
    cat = conn.execute("SELECT MAX(catalog_version) FROM kev").fetchone()[0]
    return {"jobs": {r["job"]: r["at"] for r in rows}, "kev_catalog_version": cat}


def summary(conn: sqlite3.Connection, since: str | None = None) -> dict:
    sc, p = _since_clause(since)
    r = conn.execute(f"""
        SELECT COUNT(*) AS total, SUM(k.is_edge) AS edge,
               SUM(k.is_edge AND k.known_ransomware = 'Known') AS edge_ransomware
        FROM kev k WHERE 1=1 {sc}""", p).fetchone()
    days = [x[0] for x in conn.execute(f"""
        SELECT CAST(julianday(k.date_added) - julianday(date(c.published)) AS INTEGER)
        FROM kev k JOIN cves c ON c.cve_id = k.cve_id
        WHERE k.is_edge = 1 AND date(c.published) >= ? {sc}""", [settings.kev_launch.isoformat(), *p])]
    total, edge = r["total"] or 0, r["edge"] or 0
    return {
        "since": since,
        "kev_total": total,
        "kev_edge": edge,
        "edge_share": edge / total if total else None,
        "edge_ransomware": r["edge_ransomware"] or 0,
        "edge_median_days_to_kev": median(days) if days else None,
        "edge_within_30d_share": sum(d <= 30 for d in days) / len(days) if days else None,
        "edge_days_sample": len(days),
    }


def kev_by_month(conn: sqlite3.Connection, since: str | None = None) -> list[dict]:
    sc, p = _since_clause(since)
    return [dict(r) for r in conn.execute(f"""
        SELECT substr(k.date_added, 1, 7) AS month,
               SUM(k.is_edge) AS edge, SUM(1 - k.is_edge) AS non_edge
        FROM kev k WHERE 1=1 {sc} GROUP BY month ORDER BY month""", p)]


def kev_by(conn: sqlite3.Connection, dim: str, since: str | None = None,
           edge_only: bool = True, limit: int = 15) -> list[dict]:
    col = {"vendor": "COALESCE(k.edge_vendor, k.vendor_project)", "category": "k.edge_category"}[dim]
    sc, p = _since_clause(since)
    edge = " AND k.is_edge = 1" if edge_only or dim == "category" else ""
    return [dict(r) for r in conn.execute(f"""
        SELECT {col} AS name, COUNT(*) AS count, SUM(k.known_ransomware = 'Known') AS ransomware
        FROM kev k WHERE 1=1 {edge} {sc}
        GROUP BY name ORDER BY count DESC, name LIMIT ?""", [*p, limit])]


def _days(conn, since, edge: int) -> list[int]:
    sc, p = _since_clause(since)
    return [x[0] for x in conn.execute(f"""
        SELECT CAST(julianday(k.date_added) - julianday(date(c.published)) AS INTEGER)
        FROM kev k JOIN cves c ON c.cve_id = k.cve_id
        WHERE k.is_edge = ? AND date(c.published) >= ? {sc}""",
        [edge, settings.kev_launch.isoformat(), *p])]


def _count_between(days: list[int], lo: int | None, hi: int | None) -> int:
    lo = float("-inf") if lo is None else lo
    hi = float("inf") if hi is None else hi
    return sum(lo <= d <= hi for d in days)


def time_to_kev_histogram(conn: sqlite3.Connection, since: str | None = None) -> dict:
    """Share of KEV entries in each publication->KEV bucket, edge vs non-edge.
    Only CVEs published after KEV launch (older ones measure CISA's backlog, not exploitation)."""
    out = {"buckets": [b[0] for b in BUCKETS], "series": {}}
    for name, flag in (("edge", 1), ("non_edge", 0)):
        days = _days(conn, since, flag)
        counts = [_count_between(days, lo, hi) for _, lo, hi in BUCKETS]
        out["series"][name] = {"n": len(days), "counts": counts,
                               "shares": [c / len(days) if days else 0 for c in counts]}
    return out


def time_to_kev_by_vendor(conn: sqlite3.Connection, since: str | None = None, min_n: int = 2) -> list[dict]:
    sc, p = _since_clause(since)
    rows = conn.execute(f"""
        SELECT k.edge_vendor AS vendor,
               CAST(julianday(k.date_added) - julianday(date(c.published)) AS INTEGER) AS days
        FROM kev k JOIN cves c ON c.cve_id = k.cve_id
        WHERE k.is_edge = 1 AND date(c.published) >= ? {sc}""",
        [settings.kev_launch.isoformat(), *p]).fetchall()
    by: dict[str, list[int]] = {}
    for r in rows:
        by.setdefault(r["vendor"], []).append(r["days"])
    out = [{"vendor": v, "n": len(d), "median_days": median(d),
            "within_30d_share": sum(x <= 30 for x in d) / len(d),
            "zero_day_share": sum(x <= 0 for x in d) / len(d)}
           for v, d in by.items() if len(d) >= min_n]
    return sorted(out, key=lambda r: (-r["n"], r["median_days"]))


def recent_kev(conn: sqlite3.Connection, edge_only: bool = True, limit: int = 15) -> list[dict]:
    edge = "WHERE k.is_edge = 1" if edge_only else ""
    return [dict(r) for r in conn.execute(f"""
        SELECT k.cve_id, k.date_added, COALESCE(k.edge_vendor, k.vendor_project) AS vendor, k.product,
               k.vulnerability_name, k.edge_category, k.known_ransomware, date(c.published) AS published,
               CAST(julianday(k.date_added) - julianday(date(c.published)) AS INTEGER) AS days_to_kev,
               c.cvss_score
        FROM kev k LEFT JOIN cves c ON c.cve_id = k.cve_id
        {edge}
        ORDER BY k.date_added DESC, k.cve_id DESC LIMIT ?""", [limit])]


def dataset_summary(conn: sqlite3.Connection) -> dict:
    q = lambda sql, *a: conn.execute(sql, a).fetchone()[0]  # noqa: E731
    launch = settings.kev_launch.isoformat()
    in_scope = q("""SELECT COUNT(*) FROM cves WHERE is_edge=1 AND COALESCE(edge_segment,'core')='core'
                    AND source='nvd' AND date(published)>=?""", launch)
    # Tagger recall: of edge KEV entries whose CVE we have from NVD, how many does the
    # publication-time tagger (CPE/CNA/description, no KEV text) also call edge?
    kev_edge_known = q("""SELECT COUNT(*) FROM kev k JOIN cves c ON c.cve_id=k.cve_id
                          WHERE k.is_edge=1 AND c.source='nvd' AND date(c.published)>=?""", launch)
    kev_edge_tagged = q("""SELECT COUNT(*) FROM kev k JOIN cves c ON c.cve_id=k.cve_id
                           WHERE k.is_edge=1 AND c.is_edge=1 AND c.source='nvd' AND date(c.published)>=?""", launch)
    snaps = {r[0]: r[1] for r in conn.execute("""
        SELECT s.snapshot_source, COUNT(*) FROM cve_snapshots s JOIN cves c ON c.cve_id=s.cve_id
        WHERE c.is_edge=1 GROUP BY 1""")}
    return {
        "rules_version": rules_version(),
        "label_windows": list(settings.label_windows),
        "splits": {"train_end": settings.train_end.isoformat(), "val_end": settings.val_end.isoformat(),
                   "test_end": settings.test_end.isoformat()},
        "cves_total": q("SELECT COUNT(*) FROM cves"),
        "cves_nvd": q("SELECT COUNT(*) FROM cves WHERE source='nvd'"),
        "edge_in_scope": in_scope,
        "tagger_recall": kev_edge_tagged / kev_edge_known if kev_edge_known else None,
        "tagger_recall_n": kev_edge_known,
        "snapshots": snaps,
        "epss_scored": q("SELECT COUNT(*) FROM epss_at_publication"),
        "primary_window": settings.primary_window,
        "modeling_set": q("SELECT COUNT(*) FROM labels WHERE in_sample=1"),
        "modeling_snapshots": q("SELECT COUNT(*) FROM labels l JOIN cve_snapshots s ON s.cve_id=l.cve_id WHERE l.in_sample=1"),
        "labels": [r for r in label_summary(conn) if r["window_days"] == settings.primary_window],
    }
