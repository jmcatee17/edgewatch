"""Training labels: was the CVE added to KEV within N days of publication?

Rules (each one closes a leakage path):
* Only CVEs published on/after KEV launch. The launch seeded KEV with older,
  already-famous CVEs, which would teach the model nothing about prediction.
* Only NVD-sourced CVEs. cvelist gap-fills exist *because* a CVE is in KEV, so
  including them would add positives with no matching negatives.
* label_N is NULL until N days have passed: an unexploited CVE published last
  week is "unknown", not "negative".
* days_to_kev can be negative (KEV listed it before the CVE was published,
  i.e. a zero-day). Those count as positives.
* Splits are by publication date, never random.
"""
from __future__ import annotations

import sqlite3
from datetime import date

from .config import settings
from .db import utcnow


def build_labels(conn: sqlite3.Connection, today: date | None = None) -> int:
    today = today or date.today()
    w = settings.label_windows
    label_cols = ", ".join(f"label_{n}" for n in w)
    label_exprs = ",\n".join(
        f"""CASE WHEN k.date_added IS NOT NULL
                  AND julianday(k.date_added) - julianday(date(c.published)) <= {n} THEN 1
             WHEN julianday(:today) - julianday(date(c.published)) > {n} THEN 0
             ELSE NULL END"""
        for n in w)
    conn.execute("DELETE FROM labels")
    cur = conn.execute(
        f"""
        INSERT INTO labels (cve_id, published, is_edge, kev_date_added, days_to_kev,
                            {label_cols}, split, built_at)
        SELECT c.cve_id,
               date(c.published),
               c.is_edge,
               k.date_added,
               CASE WHEN k.date_added IS NULL THEN NULL
                    ELSE CAST(julianday(k.date_added) - julianday(date(c.published)) AS INTEGER) END,
               {label_exprs},
               CASE WHEN date(c.published) <= :train_end THEN 'train'
                    WHEN date(c.published) <= :val_end   THEN 'val'
                    WHEN date(c.published) <= :test_end  THEN 'test'
                    ELSE 'live' END,
               :now
        FROM cves c
        LEFT JOIN kev k ON k.cve_id = c.cve_id
        WHERE c.source = 'nvd'
          AND date(c.published) >= :kev_launch
          AND date(c.published) <= :today
          AND COALESCE(c.vuln_status, '') NOT IN ('Rejected', 'Reject')
        """,
        {
            "today": today.isoformat(),
            "kev_launch": settings.kev_launch.isoformat(),
            "train_end": settings.train_end.isoformat(),
            "val_end": settings.val_end.isoformat(),
            "test_end": settings.test_end.isoformat(),
            "now": utcnow(),
        },
    )
    return cur.rowcount


def label_summary(conn: sqlite3.Connection) -> list[dict]:
    """Counts per split, edge vs all, for each window: the Week 1 checkpoint."""
    out = []
    for n in settings.label_windows:
        rows = conn.execute(
            f"""
            SELECT split, is_edge,
                   COUNT(*)                                  AS total,
                   SUM(label_{n} = 1)                        AS positives,
                   SUM(label_{n} = 0)                        AS negatives,
                   SUM(label_{n} IS NULL)                    AS pending
            FROM labels GROUP BY split, is_edge
            """).fetchall()
        for r in rows:
            out.append({"window_days": n, **dict(r)})
    return out
