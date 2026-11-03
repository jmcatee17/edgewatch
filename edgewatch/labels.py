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

Segments: core (enterprise/SMB edge gear, the model's scope), soho (consumer
routers, tracked separately) and non_edge. The model learns from all segments
and is graded on core.

Sampling: getting a publication-time snapshot costs one NVD request per CVE, so
not every CVE is modeled. in_sample = 1 for every core CVE and every exploited
CVE, plus a stable hashed share of the rest; sample_weight = 1/rate for those.
"""
from __future__ import annotations

import hashlib
import sqlite3
from datetime import date

from .config import settings
from .db import set_state, utcnow

# Bump when label construction changes; pipeline steps that depend on labels
# rebuild them automatically when the stored version is older.
LABELS_VERSION = "2"


def sample_bucket(cve_id: str) -> float:
    """Stable pseudo-random number in [0, 1) per CVE."""
    return int(hashlib.sha1(cve_id.encode()).hexdigest()[:8], 16) / 0x100000000


def build_labels(conn: sqlite3.Connection, today: date | None = None) -> int:
    today = today or date.today()
    conn.create_function("sample_bucket", 1, sample_bucket, deterministic=True)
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
                            {label_cols}, split, segment, built_at)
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
               CASE WHEN c.is_edge = 1 THEN COALESCE(c.edge_segment, 'core') ELSE 'non_edge' END,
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
    n = cur.rowcount
    pos = " OR ".join(f"label_{n} = 1" for n in w)
    rate = settings.neg_sample_rate
    conn.execute(
        f"""UPDATE labels SET
              in_sample = CASE WHEN segment = 'core' OR {pos} OR sample_bucket(cve_id) < :rate THEN 1 ELSE 0 END,
              sample_weight = CASE WHEN segment = 'core' OR {pos} THEN 1.0 ELSE 1.0 / :rate END""",
        {"rate": rate})
    set_state(conn, "labels_version", LABELS_VERSION)
    return n


def label_summary(conn: sqlite3.Connection) -> list[dict]:
    """Counts per window, split and segment: the Week 1 checkpoint."""
    out = []
    for n in settings.label_windows:
        rows = conn.execute(
            f"""
            SELECT split, segment, is_edge,
                   COUNT(*)                                  AS total,
                   SUM(label_{n} = 1)                        AS positives,
                   SUM(label_{n} = 0)                        AS negatives,
                   SUM(label_{n} IS NULL)                    AS pending
            FROM labels GROUP BY split, segment, is_edge
            """).fetchall()
        for r in rows:
            out.append({"window_days": n, **dict(r)})
    return out
