"""Problem reports (Responsible AI, item 6): a wrong brief, chat answer or score.

Reports come from the "Report a problem" forms on the CVE and Ask pages
(POST /api/feedback) and are listed on the System health page until resolved:

    edgewatch feedback                      list open reports
    edgewatch feedback --resolve ID --note "what was done"

What happens next is in docs/RESPONSIBLE_AI.md ("Reporting a problem").
"""
from __future__ import annotations

from .db import utcnow

KINDS = ("brief", "answer", "score", "other")
MAX_NOTE = 2000


def add(conn, kind: str, note: str, cve_id: str | None = None) -> int:
    note = (note or "").strip()
    if kind not in KINDS:
        raise ValueError(f"kind must be one of {', '.join(KINDS)}")
    if len(note) < 5:
        raise ValueError("describe the problem in a few words")
    cur = conn.execute("INSERT INTO feedback (at, kind, cve_id, note) VALUES (?,?,?,?)",
                       (utcnow(), kind, (cve_id or "").strip().upper() or None, note[:MAX_NOTE]))
    return int(cur.lastrowid)


def open_reports(conn, limit: int = 20) -> list[dict]:
    rows = conn.execute("SELECT id, at, kind, cve_id, note FROM feedback WHERE status = 'open' "
                        "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]


def resolve(conn, report_id: int, resolution: str) -> bool:
    cur = conn.execute("UPDATE feedback SET status = 'resolved', resolution = ? WHERE id = ? AND status = 'open'",
                       (resolution.strip(), report_id))
    return cur.rowcount == 1
