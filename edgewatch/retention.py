"""How long Ask EdgeWatch keeps what people typed (Responsible AI: privacy).

    purge_chat(conn, days, today)  delete chat turns and ChatKit messages older than `days`

Questions are free text, so they can hold more than public vulnerability data. The daily job
deletes them after EDGEWATCH_CHAT_RETENTION_DAYS (90 by default; 0 keeps them). Problem
reports (`feedback`) are kept: they are short, written to be read, and resolved by hand.
"""
from __future__ import annotations

from datetime import date, timedelta

PURGES = {
    "chat_turns": "DELETE FROM chat_turns WHERE created_at < ?",
    "chatkit_items": "DELETE FROM chatkit_items WHERE created_at < ?",
    "chatkit_threads": ("DELETE FROM chatkit_threads WHERE created_at < ? AND thread_id NOT IN "
                        "(SELECT DISTINCT thread_id FROM chatkit_items)"),
}


def purge_chat(conn, days: int, today: date | None = None) -> dict[str, int]:
    """Rows deleted per table; nothing is deleted when `days` is 0 or less."""
    if days <= 0:
        return {}
    cutoff = ((today or date.today()) - timedelta(days=days)).isoformat()
    return {table: conn.execute(sql, (cutoff,)).rowcount for table, sql in PURGES.items()}
