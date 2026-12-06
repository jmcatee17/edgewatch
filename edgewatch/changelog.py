"""Append-only log of production model changes (Responsible AI, item 6: accountability).

Every freeze writes one row: when, what kind of change (freeze, override, promotion,
exception), the active and shadow models, who ran it (the OS user) and why (the
selection reasons, the promotion basis or the exception's written reason). Rows are
never updated or deleted; the System health page lists them.
"""
from __future__ import annotations

import getpass
import json

from .db import connect, get_state


def _who() -> str:
    try:
        return getpass.getuser()
    except Exception:  # noqa: BLE001 - no login name (e.g. some containers)
        return "unknown"


def _label(role: dict | None) -> str | None:
    return f"{role['model']} (run #{role['run_id']})" if role else None


def _action(frozen: dict) -> str:
    promo = frozen.get("promotion") or {}
    if promo:
        return "exception" if promo.get("type") == "exception" else "promotion"
    return "override" if frozen.get("overridden") else "freeze"


def _reason(frozen: dict) -> str:
    promo = frozen.get("promotion") or {}
    if promo.get("reason"):
        return promo["reason"]
    if promo:
        return f"pre-registered rule met ({(promo.get('basis') or {}).get('split', '?')} check)"
    return "; ".join(frozen.get("selection_reasons") or []) or "selection rule"


def record(conn, frozen: dict, by: str | None = None) -> None:
    """Log one change, described by the frozen record it produced."""
    conn.execute("INSERT INTO model_changes (at, action, active, shadow, by, reason) VALUES (?,?,?,?,?,?)",
                 (frozen["frozen_at"], _action(frozen), _label(frozen.get("active")),
                  _label(frozen.get("shadow")), by or _who(), _reason(frozen)))


def backfill() -> None:
    """If the log is empty but a model is frozen (frozen before the log existed), log that record."""
    with connect() as conn:
        if conn.execute("SELECT 1 FROM model_changes LIMIT 1").fetchone():
            return
        frozen = json.loads(get_state(conn, "frozen") or "null")
        if frozen:
            record(conn, frozen, by="(backfilled from the frozen record)")


def changes(conn, limit: int = 20) -> list[dict]:
    rows = conn.execute("SELECT at, action, active, shadow, by, reason FROM model_changes "
                        "ORDER BY id DESC LIMIT ?", (limit,)).fetchall()
    return [dict(r) for r in rows]
