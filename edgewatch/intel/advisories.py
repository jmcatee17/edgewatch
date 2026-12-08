"""Read structured fields from the fetched vendor advisories (advisory_fields.py) and store them.

    extract(limit, concurrency)  read pages not read yet (or fetched again since), live CVEs first
    report()                     how many fields survived the quote check, and what they say
    for_cve(conn, cve_id)        the checked fields of every advisory a CVE references

Each page goes to the chat model (EDGEWATCH_CHAT_MODEL) with store=False. Pages are public
vendor text; nothing else is sent.
"""
from __future__ import annotations

import asyncio
import json
import logging
from collections import Counter

from ..config import settings
from ..db import connect, get_state, set_state, utcnow
from . import advisory_fields as af

log = logging.getLogger(__name__)
CONCURRENCY = 8

_TODO = """SELECT a.url, a.title, a.text, a.cve_ids, a.fetched_at FROM advisories a
           LEFT JOIN advisory_fields f ON f.url = a.url AND f.prompt_version = ? AND f.fetched_at = a.fetched_at
           WHERE a.status = 'ok' AND f.url IS NULL"""


def _live_ids(conn) -> set[str]:
    return {r[0] for r in conn.execute("SELECT cve_id FROM labels WHERE split = 'live'")}


def todo(limit: int | None = None) -> list[dict]:
    """Pages to read: never read with this prompt version, or fetched again since. Live CVEs first."""
    with connect(readonly=True) as conn:
        rows = [dict(r) for r in conn.execute(_TODO, (af.PROMPT_VERSION,))]
        live = _live_ids(conn)
    rows.sort(key=lambda r: not (set(json.loads(r["cve_ids"])) & live))
    return rows[:limit] if limit else rows


def _store(row: dict, kept: dict, dropped: dict, cost: float, model: str) -> None:
    with connect() as conn:
        conn.execute("""INSERT OR REPLACE INTO advisory_fields (url, fetched_at, model, prompt_version, fields,
                            dropped, cost_usd, extracted_at) VALUES (?,?,?,?,?,?,?,?)""",
                     (row["url"], row["fetched_at"], model, af.PROMPT_VERSION, json.dumps(kept), json.dumps(dropped),
                      round(cost, 6), utcnow()))


async def _one(row: dict, sem: asyncio.Semaphore, model: str) -> float:
    from .llm import structured
    async with sem:
        try:
            ext, cost = await structured("EdgeWatch advisory reader", af.INSTRUCTIONS, af.Extraction,
                                         af.prompt(row["title"], row["text"], json.loads(row["cve_ids"])), model)
        except Exception as e:  # noqa: BLE001 - one bad page must not stop the run
            log.warning("advisory %s: %s", row["url"], e)
            return 0.0
    kept, dropped = af.check(ext, f"{row['title'] or ''}\n{row['text']}")
    _store(row, kept, dropped, cost, model)
    return cost


async def _run(rows: list[dict], concurrency: int, model: str) -> list[float]:
    sem = asyncio.Semaphore(concurrency)
    return await asyncio.gather(*(_one(r, sem, model) for r in rows))


def extract(limit: int | None = None, concurrency: int = CONCURRENCY, model: str | None = None) -> dict:
    from ..chat.agent import run_sync
    rows = todo(limit)
    costs = run_sync(_run(rows, concurrency, model or settings.chat_model)) if rows else []
    return {"attempted": len(rows), "read": sum(c > 0 for c in costs), "cost_usd": round(sum(costs), 4)}


# ------------------------------------------------------------------ reporting

def _field_counts(rows: list[dict]) -> dict:
    """Per field: items the model gave, and how many passed the quote check."""
    out = {}
    for name in af.LISTS + af.STATUSES:
        kept = sum(_n(r["fields"].get(name)) for r in rows)
        dropped = sum(_n(r["dropped"].get(name)) for r in rows)
        near = sum(_near(r["fields"].get(name)) for r in rows)
        out[name] = {"given": kept + dropped, "kept": kept, "near": near,
                     "pass_rate": round(kept / (kept + dropped), 3) if kept + dropped else None}
    return out


def _near(v) -> int:
    """Kept items that matched "near" rather than "exact"."""
    items = v if isinstance(v, list) else [v] if v else []
    return sum(i.get("match") == "near" for i in items)


def _n(v) -> int:
    """Items in a list field; 1 for a status that says something."""
    if isinstance(v, list):
        return len(v)
    return int(bool(v) and v.get("status") != "not_mentioned")


def report() -> dict:
    with connect() as conn:
        rows = [{"fields": json.loads(r["fields"]), "dropped": json.loads(r["dropped"]), "cost": r["cost_usd"]}
                for r in conn.execute("SELECT fields, dropped, cost_usd FROM advisory_fields WHERE prompt_version = ?",
                                      (af.PROMPT_VERSION,))]
        adv = [r for r in rows if r["fields"]["is_advisory"]]
        rep = {"at": utcnow(), "prompt_version": af.PROMPT_VERSION, "pages": len(rows), "advisories": len(adv),
               "fields": _field_counts(adv),
               "exploitation": dict(Counter(r["fields"]["exploitation"]["status"] for r in adv)),
               "fix": dict(Counter(r["fields"]["fix"]["status"] for r in adv)),
               "cost_usd": round(sum(r["cost"] or 0 for r in rows), 4)}
        set_state(conn, "advisory_fields_report", json.dumps(rep))
    return rep


def last_report() -> dict | None:
    with connect(readonly=True) as conn:
        return json.loads(get_state(conn, "advisory_fields_report") or "null")


def for_cve(conn, cve_id: str) -> list[dict]:
    """The checked fields of each advisory that names this CVE, with the page's fetch date."""
    rows = conn.execute(
        """SELECT a.url, a.vendor, substr(a.fetched_at, 1, 10) AS fetched, f.fields
           FROM advisories a JOIN advisory_fields f ON f.url = a.url AND f.fetched_at = a.fetched_at
           WHERE a.status = 'ok' AND EXISTS (SELECT 1 FROM json_each(a.cve_ids) j WHERE j.value = ?)""",
        (cve_id,)).fetchall()
    out = [{"url": r["url"], "vendor": r["vendor"], "fetched": r["fetched"], **json.loads(r["fields"])} for r in rows]
    return [o for o in out if o.pop("is_advisory")]
