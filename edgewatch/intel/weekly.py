"""The weekly threat summary: "what changed this week for edge devices".

    write(week_start)   compute the facts (weekly_facts.py), have the chat model write the summary from
                        them, check it, rewrite once if a check fails, and store it
    latest() / get(week) / weeks()   what the dashboard shows

Checks are the same as Ask EdgeWatch's, with the facts standing in for tool output: the regex
checks (grounding.py: unknown CVE ids, unsupported figures, KEV contradictions) and then the
judge model (chat/judge.py). A failed check gets one rewrite with the problems listed; anything
still unsupported is stored with the text and shown as a note under it.
"""
from __future__ import annotations

import json
from datetime import date, timedelta

from ..config import settings
from ..db import connect, utcnow
from . import weekly_facts

INSTRUCTIONS = """You write EdgeWatch's weekly threat summary for security analysts who patch enterprise edge devices
(firewalls, VPN gateways, load balancers, email gateways, routers). You get one week's facts as JSON. Use only
those facts; never add CVEs, numbers, dates, vendors or claims that are not in them.

Write markdown, at most 300 words, in this order:
1. **Headline**: one or two sentences on what mattered most this week.
2. **New KEV entries**: each new edge KEV entry with its CVE id, vendor and product, days after publication,
   and whether EdgeWatch's production model flagged it on day one (flagged, ranked outside the top 10%, or not
   scored). Say "none" if there were none.
3. **What EdgeWatch flagged**: how many new core edge CVEs were published and scored, how many were flagged,
   and the top flagged ones.
4. **Hits and misses**: KEV entries the model flagged and the ones it missed.
5. **Vendors to watch**: vendors trending in new CVEs or KEV entries against their previous four weeks.
6. **Accuracy**: one line with the production model's live recall at the 10% budget and its range.

Rules: write CVE ids in full. A flag is a triage ranking, not proof of exploitation; only KEV entries are known
exploited. Give dates as YYYY-MM-DD and percentages rounded as given (0.613 is 61%). If a list is empty, say so
in a few words instead of leaving the section out."""


def _calls(facts: dict) -> list[dict]:
    """The facts in the shape the checks expect (one tool call)."""
    return [{"name": "weekly_facts", "args": {"week": facts["week"]}, "output": facts}]


def _prompt(facts: dict, problems: list[str] | None = None, draft: str = "") -> str:
    p = f"FACTS FOR {facts['week']} ({facts['start']} to {facts['end']})\n{json.dumps(facts, default=str)}"
    if problems:
        p += ("\n\nYOUR DRAFT\n" + draft + "\n\nThe draft failed EdgeWatch's fact check:\n- " + "\n- ".join(problems) +
              "\nRewrite it from the facts, removing anything they do not support.")
    return p


async def _check(text: str, facts: dict) -> tuple[dict, float]:
    from ..chat import judge
    g = await judge.acheck(text, _calls(facts), f"Weekly summary for {facts['week']}")
    return {k: v for k, v in g.items() if k != "cost_usd"}, g["cost_usd"]


async def _write(facts: dict, model: str) -> dict:
    from .llm import structured
    text, cost = await structured("EdgeWatch weekly summary", INSTRUCTIONS, None, _prompt(facts), model)
    checks, judged = await _check(text, facts)
    rewritten = not checks["ok"]
    if rewritten:
        text, c2 = await structured("EdgeWatch weekly summary", INSTRUCTIONS, None,
                                    _prompt(facts, checks["problems"], text), model)
        first = checks["problems"]
        checks, j2 = await _check(text, facts)
        checks["first_problems"] = first
        cost, judged = cost + c2, judged + j2
    return {"text": str(text).strip(), "checks": {**checks, "rewritten": rewritten}, "cost_usd": round(cost + judged, 6)}


def _store(facts: dict, out: dict, model: str) -> None:
    with connect() as conn:
        conn.execute("""INSERT OR REPLACE INTO weekly_summaries (week, start, end, facts, text, checks, model, cost_usd,
                            created_at) VALUES (?,?,?,?,?,?,?,?,?)""",
                     (facts["week"], facts["start"], facts["end"], json.dumps(facts, default=str), out["text"],
                      json.dumps(out["checks"]), model, out["cost_usd"], utcnow()))


def last_full_week(today: date | None = None) -> date:
    """Monday of the most recent week that has ended."""
    return weekly_facts.week_of((today or date.today()) - timedelta(days=7))[0]


def write(week_start: date | None = None, model: str | None = None) -> dict:
    from ..chat.agent import run_sync
    model = model or settings.chat_model
    with connect(readonly=True) as conn:
        facts = weekly_facts.facts(conn, week_start or last_full_week())
    out = run_sync(_write(facts, model))
    _store(facts, out, model)
    return {"week": facts["week"], **out}


# ------------------------------------------------------------------ reading

def _row(r) -> dict:
    return {"week": r["week"], "start": r["start"], "end": r["end"], "text": r["text"], "model": r["model"],
            "facts": json.loads(r["facts"]), "checks": json.loads(r["checks"]), "created_at": r["created_at"]}


def get(conn, week: str | None = None) -> dict | None:
    """One week's summary (the latest when `week` is None)."""
    sql = "SELECT * FROM weekly_summaries " + ("WHERE week = ?" if week else "ORDER BY start DESC LIMIT 1")
    r = conn.execute(sql, (week,) if week else ()).fetchone()
    return _row(r) if r else None


def weeks(conn) -> list[str]:
    return [r[0] for r in conn.execute("SELECT week FROM weekly_summaries ORDER BY start DESC")]


def exists(conn, week_start: date) -> bool:
    iso = week_start.isocalendar()
    return conn.execute("SELECT 1 FROM weekly_summaries WHERE week = ?",
                        (f"{iso.year}-W{iso.week:02d}",)).fetchone() is not None
