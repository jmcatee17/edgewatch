"""The misreading set: how well do the fact checks catch a correct figure read wrongly?

    build_set()  -> data/chat_judge_set.jsonl: fresh answers to the dev questions, each kept
                    with the tool outputs it was written from, plus one copy with a planted
                    misreading (misread.py)
    run_set()    -> for every original and planted answer: do the regex checks flag it, does
                    the judge flag it, and does the judge point at the planted claim

Originals measure false alarms (or real slips the regexes missed: the flagged claims are kept
so a person can tell which). Planted copies measure catches. Only dev questions are used; the
held-out questions stay untouched.
"""
from __future__ import annotations

import json
import logging
import random

from ..config import ROOT
from ..db import connect, get_state, set_state, utcnow
from . import grounding, misread

log = logging.getLogger(__name__)

PATH = ROOT / "data" / "chat_judge_set.jsonl"


def _usable(q: dict) -> bool:
    return not q["held_out"] and not q.get("refuse") and not q.get("turns")


def _calls(res: dict) -> list[dict]:
    return [{"name": c["name"], "args": c["args"], "output": c.get("output")} for c in res.get("calls", [])]


def _item(q: dict, res: dict, i: int, rng) -> dict:
    """One answer with its evidence and, where the answer allows, a planted misreading.
    Kinds rotate with the question's position so every kind gets its share."""
    calls = _calls(res)
    order = misread.KINDS[i % 4:] + misread.KINDS[:i % 4]
    planted = next(filter(None, (misread.plant(res["answer"], calls, k, rng) for k in order)), None)
    return {"id": q["id"], "category": q["category"], "question": q["question"], "answer": res["answer"],
            "calls": calls, "planted": planted}


def build_set(path=PATH, seed: int = 11) -> list[dict]:
    from . import agent
    from .evalset import load_questions
    rng = random.Random(seed)
    items = []
    for i, q in enumerate(filter(_usable, load_questions())):
        res = agent.ask(q["question"], log_turn=False)
        if res.get("answer"):
            items.append(_item(q, res, i, rng))
            log.info("%s %s", q["id"], (items[-1]["planted"] or {}).get("kind", "no plant"))
    with open(path, "w") as f:
        f.writelines(json.dumps(it, default=str) + "\n" for it in items)
    return items


def load_set(path=PATH) -> list[dict]:
    return [json.loads(x) for x in open(path) if x.strip()]


def _variants(it: dict):
    yield "original", it["answer"], None
    if it.get("planted"):
        yield "planted", it["planted"]["answer"], it["planted"]


def _pinpointed(v: dict, plant: dict | None) -> bool:
    """Did any finding name the planted value?"""
    return bool(plant) and any(plant["now"] in u["claim"] + " " + u["problem"] for u in v["unsupported"])


def _row(it: dict, variant: str, answer: str, plant: dict | None, model) -> dict:
    from .agent import run_sync
    from .judge import ajudge
    v = run_sync(ajudge(it["question"], answer, it["calls"], model))
    return {"id": it["id"], "variant": variant, "kind": (plant or {}).get("kind"),
            "regex_flag": not grounding.check(answer, it["calls"], it["question"])["ok"],
            "judge_flag": not v["ok"], "pinpointed": _pinpointed(v, plant),
            "findings": v["unsupported"], "cost_usd": v["cost_usd"]}


def _rate(rows: list[dict], key: str) -> dict:
    hits = sum(r[key] for r in rows)
    return {"n": len(rows), "hits": hits, "rate": round(hits / len(rows), 3) if rows else None}


CATCHES = ("regex_flag", "judge_flag", "pinpointed")


def _rates(rows: list[dict]) -> dict:
    return {m: _rate(rows, m) for m in CATCHES}


def _of_kind(rows: list[dict], kind: str) -> list[dict]:
    return [r for r in rows if r["kind"] == kind]


def _planted_summary(planted: list[dict]) -> dict:
    kinds = sorted({r["kind"] for r in planted})
    return _rates(planted) | {"by_kind": {k: _rates(_of_kind(planted, k)) for k in kinds}}


def summarise(rows: list[dict]) -> dict:
    orig = [r for r in rows if r["variant"] == "original"]
    planted = [r for r in rows if r["variant"] == "planted"]
    return {"originals": {m: _rate(orig, m) for m in ("regex_flag", "judge_flag")},
            "planted": _planted_summary(planted),
            "flagged_originals": [{"id": r["id"], "findings": r["findings"]} for r in orig if r["judge_flag"]],
            "cost_usd": round(sum(r["cost_usd"] for r in rows), 4)}


def run_set(model: str | None = None, path=PATH) -> dict:
    from ..config import settings
    rows = [_row(it, variant, answer, plant, model)
            for it in load_set(path) for variant, answer, plant in _variants(it)]
    rep = {"at": utcnow(), "model": model or settings.chat_judge_model, **summarise(rows), "rows": rows}
    with connect() as conn:
        reports = json.loads(get_state(conn, "chat_judge") or "{}")
        reports[rep["model"]] = rep
        set_state(conn, "chat_judge", json.dumps(reports, default=str))
    return rep
