"""Plant one misreading in a correct answer, for measuring the fact checks (judgeset.py).

Each kind changes one fact into something the regex checks (grounding.py) can't tell from
the truth, because the new value is real data, just not this fact's:

    number_swap  a number the tools returned becomes another number they returned
                 (same scale: a CVSS score for a CVSS score, a percentage for a percentage)
    date_swap    a date becomes another date from the tool outputs
    cve_swap     a sentence about one CVE is pinned on another CVE the answer names
    rank_swap    "rank 12" becomes "rank 27" (ranks are integers; the regexes don't check them)

    plant(answer, calls, kind, rng) -> {"answer", "kind", "was", "now"} or None if the
                                       answer has nothing of that kind to change
"""
from __future__ import annotations

import json
import re

from .grounding import CVE_RE, evidence

DATE_RE = re.compile(r"\b(?:19|20)\d{2}-\d{2}-\d{2}\b")
NUM_RE = re.compile(r"(?<![\w.\-])(\d{1,3}(?:\.\d+)?)(\s?%)?(?![\w\-]|\.\d)")
RANK_RE = re.compile(r"\b(rank(?:ed)?(?: #)? ?)(\d{1,4})\b", re.I)
KINDS = ("number_swap", "date_swap", "cve_swap", "rank_swap")


def _masked(text: str) -> str:
    """The answer with CVE ids and dates blanked out (same length), so their digits aren't numbers."""
    blank = lambda m: "_" * len(m.group(0))  # noqa: E731
    return DATE_RE.sub(blank, CVE_RE.sub(blank, text))


def _shown_as(v: float, x: float, pct: bool) -> float:
    return v * 100 if pct and abs(v) <= 1 and x > 1 else v


def _alternatives(x: float, pct: bool, nums: set[float], decimals: int) -> list[str]:
    """Other tool-returned values of the same scale, written like the original."""
    vals = {round(_shown_as(v, x, pct), decimals) for v in nums if v > 0}
    near = [v for v in vals if x / 3 <= v <= x * 3 and abs(v - x) > max(0.6, 0.05 * x)]
    return sorted(f"{v:.{decimals}f}" for v in near)


def _decimals(s: str) -> int:
    return len(s.split(".")[1]) if "." in s else 0


def _swap(answer: str, start: int, end: int, new: str, kind: str) -> dict:
    return {"answer": answer[:start] + new + answer[end:], "kind": kind, "was": answer[start:end], "now": new}


def _number_swap(answer: str, calls: list[dict], rng) -> dict | None:
    nums = evidence(calls)["numbers"]
    spots = [(m, _alternatives(float(m.group(1)), bool(m.group(2)), nums, _decimals(m.group(1))))
             for m in NUM_RE.finditer(_masked(answer)) if float(m.group(1)) not in (10.0, 100.0)]
    spots = [(m, alts) for m, alts in spots if alts and float(m.group(1)) in nums | {round(v * 100, 1) for v in nums}]
    if not spots:
        return None
    m, alts = rng.choice(spots)
    return _swap(answer, m.start(1), m.end(1), rng.choice(alts), "number_swap")


def _date_swap(answer: str, calls: list[dict], rng) -> dict | None:
    found = list(DATE_RE.finditer(answer))
    pool = sorted(set(DATE_RE.findall(json.dumps([c.get("output") for c in calls], default=str))))
    if not found:
        return None
    m = rng.choice(found)
    others = [d for d in pool if d != m.group(0)]
    return _swap(answer, m.start(), m.end(), rng.choice(others), "date_swap") if others else None


def _cve_swap(answer: str, calls: list[dict], rng) -> dict | None:
    ids = list(dict.fromkeys(c.upper() for c in CVE_RE.findall(answer)))
    if len(ids) < 2:
        return None
    a, b = rng.sample(ids, 2)
    m = re.search(re.escape(a), answer, re.I)
    return _swap(answer, m.start(), m.end(), b, "cve_swap")


def _rank_swap(answer: str, calls: list[dict], rng) -> dict | None:
    found = list(RANK_RE.finditer(answer))
    if not found:
        return None
    m = rng.choice(found)
    n = int(m.group(2))
    return _swap(answer, m.start(2), m.end(2), str(n * 2 + rng.randint(3, 9)), "rank_swap")


PLANTERS = {"number_swap": _number_swap, "date_swap": _date_swap, "cve_swap": _cve_swap, "rank_swap": _rank_swap}


def plant(answer: str, calls: list[dict], kind: str, rng) -> dict | None:
    return PLANTERS[kind](answer, calls, rng)
