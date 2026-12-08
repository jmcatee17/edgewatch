"""Checks on an answer before it is shown, against what the tools actually returned.

The checks are deliberately simple and conservative regexes. A second check by a model, for
correct figures read wrongly, is in judge.py (on when EDGEWATCH_CHAT_JUDGE=1):

    unknown_cve       the answer names a CVE id no tool returned
    unsupported_number  a percentage or probability in the answer appears in no tool output
    kev_contradiction the answer says a CVE is in KEV / exploited when get_cve said it is not,
                      or says it is not when get_cve said it is
    bad_citation      a [doc:...] citation that search_docs did not return
    no_lookup         specific facts (CVE ids or figures) with no tool call at all
    uncited_passages  search_docs was used but nothing from it was cited

A failed check triggers one rewrite with the problems listed (agent.py); if the rewrite
still fails, the answer is shown with a short note saying which facts could not be checked.
"""
from __future__ import annotations

import json
import re
from urllib.parse import quote

CVE_RE = re.compile(r"CVE-\d{4}-\d{4,7}", re.I)
DOC_CITE_RE = re.compile(r"\[doc:([^\]\s]+)\]")
PCT_RE = re.compile(r"(?<![\w.])(\d{1,3}(?:\.\d+)?)\s?%")
PROB_RE = re.compile(r"(?:probability|chance|score|EPSS)[^.\n]{0,30}?(?<![\w.])(0\.\d{2,4})\b", re.I)
KEV_YES = re.compile(r"\b(is|was|been|were|got|has been)\s+(added to|listed in|put on|included in)\s+(the\s+)?(CISA\s+)?(KEV|Known Exploited)"
                     r"|\b(is|was) (in|on) (the\s+)?(CISA\s+)?KEV\b|\bactively exploited\b|\bknown to be exploited\b"
                     r"|\bCISA\s+(later\s+)?(added|listed)\b|\b(added|listed) (it )?(to|in) (the\s+)?(CISA\s+)?KEV\b", re.I)
KEV_NO = re.compile(r"\b(is not|isn't|was not|wasn't|has not been|hasn't been|have not been|has never been|"
                    r"was never|not yet|never been|not)\s+(yet\s+)?(been\s+)?(added to|listed in|in|on|included in)\s+"
                    r"(the\s+)?(CISA(?:'s)?\s+)?(KEV|Known Exploited)|\bnot (?:a )?KEV\b|\bno KEV (entry|listing)\b", re.I)
# "does not mean it is absent from KEV", "not proof of exploitation": hedges, not claims
KEV_HEDGE = re.compile(r"\b(does not|doesn't|did not|didn't) (mean|imply|prove)\b|\bnot proof\b|\bif (it|CISA)\b", re.I)


def _upper_ids(text: str) -> set[str]:
    return {c.upper() for c in CVE_RE.findall(text)}


def _walk_numbers(obj, out: set[float]):
    if isinstance(obj, bool) or obj is None:
        return
    if isinstance(obj, (int, float)):
        out.add(float(obj))
    elif isinstance(obj, str):
        out.update(float(m) for m in re.findall(r"-?\d+(?:\.\d+)?", obj))
    elif isinstance(obj, dict):
        _walk_numbers(list(obj.values()), out)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _walk_numbers(v, out)


def _number_supported(x: float, nums: set[float], pct: bool) -> bool:
    cands = []
    for n in nums:
        cands.append(n)
        if pct and abs(n) <= 1.0:
            cands.append(n * 100)                 # 0.68 -> 68%
        if not pct and abs(n) > 1:
            cands.append(n / 100)
    tol = 0.6 if pct else 0.006
    return any(abs(c - x) <= tol for c in cands)


def _kev_fact(c: dict) -> tuple[str, bool] | None:
    out = c.get("output") or {}
    if c["name"] == "get_cve" and isinstance(out, dict) and out.get("found"):
        return out["cve_id"], bool((out.get("hindsight") or {}).get("in_kev"))
    return None


def _passage_ids(c: dict) -> set[str]:
    out = c.get("output") or {}
    if c["name"] == "search_docs" and isinstance(out, dict):
        return {p["id"] for p in out.get("passages", [])}
    return set()


def evidence(calls: list[dict]) -> dict:
    """Collect what the tools returned: CVE ids, numbers, KEV facts, passage ids."""
    cves = _upper_ids(json.dumps([c.get("output") for c in calls], default=str))
    for c in calls:                               # ids the user asked about count as known too
        cves |= _upper_ids(json.dumps(c.get("args") or {}))
    nums: set[float] = set()
    for c in calls:
        _walk_numbers(c.get("output"), nums)
    kev = dict(f for f in map(_kev_fact, calls) if f)
    docs: set[str] = set().union(*map(_passage_ids, calls)) if calls else set()
    return {"cves": cves, "numbers": nums, "kev": kev, "docs": docs}


def _resolve(cited: str, ids) -> str | None:
    """A citation [doc:X] names passage X; for doc passages (ids 'doc:...') the prefix may be written once."""
    if cited in ids:
        return cited
    if "doc:" + cited in ids:
        return "doc:" + cited
    return None


def _sentences(text: str) -> list[str]:
    return [s for s in re.split(r"(?<=[.!?])\s+|\n+", text) if s.strip()]


def _unknown_cves(named: set[str], ev: dict, q_cves: set[str], calls: list[dict]) -> list[str]:
    unknown = sorted(named - ev["cves"] - (q_cves if calls else set()))
    return [f"unknown_cve: {', '.join(unknown[:5])} did not come from any tool result"] if unknown else []


def _unsupported_figures(body: str, nums: set[float]) -> list[str]:
    bad = [m.group(0) for m in PCT_RE.finditer(body)
           # "top 10%" is the review budget itself
           if float(m.group(1)) not in (10.0, 100.0) and not _number_supported(float(m.group(1)), nums, pct=True)]
    return bad + [m.group(1) for m in PROB_RE.finditer(body)
                  if not _number_supported(float(m.group(1)), nums, pct=False)]


def _unsupported_numbers(answer: str, ev: dict, calls: list[dict]) -> list[str]:
    if not calls:
        return []
    body = CVE_RE.sub("", DOC_CITE_RE.sub("", answer))
    body = re.sub(r"\b(19|20)\d{2}-\d{2}-\d{2}\b", "", body)
    bad = _unsupported_figures(body, ev["numbers"])
    return [f"unsupported_number: {', '.join(sorted(set(bad))[:6])} not found in tool results"] if bad else []


def _kev_claim(s: str, cid: str, in_kev: bool) -> str | None:
    """The contradiction in sentence `s` about `cid`, if any."""
    if KEV_HEDGE.search(s):
        return None
    says_no = bool(KEV_NO.search(s))
    if KEV_YES.search(s) and not says_no and not in_kev:
        return f"kev_contradiction: says {cid} is in KEV/exploited, but get_cve shows it is not"
    if says_no and in_kev and re.search(r"\bKEV\b", s):
        return f"kev_contradiction: says {cid} is not in KEV, but get_cve shows it is"
    return None


def _kev_problems(answer: str, named: set[str], kev: dict[str, bool]) -> list[str]:
    only = named & set(kev)
    problems = []
    for s in _sentences(answer):
        ids = _upper_ids(s)
        if not ids and len(only) == 1:            # "It was added to KEV" about the one CVE discussed
            ids = set(only)
        claims = (_kev_claim(s, cid, kev[cid]) for cid in ids & set(kev))
        problems += [c for c in claims if c]
    return problems


def _citation_problems(answer: str, ev: dict, calls: list[dict], named: set[str]) -> list[str]:
    cited = set(DOC_CITE_RE.findall(answer))
    bad_c = {c for c in cited if _resolve(c, ev["docs"]) is None}
    problems = [f"bad_citation: {', '.join(sorted(bad_c)[:4])} were not returned by search_docs"] if bad_c else []
    used_docs = ev["docs"] and any(c["name"] == "search_docs" for c in calls)
    if used_docs and not cited and len(answer) > 400 and not named:
        problems.append("uncited_passages: used search_docs but cited no passage")
    return problems


def check(answer: str, calls: list[dict], question: str = "") -> dict:
    ev = evidence(calls)
    named = _upper_ids(answer)
    problems = (_unknown_cves(named, ev, _upper_ids(question), calls)
                + _unsupported_numbers(answer, ev, calls)
                + _kev_problems(answer, named, ev["kev"])
                + _citation_problems(answer, ev, calls, named))
    if not calls and (named or PCT_RE.search(answer)):
        problems.append("no_lookup: gives specific CVE ids or figures without calling any tool")
    return {"ok": not problems, "problems": problems}


def _doc_urls(calls: list[dict], base: str) -> dict[str, str]:
    """Passage id -> link, and passage id + '#title' -> its title."""
    urls = {}
    for c in calls:
        if c["name"] != "search_docs" or not isinstance(c.get("output"), dict):
            continue
        for p in c["output"].get("passages", []):
            url = p.get("url") or f"{base}/rag/chunk/{quote(p['id'], safe=':')}"
            urls[p["id"]] = base + url if url.startswith("/") else url
            urls.setdefault(p["id"] + "#title", p.get("title") or p["id"])
    return urls


# Markdown links, URLs and code spans: CVE ids inside these are left alone.
_KEEP = re.compile(r"\[[^\]]*\]\([^)]*\)|https?://\S+|`[^`]*`")


def _link_cves(text: str, base: str) -> str:
    def cves(s: str) -> str:
        s = re.sub(r"\[(CVE-\d{4}-\d{4,7})\]", r"\1", s, flags=re.I)
        return CVE_RE.sub(lambda m: f"[{m.group(0).upper()}]({base}/cve/{m.group(0).upper()})", s)
    pieces, last = [], 0
    for m in _KEEP.finditer(text):
        pieces += [cves(text[last:m.start()]), m.group(0)]
        last = m.end()
    return "".join(pieces + [cves(text[last:])])


def linkify(answer: str, calls: list[dict], base: str = "") -> str:
    """Turn citations into links: [doc:<id>] -> the source URL (or the chunk page),
    and bare or bracketed CVE ids -> the CVE page. `base` makes local links absolute (the
    ChatKit panel renders in an iframe on another origin)."""
    urls = _doc_urls(calls, base)
    n = {}

    def doc(m):
        cid = _resolve(m.group(1), urls) or m.group(1)
        n.setdefault(cid, len(n) + 1)
        return f"[[{n[cid]}]]({urls.get(cid, base + '/rag/chunk/' + quote(cid, safe=':'))})"

    out = _link_cves(DOC_CITE_RE.sub(doc, answer), base)
    if n:
        out += "\n\nSources: " + "; ".join(f"[{i}] {urls.get(k + '#title', k)}" for k, i in n.items())
    return out
