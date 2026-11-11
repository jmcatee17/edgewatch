"""Checks on an answer before it is shown, against what the tools actually returned.

The checks are deliberately simple and conservative (regexes, not a second model):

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


def _walk_numbers(obj, out: set[float]):
    if isinstance(obj, bool) or obj is None:
        return
    if isinstance(obj, (int, float)):
        out.add(float(obj))
    elif isinstance(obj, str):
        for m in re.findall(r"-?\d+(?:\.\d+)?", obj):
            try:
                out.add(float(m))
            except ValueError:
                pass
    elif isinstance(obj, dict):
        for v in obj.values():
            _walk_numbers(v, out)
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


def evidence(calls: list[dict]) -> dict:
    """Collect what the tools returned: CVE ids, numbers, KEV facts, passage ids."""
    text = json.dumps([c.get("output") for c in calls], default=str)
    cves = {c.upper() for c in CVE_RE.findall(text)}
    for c in calls:                               # ids the user asked about count as known too
        cves |= {x.upper() for x in CVE_RE.findall(json.dumps(c.get("args") or {}))}
    nums: set[float] = set()
    for c in calls:
        _walk_numbers(c.get("output"), nums)
    kev: dict[str, bool] = {}
    docs: set[str] = set()
    for c in calls:
        out = c.get("output") or {}
        if c["name"] == "get_cve" and isinstance(out, dict) and out.get("found"):
            kev[out["cve_id"]] = bool((out.get("hindsight") or {}).get("in_kev"))
        if c["name"] == "search_docs" and isinstance(out, dict):
            docs |= {p["id"] for p in out.get("passages", [])}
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


def check(answer: str, calls: list[dict], question: str = "") -> dict:
    ev = evidence(calls)
    problems: list[str] = []
    q_cves = {c.upper() for c in CVE_RE.findall(question)}

    named = {c.upper() for c in CVE_RE.findall(answer)}
    unknown = sorted(named - ev["cves"] - (q_cves if calls else set()))
    if unknown:
        problems.append(f"unknown_cve: {', '.join(unknown[:5])} did not come from any tool result")

    if calls:
        bad = []
        body = DOC_CITE_RE.sub("", answer)
        body = CVE_RE.sub("", body)
        body = re.sub(r"\b(19|20)\d{2}-\d{2}-\d{2}\b", "", body)
        for m in PCT_RE.finditer(body):
            x = float(m.group(1))
            if x in (10.0, 100.0):                # "top 10%" is the review budget itself
                continue
            if not _number_supported(x, ev["numbers"], pct=True):
                bad.append(m.group(0))
        for m in PROB_RE.finditer(body):
            if not _number_supported(float(m.group(1)), ev["numbers"], pct=False):
                bad.append(m.group(1))
        if bad:
            problems.append(f"unsupported_number: {', '.join(sorted(set(bad))[:6])} not found in tool results")

    only = named & set(ev["kev"])
    for s in _sentences(answer):
        ids = {c.upper() for c in CVE_RE.findall(s)}
        if not ids and len(only) == 1:            # "It was added to KEV" about the one CVE discussed
            ids = set(only)
        for cid in ids & set(ev["kev"]):
            if KEV_HEDGE.search(s):
                continue
            says_no = bool(KEV_NO.search(s))
            says_yes = bool(KEV_YES.search(s)) and not says_no
            if says_yes and not ev["kev"][cid]:
                problems.append(f"kev_contradiction: says {cid} is in KEV/exploited, but get_cve shows it is not")
            if says_no and ev["kev"][cid] and re.search(r"\bKEV\b", s):
                problems.append(f"kev_contradiction: says {cid} is not in KEV, but get_cve shows it is")

    cited = set(DOC_CITE_RE.findall(answer))
    bad_c = {c for c in cited if _resolve(c, ev["docs"]) is None}
    if bad_c:
        problems.append(f"bad_citation: {', '.join(sorted(bad_c)[:4])} were not returned by search_docs")
    if ev["docs"] and not cited and any(c["name"] == "search_docs" for c in calls) \
            and len(answer) > 400 and not named:
        problems.append("uncited_passages: used search_docs but cited no passage")

    if not calls and (named or PCT_RE.search(answer)):
        problems.append("no_lookup: gives specific CVE ids or figures without calling any tool")

    return {"ok": not problems, "problems": problems}


def linkify(answer: str, calls: list[dict], base: str = "") -> str:
    """Turn citations into links: [doc:<id>] -> the source URL (or the chunk page),
    and bare or bracketed CVE ids -> the CVE page. `base` makes local links absolute (the
    ChatKit panel renders in an iframe on another origin)."""
    urls = {}
    for c in calls:
        if c["name"] == "search_docs" and isinstance(c.get("output"), dict):
            for p in c["output"].get("passages", []):
                urls[p["id"]] = p.get("url") or f"{base}/rag/chunk/{quote(p['id'], safe=':')}"
                if urls[p["id"]].startswith("/"):
                    urls[p["id"]] = base + urls[p["id"]]
                urls.setdefault(p["id"] + "#title", p.get("title") or p["id"])
    n = {}

    def doc(m):
        cid = _resolve(m.group(1), urls) or m.group(1)
        if cid not in n:
            n[cid] = len(n) + 1
        return f"[[{n[cid]}]]({urls.get(cid, base + '/rag/chunk/' + quote(cid, safe=':'))})"

    out = DOC_CITE_RE.sub(doc, answer)
    # link CVE ids only outside existing markdown links, URLs and code spans
    keep = re.compile(r"\[[^\]]*\]\([^)]*\)|https?://\S+|`[^`]*`")
    pieces, last = [], 0
    for m in keep.finditer(out):
        pieces += [(out[last:m.start()], True), (m.group(0), False)]
        last = m.end()
    pieces.append((out[last:], True))

    def cves(s: str) -> str:
        s = re.sub(r"\[(CVE-\d{4}-\d{4,7})\]", r"\1", s, flags=re.I)
        return CVE_RE.sub(lambda m: f"[{m.group(0).upper()}]({base}/cve/{m.group(0).upper()})", s)

    out = "".join(cves(p) if plain else p for p, plain in pieces)
    if n:
        out += "\n\nSources: " + "; ".join(f"[{i}] {urls.get(k + '#title', k)}" for k, i in n.items())
    return out
