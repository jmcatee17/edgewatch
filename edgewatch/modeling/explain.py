"""Written briefs for flagged CVEs, from base Llama 3.2 3B (no fine-tuning).

The fine-tuned LLM couldn't rank CVEs (Week 3, Track B), but writing a short,
plain summary of facts it is given is what an instruction-tuned model does
well. The ranking comes from the selected model; the LLM only explains.

What the LLM sees (all known on day one, nothing from hindsight):
    the same day-one text the encoder reads (vendor, device, CVSS, weakness,
    vendor KEV history, references, description), EPSS at publication if
    scored, and where the CVE ranked among the period's core edge CVEs.
It never sees the label, the KEV date, or anything published later.

Output: 3-4 sentences for a defender. Generation is greedy (temperature 0),
so the same CVE and prompt version always give the same text.

Automatic checks (stored as `flags`, for the human spot-check to prioritise):
    claims_exploited   says this CVE is exploited / in KEV (unknowable on day one)
    wrong_cvss         quotes a CVSS score that isn't the day-one score
    wrong_kev_count    quotes a vendor KEV count that isn't in the facts
    other_cve          names a different CVE id
    names_actor        names a threat actor (not in the facts)
    names_fix_version  puts a version number in the advice (often an affected version)
    claims_no_fix      says the vendor has no fix (not in the facts)
    length             fewer than 2 or more than 5 sentences
"""
from __future__ import annotations

import json
import logging
import os
import re
import time

import numpy as np
import pandas as pd

from ..db import connect, utcnow

os.environ.setdefault("MLX_MPI_LIBNAME", "edgewatch-no-mpi")   # see llm.py: Anaconda MPICH
log = logging.getLogger(__name__)

PROMPT_VERSION = "3"
DEFAULT_EXPLAINER = "mlx-community/Llama-3.2-3B-Instruct-4bit"

SYSTEM = (
    "You are a vulnerability intelligence analyst writing for network defenders. "
    "You write short, factual briefs about newly published vulnerabilities in "
    "internet-facing edge devices such as firewalls, VPN gateways and routers.")

# v3 (2026-11-09): v2 fixed those, but 12 of 30 v2 briefs invented remediation: "the
# vendor has not provided a fix", or "upgrade to 6.2.4 or above" for a bug in 6.2.4 and
# below. A 3B model can't reliably tell affected from fixed versions, so v3 keeps version
# numbers out of the advice altogether, and the replace/isolate advice is tied to the
# support-status line (v2 added it to most briefs).
# v2 (2026-11-08), from the Week 4 spot-check of 30 v1 briefs (10 inaccurate):
# vendor history was read as this CVE's exploitation, CVSS impact letters were misread
# (DoS described as data theft), fix versions were inferred, unsupported devices weren't
# called out. v2 states those facts in words and labels the vendor history explicitly.
INSTRUCTIONS = """Write a brief of 3 to 4 sentences, in plain prose, about the vulnerability above.
Cover: what device is affected and why its exposure matters; what about the flaw would or would not attract attackers; and what a defender should do now.
Rules:
- Use only the facts given. Do not invent versions, patches, threat actors or other CVE numbers.
- "Vendor background" is about OTHER vulnerabilities from the same vendor. Never say this vulnerability has been exploited or is in KEV; that is not known yet.
- Describe the impact exactly as given under "If exploited"; do not add impacts that are not listed.
- For what to do, name the action (apply the vendor's fix, restrict access to the management interface, disable the affected feature, monitor) but never write a version number in it, and never say whether a fix exists.
- Advise replacing or isolating the device only if a "Support status" line is given.
- If you mention the CVSS score or the vendor background, use the exact numbers given.
- No lists, no headings, no preamble."""

_PR = {"N": "no login needed", "L": "a low-privileged login", "H": "an administrator login"}
_AV = {"N": "over the network", "A": "from the adjacent network", "L": "with local access to the device",
       "P": "with physical access"}
_UNSUPPORTED = re.compile(r"UNSUPPORTED WHEN ASSIGNED|no longer (?:supported|maintained)|end[- ]of[- ]life"
                          r"(?! \(?EoTS)|reached end of (?:life|support)(?! .{0,40}not evaluated)", re.I)


def impact_words(vector) -> str:
    """CVSS C/I/A letters as a phrase, e.g. 'service disruption only (availability)'."""
    from .cvss import parse_vector
    m = parse_vector(vector)
    if not all(k in m for k in ("C", "I", "A")):
        return "not stated on day one"
    names = {"C": "information disclosure", "I": "data or system modification", "A": "service disruption"}
    hit = [(k, m[k]) for k in ("C", "I", "A") if m[k] in ("H", "L")]
    if not hit:
        return "no confidentiality, integrity or availability impact stated"
    parts = [f"{names[k]} ({'high' if v == 'H' else 'low'})" for k, v in hit]
    return parts[0] + " only" if len(parts) == 1 else ", ".join(parts)


def _getter(row):
    return row.get if hasattr(row, "get") else (lambda k, d=None: getattr(row, k, d))


def _missing(x) -> bool:
    return x is None or (isinstance(x, float) and np.isnan(x))


def _affected_line(get, categories: dict) -> str:
    device = categories.get(get("edge_category") or "", "edge device")
    vendor = get("edge_vendor") or get("vendor") or "unknown vendor"
    return f"Affected: {vendor} {get('product') or ''} ({device})".replace("  ", " ")


def _weakness_line(cwe_ids, names: dict) -> str:
    cwes = [c for c in (cwe_ids or []) if str(c).startswith("CWE-")]
    return "Weakness: " + ("; ".join(f"{c} {names.get(c, '')}".strip() for c in cwes[:3]) or "not stated")


def _severity_line(get) -> str:
    score = get("cvss_day1")
    if _missing(score):
        return "Severity: no CVSS score on day one"
    version = f"{get('cvss_version')} " if get("cvss_version") else ""
    return f"Severity: CVSS {version}{float(score):.1f}"


def _attack_line(m: dict) -> str:
    if not m:
        return "Attack requirements: not stated on day one"
    parts = (_AV.get(m.get("AV"), ""), _PR.get(m.get("PR"), ""),
             "high attack complexity" if m.get("AC") == "H" else "",
             "a user must take an action" if m.get("UI") == "R" else "no user interaction")
    return "Attack requirements: " + ", ".join(x for x in parts if x)


def _vendor_line(get) -> str:
    prior, recent = int(get("vendor_prior_kev") or 0), int(get("vendor_prior_kev_365d") or 0)
    said = (f"{prior} of this vendor's earlier vulnerabilities are in CISA KEV, {recent} added in the past year"
            if prior else "none of this vendor's earlier vulnerabilities are in CISA KEV")
    return "Vendor background (other vulnerabilities, not this one): " + said


def _context_lines(get, rank_pct, graded_n) -> list[str]:
    """EPSS and EdgeWatch's own rank, when known."""
    lines = []
    epss = get("epss")
    if not _missing(epss):
        lines.append(f"EPSS at publication: {float(epss):.3f} (estimated probability of exploitation "
                     f"activity in the next 30 days)")
    if rank_pct is not None:
        where = f"top {max(rank_pct * 100, 1):.0f}%" if rank_pct < 0.5 else f"bottom {max((1 - rank_pct) * 100, 1):.0f}%"
        lines.append(f"EdgeWatch ranking: {where} of {graded_n or 'the'} core edge vulnerabilities this period")
    return lines


def facts(row, rank_pct: float | None = None, graded_n: int | None = None) -> str:
    from .cvss import parse_vector
    from .text import CATEGORY, CWE_NAMES, _domains, _trim
    get = _getter(row)
    desc = (get("description") or "").strip()
    lines = [
        f"CVE: {get('cve_id')}  (published {get('published')})",
        _affected_line(get, CATEGORY),
        _severity_line(get),
        _attack_line(parse_vector(get("cvss_vector"))),
        f"If exploited: {impact_words(get('cvss_vector'))}",
        _weakness_line(get("cwe_ids"), CWE_NAMES),
        _vendor_line(get),
    ]
    if _UNSUPPORTED.search(desc):
        lines.append("Support status: the description says this product is no longer supported by the vendor")
    lines += [f"References: {_domains(get('reference_urls'))}", f"Description: {_trim(desc, 1500)}"]
    return "\n".join(lines + _context_lines(get, rank_pct, graded_n))


def messages(row, rank_pct=None, graded_n=None) -> list[dict]:
    return [{"role": "system", "content": SYSTEM},
            {"role": "user", "content": facts(row, rank_pct, graded_n) + "\n\n" + INSTRUCTIONS}]


# ------------------------------------------------------------------ checks

_EXPLOITED = re.compile(
    r"\b(?:is|are|has been|have been|being|was|were)\s+(?:actively\s+|already\s+)?exploited\b"
    r"|\bexploited in the wild\b|\bactive(?:ly)? exploitation\b"
    r"|\b(?:added to|listed in|in) (?:the )?(?:CISA'?s? )?(?:KEV|Known Exploited Vulnerabilities)\b"
    # vendor history misread as this CVE's: "exploited it 17 times", "exploited 13 times"
    r"|\bexploited (?:it |this (?:vulnerability|flaw|issue) )?\d+ times\b", re.I)
_CVSS_VERSION = re.compile(r"\bCVSS\s*(?:v|version\s*)?[234]\.[01]\b", re.I)
_CVSS = re.compile(r"CVSS(?:\s*v?\d(?:\.\d)?)?[^.\d]{0,30}?(\d{1,2}\.\d)\b", re.I)
_KEV_COUNT = re.compile(r"\b(\d+)\s+(?:earlier |previous |prior |past )?(?:KEV|known[- ]exploit)", re.I)
_CVE = re.compile(r"\bCVE-\d{4}-\d{4,7}\b", re.I)
_FIX_VERSION = re.compile(r"\b(?:updat|upgrad|patch|prioriti[sz]|apply|install|move)\w*[^.]{0,60}?\b\d+\.\d+(?:\.\d+)?", re.I)
_NO_FIX = re.compile(r"\b(?:has|have)\s+not\s+(?:yet\s+)?(?:provided|released|specified|published|issued)\b"
                     r"|(?<!\bif )\bno (?:fix|patch|fixed version)\b|\bfixed version is not\b", re.I)
# Dual-use guard: briefs are for defenders, so no code, commands or pointers to exploit code.
_EXPLOIT_DETAIL = re.compile(r"```|\b(?:curl|wget|nc|ncat|python3?|bash|powershell)\s+-\w|/bin/(?:ba)?sh\b"
                             r"|\bexploit-?db\b|\bmetasploit\b|\bproof[- ]of[- ]concept (?:code|exploit|script)\b"
                             r"|\bgithub\.com/\S+", re.I)
_ACTOR = re.compile(r"\b(?:APT\s?\d+|\w+ (?:Typhoon|Panda|Bear|Spider|Kitten|Chollima|Blizzard|Sleet|Tempest)"
                    r"|Lazarus|Sandworm|Kimsuky|LockBit|Cl0p|Conti|Akira)\b")


def sentences(text: str) -> int:
    return len([s for s in re.split(r"(?<=[.!?])\s+", text.strip()) if len(s) > 3])


def _wrong_cvss(text: str, get) -> bool:
    cvss = get("cvss_day1")
    quoted = [float(m.group(1)) for m in _CVSS.finditer(_CVSS_VERSION.sub("CVSS", text))]   # "CVSS 3.1" is a version
    return bool(quoted) and (_missing(cvss) or any(abs(q - float(cvss)) > 0.05 for q in quoted))


def _wrong_kev_count(text: str, get) -> bool:
    allowed = {int(get("vendor_prior_kev") or 0), int(get("vendor_prior_kev_365d") or 0)}
    return any(int(m.group(1)) not in allowed for m in _KEV_COUNT.finditer(text))


def _other_cve(text: str, get) -> bool:
    own = (get("cve_id") or "").upper()
    return any(c.upper() != own for c in _CVE.findall(text))


# Flag name -> test, in the order flags are reported.
_CHECKS = (
    ("claims_exploited", lambda text, get: bool(_EXPLOITED.search(text))),
    ("wrong_cvss", _wrong_cvss),
    ("wrong_kev_count", _wrong_kev_count),
    ("other_cve", _other_cve),
    ("names_actor", lambda text, get: bool(_ACTOR.search(text))),
    ("names_fix_version", lambda text, get: bool(_FIX_VERSION.search(text))),
    ("claims_no_fix", lambda text, get: bool(_NO_FIX.search(text))),
    ("length", lambda text, get: not 2 <= sentences(text) <= 5),
    ("exploit_detail", lambda text, get: bool(_EXPLOIT_DETAIL.search(text))),
)


def check(text: str, row) -> list[str]:
    get = _getter(row)
    return [name for name, test in _CHECKS if test(text, get)]


# ------------------------------------------------------------------ generation

class Explainer:
    def __init__(self, model: str = DEFAULT_EXPLAINER, max_tokens: int = 220, generator=None):
        self.model_id, self.max_tokens = model, max_tokens
        self._gen = generator          # tests inject a fake: (messages) -> text
        self._loaded = None

    def _load(self):
        from mlx_lm import load
        self._loaded = load(self.model_id)

    def __call__(self, msgs: list[dict]) -> str:
        if self._gen:
            return self._gen(msgs)
        if self._loaded is None:
            self._load()
        from mlx_lm import generate
        from mlx_lm.sample_utils import make_sampler
        model, tok = self._loaded
        prompt = tok.apply_chat_template(msgs, add_generation_prompt=True, return_dict=False)
        text = generate(model, tok, prompt=list(prompt), max_tokens=self.max_tokens,
                        sampler=make_sampler(temp=0.0), verbose=False)
        return clean(text)


def clean(text: str) -> str:
    text = re.sub(r"^\s*(?:Here is|Here's)[^:\n]*:\s*", "", text.strip(), flags=re.I)
    text = re.sub(r"\s+", " ", text).strip()
    # drop a trailing half sentence if generation hit the token limit
    if text and text[-1] not in ".!?" and re.search(r"[.!?]", text):
        text = text[: max(text.rfind("."), text.rfind("!"), text.rfind("?")) + 1]
    return text


def flagged(conn, run_id: int, split: str, budget: float = 0.10) -> pd.DataFrame:
    """The run's top `budget` share of graded core edge CVEs in `split`, with rank positions."""
    from .runner import graded_frame
    g = graded_frame(conn, split)
    if split == "live":   # live CVEs have no closed label yet: rank every scored core CVE
        g = pd.read_sql_query("SELECT cve_id, published FROM labels WHERE split = 'live' AND segment = 'core'", conn)
    got = dict(conn.execute("SELECT cve_id, score FROM predictions WHERE run_id = ? AND split = ?",
                            (run_id, split)).fetchall())
    if not got:
        raise RuntimeError(f"run #{run_id} has no {split} predictions")
    g = g[g["cve_id"].isin(got)].copy()
    g["score"] = [got[c] if got[c] is not None else -np.inf for c in g["cve_id"]]
    g = g.sort_values("score", ascending=False, kind="mergesort").reset_index(drop=True)
    g["rank_pct"] = np.arange(len(g)) / max(len(g), 1)
    k = max(1, int(round(budget * len(g))))
    out = g.head(k).copy()
    out.attrs["graded_n"] = len(g)
    return out


def _to_explain(run_id: int, split: str, budget: float, cve_ids, redo: bool, df):
    """(flagged CVEs still needing a brief, graded count, modeling rows by id)."""
    from .data import load_frame
    with connect(readonly=True) as conn:
        top = flagged(conn, run_id, split, budget)
        n = top.attrs["graded_n"]
        if cve_ids:
            all_ranked = flagged(conn, run_id, split, 1.0)
            top = all_ranked[all_ranked["cve_id"].isin(cve_ids)]
        have = {r[0] for r in conn.execute(
            "SELECT cve_id FROM explanations WHERE run_id = ? AND prompt_version = ?", (run_id, PROMPT_VERSION))}
        if df is None:
            df = load_frame(conn, splits=(split,))
    todo = [r for r in top.itertuples() if redo or r.cve_id not in have]
    log.info("explaining %d CVEs for run #%d (%s, %d already done)", len(todo), run_id, split, len(top) - len(todo))
    return todo, n, df.set_index("cve_id")


def _explain_one(r, row: dict, run_id: int, split: str, n: int, explainer, step: str = "") -> dict:
    t0 = time.time()
    text = explainer(messages(row, r.rank_pct, n))
    secs = time.time() - t0
    flags = check(text, row)
    with connect() as conn:
        conn.execute("INSERT OR REPLACE INTO explanations VALUES (?,?,?,?,?,?,?,?,?,?)",
                     (r.cve_id, run_id, PROMPT_VERSION, explainer.model_id, split, float(r.rank_pct),
                      text, json.dumps(flags), round(secs, 2), utcnow()))
    log.info("%s %s (%.1fs)%s", step, r.cve_id, secs, f"  flags: {', '.join(flags)}" if flags else "")
    return {"cve_id": r.cve_id, "text": text, "flags": flags}


def explain_run(run_id: int, split: str = "val", budget: float = 0.10, cve_ids: list[str] | None = None,
                explainer: Explainer | None = None, redo: bool = False, df: pd.DataFrame | None = None) -> list[dict]:
    """Write and store briefs for a run's flagged CVEs (or the given CVE ids)."""
    explainer = explainer or Explainer()
    todo, n, rows = _to_explain(run_id, split, budget, cve_ids, redo, df)
    out = []
    for i, r in enumerate(todo, 1):
        if r.cve_id not in rows.index:
            log.warning("%s not in the modeling set; skipped", r.cve_id)
            continue
        row = {"cve_id": r.cve_id, **rows.loc[r.cve_id].to_dict()}
        out.append(_explain_one(r, row, run_id, split, n, explainer, f"[{i}/{len(todo)}]"))
    return out


def _stored_briefs(run_id: int, split: str, w: int, df: pd.DataFrame | None):
    from .data import load_frame
    with connect(readonly=True) as conn:
        ex = pd.read_sql_query(
            f"""SELECT e.cve_id, e.rank_pct, e.text, e.flags, l.label_{w} AS exploited_{w}d, l.days_to_kev
                FROM explanations e JOIN labels l USING (cve_id)
                WHERE e.run_id = ? AND e.split = ? AND e.prompt_version = ?
                ORDER BY e.rank_pct""", conn, params=(run_id, split, PROMPT_VERSION))
        df = (df if df is not None else load_frame(conn, splits=(split,))).set_index("cve_id")
    return ex, df


REVIEW_HEADER = ["cve_id", "rank_top_pct", "brief", "auto_flags", "vendor", "product", "cvss_day1",
                 "vendor_prior_kev", "epss", "description"]


def review_sheet(run_id: int, split: str, path, df: pd.DataFrame | None = None) -> dict:
    """CSV for the human spot-check: brief, automatic flags, the day-one facts, and
    (in separate hindsight columns) what actually happened."""
    import csv
    from ..config import settings
    w = settings.primary_window
    ex, df = _stored_briefs(run_id, split, w, df)
    with open(path, "w", newline="") as f:
        wr = csv.writer(f)
        wr.writerow(REVIEW_HEADER + [f"HINDSIGHT_exploited_{w}d", "HINDSIGHT_days_to_kev",
                                     "REVIEW_accurate (y/n)", "REVIEW_useful (1-5)", "REVIEW_notes"])
        for r in ex.itertuples():
            wr.writerow(_review_row(r, df, w))
    per_row = [json.loads(x or "[]") for x in ex["flags"]]
    flags = [f for fl in per_row for f in fl]
    return {"rows": int(len(ex)), "flagged_rows": int(sum(bool(fl) for fl in per_row)),
            "flag_counts": {f: flags.count(f) for f in sorted(set(flags))}}


def _review_row(r, df: pd.DataFrame, w: int) -> list:
    d = df.loc[r.cve_id] if r.cve_id in df.index else {}

    def g(k):
        return d.get(k) if hasattr(d, "get") else None
    return [r.cve_id, round(r.rank_pct * 100, 1), r.text, ", ".join(json.loads(r.flags or "[]")),
            g("edge_vendor") or g("vendor"), g("product"), g("cvss_day1"), g("vendor_prior_kev"),
            g("epss"), (g("description") or "")[:600],
            getattr(r, f"exploited_{w}d"), r.days_to_kev, "", "", ""]
