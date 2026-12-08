"""Part 3: structured advisory reading (intel/advisory_fields.py, intel/advisories.py)."""
import json

import pytest

from edgewatch.intel import advisory_fields as af
from tests.helpers import expect

PAGE = """FortiOS SSL-VPN heap overflow
Summary: A heap-based buffer overflow in FortiOS SSL-VPN may allow a remote unauthenticated attacker
to execute arbitrary code. Fortinet is aware of an instance where this vulnerability was exploited in the wild.
Affected Products
FortiOS version 7.2.0 through 7.2.4
FortiOS version 7.0.0 through 7.0.11
Solutions
Version | Affected | Solution
FortiOS 7.2 | 7.2.0 through 7.2.4 | Upgrade to 7.2.5 or above
Workaround: disable SSL-VPN.
"""


def _q(value, quote):
    return af.Quoted(value=value, quote=quote)


def _ext(**kw):
    base = dict(is_advisory=True, affected_versions=[], fixed_versions=[], workarounds=[],
                exploitation=af.Exploitation(status="not_mentioned"), fix=af.Fix(status="not_mentioned"))
    return af.Extraction(**{**base, **kw})


@pytest.mark.parametrize("quote, how", [
    ("FortiOS version 7.2.0 through 7.2.4", "exact"),
    ("fortios   VERSION 7.2.0 through 7.2.4.", "exact"),                    # case, spacing, end punctuation
    ("Fortinet is aware of an instance where this vulnerability was exploited in the wild", "exact"),
    ("Version Solution FortiOS 7.2 Upgrade to 7.2.5 or above", "near"),       # table header glued to the row
    ("FortiOS version 7.4.0 through 7.4.2", None),                           # a version the page does not have
    ("Fortinet has confirmed mass exploitation", None),                      # invented
    ("7.2.4", None),                                                         # a bare cell proves nothing
])
def test_match(quote, how):
    assert af.match(quote, af.norm(PAGE)) == how


def test_curly_quotes_and_dashes_fold():
    assert af.match("Fortinet’s FortiOS – 7.2.0", af.norm("Fortinet's FortiOS - 7.2.0")) == "exact"


def test_check_keeps_traceable_fields_and_drops_the_rest():
    ext = _ext(
        affected_versions=[_q("FortiOS 7.2.0 through 7.2.4", "FortiOS version 7.2.0 through 7.2.4"),
                           _q("FortiOS 7.4.0 through 7.4.2", "FortiOS version 7.0.0 through 7.0.11")],  # wrong numbers
        fixed_versions=[_q("FortiOS 7.2.5", "FortiOS 7.2 | 7.2.0 through 7.2.4 | Upgrade to 7.2.5 or above")],
        workarounds=[_q("Disable SSL-VPN", "Workaround: disable SSL-VPN.")],
        exploitation=af.Exploitation(status="exploited", quote="this vulnerability was exploited in the wild"),
        fix=af.Fix(status="no_fix_yet", quote="No fix is available yet."))                             # invented
    kept, dropped = af.check(ext, PAGE)
    assert [i["value"] for i in kept["affected_versions"]] == ["FortiOS 7.2.0 through 7.2.4"]
    assert dropped["affected_versions"][0]["value"] == "FortiOS 7.4.0 through 7.4.2"
    expect(kept["fixed_versions"][0], value="FortiOS 7.2.5", match="exact")
    expect(kept["exploitation"], status="exploited", match="exact")
    expect(kept["fix"], status="not_mentioned")
    assert dropped["fix"]["status"] == "no_fix_yet" and set(dropped) == {"affected_versions", "fix"}
    json.dumps([kept, dropped])


def test_prompt_caps_the_page():
    p = af.prompt("T", "x" * (af.MAX_PAGE + 500), ["CVE-2025-1"])
    assert "CVE-2025-1" in p and p.count("x") == af.MAX_PAGE


# ------------------------------------------------------------------ storage and reporting

@pytest.fixture()
def db(tmp_path, monkeypatch):
    import importlib
    monkeypatch.setenv("EDGEWATCH_DB", str(tmp_path / "intel.db"))
    import edgewatch.config, edgewatch.db  # noqa: E401
    for m in (edgewatch.config, edgewatch.db):
        importlib.reload(m)
    from edgewatch.intel import advisories
    importlib.reload(advisories)
    edgewatch.db.init_db()
    with edgewatch.db.connect() as conn:
        for url, cves, status in (("https://f/1", ["CVE-2025-1"], "ok"), ("https://f/2", ["CVE-2025-1", "CVE-2025-2"], "ok"),
                                  ("https://f/3", ["CVE-2025-3"], "http_404")):
            conn.execute("INSERT INTO advisories (url, domain, cve_ids, vendor, status, title, text, method, fetched_at) "
                         "VALUES (?,?,?,?,?,?,?,?,?)", (url, "f", json.dumps(cves), "Fortinet", status, "T", PAGE,
                                                        "http", "2026-12-01T00:00:00+00:00"))
    return advisories, edgewatch.db


def _fake_llm(monkeypatch, ext):
    from edgewatch.intel import llm

    async def structured(name, instructions, output_type, prompt, model=None):
        return ext, 0.001
    monkeypatch.setattr(llm, "structured", structured)


def test_extract_stores_checked_fields_and_reports(db, monkeypatch):
    advisories, _ = db
    good = _q("FortiOS 7.2.0 through 7.2.4", "FortiOS version 7.2.0 through 7.2.4")
    _fake_llm(monkeypatch, _ext(affected_versions=[good, _q("FortiOS 9.9.9", "FortiOS 9.9.9 is affected")]))
    assert [r["url"] for r in advisories.todo()] == ["https://f/1", "https://f/2"]          # ok pages only
    expect(advisories.extract(), attempted=2, read=2, cost_usd=0.002)
    assert advisories.todo() == []                                                         # nothing left to read
    rep = advisories.report()
    expect(rep, pages=2, advisories=2)
    expect(rep["fields"]["affected_versions"], given=4, kept=2, near=0, pass_rate=0.5)


def test_for_cve_lists_each_advisory_with_its_fetch_date(db, monkeypatch):
    advisories, dbm = db
    _fake_llm(monkeypatch, _ext(workarounds=[_q("Disable SSL-VPN", "Workaround: disable SSL-VPN.")]))
    advisories.extract()
    with dbm.connect(readonly=True) as conn:
        one, two = advisories.for_cve(conn, "CVE-2025-1"), advisories.for_cve(conn, "CVE-2025-2")
        assert advisories.for_cve(conn, "CVE-2025-3") == []
    assert len(one) == 2 and len(two) == 1
    expect(two[0], url="https://f/2", fetched="2026-12-01", vendor="Fortinet")
    assert "is_advisory" not in two[0] and two[0]["workarounds"][0]["value"] == "Disable SSL-VPN"


def test_pages_that_are_not_advisories_are_hidden(db, monkeypatch):
    advisories, dbm = db
    _fake_llm(monkeypatch, _ext(is_advisory=False))
    advisories.extract()
    with dbm.connect(readonly=True) as conn:
        assert advisories.for_cve(conn, "CVE-2025-1") == []


# ------------------------------------------------------------------ weekly summary

def _kev(conn, cve, vendor, added, published):
    conn.execute("INSERT INTO cves (cve_id, published, source, edge_vendor, product, ingested_at) VALUES (?,?,?,?,?,?)",
                 (cve, published + "T00:00:00", "nvd", vendor, "gw", "x"))
    conn.execute("INSERT INTO kev (cve_id, vendor_project, product, vulnerability_name, date_added, short_description, "
                 "required_action, known_ransomware, is_edge, edge_vendor, ingested_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)",
                 (cve, vendor, "gw", "bug", added, "x", "patch", "Unknown", 1, vendor, "x"))


def test_week_of_is_monday_to_sunday():
    from datetime import date
    from edgewatch.intel.weekly_facts import week_of
    assert week_of(date(2026, 11, 12)) == (date(2026, 11, 9), date(2026, 11, 15))
    assert week_of(date(2026, 11, 9))[0] == week_of(date(2026, 11, 15))[0]


def test_facts_list_the_weeks_kev_entries_with_the_models_view(db, monkeypatch):
    from datetime import date
    import pandas as pd
    from edgewatch import production
    from edgewatch.intel import weekly_facts as wf
    _, dbm = db
    with dbm.connect() as conn:
        _kev(conn, "CVE-2026-1", "Acme", "2026-11-10", "2026-11-02")
        _kev(conn, "CVE-2026-2", "Acme", "2026-11-12", "2026-11-11")
        _kev(conn, "CVE-2026-3", "Acme", "2026-11-20", "2026-11-19")        # next week: left out
    flags = pd.DataFrame({"cve_id": ["CVE-2026-1", "CVE-2026-2"], "pct": [0.97, 0.40], "flagged": [True, False]})
    monkeypatch.setattr(production, "roles", lambda conn: {"active": 1})
    monkeypatch.setattr(production, "flagged_live", lambda conn, rid, end: flags)
    monkeypatch.setattr(wf, "_accuracy", lambda conn, end: None)
    with dbm.connect(readonly=True) as conn:
        f = wf.facts(conn, date(2026, 11, 12))
    expect(f, week="2026-W46", start="2026-11-09", end="2026-11-15", kev_model_hits=["CVE-2026-1"],
           kev_model_misses=["CVE-2026-2"])
    expect(f["new_kev_edge"][0], days_after_publication=8,
           edgewatch={"scored": True, "flagged": True, "rank_top_pct": 3.0})
    assert f["vendors_trending_kev"] == [{"vendor": "Acme", "this_week": 2, "weekly_average_before": 0.0}]
    json.dumps(f)


FACTS = {"week": "2026-W46", "start": "2026-11-09", "end": "2026-11-15", "new_kev_edge": [{"cve_id": "CVE-2026-1"}]}


def _script(monkeypatch, drafts: list[str], verdicts: list[bool]):
    """Stub the writer (one text per call) and the checks (one verdict per call)."""
    from edgewatch.intel import llm, weekly
    texts, oks = iter(drafts), iter(verdicts)

    async def write(name, instructions, output_type, prompt, model=None):
        return next(texts), 0.001

    async def check(text, facts):
        ok = next(oks)
        return {"ok": ok, "problems": [] if ok else ["unsupported_claim: x (y)"]}, 0.0005
    monkeypatch.setattr(llm, "structured", write)
    monkeypatch.setattr(weekly, "_check", check)
    return weekly


@pytest.mark.parametrize("verdicts, rewritten, ok, text", [([True], False, True, "draft"),
                                                           ([False, True], True, True, "rewrite"),
                                                           ([False, False], True, False, "rewrite")])
def test_weekly_writes_checks_and_rewrites_once(monkeypatch, verdicts, rewritten, ok, text):
    import asyncio
    weekly = _script(monkeypatch, ["draft", "rewrite"], verdicts)
    out = asyncio.run(weekly._write(FACTS, "m"))
    expect(out, text=text)
    expect(out["checks"], rewritten=rewritten, ok=ok)
    assert ("first_problems" in out["checks"]) == rewritten


def test_rewrite_prompt_carries_the_draft_and_its_problems():
    from edgewatch.intel import weekly
    p = weekly._prompt(FACTS, ["unsupported_number: 90%"], "My draft")
    assert "CVE-2026-1" in p and "My draft" in p and "unsupported_number: 90%" in p
    assert weekly._calls(FACTS)[0]["output"] is FACTS


def test_weekly_store_and_read(db, monkeypatch):
    from datetime import date
    from edgewatch.intel import weekly
    _, dbm = db
    monkeypatch.setattr(weekly.weekly_facts, "facts", lambda conn, start: FACTS)
    _script(monkeypatch, ["Summary text"], [True])
    out = weekly.write(date(2026, 11, 9), model="m")
    expect(out, week="2026-W46", text="Summary text")
    with dbm.connect(readonly=True) as conn:
        expect(weekly.get(conn), week="2026-W46", text="Summary text", facts=FACTS)
        assert weekly.weeks(conn) == ["2026-W46"] and weekly.exists(conn, date(2026, 11, 9))
        assert weekly.get(conn, "2026-W01") is None


def test_daily_intel_needs_a_key_and_survives_a_failing_step(monkeypatch):
    from edgewatch.intel import jobs
    calls = []
    monkeypatch.delenv("OPENAI_API_KEY", raising=False)
    monkeypatch.setattr(jobs, "step_advisories", lambda: calls.append("advisories"))
    jobs.daily_intel()
    assert calls == []

    def broken():
        calls.append("advisories")
        raise RuntimeError("vendor site down")
    monkeypatch.setenv("OPENAI_API_KEY", "test-key")
    monkeypatch.setattr(jobs, "step_advisories", broken)
    monkeypatch.setattr(jobs, "step_weekly", lambda: calls.append("weekly"))
    jobs.daily_intel()
    assert calls == ["advisories", "weekly"]
