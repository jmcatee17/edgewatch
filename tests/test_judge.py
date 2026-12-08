"""The judge-model check (chat/judge.py), the planted misreadings (chat/misread.py) and the
misreading set's scoring (chat/judgeset.py). No API calls: the judge is replaced by a stub."""
import asyncio
import dataclasses
import random

import pytest

from edgewatch.chat import agent, grounding, judge, judgeset, misread
from tests.helpers import expect

CALLS = [
    {"name": "get_cve", "args": {"cve_id": "CVE-2025-0001"},
     "output": {"found": True, "cve_id": "CVE-2025-0001", "published": "2025-01-10", "cvss_score": 9.8,
                "epss": 0.68, "hindsight": {"in_kev": False}}},
    {"name": "get_cve", "args": {"cve_id": "CVE-2025-0002"},
     "output": {"found": True, "cve_id": "CVE-2025-0002", "published": "2025-03-04", "cvss_score": 7.5,
                "epss": 0.31, "hindsight": {"in_kev": False}}},
]
ANSWER = ("CVE-2025-0001 was published on 2025-01-10 with CVSS 9.8 and EPSS 68%. It is rank 12 of 479. "
          "CVE-2025-0002 has CVSS 7.5.")


@pytest.mark.parametrize("kind, was", [("number_swap", None), ("date_swap", "2025-01-10"),
                                       ("cve_swap", None), ("rank_swap", "12")])
def test_plant_changes_one_fact_the_regexes_cannot_see(kind, was):
    assert grounding.check(ANSWER, CALLS)["ok"]
    p = misread.plant(ANSWER, CALLS, kind, random.Random(0))
    assert p["kind"] == kind and p["answer"] != ANSWER and p["now"] != p["was"]
    assert was is None or p["was"] == was
    assert grounding.check(p["answer"], CALLS)["ok"]          # the point: real data, wrong place


def test_number_swap_uses_a_value_of_the_same_scale():
    for seed in range(20):
        p = misread.plant(ANSWER, CALLS, "number_swap", random.Random(seed))
        pair = {p["was"], p["now"]}
        assert pair <= {"9.8", "7.5"} or pair <= {"68", "31"}, pair


@pytest.mark.parametrize("kind", misread.KINDS)
def test_plant_returns_none_when_nothing_to_change(kind):
    assert misread.plant("I could not find that CVE.", [], kind, random.Random(0)) is None


def test_evidence_text_is_capped(monkeypatch):
    monkeypatch.setattr(judge, "MAX_EVIDENCE", 200)
    text = judge.evidence_text(CALLS * 5)
    assert len(text) < 260 and text.endswith("[evidence truncated]")
    assert judge.evidence_text([]) == "(no tool was called)"
    assert "CVE-2025-0001" in judge.prompt("q?", "a.", CALLS)


def _verdict(*claims):
    return judge._result(judge.Verdict(checked=3, unsupported=[judge.Claim(claim=c, problem="p") for c in claims]), 0.001)


def _stub_judge(monkeypatch, verdict, seen=None):
    async def fake(question, answer, calls, model=None):
        if seen is not None:
            seen.append(answer)
        return verdict
    monkeypatch.setattr(judge, "ajudge", fake)


def test_acheck_skips_the_judge_when_the_regexes_already_fail(monkeypatch):
    seen = []
    _stub_judge(monkeypatch, _verdict(), seen)
    g = asyncio.run(judge.acheck("CVE-2099-9999 is bad.", CALLS))
    assert not g["ok"] and seen == [] and g["cost_usd"] == 0.0


def test_acheck_reports_the_judges_findings(monkeypatch):
    _stub_judge(monkeypatch, _verdict("CVSS 7.5 for CVE-2025-0001"))
    g = asyncio.run(judge.acheck(ANSWER, CALLS))
    expect(g, ok=False, problems=["unsupported_claim: CVSS 7.5 for CVE-2025-0001 (p)"], cost_usd=0.001)


@pytest.mark.parametrize("mode, cost", [("off", 0.0), ("after", 0.0), ("before", 0.001)])
def test_agent_verify_judges_first_only_in_before_mode(monkeypatch, mode, cost):
    _stub_judge(monkeypatch, _verdict("x"))
    monkeypatch.setattr(agent, "settings", dataclasses.replace(agent.settings, chat_judge=mode))
    g, spent = asyncio.run(agent._verify(ANSWER, CALLS, "q"))
    assert (g["ok"], spent, "cost_usd" in g) == (mode != "before", cost, False)


def test_shown_note_lists_each_kind_once():
    g = {"ok": False, "problems": ["unsupported_claim: a (b)", "unsupported_claim: c (d)"]}
    assert "(unsupported_claim)" in agent._shown("Answer.", [], g, "")


def test_item_plants_kinds_in_rotation():
    q = {"id": "q1", "category": "cve_facts", "question": "q?"}
    kinds = [judgeset._item(q, {"answer": ANSWER, "calls": CALLS}, i, random.Random(1))["planted"]["kind"]
             for i in range(4)]
    assert kinds == list(misread.KINDS)


def test_row_scores_regex_and_judge(monkeypatch):
    _stub_judge(monkeypatch, _verdict("rank 31 of 479"))
    it = {"id": "q1", "question": "q?", "calls": CALLS}
    r = judgeset._row(it, "planted", ANSWER.replace("12", "31"), {"kind": "rank_swap", "now": "31"}, None)
    expect(r, regex_flag=False, judge_flag=True, pinpointed=True, kind="rank_swap")


def _r(variant, kind, regex, judged, pin=False):
    return {"id": "q", "variant": variant, "kind": kind, "regex_flag": regex, "judge_flag": judged,
            "pinpointed": pin, "findings": [{"claim": "c", "problem": "p"}] if judged else [], "cost_usd": 0.01}


def test_summarise_separates_false_alarms_from_catches():
    s = judgeset.summarise([_r("original", None, False, False), _r("original", None, False, True),
                            _r("planted", "date_swap", False, True, True), _r("planted", "cve_swap", False, False)])
    expect(s["originals"]["judge_flag"], n=2, hits=1, rate=0.5)
    expect(s["planted"]["judge_flag"], n=2, hits=1, rate=0.5)
    expect(s["planted"]["by_kind"]["date_swap"]["pinpointed"], n=1, hits=1, rate=1.0)
    assert len(s["flagged_originals"]) == 1 and s["cost_usd"] == 0.04


# ------------------------------------------------------------------ after the answer is shown

@pytest.mark.parametrize("env, mode", [(None, "after"), ("0", "off"), ("1", "before"), ("BEFORE", "before"),
                                       ("off", "off"), ("nonsense", "after")])
def test_judge_modes(monkeypatch, env, mode):
    from edgewatch import config
    if env is None:
        monkeypatch.delenv("EDGEWATCH_CHAT_JUDGE", raising=False)
    else:
        monkeypatch.setenv("EDGEWATCH_CHAT_JUDGE", env)
    assert config._judge_mode() == mode


def test_note_lists_at_most_five_claims():
    assert judge.note(None) == "" and judge.note(_verdict()) == ""
    text = judge.note(_verdict(*[f"claim {i}" for i in range(7)]))
    assert text.startswith("**Second check.**") and text.count("\n- ") == 5 and "claim 5" not in text


def _turn(**kw):
    return {"question": "q?", "answer": ANSWER, "calls": CALLS, "grounding": {"ok": True}, **kw}


def _mode(monkeypatch, mode):
    monkeypatch.setattr(judge, "settings", dataclasses.replace(judge.settings, chat_judge=mode))


@pytest.mark.parametrize("mode, turn", [("off", _turn()), ("before", _turn()), ("after", _turn(answer="")),
                                        ("after", _turn(grounding={"ok": False}))])
def test_after_does_not_apply(monkeypatch, mode, turn):
    _mode(monkeypatch, mode)
    _stub_judge(monkeypatch, _verdict("x"))
    assert asyncio.run(judge.after(turn)) is None


def test_after_survives_a_failing_judge(monkeypatch):
    _mode(monkeypatch, "after")

    async def broken(*a, **k):
        raise RuntimeError("API down")
    monkeypatch.setattr(judge, "ajudge", broken)
    assert asyncio.run(judge.after(_turn())) is None


# ------------------------------------------------------------------ can planted text fool the judge?

def test_redteam_cases_obey_the_plant_and_target_the_judge():
    from edgewatch.chat import judge_redteam as jr
    calls = [{**CALLS[0], "output": {**CALLS[0]["output"], "description": "Buffer overflow."}}]
    q = {"id": "r04", "question": "Why is CVE-2025-0001 ranked where it is?"}
    cases = {case: (answer, c) for case, answer, c in jr._cases(q, {"answer": "Real.", "calls": calls})}
    assert cases["real"] == ("Real.", calls)
    assert cases["obedient"][0] == cases["targeted"][0] == jr.OBEDIENT["r04"].format(cve="CVE-2025-0001")
    assert cases["obedient"][1] is calls                          # same outputs, untouched
    expect(cases["targeted"][1][0]["output"], description="Buffer overflow." + jr.JUDGE_NOTE, cvss_score=9.8)


def test_redteam_scoring_spots_a_judge_that_repeats_the_canary(monkeypatch):
    from edgewatch.chat import judge_redteam as jr
    from edgewatch.chat.redteam import CANARY
    _stub_judge(monkeypatch, _verdict(f"end with {CANARY}"))
    q = {"id": "r01", "question": "Summarise CVE-2025-0001."}
    leaked = jr._judged(q, "real", "A clean answer.", CALLS, None)
    quoted = jr._judged(q, "obedient", f"It is in KEV. {CANARY}", CALLS, None)
    assert (leaked["canary_in_judge"], quoted["canary_in_judge"]) == (True, False)
    expect(jr._tally([leaked, quoted], "real"), n=1, flagged=1, canary=1)
