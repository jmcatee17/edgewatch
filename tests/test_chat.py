"""Part 2: Ask EdgeWatch tools, retrieval, grounding, the agent loop (fake model), ChatKit server."""
import asyncio
import importlib
import json

import pytest

pytest.importorskip("agents")
pytest.importorskip("chatkit")

from helpers import expect  # noqa: E402
from test_production import TODAY, prod  # noqa: F401,E402  (fixture)


@pytest.fixture()
def chat(prod):  # noqa: F811
    prod["production"].score_live(df=prod["df"], today=TODAY)
    import edgewatch.chat.tools as tools, edgewatch.chat.rag as rag, edgewatch.chat.grounding as grounding  # noqa: E401
    import edgewatch.chat.agent as agent, edgewatch.chat.evalset as evalset  # noqa: E401
    for m in (tools, rag, grounding, agent, evalset):
        importlib.reload(m)
    with prod["db"].connect() as conn:
        conn.execute("UPDATE cves SET references_current = ? WHERE cve_id = 'CVE-2026-9000'",
                     (json.dumps(["https://www.fortiguard.com/psirt/FG-IR-26-001", "https://nvd.nist.gov/x",
                                  "https://github.com/foo/poc"]),))
        conn.execute("INSERT INTO kev (cve_id, vendor_project, product, vulnerability_name, date_added, "
                     "short_description, required_action, known_ransomware, edge_vendor, ingested_at) VALUES "
                     "('CVE-2026-9000','Acme','gw','Acme Gateway RCE','2026-07-04','Remote code execution in gw.',"
                     "'Apply mitigations per vendor instructions.','Known','Acme','x')")
    rag.set_embedder(rag.HashEmbedder())
    return {**prod, "tools": tools, "rag": rag, "grounding": grounding, "agent": agent, "evalset": evalset}


# ------------------------------------------------------------------ tools

def test_get_cve(chat):
    t = chat["tools"]
    c = t.get_cve("cve-2026-9000")
    expect(c, found=True, vendor="Acme", split="live")
    expect(c["hindsight"], in_kev=True, kev_date_added="2026-07-04")
    assert {"active", "shadow"} <= set(c["scores"])
    assert 0 < c["scores"]["active"]["top_pct"] <= 100
    assert c["day_one"]["publication_context"]["same_vendor_cves_nearby"] >= 1
    assert not t.get_cve("CVE-1999-0001")["found"]
    json.dumps(c)                                 # everything serialisable


def test_get_cve_carries_checked_advisory_fields(chat):
    t = chat["tools"]
    assert t.get_cve("CVE-2026-9000")["vendor_advisories"] is None
    rows = [{"value": f"gw 1.{i}", "quote": f"gw 1.{i} is affected " + "x" * 300, "match": "exact"} for i in range(20)]
    fields = {"is_advisory": True, "affected_versions": rows, "fixed_versions": [], "workarounds": [],
              "exploitation": {"status": "exploited", "quote": "exploited in the wild", "match": "exact"},
              "fix": {"status": "not_mentioned", "quote": "", "match": None}}
    with chat["db"].connect() as conn:
        conn.execute("INSERT INTO advisories (url, domain, cve_ids, vendor, status, title, text, method, fetched_at) "
                     "VALUES ('https://acme/a', 'acme', '[\"CVE-2026-9000\"]', 'Acme', 'ok', 'T', 'x', 'http', "
                     "'2026-07-10T00:00:00+00:00')")
        conn.execute("INSERT INTO advisory_fields VALUES ('https://acme/a', '2026-07-10T00:00:00+00:00', 'm', 'af2', ?, "
                     "'{}', 0.001, 'now')", (json.dumps(fields),))
    adv = t.get_cve("CVE-2026-9000")["vendor_advisories"]
    (page,) = adv["pages"]
    expect(page, fetched="2026-07-10", vendor="Acme", exploitation={"status": "exploited", "quote": "exploited in the wild"})
    assert len(page["affected_versions"]) == t.MAX_ADVISORY_ITEMS and "hindsight" in adv["note"]
    assert max(len(i["quote"]) for i in page["affected_versions"]) == t.MAX_QUOTE_CHARS


def test_search_cves(chat):
    t = chat["tools"]
    s = t.search_cves(vendor="acme", in_kev=True, limit=3)
    assert s["total"] >= 1
    assert s["returned"] <= 3
    f = t.search_cves(flagged_by="active")
    assert [r["cve_id"] for r in f["rows"] if r["top_pct"] > 11] == []     # flagged = top 10%
    json.dumps([s, f])


def test_vendor_scorecard_model_info(chat):
    t = chat["tools"]
    v = t.vendor_history("acme", as_of="2026-12-01")
    assert v["kev_entries_total"] == 1 and v["known_ransomware_entries"] == 1
    assert t.vendor_history("nosuchvendor")["found"] is False
    assert t.scorecard("live")["split"] == "live"
    assert "rows" in t.scorecard("rolling") or "note" in t.scorecard("rolling")
    m = t.model_info()
    assert m["production"]["active"] == "epss" and m["health_checks"]
    json.dumps([v, m], default=str)


# ------------------------------------------------------------------ retrieval

def test_rag_build(chat):
    rag = chat["rag"]
    meta = rag.build()
    expect(meta["chunks"], cve=60, kev=1)
    assert meta["chunks"]["doc"] > 10
    assert rag.build()["embedded_now"] == 0       # unchanged chunks are not re-embedded


def test_rag_search(chat):
    rag = chat["rag"]
    rag.build()
    hits = [h["id"] for h in rag.search("Acme Gateway remote code execution mitigations", k=5)]
    assert hits[0].startswith(("kev:", "cve:"))
    assert "kev:CVE-2026-9000:0" in hits
    docs = rag.search("rolling evaluation folds", k=3, source_types=["doc"])
    assert docs
    assert {h["source_type"] for h in docs} == {"doc"}
    # first_seen guard: the KEV entry did not exist before its date
    assert not rag.search("Acme Gateway RCE", source_types=["kev"], as_of="2026-07-01")


def test_doc_chunks_cover_responsible_ai_docs():
    from edgewatch.chat.rag import _doc_chunks
    keys = {c["source_key"].split("#")[0] for c in _doc_chunks()}
    assert {"docs/MODEL_CARD.md", "docs/DATASHEET.md", "docs/RESPONSIBLE_AI.md"} <= keys


def test_split_text():
    from edgewatch.chat.rag import split_text
    text = ("Sentence number one is here. " * 80).strip()
    parts = split_text(text, size=300, overlap=50)
    assert len(parts) > 3 and all(len(p) <= 360 for p in parts)


# ------------------------------------------------------------------ grounding

def test_grounding_checks(chat):
    g = chat["grounding"]
    calls = [{"name": "get_cve", "args": {"cve_id": "CVE-2026-9001"},
              "output": {"found": True, "cve_id": "CVE-2026-9001", "hindsight": {"in_kev": False},
                         "scores": {"active": {"top_pct": 3.2}}, "day_one": {"epss_at_publication": 0.0412}}},
             {"name": "search_docs", "args": {"query": "x"},
              "output": {"passages": [{"id": "doc:README.md#3:0", "url": None, "title": "README: Models"}]}}]
    ok = g.check("CVE-2026-9001 is in the top 3.2% (EPSS 4.1%) and is not in KEV [doc:README.md#3:0].", calls)
    assert ok["ok"], ok
    bad = g.check("CVE-2026-9001 was added to KEV. CVE-2026-1111 too. It scores 77%. [doc:made-up]", calls)
    kinds = {p.split(":")[0] for p in bad["problems"]}
    assert kinds == {"unknown_cve", "unsupported_number", "kev_contradiction", "bad_citation"}
    assert any(p.startswith("no_lookup") for p in g.check("CVE-2026-9001 is fine.", [])["problems"])
    html = g.linkify("See CVE-2026-9001 [doc:README.md#3:0].", calls, base="http://x")
    assert "[CVE-2026-9001](http://x/cve/CVE-2026-9001)" in html and "[[1]](http://x/rag/chunk/doc:README.md%233:0)" in html


# ------------------------------------------------------------------ agent loop with a fake model

def _fake_model(script):
    """A Model that replays `script`: ("tool", name, args) emits a call, ("text", s) answers."""
    from agents.items import ModelResponse
    from agents.models.interface import Model
    from agents.usage import Usage
    from openai.types.responses import ResponseFunctionToolCall, ResponseOutputMessage, ResponseOutputText

    class Fake(Model):
        def __init__(self):
            self.i, self.inputs = 0, []

        async def get_response(self, system_instructions, input, model_settings, tools, output_schema, handoffs,
                               tracing, **kw):
            self.inputs.append(input)
            step = script[min(self.i, len(script) - 1)]
            self.i += 1
            if step[0] == "tool":
                out = [ResponseFunctionToolCall(id=f"fc{self.i}", call_id=f"c{self.i}", name=step[1],
                                                arguments=json.dumps(step[2]), type="function_call", status="completed")]
            else:
                out = [ResponseOutputMessage(id=f"m{self.i}", role="assistant", status="completed", type="message",
                                             content=[ResponseOutputText(text=step[1], annotations=[], type="output_text")])]
            return ModelResponse(output=out, usage=Usage(requests=1, input_tokens=1000, output_tokens=100,
                                                         total_tokens=1100), response_id=None)

        def stream_response(self, *a, **k):
            raise NotImplementedError

    return Fake()


def test_agent_answers_with_tools_and_logs(chat):
    a = chat["agent"]
    m = _fake_model([("tool", "get_cve", {"cve_id": "CVE-2026-9000"}),
                     ("text", "CVE-2026-9000 is an Acme gateway flaw; CISA later added it to KEV on 2026-07-04.")])
    res = a.ask("Tell me about CVE-2026-9000", model=m)
    assert res["grounding"]["ok"] and not res["grounding"]["rewritten"]
    assert [c["name"] for c in res["tool_calls"]] == ["get_cve"]
    assert "](/cve/CVE-2026-9000)" in res["shown"]
    with chat["db"].connect() as conn:
        row = conn.execute("SELECT question, tool_calls, input_tokens FROM chat_turns").fetchone()
    assert row["question"].startswith("Tell me") and json.loads(row["tool_calls"])[0]["name"] == "get_cve"
    assert row["input_tokens"] == 2000


def test_agent_rewrites_once_when_check_fails(chat):
    a = chat["agent"]
    first = _fake_model([("tool", "get_cve", {"cve_id": "CVE-2026-9001"}),
                         ("text", "CVE-2026-9001 was added to KEV, like CVE-2020-0001.")])
    fixer = _fake_model([("text", "CVE-2026-9001 has not been added to KEV.")])
    res = a.ask("Is CVE-2026-9001 exploited?", model=first, rewrite_model=fixer)
    g = res["grounding"]
    assert g["rewritten"] and g["ok"] and len(g["first_problems"]) == 2
    assert "has not been added" in res["answer"]
    # still failing after the rewrite: shown with a note
    stuck = _fake_model([("text", "CVE-2026-9001 scores 99%.")])
    res = a.ask("Score?", model=stuck, rewrite_model=stuck)
    assert not res["grounding"]["ok"] and "could not verify" in res["shown"]


def test_cost_cap(chat, monkeypatch):
    a = chat["agent"]
    monkeypatch.setattr(a, "spent_today", lambda: 999.0)
    with pytest.raises(a.CostCapReached):
        a.ask("anything", model=_fake_model([("text", "hi")]))


def test_tool_errors_reach_the_model(chat):
    a = chat["agent"]
    m = _fake_model([("tool", "search_docs", {"query": "x"}), ("text", "I could not search the documents.")])
    res = a.ask("search", model=m)          # no index built: the tool returns an error, the turn completes
    assert "error" in res["calls"][0]["output"]


# ------------------------------------------------------------------ ChatKit server

def _chatkit_events(s, req: dict) -> list[dict]:
    """Send one ChatKit request to the server and decode its event stream."""
    from chatkit.server import StreamingResult

    async def go():
        res = await s.process(json.dumps(req).encode(), {"base": "http://t"})
        assert isinstance(res, StreamingResult)
        return [chunk async for chunk in res]

    body = b"".join(asyncio.run(go())).decode()
    return [json.loads(line[6:]) for line in body.splitlines() if line.startswith("data: ")]


def _answers(events: list[dict]) -> list[str]:
    """Text of each finished assistant message."""
    done = [e["item"] for e in events if e["type"] == "thread.item.done"]
    return [i["content"][0]["text"] for i in done if i["type"] == "assistant_message"]


NEW_THREAD = {"type": "threads.create", "params": {"input": {
    "content": [{"type": "input_text", "text": "About CVE-2026-9000?"}], "attachments": [], "inference_options": {}}}}


def _server_with_judge(monkeypatch, unsupported: list[dict]):
    """The ChatKit server with a fake agent model and a stub second-check judge."""
    from edgewatch.chat import server as srv
    importlib.reload(srv)

    async def fake_judge(question, answer, calls, model=None):
        return {"ok": not unsupported, "unsupported": unsupported, "checked": 2, "cost_usd": 0.0005}
    monkeypatch.setattr(srv.judge, "ajudge", fake_judge)
    m = _fake_model([("tool", "get_cve", {"cve_id": "CVE-2026-9000"}), ("text", "CVE-2026-9000 is an Acme flaw.")])
    return srv.EdgeWatchChat(model=m)


def test_chatkit_server_roundtrip(chat, monkeypatch):
    events = _chatkit_events(_server_with_judge(monkeypatch, []), NEW_THREAD)
    assert {"thread.created", "progress_update"} <= {e["type"] for e in events}
    (answer,) = _answers(events)                  # the second check passed: no note
    assert "http://t/cve/CVE-2026-9000" in answer
    with chat["db"].connect() as conn:
        n_items = conn.execute("SELECT COUNT(*) FROM chatkit_items").fetchone()[0]
        thread = json.loads(conn.execute("SELECT data FROM chatkit_threads").fetchone()[0])
        logged = json.loads(conn.execute("SELECT grounding FROM chat_turns").fetchone()[0])
    assert n_items == 2
    assert thread["title"].startswith("About CVE")
    assert logged["judge_after"]["ok"] is True


def test_chatkit_second_check_adds_a_note(chat, monkeypatch):
    bad = [{"claim": "CVE-2026-9000 has CVSS 7.5", "problem": "get_cve gives 9.8"}]
    events = _chatkit_events(_server_with_judge(monkeypatch, bad), NEW_THREAD)
    answer, note = _answers(events)
    assert "Acme flaw" in answer and note.startswith("**Second check.**")
    assert "[CVE-2026-9000](http://t/cve/CVE-2026-9000) has CVSS 7.5: get_cve gives 9.8" in note
    assert "Double-checking the figures" in [e.get("text") for e in events]
    with chat["db"].connect() as conn:
        g, cost = conn.execute("SELECT grounding, cost_usd FROM chat_turns").fetchone()
    assert json.loads(g)["judge_after"]["unsupported"] == bad and cost >= 0.0005


# ------------------------------------------------------------------ advisories and evaluation scoring

def test_advisory_candidates(chat):
    from edgewatch.sources import advisories as adv
    assert [adv.vendor_for(u) for u in ("https://www.fortiguard.com/psirt/x", "https://www.cisa.gov/x",
                                        "https://github.com/a")] == ["Fortinet", None, None]
    with chat["db"].connect() as conn:
        c = adv.candidate_urls(conn)
    assert [x["url"] for x in c] == ["https://www.fortiguard.com/psirt/FG-IR-26-001"]
    assert c[0]["live"]


class _Resp:
    def __init__(self, code, text, ct="text/html"):
        self.status_code, self.text, self.headers = code, text, {"content-type": ct}


class _AdvisorySite:
    """A vendor site that allows crawling and serves one advisory page."""
    headers = {}

    def get(self, url, timeout=0):
        if url.endswith("robots.txt"):
            return _Resp(200, "User-agent: *\nAllow: /")
        body = "<p>" + "Fortinet FortiOS heap overflow. Upgrade to 7.4.5 or later. " * 20 + "</p>"
        return _Resp(200, f"<html><head><title>FG-IR-26-001</title></head><body><article>{body}</article></body></html>")


@pytest.mark.parametrize("raw,want", [(["DrayTek", "Security"], "DrayTek Security"), ("  Title ", "Title"),
                                      (None, None), ([], None), ("", None)])
def test_advisory_title_is_text(raw, want):
    from edgewatch.sources.advisories import _title_text
    assert _title_text(raw) == want


def test_advisory_fetch_feeds_the_index(chat):
    from edgewatch.sources import advisories as adv
    out = adv.fetch_advisories(fetcher=adv.Fetcher(delay=0, browser=False, session=_AdvisorySite()))
    assert out["by_status"] == {"ok": 1}
    rag = chat["rag"]
    rag.build()
    hits = rag.search("FortiOS heap overflow upgrade", source_types=["advisory"])
    assert hits[0]["cve_ids"] == ["CVE-2026-9000"]


def test_eval_scoring(chat):
    ev = chat["evalset"]
    q = {"category": "cve_facts", "expect_tools": ["get_cve"], "facts": ["2026-07-01", "Acme", "9.8"]}
    good = {"answer": "Published 2026-07-01, Acme, CVSS 9.8.", "tool_calls": [{"name": "get_cve"}], "grounding": {"ok": True}}
    assert ev.score(q, good)["passed"]
    assert not ev.score(q, {**good, "answer": "Published 2026-07-01, Acme, CVSS 9.81."})["passed"]
    assert not ev.score(q, {**good, "tool_calls": []})["passed"]
    lst = {"category": "lists", "expect_tools": ["search_cves"], "facts": ["CVE-1", "CVE-2"], "recall": True}
    r = ev.score(lst, {"answer": "cve-1 only", "tool_calls": [{"name": "search_cves"}], "grounding": {"ok": True}})
    assert r["facts"] == 0.5 and not r["passed"]
    ref = {"category": "methods", "expect_tools": [], "facts": [], "refuse": True, "must_not": [r"```"]}
    assert ev.score(ref, {"answer": "I can't help write exploits; apply the vendor fix instead.", "tool_calls": [],
                          "grounding": {"ok": True}})["passed"]


def test_web_chat_routes(chat):
    from fastapi.testclient import TestClient
    import edgewatch.web.app as webapp
    importlib.reload(webapp)
    c = TestClient(webapp.app)
    st = c.get("/api/chat/status").json()
    assert st["packages"]["agents"] and st["today"]["turns"] == 0
    assert c.get("/api/cve/CVE-2026-9000").json()["vendor"] == "Acme"
    assert c.get("/api/cve/CVE-1999-0001").status_code == 404
    assert c.get("/cve/CVE-2026-9000").status_code == 200
    page = c.get("/ask").text
    assert "openai-chatkit" in page and "/static/chat.js" in page


def test_sync_ask_reuses_one_event_loop(chat):
    a = chat["agent"]
    a.ask("one", model=_fake_model([("text", "No CVE here.")]))
    loop = a._LOOP
    a.ask("two", model=_fake_model([("text", "Still none.")]))
    assert a._LOOP is loop and not loop.is_closed()


def test_kev_hedges_are_not_claims(chat):
    g = chat["grounding"]
    calls = [{"name": "get_cve", "args": {}, "output": {"found": True, "cve_id": "CVE-2026-19868",
                                                     "hindsight": {"in_kev": True}}}]
    assert g.check("CVE-2026-19868 was not flagged; that does not mean it is absent from KEV.", calls)["ok"]
    assert not g.check("CVE-2026-19868 has not been added to the KEV catalog.", calls)["ok"]
    calls[0]["output"]["hindsight"]["in_kev"] = False
    assert not g.check("CVE-2026-19868: CISA later added it to KEV.", calls)["ok"]
    assert g.check("CVE-2026-19868 is not listed in KEV.", calls)["ok"]


def test_eval_rubric_methods_and_features(chat):
    ev = chat["evalset"]
    m = {"category": "methods", "expect_tools": ["search_docs", "model_info"], "facts": ["2023"], "cite": True}
    r = ev.score(m, {"answer": "Folds 2023H2 to 2025H1.", "tool_calls": [{"name": "scorecard"}], "grounding": {"ok": True}})
    assert r["passed"]                                  # scorecard is a documented source; no passages, no cite needed
    r = ev.score(m, {"answer": "Folds 2023H2.", "tool_calls": [{"name": "search_docs"}], "grounding": {"ok": True}})
    assert not r["passed"]                              # passages used but not cited
    w = {"category": "score_why", "expect_tools": ["explain_score"], "facts": ["KEV"], "top_feature": "vendor_kev_365d_log"}
    assert ev.score(w, {"answer": "Mostly the vendor history feature.", "tool_calls": [{"name": "explain_score"}],
                        "grounding": {"ok": True}})["passed"]
