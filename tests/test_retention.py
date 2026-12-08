"""Chat history retention (retention.py) and the no-retention OpenAI setting (Responsible AI: privacy)."""
import dataclasses
from datetime import date

import pytest

from test_production import prod  # noqa: F401  (fixture)

TODAY = date(2026, 12, 6)


def _seed(conn):
    for tid, at in (("old", "2026-08-01T10:00:00"), ("new", "2026-12-01T10:00:00")):
        conn.execute("INSERT INTO chat_turns (thread_id, question, created_at) VALUES (?, 'q', ?)", (tid, at))
        conn.execute("INSERT INTO chatkit_threads (thread_id, created_at, data) VALUES (?, ?, '{}')", (tid, at))
        conn.execute("INSERT INTO chatkit_items (item_id, thread_id, created_at, data) VALUES (?, ?, ?, '{}')",
                     (f"i-{tid}", tid, at))


def _left(conn) -> dict:
    return {t: [r[0] for r in conn.execute(f"SELECT thread_id FROM {t}")]
            for t in ("chat_turns", "chatkit_threads", "chatkit_items")}


def test_purge_removes_only_history_older_than_the_limit(prod):  # noqa: F811
    from edgewatch.retention import purge_chat
    with prod["db"].connect() as conn:
        _seed(conn)
        gone = purge_chat(conn, 90, TODAY)
        left = _left(conn)
    assert gone == {"chat_turns": 1, "chatkit_items": 1, "chatkit_threads": 1}
    assert left == {"chat_turns": ["new"], "chatkit_threads": ["new"], "chatkit_items": ["new"]}


@pytest.mark.parametrize("days", [0, -1])
def test_zero_days_keeps_everything(prod, days):  # noqa: F811
    from edgewatch.retention import purge_chat
    with prod["db"].connect() as conn:
        _seed(conn)
        assert purge_chat(conn, days, TODAY) == {}
        assert len(_left(conn)["chat_turns"]) == 2


def test_openai_keeps_no_copy():
    pytest.importorskip("agents")
    from edgewatch.chat.agent import build_agent
    ms = build_agent(tools={}).model_settings
    assert ms.store is False
    assert "reasoning.encrypted_content" in ms.response_include


def test_daily_purge_step_uses_the_setting(prod, monkeypatch):  # noqa: F811
    import importlib
    import edgewatch.live_jobs as live_jobs
    importlib.reload(live_jobs)
    with prod["db"].connect() as conn:
        _seed(conn)
    monkeypatch.setattr(live_jobs, "settings", dataclasses.replace(live_jobs.settings, chat_retention_days=30))
    assert live_jobs.step_purge_chat() == 3          # the August thread: one turn, one item, one thread
    with prod["db"].connect() as conn:
        assert _left(conn)["chat_turns"] == ["new"]


def test_daily_live_runs_scoring_briefs_then_purge(monkeypatch):
    import edgewatch.live_jobs as live_jobs
    calls = []
    import edgewatch.intel.jobs as intel_jobs
    for name in ("step_score_live", "step_explain_live", "step_purge_chat"):
        monkeypatch.setattr(live_jobs, name, lambda n=name: calls.append(n))
    monkeypatch.setattr(intel_jobs, "daily_intel", lambda: calls.append("daily_intel"))
    live_jobs.daily_live()
    assert calls == ["step_score_live", "step_explain_live", "step_purge_chat", "daily_intel"]
