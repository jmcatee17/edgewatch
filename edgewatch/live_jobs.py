"""The jobs that run after the data refresh: live scoring, briefs and chat-history purge.

    step_score_live    score new live CVEs with the frozen models, then check their weights
    step_explain_live  briefs for newly flagged live CVEs (needs mlx-lm)
    step_purge_chat    delete chat history past its retention limit (retention.py)
    daily_live         those three in order, then Part 3 (intel/jobs.py: advisories, weekly summary);
                       the end of pipeline.daily

Split out of pipeline.py to keep its fan-out within the Topos limit.
"""
from __future__ import annotations

import logging

from .config import settings
from .db import connect, track_run

log = logging.getLogger(__name__)


def step_score_live() -> int:
    """Score new live CVEs with the frozen active/shadow models (skipped until a freeze)."""
    from . import production
    from .health import check_integrity
    with connect(readonly=True) as conn:
        if not production.frozen(conn):
            log.info("score_live: nothing frozen yet, skipped")
            return 0
    with track_run("score_live") as res:
        counts = production.score_live()
        res["records"] = sum(counts.values())
        res["message"] = ", ".join(f"run #{k}: {v}" for k, v in counts.items())
        problems = check_integrity()
        if problems:
            raise RuntimeError("frozen weights changed: " + "; ".join(problems))
    return res["records"]


def step_explain_live() -> int:
    """Briefs for newly flagged live CVEs. Needs mlx-lm (Apple silicon); skipped otherwise."""
    from . import production
    try:
        import mlx_lm  # noqa: F401
    except ImportError:
        log.info("explain_live: mlx-lm not installed, skipped")
        return 0
    with track_run("explain_live") as res:
        res["records"] = production.explain_live()
    return res["records"]


def step_purge_chat() -> int:
    """Delete chat history older than settings.chat_retention_days (see retention.py)."""
    from .retention import purge_chat
    with track_run("purge_chat") as res, connect() as conn:
        res["records"] = sum(purge_chat(conn, settings.chat_retention_days).values())
    return res["records"]


def daily_live() -> None:
    from .intel.jobs import daily_intel
    step_score_live()
    step_explain_live()
    step_purge_chat()
    daily_intel()
