"""Part 3 steps in the daily job (live_jobs.daily_live calls daily_intel last).

    step_advisories  fetch vendor advisories not fetched yet (live CVEs first), then read the new
                     pages. Fetching daily is what builds dated day-one copies: a page fetched within
                     days of publication is the only kind a ranking feature could ever use.
    step_weekly      write the last full week's summary if it is not stored yet

Both need OPENAI_API_KEY for the reading and writing; without it they are skipped. A failure is
recorded in pipeline_runs (System health) and does not stop the rest of the daily job.
"""
from __future__ import annotations

import logging
import os

from ..db import connect, track_run

log = logging.getLogger(__name__)
DAILY_FETCH_LIMIT = 60       # pages fetched per day (robots.txt delays make each one slow)


def _has_key() -> bool:
    return bool(os.environ.get("OPENAI_API_KEY"))


def step_advisories(fetch_limit: int = DAILY_FETCH_LIMIT) -> int:
    from ..sources.advisories import fetch_advisories
    from . import advisories
    with track_run("advisories") as res:
        fetched = fetch_advisories(limit=fetch_limit)
        read = advisories.extract() if _has_key() else {"read": 0, "cost_usd": 0.0}
        res["records"] = read["read"]
        res["message"] = f"fetched {fetched['attempted']} {fetched['by_status']}; read {read['read']} (${read['cost_usd']})"
    return res["records"]


def step_weekly() -> str | None:
    from . import weekly
    start = weekly.last_full_week()
    with connect(readonly=True) as conn:
        if weekly.exists(conn, start):
            return None
    with track_run("weekly") as res:
        out = weekly.write(start)
        res["records"] = 1
        res["message"] = f"{out['week']}: {'checked' if out['checks']['ok'] else 'unsupported claims marked'}"
    return out["week"]


def daily_intel() -> None:
    if not _has_key():
        log.info("advisories and weekly summary: OPENAI_API_KEY not set, skipped")
        return
    for step in (step_advisories, step_weekly):
        try:
            step()
        except Exception as e:  # noqa: BLE001 - recorded by track_run; the daily job carries on
            log.warning("%s failed: %s", step.__name__, e)
