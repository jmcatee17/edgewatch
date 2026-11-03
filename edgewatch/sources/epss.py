"""FIRST EPSS scores as they stood shortly after each CVE was published.

Week 2 compares the model with EPSS, and the comparison is only fair against
the score EPSS gave at the time, not today's (which already knows the outcome).
Docs: https://www.first.org/epss/api
"""
from __future__ import annotations

from datetime import date

import logging

from ..http import ClientError, get_json

log = logging.getLogger(__name__)

URL = "https://api.first.org/data/v1/epss"
BATCH = 50  # keeps the URL well under the API's length limit

# EPSS model generations by release date
MODEL_VERSIONS = (
    (date(2025, 3, 17), "v4"),
    (date(2023, 3, 7), "v3"),
    (date(2022, 2, 4), "v2"),
    (date(2021, 4, 14), "v1"),
)


def model_version(d: date) -> str | None:
    return next((v for start, v in MODEL_VERSIONS if d >= start), None)


_stats = {"ok": 0, "single_failures": 0}


def _query(chunk: list[str], on: date, out: dict) -> None:
    """Query one batch; if the API rejects it (422), split it in half until the
    offending CVE is isolated, then skip just that one."""
    try:
        data = get_json(URL, params={"cve": ",".join(chunk), "date": on.isoformat()})
    except ClientError as exc:
        if len(chunk) == 1:
            _stats["single_failures"] += 1
            log.debug("EPSS skipped %s on %s: %s", chunk[0], on, exc)
            # Every single-CVE query failing means the request itself is wrong,
            # not one bad CVE: stop and show the API's own message.
            if _stats["single_failures"] >= 5 and _stats["ok"] == 0:
                raise RuntimeError(f"EPSS API rejects every request; last answer: {exc}") from exc
            return
        if len(chunk) == BATCH:  # log the API's reason once per batch, not per split
            log.info("EPSS rejected a batch for %s (%s); splitting", on, exc.body[:160].strip())
        mid = len(chunk) // 2
        _query(chunk[:mid], on, out)
        _query(chunk[mid:], on, out)
        return
    _stats["ok"] += 1
    for row in (data or {}).get("data", []):
        out[row["cve"]] = (float(row["epss"]), float(row.get("percentile") or 0))


def fetch_scores(cve_ids: list[str], on: date) -> dict[str, tuple[float, float]]:
    """{cve_id: (epss, percentile)} for the given date. Missing CVEs are omitted."""
    out: dict[str, tuple[float, float]] = {}
    for i in range(0, len(cve_ids), BATCH):
        _query(cve_ids[i:i + BATCH], on, out)
    return out
