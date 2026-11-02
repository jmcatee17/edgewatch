"""FIRST EPSS scores as they stood shortly after each CVE was published.

Week 2 compares the model with EPSS, and the comparison is only fair against
the score EPSS gave at the time, not today's (which already knows the outcome).
Docs: https://www.first.org/epss/api
"""
from __future__ import annotations

from datetime import date

from ..http import get_json

URL = "https://api.first.org/data/v1/epss"
BATCH = 100

# EPSS model generations by release date
MODEL_VERSIONS = (
    (date(2025, 3, 17), "v4"),
    (date(2023, 3, 7), "v3"),
    (date(2022, 2, 4), "v2"),
    (date(2021, 4, 14), "v1"),
)


def model_version(d: date) -> str | None:
    return next((v for start, v in MODEL_VERSIONS if d >= start), None)


def fetch_scores(cve_ids: list[str], on: date) -> dict[str, tuple[float, float]]:
    """{cve_id: (epss, percentile)} for the given date. Missing CVEs are omitted."""
    out: dict[str, tuple[float, float]] = {}
    for i in range(0, len(cve_ids), BATCH):
        chunk = cve_ids[i:i + BATCH]
        data = get_json(URL, params={"cve": ",".join(chunk), "date": on.isoformat()})
        for row in (data or {}).get("data", []):
            out[row["cve"]] = (float(row["epss"]), float(row.get("percentile") or 0))
    return out
