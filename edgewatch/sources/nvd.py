"""NVD CVE API 2.0: bulk backfill, incremental updates, and change history.

Docs: https://nvd.nist.gov/developers/vulnerabilities
"""
from __future__ import annotations

import logging
import re
from datetime import datetime, timedelta, timezone
from typing import Iterator

from ..config import settings
from ..http import get_json

log = logging.getLogger(__name__)

CVE_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
HISTORY_URL = "https://services.nvd.nist.gov/rest/json/cvehistory/2.0"
MAX_WINDOW = timedelta(days=120)  # NVD limit for date-range queries
PAGE = 2000

# Fields NVD adds when CISA lists a CVE in KEV. They are the label, so they are
# deliberately never read: labels come only from the KEV feed with its dates.
LEAKY_FIELDS = ("cisaExploitAdd", "cisaActionDue", "cisaRequiredAction", "cisaVulnerabilityName")


def _headers() -> dict:
    return {"apiKey": settings.nvd_api_key} if settings.nvd_api_key else {}


def _fmt(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _windows(start: datetime, end: datetime) -> Iterator[tuple[datetime, datetime]]:
    cur = start
    while cur < end:
        nxt = min(cur + MAX_WINDOW, end)
        yield cur, nxt
        cur = nxt


def _iter_window(params: dict) -> Iterator[dict]:
    start_index = 0
    while True:
        data = get_json(CVE_URL, params={**params, "startIndex": start_index, "resultsPerPage": PAGE},
                        headers=_headers())
        if not data:
            return
        for item in data.get("vulnerabilities", []):
            yield item["cve"]
        start_index += data.get("resultsPerPage", 0)
        if start_index >= data.get("totalResults", 0) or not data.get("resultsPerPage"):
            return


def iter_published(start: datetime, end: datetime) -> Iterator[dict]:
    for a, b in _windows(start, end):
        log.info("NVD published %s .. %s", a.date(), b.date())
        yield from _iter_window({"pubStartDate": _fmt(a), "pubEndDate": _fmt(b)})


def iter_modified(start: datetime, end: datetime) -> Iterator[dict]:
    for a, b in _windows(start, end):
        log.info("NVD modified %s .. %s", a.isoformat(), b.isoformat())
        yield from _iter_window({"lastModStartDate": _fmt(a), "lastModEndDate": _fmt(b)})


def fetch_one(cve_id: str) -> dict | None:
    data = get_json(CVE_URL, params={"cveId": cve_id}, headers=_headers())
    vulns = (data or {}).get("vulnerabilities") or []
    return vulns[0]["cve"] if vulns else None


def fetch_history(cve_id: str) -> list[dict]:
    """All change events for one CVE, oldest first."""
    out, start_index = [], 0
    while True:
        data = get_json(HISTORY_URL, params={"cveId": cve_id, "startIndex": start_index},
                        headers=_headers())
        if not data:
            break
        out.extend(c["change"] for c in data.get("cveChanges", []))
        start_index += data.get("resultsPerPage", 0)
        if start_index >= data.get("totalResults", 0) or not data.get("resultsPerPage"):
            break
    return sorted(out, key=lambda c: c.get("created", ""))


# ---------------------------------------------------------------- parsing

def _iso(ts: str | None) -> str | None:
    if not ts:
        return None
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()


def _pick_cvss(metrics: dict) -> tuple[str | None, float | None, str | None, str | None]:
    """Prefer CVSS v3.1 > v3.0 > v4.0 > v2; within a version prefer NVD's (Primary)."""
    for key, version in (("cvssMetricV31", "3.1"), ("cvssMetricV30", "3.0"),
                         ("cvssMetricV40", "4.0"), ("cvssMetricV2", "2.0")):
        entries = metrics.get(key) or []
        if not entries:
            continue
        entries = sorted(entries, key=lambda m: m.get("type") != "Primary")
        d = entries[0].get("cvssData", {})
        severity = d.get("baseSeverity") or entries[0].get("baseSeverity")
        return version, d.get("baseScore"), d.get("vectorString"), severity
    return None, None, None, None


def _cpe_pairs(configurations: list[dict]) -> list[list[str]]:
    matches = (m for conf in configurations or [] for node in conf.get("nodes", [])
               for m in node.get("cpeMatch", []) if m.get("vulnerable"))
    parts = (m.get("criteria", "").split(":") for m in matches)
    pairs = [(p[3], p[4]) for p in parts if len(p) > 4]
    return [list(pair) for pair in dict.fromkeys(pairs)]   # first occurrence order, no repeats


def parse_cve(cve: dict) -> dict:
    """NVD API 'cve' object -> row dict for the cves table (edge fields filled later)."""
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), None)
    version, score, vector, severity = _pick_cvss(cve.get("metrics", {}))
    cwes = sorted({d["value"] for w in cve.get("weaknesses", []) for d in w.get("description", [])
                   if d.get("lang") == "en" and d.get("value", "").startswith(("CWE-", "NVD-CWE"))})
    return {
        "cve_id": cve["id"],
        "published": _iso(cve.get("published")),
        "last_modified": _iso(cve.get("lastModified")),
        "source": "nvd",
        "vuln_status": cve.get("vulnStatus"),
        "assigner": cve.get("sourceIdentifier"),
        "cpe_pairs": _cpe_pairs(cve.get("configurations", [])),
        "cna_affected": [],
        "description_current": desc,
        "cvss_version": version,
        "cvss_score": score,
        "cvss_vector": vector,
        "cvss_severity": severity,
        "cwe_ids": cwes,
        "references_current": [r["url"] for r in cve.get("references", []) if r.get("url")],
    }


# ---------------------------------------------------------------- snapshots

_VECTOR = re.compile(r"(CVSS:[34]\.\d/\S+|AV:[A-Z]/\S+)")
_CWE = re.compile(r"(CWE-\d+|NVD-CWE-[A-Za-z]+)")


_SETS = ("Added", "Changed")


class _Replay:
    """The record's fields as change events are applied one detail at a time."""

    def __init__(self):
        self.description: str | None = None
        self.refs: list[str] = []
        self.cvss: dict[str, str] = {}
        self.cwes: set[str] = set()

    def apply(self, d: dict) -> None:
        typ = d.get("type", "")
        handler = self._HANDLERS.get("CVSS" if typ.startswith("CVSS V") else typ)
        if handler:
            handler(self, d.get("action"), typ, d.get("newValue") or "", d.get("oldValue") or "")

    def _description(self, action, _typ, new, _old) -> None:
        if action in _SETS:
            self.description = new

    def _reference(self, action, _typ, new, old) -> None:
        if action == "Added" and new and new.split()[0] not in self.refs:
            self.refs.append(new.split()[0])
        elif action == "Removed" and old:
            self.refs = [r for r in self.refs if r != old.split()[0]]

    def _cvss(self, action, typ, new, _old) -> None:
        ver = typ.rsplit("V", 1)[1].strip()  # "CVSS V3.1" -> "3.1"
        m = _VECTOR.search(new)
        if action in _SETS and m:
            self.cvss[ver] = m.group(1)
        elif action == "Removed":
            self.cvss.pop(ver, None)

    def _cwe(self, action, _typ, new, old) -> None:
        m, o = _CWE.search(new), _CWE.search(old)
        if action in _SETS and m:
            if action == "Changed" and o:
                self.cwes.discard(o.group(1))
            self.cwes.add(m.group(1))
        elif action == "Removed" and o:
            self.cwes.discard(o.group(1))

    _HANDLERS = {"Description": _description, "Reference": _reference, "CVSS": _cvss, "CWE": _cwe}

    def result(self, used: int) -> dict:
        version = next((v for v in ("3.1", "3.0", "4.0", "2") if v in self.cvss), None)
        return {
            "description": self.description,
            "reference_urls": self.refs,
            "cvss_version": version,
            "cvss_vector": self.cvss.get(version) if version else None,
            "cwe_ids": sorted(self.cwes),
            "n_changes_used": used,
        }


def _created_by(ch: dict, cutoff: datetime) -> bool:
    created = ch.get("created")
    return bool(created) and datetime.fromisoformat(_iso(created)) <= cutoff


def snapshot_from_history(changes: list[dict], as_of: datetime) -> dict | None:
    """Replay change events created on or before `as_of`.

    Returns description, reference URLs, CVSS vector and CWEs as they stood
    at that moment, or None when no event predates `as_of` (caller falls back).
    """
    cutoff = as_of.astimezone(timezone.utc)
    used = [ch for ch in changes if _created_by(ch, cutoff)]
    if not used:
        return None
    replay = _Replay()
    for d in (d for ch in used for d in ch.get("details", [])):
        replay.apply(d)
    return replay.result(len(used))
