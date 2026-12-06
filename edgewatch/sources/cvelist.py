"""CVE Program records (cvelistV5 on GitHub).

Used to fill gaps: KEV entries for CVEs outside the NVD backfill range, or CVEs
NVD hasn't returned. Only the CNA container is read; the CISA ADP container
carries KEV/exploitation notes and would leak the label.
"""
from __future__ import annotations

import re

from ..http import get_json

RAW = "https://raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/{year}/{bucket}/{cve}.json"


def record_url(cve_id: str) -> str:
    _, year, num = cve_id.split("-")
    bucket = f"{num[:-3]}xxx" if len(num) > 3 else "0xxx"
    return RAW.format(year=year, bucket=bucket, cve=cve_id)


def fetch_record(cve_id: str) -> dict | None:
    return get_json(record_url(cve_id), retries=3, timeout=30)


def _iso(ts: str | None) -> str | None:
    if not ts:
        return None
    from datetime import datetime, timezone
    dt = datetime.fromisoformat(ts.replace("Z", "+00:00"))
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat()


_CVSS_KEYS = (("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV4_0", "4.0"), ("cvssV2_0", "2.0"))


def _pick_cvss(metrics: list[dict]) -> tuple:
    """First metric block's highest CVSS version: (version, score, vector, severity)."""
    for m in metrics:
        hit = next(((key, ver) for key, ver in _CVSS_KEYS if key in m), None)
        if hit:
            d = m[hit[0]]
            return hit[1], d.get("baseScore"), d.get("vectorString"), d.get("baseSeverity")
    return None, None, None, None


def _cwe_of(d: dict) -> str | None:
    if d.get("cweId"):
        return d["cweId"]
    m = re.search(r"CWE-\d+", d.get("description", ""))
    return m.group(0) if m else None


def _affected(cna: dict) -> list[list[str]]:
    return [[a.get("vendor", ""), a.get("product", "")] for a in cna.get("affected", [])
            if a.get("vendor") or a.get("product")]


def _english(descriptions: list[dict]) -> str | None:
    return next((d["value"] for d in descriptions if d.get("lang", "").startswith("en")), None)


def _cna_fields(cna: dict) -> dict:
    """Description, CVSS, CWEs, products and references from the CNA container."""
    version, score, vector, severity = _pick_cvss(cna.get("metrics", []))
    found = (_cwe_of(d) for pt in cna.get("problemTypes", []) for d in pt.get("descriptions", []))
    return {
        "cna_affected": _affected(cna),
        "description_current": _english(cna.get("descriptions", [])),
        "cvss_version": version,
        "cvss_score": score,
        "cvss_vector": vector,
        "cvss_severity": severity,
        "cwe_ids": sorted({c for c in found if c}),
        "references_current": [r["url"] for r in cna.get("references", []) if r.get("url")],
    }


def parse_record(rec: dict) -> dict | None:
    meta = rec.get("cveMetadata", {})
    if meta.get("state") != "PUBLISHED":
        return None
    return {
        "cve_id": meta["cveId"],
        "published": _iso(meta.get("datePublished")),
        "last_modified": _iso(meta.get("dateUpdated")),
        "source": "cvelist",
        "vuln_status": "Published",
        "assigner": meta.get("assignerShortName"),
        "cpe_pairs": [],
        **_cna_fields(rec.get("containers", {}).get("cna", {})),
    }
