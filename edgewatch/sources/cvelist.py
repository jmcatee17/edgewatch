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


def parse_record(rec: dict) -> dict | None:
    meta = rec.get("cveMetadata", {})
    if meta.get("state") != "PUBLISHED":
        return None
    cna = rec.get("containers", {}).get("cna", {})
    desc = next((d["value"] for d in cna.get("descriptions", []) if d.get("lang", "").startswith("en")), None)

    version = score = vector = severity = None
    for m in cna.get("metrics", []):
        for key, ver in (("cvssV3_1", "3.1"), ("cvssV3_0", "3.0"), ("cvssV4_0", "4.0"), ("cvssV2_0", "2.0")):
            if key in m:
                d = m[key]
                version, score, vector, severity = ver, d.get("baseScore"), d.get("vectorString"), d.get("baseSeverity")
                break
        if version:
            break

    cwes = sorted({d.get("cweId") or m.group(0)
                   for pt in cna.get("problemTypes", []) for d in pt.get("descriptions", [])
                   if (d.get("cweId") or (m := re.search(r"CWE-\d+", d.get("description", ""))))})
    affected = [[a.get("vendor", ""), a.get("product", "")] for a in cna.get("affected", [])
                if a.get("vendor") or a.get("product")]
    return {
        "cve_id": meta["cveId"],
        "published": _iso(meta.get("datePublished")),
        "last_modified": _iso(meta.get("dateUpdated")),
        "source": "cvelist",
        "vuln_status": "Published",
        "assigner": meta.get("assignerShortName"),
        "cpe_pairs": [],
        "cna_affected": affected,
        "description_current": desc,
        "cvss_version": version,
        "cvss_score": score,
        "cvss_vector": vector,
        "cvss_severity": severity,
        "cwe_ids": cwes,
        "references_current": [r["url"] for r in cna.get("references", []) if r.get("url")],
    }
