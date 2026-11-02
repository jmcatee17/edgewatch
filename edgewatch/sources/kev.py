"""CISA Known Exploited Vulnerabilities catalog."""
from __future__ import annotations

import logging

from ..http import get_json

log = logging.getLogger(__name__)

URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    # Official CISA mirror on GitHub; used if cisa.gov is unreachable.
    "https://raw.githubusercontent.com/cisagov/kev-data/main/known_exploited_vulnerabilities.json",
)


def fetch_catalog() -> dict:
    last_exc = None
    for url in URLS:
        try:
            data = get_json(url, retries=3)
            if data and data.get("vulnerabilities"):
                log.info("KEV %s: %d entries from %s", data.get("catalogVersion"), len(data["vulnerabilities"]), url)
                return data
        except Exception as exc:  # try the mirror
            last_exc = exc
            log.warning("KEV fetch failed from %s: %s", url, exc)
    raise RuntimeError(f"could not fetch the KEV catalog: {last_exc}")


def parse_entries(catalog: dict) -> list[dict]:
    version = catalog.get("catalogVersion")
    return [
        {
            "cve_id": v["cveID"].strip(),
            "vendor_project": v.get("vendorProject"),
            "product": v.get("product"),
            "vulnerability_name": v.get("vulnerabilityName"),
            "date_added": v["dateAdded"],
            "short_description": v.get("shortDescription"),
            "required_action": v.get("requiredAction"),
            "due_date": v.get("dueDate"),
            "known_ransomware": v.get("knownRansomwareCampaignUse"),
            "cwes": v.get("cwes") or [],
            "notes": v.get("notes"),
            "catalog_version": version,
        }
        for v in catalog["vulnerabilities"]
    ]
