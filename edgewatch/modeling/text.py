"""One text rendering of a CVE's day-one facts, shared by the encoder and the LLM.

Only publication-day information goes in: the snapshot's description, CVSS
vector, weakness IDs and reference domains, plus the vendor's KEV history
strictly before publication. Never EPSS, never the label.

Example:

    Vendor: Fortinet | Product: fortios | Device: firewall / VPN (enterprise edge)
    CVSS 3.1 9.8 critical: network attack, low complexity, no privileges, no user interaction, ...
    Weakness: CWE-787 out-of-bounds write
    Vendor exploitation history: 27 earlier KEV entries, 6 in the past year
    References: fortiguard.com
    Description: A heap-based buffer overflow in FortiOS SSL-VPN may allow a remote ...
"""
from __future__ import annotations

import math
from urllib.parse import urlparse

from .cvss import parse_vector

CATEGORY = {
    "firewall_vpn": "firewall / VPN", "remote_access": "remote access gateway", "router": "router",
    "adc_gateway": "application delivery controller / gateway", "email_gateway": "email security gateway",
    "edge_mgmt": "edge management plane",
}
SEGMENT = {"core": "enterprise edge", "soho": "consumer router", "non_edge": "not an edge device"}

# Common weakness names, so the text says what CWE-78 means.
CWE_NAMES = {
    "CWE-20": "improper input validation", "CWE-22": "path traversal", "CWE-77": "command injection",
    "CWE-78": "OS command injection", "CWE-79": "cross-site scripting", "CWE-89": "SQL injection",
    "CWE-94": "code injection", "CWE-119": "memory buffer error", "CWE-120": "classic buffer overflow",
    "CWE-121": "stack-based buffer overflow", "CWE-122": "heap-based buffer overflow",
    "CWE-125": "out-of-bounds read", "CWE-190": "integer overflow", "CWE-200": "information exposure",
    "CWE-269": "improper privilege management", "CWE-276": "incorrect default permissions",
    "CWE-284": "improper access control", "CWE-285": "improper authorization",
    "CWE-287": "improper authentication", "CWE-288": "authentication bypass by alternate path",
    "CWE-290": "authentication bypass by spoofing", "CWE-306": "missing authentication for critical function",
    "CWE-352": "cross-site request forgery", "CWE-362": "race condition", "CWE-400": "uncontrolled resource consumption",
    "CWE-416": "use after free", "CWE-434": "unrestricted file upload", "CWE-476": "NULL pointer dereference",
    "CWE-502": "deserialization of untrusted data", "CWE-611": "XML external entity",
    "CWE-639": "authorization bypass through user-controlled key", "CWE-668": "exposure of resource",
    "CWE-787": "out-of-bounds write", "CWE-798": "hard-coded credentials", "CWE-862": "missing authorization",
    "CWE-863": "incorrect authorization", "CWE-918": "server-side request forgery",
    "CWE-1321": "prototype pollution",
}

_CVSS_WORDS = {
    "AV": {"N": "network attack", "A": "adjacent network", "L": "local access", "P": "physical access"},
    "AC": {"L": "low complexity", "H": "high complexity"},
    "PR": {"N": "no privileges", "L": "low privileges", "H": "high privileges"},
    "UI": {"N": "no user interaction", "R": "user interaction required"},
    "S": {"U": "scope unchanged", "C": "scope changed"},
}
_IMPACT = {"H": "high", "L": "low", "N": "none"}


def _severity(score) -> str:
    if score is None or (isinstance(score, float) and math.isnan(score)):
        return ""
    return ("critical" if score >= 9 else "high" if score >= 7 else "medium" if score >= 4
            else "low" if score > 0 else "none")


def _cvss_head(version, score) -> str:
    shown = "" if score is None or score != score else f"{score:.1f}"
    return " ".join(f"CVSS {version or ''} {shown} {_severity(score)}".split())


def _cvss_parts(m: dict) -> list[str]:
    parts = [_CVSS_WORDS[k][m[k]] for k in ("AV", "AC", "PR", "UI", "S") if m.get(k) in _CVSS_WORDS[k]]
    if all(k in m for k in ("C", "I", "A")):
        parts.append("impact confidentiality/integrity/availability "
                     + "/".join(_IMPACT.get(m[k], m[k]) for k in ("C", "I", "A")))
    return parts


def cvss_text(vector, version, score) -> str:
    m = parse_vector(vector)
    if not m:
        return "CVSS: not provided"
    return _cvss_head(version, score) + ": " + ", ".join(_cvss_parts(m))


def _domains(urls, limit: int = 6) -> str:
    seen = []
    for u in urls or []:
        host = (urlparse(u).hostname or "").removeprefix("www.")
        if host and host not in seen:
            seen.append(host)
    return ", ".join(seen[:limit]) or "none"


def _trim(text: str, limit: int | None) -> str:
    return text if not limit or len(text) <= limit else text[:limit].rsplit(" ", 1)[0] + " ..."


def build_text(row, max_desc_chars: int | None = None) -> str:
    """`row` is a row of modeling.data.load_frame (dict-like or namedtuple).
    `max_desc_chars` trims very long descriptions (the LLM's context budget)."""
    get = row.get if hasattr(row, "get") else (lambda k, d=None: getattr(row, k, d))
    vendor = get("edge_vendor") or get("vendor") or "unknown"
    product = get("product") or "unknown"
    return "\n".join([
        f"Vendor: {vendor} | Product: {product} | Device: {_device(get)}",
        cvss_text(get("cvss_vector"), get("cvss_version"), get("cvss_day1")),
        f"Weakness: {_weakness(get('cwe_ids'))}",
        f"Vendor exploitation history: {_history(get)}",
        f"References: {_domains(get('reference_urls'))}",
        f"Description: {_trim((get('description') or '').strip(), max_desc_chars)}",
    ])


def _device(get) -> str:
    segment = get("segment") or "non_edge"
    device = CATEGORY.get(get("edge_category") or "", "")
    return f"{device} ({SEGMENT[segment]})" if device else SEGMENT.get(segment, segment)


def _weakness(cwe_ids) -> str:
    cwes = [c for c in (cwe_ids or []) if c.startswith("CWE-")]
    return "; ".join(f"{c} {CWE_NAMES[c]}" if c in CWE_NAMES else c for c in cwes[:3]) or "not provided"


def _history(get) -> str:
    prior, recent = int(get("vendor_prior_kev") or 0), int(get("vendor_prior_kev_365d") or 0)
    return f"{prior} earlier KEV entries, {recent} in the past year" if prior else "no earlier KEV entries"
