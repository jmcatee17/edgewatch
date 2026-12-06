"""Edge-device tagging.

A CVE is "edge" when one of the vendors in edge_devices.toml matches and one of
that vendor's product patterns matches. Evidence is tried strongest first:

1. ``cpe``          vendor:product pairs from NVD CPE configurations
2. ``cna_affected`` vendor/product strings the CNA put in the CVE record
3. ``kev``          the KEV catalog's vendorProject / product / name text
4. ``description``  free text, used when NVD hasn't analyzed the CVE yet
                    (common for brand-new CVEs, which is exactly when the
                    live system needs to score them)
"""
from __future__ import annotations

import re
try:
    import tomllib
except ModuleNotFoundError:  # Python 3.10
    import tomli as tomllib
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path

RULES_PATH = Path(__file__).with_name("edge_devices.toml")


def norm_text(s: str | None) -> str:
    """'Adaptive Security Appliance (ASA)' -> 'adaptive_security_appliance_asa'."""
    return re.sub(r"[^a-z0-9]+", "_", (s or "").lower()).strip("_")


def norm_key(s: str | None) -> str:
    """'Palo Alto Networks' -> 'paloaltonetworks'."""
    return re.sub(r"[^a-z0-9]+", "", (s or "").lower())


def _token_regex(patterns: list[str]) -> re.Pattern | None:
    if not patterns:
        return None
    return re.compile("|".join(f"(?:^|_)(?:{p})" for p in patterns))


@dataclass
class ProductRule:
    category: str
    regex: re.Pattern


@dataclass
class VendorRule:
    name: str
    aliases: set[str]
    names_regex: re.Pattern | None
    products: list[ProductRule] = field(default_factory=list)
    exclude: re.Pattern | None = None
    segment: str = "core"

    def match_product(self, product_text: str) -> str | None:
        """Return the category if the normalized product text matches."""
        if not product_text:
            return None
        if self.exclude and self.exclude.search(product_text):
            return None
        for p in self.products:
            if p.regex.search(product_text):
                return p.category
        return None


@dataclass(frozen=True)
class EdgeMatch:
    vendor: str
    category: str
    rule: str  # which evidence matched: cpe | cna_affected | kev | description
    segment: str = "core"  # core | soho


@lru_cache(maxsize=4)
def load_rules(path: str | None = None) -> tuple[str, list[VendorRule]]:
    data = tomllib.loads(Path(path or RULES_PATH).read_text())
    rules = []
    for v in data["vendor"]:
        rules.append(
            VendorRule(
                name=v["name"],
                aliases={norm_key(a) for a in v["aliases"]},
                names_regex=re.compile("|".join(rf"(?:^|_){re.escape(n)}(?:_|$)" for n in v.get("names", [])))
                if v.get("names")
                else None,
                products=[ProductRule(p["category"], _token_regex(p["patterns"])) for p in v["product"]],
                exclude=_token_regex(v.get("exclude", [])),
                segment=v.get("segment", "core"),
            )
        )
    return data.get("version", "unversioned"), rules


def rules_version() -> str:
    return load_rules()[0]


def _vendor_by_key(key: str) -> VendorRule | None:
    k = norm_key(key)
    for r in load_rules()[1]:
        if k in r.aliases:
            return r
    return None


def match_pair(vendor: str, product: str, rule_name: str) -> EdgeMatch | None:
    r = _vendor_by_key(vendor)
    if r is None:
        return None
    cat = r.match_product(norm_text(product))
    return EdgeMatch(r.name, cat, rule_name, r.segment) if cat else None


def match_text(text: str, rule_name: str = "description") -> EdgeMatch | None:
    """Vendor named in the text AND a product pattern for that vendor present."""
    t = norm_text(text)
    if not t:
        return None
    for r in load_rules()[1]:
        if r.names_regex and r.names_regex.search(t):
            cat = r.match_product(t)
            if cat:
                return EdgeMatch(r.name, cat, rule_name, r.segment)
    return None


def classify(
    cpe_pairs: list[tuple[str, str]] | None = None,
    cna_affected: list[tuple[str, str]] | None = None,
    kev: tuple[str, str, str] | None = None,
    description: str | None = None,
) -> EdgeMatch | None:
    """Return the first edge match, trying the strongest evidence first."""
    m = _first_pair_match(cpe_pairs, "cpe") or _first_pair_match(cna_affected, "cna_affected")
    if m is None and kev:
        m = _kev_match(*kev)
    # Description only when there are no structured product facts to go on;
    # if NVD or the CNA listed products and none were edge, trust that over free text.
    if m is None and description and not cpe_pairs and not cna_affected:
        m = match_text(description)
    return m


def _first_pair_match(pairs, rule_name: str) -> EdgeMatch | None:
    return next((m for vendor, product in pairs or [] if (m := match_pair(vendor, product, rule_name))), None)


def _kev_match(vendor_project: str, product: str, extra_text: str) -> EdgeMatch | None:
    m = match_pair(vendor_project, product, "kev")
    if m:
        return m
    # KEV often says "Multiple Products"; fall back to its name/description
    r = _vendor_by_key(vendor_project)
    cat = r.match_product(norm_text(extra_text)) if r else None
    return EdgeMatch(r.name, cat, "kev", r.segment) if cat else None
