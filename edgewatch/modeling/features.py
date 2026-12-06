"""Tabular features for the gradient-boosting baseline.

Only day-one facts: CVSS parts, weakness type, vendor/device class, the vendor's
KEV history before publication, references and description keywords.
EPSS is deliberately NOT a feature: it is the competitor being measured.
"""
from __future__ import annotations

import re

import numpy as np
import pandas as pd

from .cvss import parse_vector

KEYWORDS = {
    "kw_rce": r"remote code execution|execute arbitrary (code|commands)|code execution",
    "kw_unauth": r"unauthenticated|without authentication|no authentication|pre-auth",
    "kw_auth_bypass": r"authentication bypass|bypass (the )?authentication|bypass authentication",
    "kw_cmd_injection": r"command injection|os command|inject(ion of)? (arbitrary )?commands",
    "kw_sqli": r"sql injection",
    "kw_path_traversal": r"path traversal|directory traversal|\.\./",
    "kw_deserialization": r"deserializ",
    "kw_memory": r"buffer overflow|heap overflow|stack overflow|out-of-bounds write|use[- ]after[- ]free|memory corruption",
    "kw_ssrf": r"server-side request forgery|ssrf",
    "kw_xss": r"cross-site scripting|xss",
    "kw_dos": r"denial of service|denial-of-service|crash",
    "kw_local": r"\blocal (user|attacker)|locally authenticated|physical access",
    "kw_privileged": r"administrator privileges|admin(istrative)? (credentials|access)|high privileges",
    "kw_exploited": r"exploited in the wild|actively exploited|aware of (limited )?(exploitation|attacks|reports)|has been exploited",
    "kw_web_ui": r"web (ui|interface|management)|management interface|http(s)? request",
    "kw_vpn": r"\bvpn\b|ssl-vpn|sslvpn|globalprotect",
}
_KW = {k: re.compile(v, re.I) for k, v in KEYWORDS.items()}
_EXPLOIT_REF = re.compile(r"exploit-db|packetstorm|/poc|poc[-_]|proof[-_ ]of[-_ ]concept|/exploit", re.I)

CVSS_METRICS = {"AV": "NALP", "AC": "LH", "PR": "NLH", "UI": "NR", "S": "UC", "C": "HLN", "I": "HLN", "A": "HLN"}
CATEGORIES = ("firewall_vpn", "remote_access", "router", "adc_gateway", "email_gateway", "edge_mgmt")


class FeatureBuilder:
    """Fit on the training split (to learn which CWEs are common), then transform any split."""

    def __init__(self, top_cwes: int = 30):
        self.top_cwes = top_cwes
        self.cwes: list[str] = []
        self.columns: list[str] = []

    def fit(self, df: pd.DataFrame) -> "FeatureBuilder":
        counts = pd.Series([c for cs in df["cwe_ids"] for c in cs]).value_counts()
        self.cwes = [c for c in counts.index if c.startswith("CWE-")][: self.top_cwes]
        self.columns = list(self._raw(df.head(1)).columns)
        return self

    def transform(self, df: pd.DataFrame) -> pd.DataFrame:
        return self._raw(df).reindex(columns=self.columns, fill_value=0)

    def _raw(self, df: pd.DataFrame) -> pd.DataFrame:
        f = pd.DataFrame(index=df.index)
        _cvss_columns(f, df)
        self._cwe_columns(f, df)
        _device_columns(f, df)
        _text_columns(f, df)
        return f

    def _cwe_columns(self, f: pd.DataFrame, df: pd.DataFrame) -> None:
        for c in self.cwes:
            f[f"cwe_{c}"] = [int(c in cs) for cs in df["cwe_ids"]]
        f["cwe_none"] = [int(not any(c.startswith("CWE-") for c in cs)) for cs in df["cwe_ids"]]


# Column order matters: a fitted builder reindexes every split to its training columns.

def _cvss_columns(f: pd.DataFrame, df: pd.DataFrame) -> None:
    f["cvss"] = df["cvss_day1"].astype(float).fillna(-1)
    parsed = [parse_vector(v) for v in df["cvss_vector"]]
    for metric, values in CVSS_METRICS.items():
        for v in values:
            f[f"cvss_{metric}_{v}"] = [int(p.get(metric) == v) for p in parsed]
    f["cvss_missing"] = [int(not p) for p in parsed]


def _device_columns(f: pd.DataFrame, df: pd.DataFrame) -> None:
    f["is_edge"] = df["is_edge"].astype(int)
    f["seg_core"] = (df["segment"] == "core").astype(int)
    f["seg_soho"] = (df["segment"] == "soho").astype(int)
    for cat in CATEGORIES:
        f[f"cat_{cat}"] = (df["edge_category"] == cat).astype(int)
    f["vendor_prior_kev"] = np.log1p(df["vendor_prior_kev"].astype(float))
    f["vendor_prior_kev_365d"] = np.log1p(df["vendor_prior_kev_365d"].astype(float))


def _text_columns(f: pd.DataFrame, df: pd.DataFrame) -> None:
    f["n_refs"] = [len(r) for r in df["reference_urls"]]
    f["has_exploit_ref"] = [int(any(_EXPLOIT_REF.search(u) for u in r)) for r in df["reference_urls"]]
    f["desc_len"] = np.log1p(df["description"].fillna("").str.len())
    for k, rx in _KW.items():
        f[k] = [int(bool(rx.search(d))) for d in df["description"]]
