"""The shared modeling dataset. Every model (baselines, encoder, LLM) reads
the same rows and the same day-one facts from here, so comparisons are fair.

One row per CVE in the modeling sample (labels.in_sample = 1). Text and CVSS
come from the publication-day snapshot; when a CVE has no snapshot yet, the
current record is used and `snapshot_source` says so ("none"), so results can
be checked with and without those rows.
"""
from __future__ import annotations

import bisect
import json
import re
import sqlite3
from datetime import date, timedelta

import numpy as np
import pandas as pd

from ..config import settings
from ..edge import norm_key
from .cvss import base_score

SPLITS = ("train", "val", "test", "live")


def load_frame(conn: sqlite3.Connection, window: int | None = None,
               splits: tuple[str, ...] = SPLITS) -> pd.DataFrame:
    window = window or settings.primary_window
    rows = conn.execute(
        f"""
        SELECT l.cve_id, l.published, l.split, l.segment, l.is_edge, l.sample_weight,
               l.label_{window} AS label, l.kev_date_added, l.days_to_kev,
               c.vendor, c.product, c.edge_vendor, c.edge_category, c.cpe_pairs, c.cna_affected,
               c.cvss_score AS cvss_score_current, c.assigner,
               COALESCE(s.description, c.description_current)   AS description,
               COALESCE(s.reference_urls, c.references_current)  AS reference_urls,
               CASE WHEN s.cve_id IS NULL THEN c.cvss_version ELSE s.cvss_version END AS cvss_version,
               CASE WHEN s.cve_id IS NULL THEN c.cvss_vector  ELSE s.cvss_vector  END AS cvss_vector,
               COALESCE(s.cwe_ids, c.cwe_ids)                    AS cwe_ids,
               COALESCE(s.snapshot_source, 'none')               AS snapshot_source,
               e.epss, e.score_date AS epss_date
        FROM labels l
        JOIN cves c ON c.cve_id = l.cve_id
        LEFT JOIN cve_snapshots s ON s.cve_id = l.cve_id
        LEFT JOIN epss_at_publication e ON e.cve_id = l.cve_id
        WHERE l.in_sample = 1 AND l.split IN ({",".join("?" * len(splits))})
        """, splits).fetchall()
    df = pd.DataFrame([dict(r) for r in rows])
    if df.empty:
        return df
    df["published"] = pd.to_datetime(df["published"]).dt.date
    for col in ("reference_urls", "cwe_ids", "cpe_pairs", "cna_affected"):
        df[col] = df[col].map(lambda v: json.loads(v) if v else [])
    df["description"] = df["description"].fillna("")
    for col in ("cvss_vector", "cvss_version", "edge_vendor", "edge_category", "vendor", "product"):
        df[col] = df[col].astype(object).where(df[col].notna(), None)   # NaN -> None
    df["cvss_day1"] = [base_score(v, ver) for v, ver in zip(df["cvss_vector"], df["cvss_version"])]
    # v4-only or missing vectors: fall back to the stored score
    df["cvss_day1"] = df["cvss_day1"].fillna(df["cvss_score_current"])
    df["vendor_key"] = [_vendor_key(r) for r in df.itertuples()]
    _add_vendor_history(conn, df)
    _add_siblings(conn, df)
    df["week"] = [d - timedelta(days=d.weekday()) for d in df["published"]]
    return df.sort_values(["published", "cve_id"]).reset_index(drop=True)


def _vendor_key(r) -> str:
    if r.edge_vendor:
        return norm_key(r.edge_vendor)
    if r.cpe_pairs:
        return norm_key(r.cpe_pairs[0][0])
    if r.cna_affected:
        return norm_key(r.cna_affected[0][0])
    return norm_key(r.vendor) or "unknown"


def _add_vendor_history(conn: sqlite3.Connection, df: pd.DataFrame) -> None:
    """How many KEV entries the vendor had BEFORE this CVE's publication date.

    Strictly earlier dates only, so a CVE's own KEV listing (or any later one)
    can never leak into its features.
    """
    by_vendor: dict[str, list[date]] = {}
    for vp, added in conn.execute("SELECT vendor_project, date_added FROM kev"):
        by_vendor.setdefault(norm_key(vp), []).append(date.fromisoformat(added))
    for dates in by_vendor.values():
        dates.sort()
    prior, prior_365 = [], []
    for key, pub in zip(df["vendor_key"], df["published"]):
        dates = by_vendor.get(key, [])
        n = bisect.bisect_left(dates, pub)                       # added strictly before pub
        n_365 = n - bisect.bisect_left(dates, pub - timedelta(days=365))
        prior.append(n)
        prior_365.append(n_365)
    df["vendor_prior_kev"] = prior
    df["vendor_prior_kev_365d"] = prior_365


AUTH_BYPASS_CWES = {"CWE-287", "CWE-288", "CWE-290", "CWE-294", "CWE-305", "CWE-306", "CWE-862", "CWE-863", "CWE-1390"}
_AUTH_BYPASS_TEXT = re.compile(
    r"authentication bypass|bypass(?:es|ing)? (?:the )?authentication|without (?:valid )?(?:authentication|credentials)"
    r"|unauthenticated[^.]{0,80}(?:gain|obtain|access)[^.]{0,40}(?:admin|privilege|super)|missing authentication", re.I)
SIBLING_DAYS_BEFORE, SIBLING_DAYS_AFTER = 7, 1   # after = the same 1-day grace as the snapshots


def is_auth_bypass(description: str | None, cwes) -> bool:
    return bool(set(cwes or []) & AUTH_BYPASS_CWES) or bool(_AUTH_BYPASS_TEXT.search(description or ""))


def _add_siblings(conn: sqlite3.Connection, df: pd.DataFrame) -> None:
    """Other CVEs from the same vendor published around the same time.

    Exploited edge bugs often come in pairs: a post-authentication flaw that looks
    minor alone, published with an authentication bypass that makes it reachable
    (PAN-OS 2025-0108/0111, Ivanti EPMM 2025-4427/4428, Ivanti CSA 2024-8963/9379).
    Counts CVEs of the same vendor published from 7 days before to 1 day after,
    which is all known when the CVE is scored (publication + 1 day). Uses every CVE
    in the database, not just the modeling sample.
    """
    by_vendor = _vendor_timeline(conn)
    dates = {k: [x[0] for x in v] for k, v in by_vendor.items()}
    sibs = [_siblings(by_vendor.get(key, []), dates.get(key, []), cid, pub)
            for cid, key, pub in zip(df["cve_id"], df["vendor_key"], df["published"])]
    df["sib_vendor_n"] = [len(s) for s in sibs]
    df["sib_auth_bypass_n"] = [sum(x[2] for x in s) for s in sibs]
    df["self_auth_bypass"] = [int(is_auth_bypass(desc, cwes)) for desc, cwes in zip(df["description"], df["cwe_ids"])]


def _vendor_timeline(conn: sqlite3.Connection) -> dict[str, list[tuple[date, str, bool]]]:
    """Every CVE in the database by vendor key, sorted: (published date, id, is auth bypass)."""
    by_vendor: dict[str, list[tuple[date, str, bool]]] = {}
    for cid, pub, ev, vendor, cwes, desc in conn.execute(
            "SELECT cve_id, substr(published, 1, 10), edge_vendor, vendor, cwe_ids, description_current FROM cves"):
        key = norm_key(ev or vendor)
        if key:
            by_vendor.setdefault(key, []).append(
                (date.fromisoformat(pub), cid, is_auth_bypass(desc, json.loads(cwes) if cwes else [])))
    for v in by_vendor.values():
        v.sort()
    return by_vendor


def _siblings(timeline: list, dates: list, cid: str, pub: date) -> list:
    lo = bisect.bisect_left(dates, pub - timedelta(days=SIBLING_DAYS_BEFORE))
    hi = bisect.bisect_right(dates, pub + timedelta(days=SIBLING_DAYS_AFTER))
    return [x for x in timeline[lo:hi] if x[1] != cid]


def sampling_probs(labels: np.ndarray, weights: np.ndarray, pos_share: float) -> np.ndarray:
    """Draw probabilities for class-balanced training: exploited CVEs make up
    `pos_share` of draws; within each class, rows are drawn by sample weight."""
    y, w = np.asarray(labels, float), np.asarray(weights, float)
    p = np.where(y == 1, pos_share * w / w[y == 1].sum(), (1 - pos_share) * w / w[y == 0].sum())
    return p / p.sum()


def prior_shift(labels: np.ndarray, weights: np.ndarray, pos_share: float) -> float:
    """Log-odds correction that undoes oversampling to `pos_share` (see ARCHITECTURE.md 11.5)."""
    y, w = np.asarray(labels, float), np.asarray(weights, float)
    true_rate = w[y == 1].sum() / w.sum()
    logit = lambda p: np.log(p / (1 - p))  # noqa: E731
    return float(logit(true_rate) - logit(pos_share))


def fit_dev_split(train: pd.DataFrame, dev_months: int = 3, train_from: str | None = None,
                  limit: int | None = None, seed: int = 0) -> tuple[pd.DataFrame, pd.DataFrame]:
    """Shared by the text models: labeled train rows, optionally from a date and/or
    a smoke-test subset, split into a fit part and a dev slice (the last `dev_months`).
    Model choices (epoch, checkpoint) are made on dev, never on validation."""
    train = train[train["label"].notna()].copy()
    if train_from:
        train = train[train["published"] >= pd.Timestamp(train_from).date()]
    if limit:   # quick smoke runs: keep every positive, sample negatives
        pos, neg = train[train.label == 1], train[train.label == 0]
        train = pd.concat([pos, neg.sample(min(len(neg), max(limit - len(pos), 0)), random_state=seed)])
    cutoff = max(train["published"]) - timedelta(days=int(dev_months * 30.44))
    fit_df, dev_df = train[train["published"] <= cutoff], train[train["published"] > cutoff]
    if fit_df["label"].sum() == 0 or dev_df["label"].sum() == 0:
        raise RuntimeError("need positives in both the fit and dev slices; widen dev_months or train_from")
    return fit_df, dev_df


def coverage(df: pd.DataFrame) -> dict:
    """How much of the data uses true day-one snapshots (reported with every run)."""
    out = {}
    for split, g in df.groupby("split"):
        out[split] = {
            "rows": int(len(g)),
            "snapshot_share": round(float((g["snapshot_source"] != "none").mean()), 4),
            "history_share": round(float((g["snapshot_source"] == "nvd_history").mean()), 4),
            # rows whose text is the CNA's record (no NVD history before Nov 2023)
            "cna_share": round(float(g["snapshot_source"].isin(["cna_record", "nvd_history_cna_desc"]).mean()), 4),
            # rows still on today's NVD record: the leak-prone ones
            "current_share": round(float(g["snapshot_source"].isin(["current_fallback", "nvd_history_desc_current", "none"]).mean()), 4),
            "epss_share_core": round(float(g.loc[g.segment == "core", "epss"].notna().mean()), 4)
            if (g.segment == "core").any() else None,
        }
    return out
