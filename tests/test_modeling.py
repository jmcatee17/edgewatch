"""Tests for the scoring code and baselines: a metric bug would silently change
which model wins, so these pin the behavior down."""
from datetime import date, timedelta

import numpy as np
import pandas as pd
import pytest

from edgewatch.modeling import metrics as M
from edgewatch.modeling.cvss import base_score, score_v2, score_v3


# ------------------------------------------------------------------ CVSS

@pytest.mark.parametrize("vector,expected", [
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", 9.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", 10.0),
    ("CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 8.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:C/C:L/I:L/A:N", 6.1),   # classic reflected XSS
    ("CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H", 7.8),
    ("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N", 0.0),
])
def test_cvss_v3(vector, expected):
    assert score_v3(vector) == expected


def test_cvss_v2_and_dispatch():
    assert score_v2("AV:N/AC:L/Au:N/C:C/I:C/A:C") == 10.0
    assert score_v2("AV:N/AC:L/Au:N/C:P/I:P/A:P") == 7.5
    assert base_score("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", "4.0") is None
    assert base_score(None, None) is None


# ------------------------------------------------------------------ ranking metrics

def test_recall_at_budget_perfect_and_random():
    y = np.array([1, 1] + [0] * 18)
    perfect = np.linspace(1, 0, 20)
    assert M.recall_at_budget(perfect, y, 0.10) == (1.0, 1.0)      # top 2 of 20 = both positives
    flat = np.ones(20)                                              # all tied: random-pick expectation
    r, p = M.recall_at_budget(flat, y, 0.10)
    assert r == pytest.approx(0.10) and p == pytest.approx(0.10)


def test_ties_are_split_fairly():
    # 4 CVEs tied at the top, 1 of them exploited; budget takes 2 of the 4
    s = np.array([9.8, 9.8, 9.8, 9.8, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5, 5])
    y = np.array([1, 0, 0, 0] + [0] * 16)
    r, _ = M.recall_at_budget(s, y, 0.10)
    assert r == pytest.approx(0.5)


def test_average_precision():
    y = np.array([1, 0, 1, 0])
    assert M.average_precision(np.array([4, 3, 2, 1]), y) == pytest.approx((1 / 1 + 2 / 3) / 2)
    assert M.average_precision(np.ones(4), np.zeros(4)) is None


def test_calibration_only_for_probabilities():
    assert M.calibration(np.array([9.8, 5.0]), np.array([1, 0])) is None
    c = M.calibration(np.array([0.1, 0.1, 0.9, 0.9]), np.array([0, 0, 1, 1]), bins=2)
    assert c["brier"] == pytest.approx(0.01)


def _frame(n=60, pos_idx=(0, 1, 2)):
    start = date(2025, 1, 6)
    pub = [start + timedelta(days=i % 50) for i in range(n)]
    lab = [1.0 if i in pos_idx else 0.0 for i in range(n)]
    kev = [str(p + timedelta(days=10)) if y else None for p, y in zip(pub, lab)]
    df = pd.DataFrame({"cve_id": [f"CVE-{i}" for i in range(n)], "published": pub, "label": lab,
                       "kev_date_added": kev, "segment": ["core"] * n})
    df["week"] = [d - timedelta(days=d.weekday()) for d in df["published"]]
    return df


def test_evaluate_and_lead_time():
    df = _frame()
    scores = np.array([0.9, 0.8, 0.7] + [0.1] * 57)
    m = M.evaluate(df, scores, probabilistic=True)
    assert m["positives"] == 3 and m["recall_at_10pct"] == 1.0
    assert m["lead"]["caught"] == 3 and m["lead"]["median_days_warning"] == 9   # KEV +10d, flagged +1d
    assert m["ci"]["recall_at_10pct"][1] == pytest.approx(1.0)


def test_evaluate_ignores_non_core_and_open_windows():
    df = _frame()
    df.loc[3:9, "segment"] = "soho"
    df.loc[10:12, "label"] = np.nan
    m = M.evaluate(df, np.zeros(len(df)), with_ci=False)
    assert m["n"] == 60 - 7 - 3


def test_unscored_rows_rank_last():
    df = _frame()
    scores = np.full(len(df), np.nan)
    scores[5:11] = 0.5                       # only non-positives scored
    m = M.evaluate(df, scores, with_ci=False)
    assert m["recall_at_10pct"] == 0.0


# ------------------------------------------------------------------ tabular baseline end to end

def test_tabular_learns_an_obvious_signal():
    from edgewatch.modeling.baselines import TabularBaseline
    rng = np.random.default_rng(0)
    n = 600
    rce = rng.random(n) < 0.3
    label = (rce & (rng.random(n) < 0.5)).astype(float)
    df = pd.DataFrame({
        "cve_id": [f"CVE-{i}" for i in range(n)],
        "description": np.where(rce, "unauthenticated remote code execution in the VPN", "XSS in a page"),
        "cvss_day1": 7.5, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_ids": [["CWE-78"]] * n, "is_edge": 1, "segment": "core", "edge_category": "firewall_vpn",
        "vendor_prior_kev": 3, "vendor_prior_kev_365d": 1, "reference_urls": [["https://vendor/adv"]] * n,
        "label": label, "sample_weight": 1.0,
    })
    model = TabularBaseline().fit(df.iloc[:400])
    s = model.score(df.iloc[400:])
    test = df.iloc[400:]
    assert s[test["label"].to_numpy() == 1].mean() > s[test["label"].to_numpy() == 0].mean() + 0.2


@pytest.mark.parametrize("name", ["tab-epss", "lr-small"])
def test_week4_candidates_use_epss_and_publication_context(name):
    """Pre-registered candidates: learn from EPSS plus 'published alone' context, and
    score CVEs that EPSS never scored instead of ranking them last."""
    from edgewatch.modeling.baselines import BASELINES
    rng = np.random.default_rng(1)
    n = 1200
    alone = rng.random(n) < 0.3
    epss = rng.random(n) * 0.05
    label = ((alone & (rng.random(n) < 0.4)) | (epss > 0.045)).astype(float)
    epss = np.where(rng.random(n) < 0.05, np.nan, epss)
    df = pd.DataFrame({
        "cve_id": [f"CVE-{i}" for i in range(n)], "description": "remote code execution",
        "cvss_day1": 9.8, "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
        "cwe_ids": [["CWE-78"]] * n, "is_edge": 1, "segment": "core", "edge_category": "firewall_vpn",
        "vendor_prior_kev": 3, "vendor_prior_kev_365d": 1, "reference_urls": [["https://vendor/adv"]] * n,
        "label": label, "sample_weight": 1.0, "epss": epss,
        "sib_vendor_n": np.where(alone, 0, 20), "sib_auth_bypass_n": 0, "self_auth_bypass": 0,
    })
    m = BASELINES[name]().fit(df.iloc[:800])
    t = df.iloc[800:]
    s = m.score(t)
    assert np.isfinite(s).all()                                        # missing EPSS still scored
    y = t["label"].to_numpy() == 1
    assert s[y].mean() > s[~y].mean() + 0.1
    a = t["sib_vendor_n"].to_numpy() == 0
    assert s[a].mean() > s[~a].mean()                                  # published alone ranks higher
    assert m.family in ("tabular", "logit")                            # competes as a learned model


def test_calibration_skips_unscored_rows():
    df = _frame()
    scores = np.full(len(df), 0.05)
    scores[:3] = 0.9
    scores[10] = np.nan
    assert M.evaluate(df, scores, probabilistic=True, with_ci=False)["calibration"] is not None


def test_cvss_handles_missing_values_from_pandas():
    nan = float("nan")
    assert base_score(nan, nan) is None
    assert base_score("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", nan) == 9.8
    assert base_score("AV:N/AC:L/Au:N/C:C/I:C/A:C", None) == 10.0
    from edgewatch.modeling.cvss import parse_vector
    assert parse_vector(nan) == {}


def test_metrics_rank_nan_scores_last_instead_of_hanging():
    from edgewatch.modeling.metrics import average_precision, recall_at_budget
    s = np.array([np.nan, 0.9, np.nan, 0.1])
    y = np.array([0.0, 1.0, 1.0, 0.0])
    # ranked 0.9 (hit), 0.1, then the two NaNs as one tied group holding the other hit
    assert average_precision(s, y) == pytest.approx(0.5 * 1.0 + 0.5 * 2 / 4)
    assert recall_at_budget(s, y, 0.25)[0] == 0.5
