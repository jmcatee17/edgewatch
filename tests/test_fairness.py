"""Subgroup report (modeling/fairness.py): queue shares, ranges, gap detection."""
import numpy as np
import pandas as pd
import pytest

from edgewatch.modeling.fairness import flag_share, table, wilson
from edgewatch.modeling.metrics import recall_at_budget


def test_flag_share_fills_the_budget_and_splits_ties():
    s = np.array([9, 8, 7, 7, 7, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1, 1], float)  # 20 CVEs, budget 10% = 2
    assert flag_share(s).tolist()[:2] == [1.0, 1.0] and flag_share(s)[2:].sum() == 0
    tied = flag_share(s, budget=0.15)            # 3 slots: two clear, one shared by the three 7s
    assert tied[2:5] == pytest.approx([1 / 3] * 3) and tied.sum() == pytest.approx(3)


def test_flag_share_matches_recall_at_budget():
    rng = np.random.default_rng(3)
    s, y = rng.integers(0, 20, 300).astype(float), (rng.random(300) < 0.08).astype(float)
    s[:5] = np.nan                                # unscored rows rank last
    assert (flag_share(s) * y).sum() / y.sum() == pytest.approx(recall_at_budget(np.nan_to_num(s, nan=-1), y, 0.1)[0])


@pytest.mark.parametrize("hits,n,inside", [(0, 5, 0.0), (5, 5, 1.0), (8, 20, 0.4)])
def test_wilson_range_contains_the_rate(hits, n, inside):
    lo, hi = wilson(hits, n)
    assert 0 <= lo <= inside <= hi <= 1


def test_wilson_empty_group():
    assert wilson(0, 0) is None


def _frame():
    # 200 CVEs: group "a" has all of the top scores; group "b" has exploited CVEs ranked last
    n = 200
    score = np.linspace(1, 0, n)
    label = np.zeros(n)
    label[:10] = 1                 # 10 exploited at the very top (group a)
    label[-10:] = 1                # 10 exploited at the very bottom (group b)
    group = np.where(np.arange(n) < 100, "a", "b")
    return pd.DataFrame({"score": score, "label": label, "flag": flag_share(score), "vendor_size": group,
                         "kev_history": "x", "category": "y", "text_source": "z"})


def test_table_finds_gaps_both_ways():
    t = table(_frame(), probabilistic=True)
    assert t["overall"]["recall"] == pytest.approx(0.5)
    assert list(t["groups"]) == ["vendor_size"]              # one-valued dimensions are dropped
    rows = {r["group"]: r for r in t["groups"]["vendor_size"]}
    assert (rows["a"]["gap"], rows["b"]["gap"]) == ("above", "below")
    assert rows["b"]["caught"] == 0 and "mean_score" in rows["a"]
