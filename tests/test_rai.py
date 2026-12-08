"""Responsible AI page: error analysis (modeling/errors.py), the page data (rai.py) and the routes."""
import importlib
import json

import numpy as np
import pandas as pd
import pytest
from fastapi.testclient import TestClient

from edgewatch.modeling import errors
from tests.helpers import expect


def _frame(n=20):
    """n core val CVEs; scores fall with the index; CVE-0 and CVE-15 exploited."""
    return pd.DataFrame({
        "cve_id": [f"CVE-{i}" for i in range(n)], "split": "val", "segment": "core",
        "label": [1.0 if i in (0, 15) else 0.0 for i in range(n)],
        "published": "2025-01-01", "edge_vendor": "Acme", "product": "gw", "edge_category": "router",
        "cvss_day1": 9.8, "epss": np.nan, "days_to_kev": np.nan,
        "kev_date_added": [None] * 1 + ["2025-03-01"] + [None] * (n - 2),
    })


def test_view_flags_the_top_10_percent_and_ranks():
    df = _frame()
    g = errors._view(df, {c: 1.0 - i / 20 for i, c in enumerate(df["cve_id"])}, "val")
    assert g["flag"].sum() == pytest.approx(2.0)
    assert list(g.loc[g["flag"] > 0.5, "cve_id"]) == ["CVE-0", "CVE-1"]
    assert g["rank_top_pct"].iloc[0] == 5.0


@pytest.mark.parametrize("worst, reason", [("vendor_kev_365d_log", "Vendor KEV history below average"),
                                           ("sib_x_core", "Published in a large vendor batch"),
                                           ("epss_logit", "Low EPSS at publication"),
                                           ("made_up", "made_up")])
def test_reason_is_the_feature_that_pulled_hardest(worst, reason):
    contrib = pd.Series({"cvss10": -0.1, worst: -0.9, "kw_rce": 0.4})
    out = errors._reasons(pd.Series(dtype=float), contrib)
    expect(out, reason=reason)
    assert out["pulled_down_by"] == [{"feature": worst, "log_odds": -0.9}, {"feature": "cvss10", "log_odds": -0.1}]


def test_misses_false_alarms_and_summary():
    df = _frame()
    g = errors._view(df, {c: 1.0 - i / 20 for i, c in enumerate(df["cve_id"])}, "val")
    contrib = pd.DataFrame({"vendor_kev_365d_log": -0.5, "cvss10": 0.1}, index=g.index)
    misses = errors._misses(g, contrib)
    assert [m["cve_id"] for m in misses] == ["CVE-15"]
    n_fp, fps = errors._false_alarms(g, {"CVE-1"})
    assert n_fp == 1
    expect(fps[0], cve_id="CVE-1", kev_listed_later="2025-03-01", vendor_reports_exploitation=True)
    s = errors._summary(g, misses, n_fp)
    expect(s, cves=20, exploited=2, caught=1.0, recall=0.5, missed=1, false_alarms=1,
           miss_reasons={"Vendor KEV history below average": 1})
    json.dumps(misses + fps)


@pytest.fixture()
def conn(tmp_path, monkeypatch):
    monkeypatch.setenv("EDGEWATCH_DB", str(tmp_path / "rai.db"))
    monkeypatch.setenv("EDGEWATCH_REVIEW_SHEET", str(tmp_path / "none.csv"))
    import edgewatch.config, edgewatch.db, edgewatch.rai  # noqa: E401
    for m in (edgewatch.config, edgewatch.db, edgewatch.rai):
        importlib.reload(m)
    edgewatch.db.init_db()
    with edgewatch.db.connect() as c:
        yield c


FAIRNESS = {"computed_at": "2026-12-01", "gaps": ["active lr-small (rolling): category = router is below overall"],
            "models": {"active": {"model": "lr-small", "rolling": {"overall": {"n": 100, "mean_score": 0.02,
                                                                                 "observed_rate": 0.04}}}}}


def test_page_collects_stored_reports(conn):
    from edgewatch import rai
    from edgewatch.db import set_state
    empty = rai.page(conn)
    expect(empty, errors=None, review=None, advisories=None)
    assert empty["fairness"]["gaps"] == [] and empty["chat"] == {"eval": [], "judge": {}}
    set_state(conn, "fairness", json.dumps(FAIRNESS))
    set_state(conn, "rai_errors", json.dumps({"views": {}}))
    p = rai.page(conn)
    assert p["fairness"]["calibration"] == [{"role": "active", "model": "lr-small", "mean_score": 0.02,
                                             "observed_rate": 0.04, "n": 100}]
    assert p["errors"] == {"views": {}} and len(p["how_to_change"]) == 4
    assert {"checks", "model_changes", "open_reports"} <= set(p["monitoring"])


def test_pages_and_apis_respond(conn):
    import edgewatch.queries, edgewatch.web.app  # noqa: E401
    for m in (edgewatch.queries, edgewatch.web.app):
        importlib.reload(m)
    with TestClient(edgewatch.web.app.app) as c:
        for path in ("/responsible", "/weekly", "/api/responsible"):
            assert c.get(path).status_code == 200
        assert c.get("/api/weekly").json() == {"summary": None, "weeks": []}
        assert c.get("/api/weekly?week=bad").status_code == 422
