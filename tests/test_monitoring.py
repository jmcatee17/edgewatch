"""Responsible AI item 6: drift checks (monitoring.py) and the model change log (changelog.py)."""
import getpass

import numpy as np
import pandas as pd
import pytest

from edgewatch.monitoring import psi
from test_production import TODAY, prod  # noqa: F401  (fixture)


def test_psi_is_zero_for_the_same_mix_and_large_for_a_shift():
    a = pd.Series(["x"] * 50 + ["y"] * 50)
    assert psi(a, a.sample(frac=1, random_state=1)) == pytest.approx(0, abs=1e-9)
    assert psi(a, pd.Series(["x"] * 90 + ["y"] * 10)) > 0.25
    assert psi(pd.Series([None, "x"]), pd.Series([None, "x"])) == pytest.approx(0, abs=1e-9)   # missing is a bin


def _insert(conn, cid, split, pub, cvss, epss, cat):
    conn.execute("INSERT INTO cves (cve_id, published, source, is_edge, edge_category, cvss_score, ingested_at) "
                 "VALUES (?,?,'nvd',1,?,?,'x')", (cid, pub, cat, cvss))
    conn.execute("INSERT INTO labels (cve_id, published, is_edge, label_30, split, segment, built_at) "
                 "VALUES (?,?,1,0,?,'core','x')", (cid, pub, split))
    conn.execute("INSERT INTO epss_at_publication (cve_id, score_date, epss, percentile, model_version, fetched_at) "
                 "VALUES (?,?,?,0.5,'v4','x')", (cid, pub, epss))


def test_input_drift_flags_a_new_cvss_mix(prod):  # noqa: F811
    from edgewatch import monitoring
    with prod["db"].connect() as conn:
        for i in range(60):
            _insert(conn, f"CVE-T-{i}", "test", "2026-01-10", 5.0 + (i % 2), 0.002, "router")
            _insert(conn, f"CVE-N-{i}", "live", "2026-08-01", 9.8, 0.002, "router")
        (c,) = monitoring.input_drift(conn, today=TODAY)
    assert c["check"] == "day-one inputs stable" and not c["ok"] and "CVSS PSI" in c["detail"]


def test_vendor_moved_only_when_ranges_split():
    from edgewatch.monitoring import _moved
    same = pd.Series({"sum": 3, "size": 30})
    assert _moved("Acme", same, same) is None
    assert "Acme 25/30" in _moved("Acme", pd.Series({"sum": 25, "size": 30}), same)


def test_freeze_is_logged_with_who_and_why(prod):  # noqa: F811
    with prod["db"].connect() as conn:
        h = prod["health"].health(conn, today=TODAY)
    (row,) = h["model_changes"]
    assert row["action"] == "freeze" and row["by"] == getpass.getuser()
    assert row["active"].startswith("epss (run #") and row["reason"]


def test_exception_promotion_logs_its_reason(prod):  # noqa: F811
    from edgewatch import changelog
    frozen = {"frozen_at": "2026-08-01T00:00:00+00:00", "active": {"model": "b", "run_id": 2},
              "shadow": {"model": "a", "run_id": 1}, "promotion": {"type": "exception", "reason": "input changed"}}
    with prod["db"].connect() as conn:
        changelog.record(conn, frozen, by="tester")
        rows = changelog.changes(conn)
    assert (rows[0]["action"], rows[0]["reason"], rows[0]["by"]) == ("exception", "input changed", "tester")
    assert np.array([r["action"] for r in rows]).tolist() == ["exception", "freeze"]   # newest first


def test_backfill_logs_an_existing_freeze_once(prod):  # noqa: F811
    from edgewatch import changelog
    with prod["db"].connect() as conn:
        conn.execute("DELETE FROM model_changes")
    changelog.backfill()
    changelog.backfill()
    with prod["db"].connect() as conn:
        rows = changelog.changes(conn)
    assert len(rows) == 1 and rows[0]["by"].startswith("(backfilled")
