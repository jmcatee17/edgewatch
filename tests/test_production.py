"""Week 5: live scoring with the frozen models, briefs, scorecard and health."""
import importlib
import json
from datetime import date, timedelta

import numpy as np
import pandas as pd
import pytest

from test_rolling import _df, _register

TODAY = date(2026, 8, 20)


@pytest.fixture()
def prod(tmp_path, monkeypatch):
    monkeypatch.setenv("EDGEWATCH_DB", str(tmp_path / "prod.db"))
    import edgewatch.config, edgewatch.db  # noqa: E401
    importlib.reload(edgewatch.config)
    importlib.reload(edgewatch.db)
    import edgewatch.modeling.ensemble as ens, edgewatch.modeling.runner as runner  # noqa: E401
    import edgewatch.modeling.selection as sel, edgewatch.production as production  # noqa: E401
    import edgewatch.modeling.explain as explain
    for m in (ens, runner, sel, explain, production):
        importlib.reload(m)
    edgewatch.db.init_db()
    df = _df()
    # live period: July-August 2026, a few CVEs with no EPSS yet
    rng = np.random.default_rng(5)
    live = []
    for i in range(60):
        d = date(2026, 7, 1) + timedelta(days=i % 50)
        lab = float(i % 9 == 0)
        live.append(dict(cve_id=f"CVE-2026-9{i:03d}", published=d, split="live", segment="core",
                         label=lab if (TODAY - d).days > 30 else np.nan, sample_weight=1.0,
                         epss=np.nan if i in (57, 58) else float(0.02 + 0.3 * lab + 0.05 * rng.random()),
                         cvss_day1=9.8 if lab else 6.5, snapshot_source="nvd_history",
                         kev_date_added=(d + timedelta(days=3)).isoformat() if lab else None,
                         description="rce" if lab else "xss", vendor_prior_kev=3, vendor_prior_kev_365d=1, cve=None))
    live = pd.DataFrame(live)
    live["week"] = [x - timedelta(days=x.weekday()) for x in live["published"]]
    df = pd.concat([df, live], ignore_index=True)
    with edgewatch.db.connect() as conn:
        for r in df[df.split == "live"].itertuples():
            conn.execute("INSERT INTO cves (cve_id, published, source, is_edge, edge_vendor, product, edge_category, "
                         "description_current, cvss_score, ingested_at) VALUES (?,?,'nvd',1,'Acme','gw','firewall_vpn',?,?,'x')",
                         (r.cve_id, r.published.isoformat(), r.description, r.cvss_day1))
            conn.execute("INSERT INTO labels (cve_id, published, is_edge, label_30, split, segment, built_at, kev_date_added, days_to_kev) "
                         "VALUES (?,?,1,?,'live','core','x',?,?)",
                         (r.cve_id, r.published.isoformat(), None if np.isnan(r.label) else r.label, r.kev_date_added,
                          3 if r.kev_date_added else None))
    epss_id = _register(runner, "epss", "baseline", df, {"val": lambda p: p["epss"].to_numpy(float)})
    _register(runner, "cvss", "baseline", df, {"val": lambda p: p["cvss_day1"].to_numpy(float)})
    from edgewatch.modeling.ensemble import EnsembleModel
    ens_run = runner.fit_and_register(EnsembleModel("cvss+epss", ["cvss", "epss"]), df, {"coverage": {}})
    sel.freeze("epss", "cvss+epss")
    return {"production": production, "df": df, "db": edgewatch.db, "epss_id": epss_id,
            "ens_id": ens_run["run_id"], "explain": explain}


def test_score_live_once_and_waits_for_epss(prod):
    p, db = prod["production"], prod["db"]
    counts = p.score_live(df=prod["df"], today=TODAY)
    with db.connect() as conn:
        n_epss = conn.execute("SELECT COUNT(*) FROM predictions WHERE run_id = ? AND split = 'live'",
                              (prod["epss_id"],)).fetchone()[0]
        n_ens = conn.execute("SELECT COUNT(*) FROM predictions WHERE run_id = ? AND split = 'live'",
                             (prod["ens_id"],)).fetchone()[0]
    # CVE 57 and 58 were published within the last 7 days without EPSS: not stored yet
    recent_missing = sum((TODAY - date(2026, 7, 1) - timedelta(days=i % 50)).days <= 7 for i in (57, 58))
    assert n_epss == 60 - recent_missing
    assert n_ens == 60 and counts[prod["ens_id"]] == 60
    again = p.score_live(df=prod["df"], today=TODAY)
    assert again[prod["epss_id"]] == 0          # never re-scored


def test_brief_scorecard_health_and_live_explanations(prod):
    p, db, explain = prod["production"], prod["db"], prod["explain"]
    p.score_live(df=prod["df"], today=TODAY)
    fake = explain.Explainer(generator=lambda msgs: "An edge gateway flaw. Patch it now.")
    live = prod["df"][prod["df"].split == "live"]
    n = p.explain_live(explainer=fake, df=live)
    assert n >= 5
    with db.connect() as conn:
        b = p.brief(conn, days=60, today=TODAY)
        assert b["frozen"]["active"] == "epss" and len(b["rows"]) == 60
        top = b["rows"][0]
        assert top["active_flagged"] and top["brief"].startswith("An edge gateway")
        assert {"shadow_pct", "epss", "kev_date_added", "cvss_base", "cvss_pct"} <= set(top)
        assert top["cvss_base"] == 9.8                  # not clobbered by the CVSS reference model's columns
        sc = p.scorecard(conn, today=TODAY)
        act = next(r for r in sc["rows"] if r["role"] == "active")
        assert sc["closed"] > 0 and act["recall_at_10pct"] is not None
        # only windows that ended by the last KEV refresh count, exploited or not
        assert sc["closed_through"] == (TODAY - timedelta(days=30)).isoformat()
        assert sc["closed"] == sum(1 for r in prod["df"].itertuples() if r.split == "live"
                                   and not np.isnan(r.label) and r.published <= TODAY - timedelta(days=30))
        assert act["flagged_in_kev"]                    # flagged CVEs that KEV has listed since
        h = p.health(conn, today=TODAY)
        assert h["coverage"]["scored_active"] > 0 and h["frozen"]["active"] == "epss"
    assert p.check_integrity() == []


def test_epss_drift_check(prod):
    p, db = prod["production"], prod["db"]
    with db.connect() as conn:
        rows = [(f"CVE-T-{i}", "2026-01-10", "test", 0.0004) for i in range(40)] + \
               [(f"CVE-L-{i}", "2026-08-10", "live", 0.0035) for i in range(40)]
        for cid, pub, split, e in rows:
            conn.execute("INSERT INTO labels (cve_id, published, is_edge, label_30, split, segment, built_at) "
                         "VALUES (?,?,1,0,?, 'core', 'x')", (cid, pub, split))
            conn.execute("INSERT INTO epss_at_publication (cve_id, score_date, epss, percentile, model_version, fetched_at) "
                         "VALUES (?,?,?,0.5,'v4','x')", (cid, pub, e))
        d = p.epss_drift(conn, today=TODAY)
        assert not d["ok"] and round(d["ratio"], 1) == 8.8
        assert any(c["check"] == "EPSS input stable" and not c["ok"] for c in p.health(conn, today=TODAY)["checks"])
