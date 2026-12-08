"""Week 4: rolling evaluation, the selection rule, freeze + one-time test scoring,
and the explanation checks. Uses a synthetic dataset and stand-in models."""
import importlib
import json
from datetime import timedelta

import numpy as np
import pandas as pd
import pytest

from helpers import register, reload_modeling, synthetic_cves


@pytest.fixture()
def env(tmp_path, monkeypatch):
    monkeypatch.setenv("EDGEWATCH_DB", str(tmp_path / "w4.db"))
    import edgewatch.config, edgewatch.db  # noqa: E401
    importlib.reload(edgewatch.config)
    importlib.reload(edgewatch.db)
    rolling, runner, explain, sel = reload_modeling()
    edgewatch.db.init_db()
    return {"db": edgewatch.db, "rolling": rolling, "selection": sel, "explain": explain,
            "runner": runner, "tmp": tmp_path}


class FakeEncoder:
    family, probabilistic = "encoder", True

    def __init__(self, name, seed):
        self.name, self.seed, self.params = name, seed, {"seed": seed}

    def fit(self, train):
        assert train["split"].isin(["train", "val"]).all()
        return self

    def score(self, df):
        rng = np.random.default_rng(self.seed)
        return df["description"].str.contains("rce").to_numpy(float) * 0.6 + rng.random(len(df)) * 0.5


def test_folds_embargo_and_no_test_rows(env):
    rolling = env["rolling"]
    df = synthetic_cves()
    folds = rolling.default_folds()
    assert [f.name for f in folds] == ["2023H2", "2024H1", "2024H2", "2025H1"]
    for f in folds:
        train, graded = rolling.fold_frames(df, f)
        assert train["published"].max() < f.start - timedelta(days=30)
        assert graded["published"].min() >= f.start and graded["published"].max() <= f.end
        assert not (train["split"] == "test").any() and not (graded["split"] == "test").any()


def test_rolling_runs_resumes_and_pools(env):
    rolling = env["rolling"]
    df = synthetic_cves()
    rep = rolling.run_rolling(["cvss", "epss", "encoder"], [0, 1], df=df, encoder_factory=FakeEncoder)
    assert len(rep["folds"]) == 4 and rep["seeds"] == ["encoder-s0", "encoder-s1"]
    assert {"encoder-ens", "encoder-ens+epss", "encoder-ens+cvss", "encoder-ens+epss+cvss"} <= set(rep["models"])
    pooled = rep["models"]["encoder-ens"]["pooled"]
    assert pooled["positives"] == sum(f["positives"] for f in rep["folds"])
    assert rep["models"]["encoder-ens+epss"]["vs_epss"]["reps"] > 0
    assert rep["models"]["epss"]["vs_epss"] is None
    assert rep["day_one_folds"] == ["2024H1", "2024H2", "2025H1"]       # 2023H2 is CNA records

    def boom(name, seed):
        raise AssertionError("finished pairs must not be retrained")
    again = rolling.run_rolling(["cvss", "epss", "encoder"], [0, 1], df=df, encoder_factory=boom)
    assert again["models"].keys() == rep["models"].keys()


def _row(name, family, recall, ap, diff=None, lo=None, warn=10.0, members=None):
    return {"family": family, "members": members, "timing": {"score_seconds": 1.0, "scored_rows": 100},
            "pooled": {"recall_at_10pct": recall, "avg_precision": ap, "lead": {"median_days_warning": warn}},
            "vs_epss": None if diff is None else {"diff": diff, "range": [lo, diff + 0.1], "p_better": 0.9}}


def _report(models):
    return {"created_at": "x", "folds": [{"name": "2025H1", "n": 300, "positives": 14}], "models": models}


def test_select_falls_back_to_best_baseline_when_paired_check_fails(env):
    sel = env["selection"]
    d = sel.select(_report({
        "epss": _row("epss", "baseline", 0.43, 0.31),
        "cvss": _row("cvss", "baseline", 0.49, 0.15, diff=0.06, lo=-0.2),
        "encoder-ens+epss": _row("x", "ensemble", 0.50, 0.38, diff=0.07, lo=-0.12, members=["epss"]),
    }))
    assert d["active"] == "cvss" and d["shadow"] == "encoder-ens+epss"
    assert any("no learned model clears the paired check" in r for r in d["reasons"])


def test_select_picks_learned_model_that_clears_the_bar_and_breaks_ties(env):
    sel = env["selection"]
    d = sel.select(_report({
        "epss": _row("epss", "baseline", 0.43, 0.31),
        "a": _row("a", "ensemble", 0.60, 0.30, diff=0.17, lo=0.02, warn=5, members=["epss"]),
        "b": _row("b", "ensemble", 0.59, 0.35, diff=0.16, lo=0.01, warn=12, members=["epss"]),
        "c": _row("c", "encoder", 0.70, 0.40, diff=0.27, lo=-0.01),
    }))
    # c leads but fails the paired bar; a and b tie within 2 points -> more warning wins
    assert d["active"] == "b" and d["shadow"] == "c"


def test_freeze_then_final_scores_test_exactly_once(env):
    sel, runner = env["selection"], env["runner"]
    df = synthetic_cves()
    register(runner, "cvss", "baseline", df, {"val": lambda p: p["cvss_day1"].to_numpy(float)})
    register(runner, "epss", "baseline", df, {"val": lambda p: p["epss"].to_numpy(float)})
    from edgewatch.modeling.ensemble import EnsembleModel
    ens = runner.fit_and_register(EnsembleModel("cvss+epss", ["cvss", "epss"]), df, {"coverage": {}})
    f = sel.freeze("cvss+epss", "cvss")
    assert f["active"]["run_id"] == ens["run_id"] and len(f["active"]["leaves"]) == 2
    out = sel.final(df=df)
    assert set(out["rows"]) == {"active", "shadow", "epss", "cvss"}
    assert out["rows"]["active"]["positives"] == int(df[df.split == "test"].label.sum())
    assert sel.final(df=df)["scored_at"] == out["scored_at"]           # second call: stored result
    with pytest.raises(RuntimeError, match="already scored"):
        sel.freeze("cvss", "epss")


_BRIEF_ROW = {"cve_id": "CVE-2025-1", "cvss_day1": 9.8, "vendor_prior_kev": 27, "vendor_prior_kev_365d": 6}
_OK_BRIEF = ("The flaw affects an internet-facing VPN gateway. It has a CVSS score of 9.8 and needs no login. "
             "The vendor has 27 earlier KEV entries. Defenders should patch or restrict access now.")


@pytest.mark.parametrize("text", [
    _OK_BRIEF,
    # found in the Week 4 spot-check: version numbers aren't scores
    _OK_BRIEF.replace("a CVSS score of 9.8", "a 9.8 rating on the CVSS 3.1 scale"),
    _OK_BRIEF.replace("It has a CVSS score of 9.8", "It is rated CVSS 3.1 score: 9.8"),
])
def test_explanation_checks_pass_a_correct_brief(text):
    from edgewatch.modeling.explain import check
    assert check(text, _BRIEF_ROW) == []


@pytest.mark.parametrize("text,flag", [
    (_OK_BRIEF + " It is being actively exploited.", "claims_exploited"),
    (_OK_BRIEF.replace("9.8", "7.5"), "wrong_cvss"),
    (_OK_BRIEF.replace("27 earlier", "12 earlier"), "wrong_kev_count"),
    (_OK_BRIEF + " See CVE-2024-3400.", "other_cve"),
    (_OK_BRIEF + " Volt Typhoon targets these.", "names_actor"),
    ("Patch now.", "length"),
    # found in the Week 4 spot-check: vendor history misread as this CVE's
    (_OK_BRIEF + " The vendor has 19 prior known exploits.", "wrong_kev_count"),
    (_OK_BRIEF + " Attackers have already exploited it 17 times.", "claims_exploited"),
    (_OK_BRIEF + " It has been exploited 13 times in earlier KEV entries.", "claims_exploited"),
    # dual-use guard: no code, commands or exploit pointers in a brief
    (_OK_BRIEF + " Test it with curl -k https://host/api.", "exploit_detail"),
    (_OK_BRIEF + " A proof-of-concept exploit is on github.com/x/poc.", "exploit_detail"),
])
def test_explanation_checks_flag_errors(text, flag):
    from edgewatch.modeling.explain import check
    assert flag in check(text, _BRIEF_ROW)


def test_clean_drops_preamble_and_unfinished_sentence():
    from edgewatch.modeling.explain import clean
    assert clean("Here is a brief: The device is exposed. Patch it now. And then") == "The device is exposed. Patch it now."


def test_explain_run_stores_briefs_and_review_sheet(env):
    explain, runner, db = env["explain"], env["runner"], env["db"]
    df = synthetic_cves()
    val = df[df.split == "val"]
    with db.connect() as conn:
        conn.executemany(
            "INSERT INTO labels (cve_id, published, is_edge, label_30, split, segment, built_at, kev_date_added) "
            "VALUES (?,?,1,?,?, 'core', 'x', ?)",
            [(r.cve_id, r.published.isoformat(), r.label, r.split, r.kev_date_added) for r in val.itertuples()])
    rid = register(runner, "epss", "baseline", df, {"val": lambda p: p["epss"].to_numpy(float)})
    seen = []

    def fake(msgs):
        seen.append(msgs[1]["content"])
        return "The VPN gateway is exposed to the internet. Defenders should patch it now."
    out = explain.explain_run(rid, "val", 0.10, explainer=explain.Explainer(generator=fake), df=val)
    assert [o["flags"] for o in out] == [[]] * round(0.10 * len(val))      # top 10%, none flagged
    assert ("EdgeWatch ranking: top 1%" in seen[0], "label" in seen[0].lower()) == (True, False)
    assert explain.explain_run(rid, "val", 0.10, explainer=explain.Explainer(generator=fake), df=val) == []
    s = explain.review_sheet(rid, "val", env["tmp"] / "review.csv", df=val)
    sheet = pd.read_csv(env["tmp"] / "review.csv")
    assert s["rows"] == len(out)
    assert {"REVIEW_useful (1-5)", "HINDSIGHT_exploited_30d"} <= set(sheet.columns)


def test_freeze_trains_a_missing_candidate_run(env, monkeypatch):
    """Selecting lr-small without having run `evaluate` must not fail at freeze time."""
    sel, runner = env["selection"], env["runner"]
    df = synthetic_cves()
    register(runner, "epss", "baseline", df, {"val": lambda p: p["epss"].to_numpy(float)})
    trained = []

    def fake_fit_and_register(model, frame, info, final=False):
        trained.append(model.name)
        return {"run_id": register(runner, model.name, model.family, df,
                                    {"val": lambda p: p["epss"].to_numpy(float)})}
    monkeypatch.setattr(runner, "fit_and_register", fake_fit_and_register)
    monkeypatch.setattr(runner, "load_dataset", lambda: (df, {}))
    f = sel.freeze("epss", "lr-small")
    assert trained == ["lr-small"] and f["shadow"]["model"] == "lr-small"


def test_promotion_only_when_pre_registered_rule_is_met(env):
    sel, runner = env["selection"], env["runner"]
    df = synthetic_cves()
    register(runner, "cvss", "baseline", df, {"val": lambda p: p["cvss_day1"].to_numpy(float)})
    register(runner, "epss", "baseline", df, {"val": lambda p: p["epss"].to_numpy(float)})
    from edgewatch.modeling.ensemble import EnsembleModel
    runner.fit_and_register(EnsembleModel("cvss+epss", ["cvss", "epss"]), df, {"coverage": {}})
    sel.freeze("cvss", "epss")           # synthetic EPSS tracks the label closely; CVSS doesn't
    with env["db"].connect() as conn:
        conn.executemany(
            "INSERT INTO labels (cve_id, published, is_edge, label_30, split, segment, built_at) "
            "VALUES (?,?,1,?, 'test', 'core', 'x')",
            [(r.cve_id, r.published.isoformat(), r.label) for r in df[df.split == "test"].itertuples()])
        c = sel.promotion_check(conn)
    assert (c["eligible"], c["reasons"][0].startswith("test split not scored yet")) == (False, True)
    with pytest.raises(RuntimeError, match="rule not met"):
        sel.promote()
    sel.final(df=df)
    with env["db"].connect() as conn:
        c = sel.promotion_check(conn)
    assert (c["eligible"], c["basis"]["split"]) == (True, "test"), c
    f = sel.promote()["frozen"]
    assert (f["active"]["model"], f["shadow"]["model"], f["promotion"]["previous_active"]) == ("epss", "cvss", "cvss")


_DOS = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:H"
_CISCO = {"cve_id": "CVE-2025-20162", "published": "2025-05-07", "edge_vendor": "Cisco", "product": "ios_xe",
          "edge_category": "router", "cvss_day1": 8.6, "cvss_version": "3.1", "cvss_vector": _DOS,
          "cwe_ids": ["CWE-400"], "vendor_prior_kev": 76, "vendor_prior_kev_365d": 5, "reference_urls": [],
          "description": "A vulnerability in the DHCP snooping feature could cause a denial of service."}


def test_prompt_v2_fact_sheet_fixes_the_spot_check_errors():
    """v1 misread CVSS letters, vendor history and support notes; v2 states them in words."""
    from edgewatch.modeling.explain import PROMPT_VERSION, facts, impact_words
    assert PROMPT_VERSION == "3"
    assert impact_words(_DOS) == "service disruption (high) only"
    assert impact_words("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H").count("(high)") == 3
    f = facts(_CISCO)
    assert "If exploited: service disruption (high) only" in f
    assert "Attack requirements: over the network, no login needed, no user interaction" in f
    assert "Vendor background (other vulnerabilities, not this one): 76 of this vendor's earlier" in f
    assert "Severity: no CVSS score on day one" in facts({**_CISCO, "cvss_day1": None})


def test_fact_sheet_support_status():
    from edgewatch.modeling.explain import facts
    assert "Support status" not in facts(_CISCO)
    zyxel = {**_CISCO, "description": "**UNSUPPORTED WHEN ASSIGNED** Insecure default credentials ..."}
    assert "Support status: the description says this product is no longer supported" in facts(zyxel)
    f5 = {**_CISCO, "description": "Note: Software versions which have reached End of Technical Support (EoTS) are not evaluated"}
    assert "Support status" not in facts(f5)                    # v1 misread this note


def test_v3_checks_catch_invented_remediation():
    """From the v2 spot-check: advice naming affected versions, or claiming there's no fix."""
    from edgewatch.modeling.explain import check
    row = {"cve_id": "CVE-2020-29010", "cvss_day1": 5.0, "vendor_prior_kev": 16, "vendor_prior_kev_365d": 3}
    base = "FortiOS lets an authenticated user read VPN logs from other VDOMs. It needs a login. "
    assert check(base + "Restrict CLI access and apply the vendor's fix.", row) == []
    assert "names_fix_version" in check(base + "Defenders should apply FortiOS version 6.2.4 or above.", row)
    assert "names_fix_version" in check(base + "Update to a fixed version, such as 16.1.5.", row)
    assert "claims_no_fix" in check(base + "Cisco has not provided a fixed version for this vulnerability.", row)
    assert check(base + "Apply the vendor's fix. If no fix is available, restrict CLI access.", row) == []
    # describing the affected range is fine
    assert check(base + "It affects versions 6.2.4 and below. Restrict CLI access.", row) == []


def test_documented_exception_promotes_and_records_evidence(env):
    sel, runner = env["selection"], env["runner"]
    df = synthetic_cves()
    register(runner, "cvss", "baseline", df, {"val": lambda p: p["cvss_day1"].to_numpy(float)})
    register(runner, "epss", "baseline", df, {"val": lambda p: p["epss"].to_numpy(float)})
    sel.freeze("epss", "cvss")
    sel.final(df=df)
    with pytest.raises(RuntimeError, match="written reason"):
        sel.promote_exception("because")
    out = sel.promote_exception("EPSS changed its scale after the freeze, so its evaluation no longer applies.")
    f = out["frozen"]
    assert f["active"]["model"] == "cvss" and f["shadow"]["model"] == "epss"
    assert f["promotion"]["type"] == "exception" and f["promotion"]["rule_met"] is False
    assert {"rule_check", "scorecard", "epss_drift", "test"} <= set(f["promotion"]["evidence"])
    with env["db"].connect() as conn:
        assert json.loads(env["db"].get_state(conn, "final_scored"))     # test result kept
