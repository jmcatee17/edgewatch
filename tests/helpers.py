"""Shared test helpers: field checks, re-importing modules against a temporary database,
and a synthetic weekly CVE dataset with a stand-in for registered model runs."""
import importlib
from datetime import date, timedelta
from types import SimpleNamespace

import numpy as np
import pandas as pd

# Modules that read the database location when imported, in dependency order.
MODELING = ("ensemble", "runner", "rolling", "selection", "freeze", "stored", "finaltest", "promotion", "explain")


def expect(obj: dict, **want) -> None:
    """Assert that `obj` has these values for the fields named (other fields are ignored)."""
    assert {k: obj[k] for k in want} == want


def reload_modeling():
    """Re-import the modeling modules so they bind the reloaded database settings.
    Returns (rolling, runner, explain, sel); `sel` gathers select/freeze/final/promote."""
    m = SimpleNamespace(**{name: importlib.reload(importlib.import_module(f"edgewatch.modeling.{name}"))
                           for name in MODELING})
    sel = SimpleNamespace(select=m.selection.select, freeze=m.freeze.freeze, final=m.finaltest.final,
                          promotion_check=m.promotion.promotion_check, promote=m.promotion.promote,
                          promote_exception=m.promotion.promote_exception)
    return m.rolling, m.runner, m.explain, sel


def _split(d: date) -> str:
    if d <= date(2024, 12, 31):
        return "train"
    return "val" if d <= date(2025, 6, 30) else "test"


def _synthetic_row(rng, d: date, i: int) -> dict:
    rce = rng.random() < 0.25
    lab = float(rce and rng.random() < 0.4)
    return dict(
        cve_id=f"CVE-{d.year}-{i}", published=d, split=_split(d), segment="core", label=lab,
        sample_weight=1.0, epss=float(np.clip(0.05 + 0.3 * lab * rng.random() + 0.1 * rng.random(), 0, 1)),
        cvss_day1=float(9.8 if rce else rng.choice([5.3, 6.1, 7.5])),
        snapshot_source="nvd_history" if d >= date(2023, 11, 15) else "cna_record",
        kev_date_added=(d + timedelta(days=10)).isoformat() if lab else None,
        description="remote code execution rce" if rce else "xss", vendor_prior_kev=3,
        vendor_prior_kev_365d=1, cve=None)


def synthetic_cves(seed=0) -> pd.DataFrame:
    """Weekly core-edge CVEs from 2022 to mid-2026; 'rce' ones are often exploited."""
    rng = np.random.default_rng(seed)
    rows, d = [], date(2022, 1, 3)
    while d <= date(2026, 6, 30):
        rows += [_synthetic_row(rng, d, len(rows) + k) for k in range(6)]
        d += timedelta(days=7)
    df = pd.DataFrame(rows)
    df["week"] = [x - timedelta(days=x.weekday()) for x in df["published"]]
    return df


def register(runner, name, family, df, scores_by_split, params=None):
    """Store a model run whose scores come from `scores_by_split` (split -> frame -> scores)."""
    from edgewatch.db import connect
    from edgewatch.modeling.metrics import evaluate
    m = SimpleNamespace(name=name, family=family, params=params or {})
    preds, metrics = {}, {"val": None, "test": None}
    for split, fn in scores_by_split.items():
        part = df[df.split == split].reset_index(drop=True)
        s = fn(part)
        preds[split] = (part["cve_id"].tolist(), s)
        metrics[split] = evaluate(part, s)
    with connect() as conn:
        return runner.register(conn, m, metrics, {}, preds, final=False)
