"""Rolling (walk-forward) evaluation: more exploited CVEs to choose a model with.

Validation alone has 14 exploited core-edge CVEs, so one CVE moves recall@10%
by 7 points and the top models can't be told apart. Rolling evaluation repeats
the whole train-then-grade exercise on earlier half-years:

    fold      graded period            trained on CVEs published before
    2023H2    2023-07-01 .. 2023-12-31  2023-06-01   (period start - 30 days)
    2024H1    2024-01-01 .. 2024-06-30  2023-12-02
    2024H2    2024-07-01 .. 2024-12-31  2024-06-01
    2025H1    2025-01-01 .. 2025-06-30  2024-12-02   (= the validation period)

Rules that keep it honest:
* Every fold's models see only CVEs published before the period, minus a
  30-day embargo: on the first day of a period, the 30-day labels of CVEs
  published in the month before it are not known yet.
* The TEST split (2025-07 .. 2026-06) is never touched here.
* Models use the settings already chosen (encoder: lr 1e-5, 3 epochs); nothing
  is tuned on these folds.
* Pooled numbers rank CVEs within their own fold (percentile), so "review the
  top 10%" means the top 10% of each half-year, as an analyst would.

Caveat reported with the numbers: NVD keeps change history only from about
Nov 2023, so the 2023H2 fold (and some of 2024H1) reads vendor (CNA) records
instead of the exact NVD day-one text. `pooled_day_one` repeats the pooled
numbers using only folds that are mostly true day-one history.

Results are stored per fold in rolling_runs / rolling_predictions, so a long
run can be stopped and resumed: finished (fold, model) pairs are skipped.
"""
from __future__ import annotations

import gc
import json
import logging
import time
from dataclasses import dataclass
from datetime import date, timedelta

import numpy as np
import pandas as pd

from ..config import settings
from ..db import connect, get_state, set_state, utcnow
from .data import load_frame
from .ensemble import pct_rank
from .metrics import evaluate, paired_bootstrap

log = logging.getLogger(__name__)

FIRST_FOLD = date(2023, 7, 1)
BASELINE_NAMES = ("cvss", "epss", "tabular")
# The encoder recipe chosen in Week 3 (lr 1e-5; the rest are the train-encoder defaults).
ENCODER_RECIPE = {"lr": 1e-5, "epochs": 3, "batch_size": 16, "max_len": 256, "pos_share": 0.2}
# Combinations graded on every fold. Members are rank-averaged within the fold,
# exactly like `edgewatch ensemble`. "encoder-ens" averages every encoder seed.
COMBOS = {
    "encoder-ens": ["encoder-s*"],
    "encoder-ens+epss": ["encoder-ens", "epss"],
    "encoder-ens+cvss": ["encoder-ens", "cvss"],
    "encoder-ens+epss+cvss": ["encoder-ens", "epss", "cvss"],
    # Week 4 candidates, pre-registered 2026-11-08 (see baselines.py)
    "encoder-ens+tab-epss": ["encoder-ens", "tab-epss"],
    "encoder-ens+lr-small": ["encoder-ens", "lr-small"],
}
LEARNED_TABULAR = ("tab-epss", "lr-small")   # trained like baselines, but compete as learned models
DAY_ONE_SHARE = 0.8   # folds with at least this share of true NVD day-one history


@dataclass(frozen=True)
class Fold:
    name: str
    start: date
    end: date

    @property
    def train_before(self) -> date:
        """Training uses CVEs published strictly before this date (30-day embargo)."""
        return self.start - timedelta(days=settings.primary_window)


def default_folds() -> list[Fold]:
    folds, start = [], FIRST_FOLD
    while start <= settings.val_end:
        nxt = date(start.year + (start.month + 6 > 12), (start.month + 6 - 1) % 12 + 1, 1)
        end = min(nxt - timedelta(days=1), settings.val_end)
        folds.append(Fold(f"{start.year}H{1 if start.month <= 6 else 2}", start, end))
        start = nxt
    return folds


def fold_frames(df: pd.DataFrame, fold: Fold) -> tuple[pd.DataFrame, pd.DataFrame]:
    """(training rows, graded rows) for one fold. Never includes the test split."""
    df = df[df["split"].isin(["train", "val"])]
    train = df[(df["published"] < fold.train_before) & df["label"].notna()].copy()
    graded = df[(df["published"] >= fold.start) & (df["published"] <= fold.end)
                & (df["segment"] == "core") & df["label"].notna()].reset_index(drop=True)
    return train, graded


# ------------------------------------------------------------------ running

def _members(models: list[str], seeds: list[int]) -> list[str]:
    out = []
    for m in models:
        out += [f"encoder-s{s}" for s in seeds] if m == "encoder" else [m]
    return out


def _make(name: str, encoder_factory=None):
    if name in BASELINE_NAMES or name in LEARNED_TABULAR:
        from .baselines import BASELINES
        return BASELINES[name]()
    if name.startswith("encoder-s"):
        seed = int(name.removeprefix("encoder-s"))
        if encoder_factory:
            return encoder_factory(name, seed)
        from .encoder import EncoderModel
        return EncoderModel(name=name, seed=seed, **ENCODER_RECIPE)
    raise ValueError(f"unknown rolling model {name!r}")


def _done(conn, fold: str, model: str) -> bool:
    return conn.execute("SELECT 1 FROM rolling_runs WHERE fold = ? AND model = ?", (fold, model)).fetchone() is not None


def _pending(models, seeds, folds, redo: bool) -> tuple[list, int]:
    """(fold, model) pairs still to run, and how many pairs there are in all."""
    all_folds = [f for f in default_folds() if not folds or f.name in folds]
    members = _members(list(models), list(seeds))
    with connect(readonly=True) as conn:
        todo = [(f, m) for f in all_folds for m in members if redo or not _done(conn, f.name, m)]
    return todo, len(all_folds) * len(members)


def _store_fold_run(fold: Fold, name: str, model, params: dict, train: pd.DataFrame,
                    graded: pd.DataFrame, scores: np.ndarray) -> None:
    with connect() as conn:
        conn.execute("DELETE FROM rolling_predictions WHERE fold = ? AND model = ?", (fold.name, name))
        conn.execute("DELETE FROM rolling_runs WHERE fold = ? AND model = ?", (fold.name, name))
        conn.execute("INSERT INTO rolling_runs VALUES (?,?,?,?,?,?,?)",
                     (fold.name, name, getattr(model, "family", "baseline"), utcnow(),
                      json.dumps(params, default=str), int(len(train)), int(train.label.sum())))
        conn.executemany("INSERT INTO rolling_predictions VALUES (?,?,?,?)",
                         [(fold.name, name, c, None if not np.isfinite(s) else float(s))
                          for c, s in zip(graded["cve_id"], scores)])


def _release_memory() -> None:
    gc.collect()
    try:   # give MPS memory back between encoder runs
        import torch
        if torch.backends.mps.is_available():
            torch.mps.empty_cache()
    except Exception:
        pass


def _run_fold(fold: Fold, name: str, df: pd.DataFrame, encoder_factory, step: str) -> None:
    """Train one model on one fold's training rows, score its graded rows, store both."""
    train, graded = fold_frames(df, fold)
    log.info("%s %s on %s: train %d rows (%d exploited) published before %s; grade %d core (%d exploited)",
             step, name, fold.name, len(train), int(train.label.sum()), fold.train_before,
             len(graded), int(graded.label.sum()))
    model = _make(name, encoder_factory)
    t0 = time.time()
    model.fit(train)
    fit_s = time.time() - t0
    t1 = time.time()
    scores = np.asarray(model.score(graded), float)
    params = {**getattr(model, "params", {}), "fit_seconds": round(fit_s, 1),
              "score_seconds": round(time.time() - t1, 2), "scored_rows": int(len(graded))}
    _store_fold_run(fold, name, model, params, train, graded, scores)
    del model
    _release_memory()


def run_rolling(models: list[str] = ("cvss", "epss", "tabular", "encoder"), seeds: list[int] = (0, 1),
                folds: list[str] | None = None, redo: bool = False, df: pd.DataFrame | None = None,
                encoder_factory=None) -> dict:
    """Train and score every (fold, model) not stored yet, then rebuild the report."""
    df = _train_val_frame() if df is None else df
    todo, total = _pending(models, seeds, folds, redo)
    log.info("rolling: %d fold/model pairs to run (%d already stored)", len(todo), total - len(todo))
    t_start = time.time()
    for i, (fold, name) in enumerate(todo, 1):
        t0 = time.time()
        _run_fold(fold, name, df, encoder_factory, f"[{i}/{len(todo)}]")
        left = (time.time() - t_start) / i * (len(todo) - i)
        log.info("[%d/%d] %s on %s done in %.1f min (about %.0f min left)",
                 i, len(todo), name, fold.name, (time.time() - t0) / 60, left / 60)
    return build_report(df)


# ------------------------------------------------------------------ report

def _stored(conn, fold: str) -> dict[str, dict[str, float | None]]:
    out: dict[str, dict] = {}
    for model, cve, score in conn.execute(
            "SELECT model, cve_id, score FROM rolling_predictions WHERE fold = ?", (fold,)):
        out.setdefault(model, {})[cve] = score
    return out


def _combo_scores(cols: dict[str, np.ndarray], seeds: list[str]) -> dict[str, np.ndarray]:
    out = dict(cols)
    if seeds:
        out["encoder-ens"] = np.mean([pct_rank(cols[s]) for s in seeds], axis=0)
    for name, members in COMBOS.items():
        if name == "encoder-ens":
            continue
        if all(m in out for m in members):
            out[name] = np.mean([pct_rank(out[m]) for m in members], axis=0)
    return out


def _slim(m: dict | None) -> dict | None:
    if not m:
        return None
    keep = ("n", "positives", "avg_precision", "recall_at_5pct", "recall_at_10pct", "recall_at_20pct",
            "precision_at_10pct", "ci", "pr_curve")
    out = {k: m.get(k) for k in keep}
    lead = m.get("lead") or {}
    out["lead"] = {k: lead.get(k) for k in ("caught", "with_warning", "median_days_warning", "zero_day")}
    return out


def _pooled(frames: list[pd.DataFrame], cols: list[dict], names: list[str]) -> dict:
    """Metrics over several folds, each model's scores turned into within-fold ranks."""
    if not frames:
        return {}
    g = pd.concat(frames, ignore_index=True)
    out = {}
    ranked = {n: np.concatenate([pct_rank(c[n]) for c in cols]) for n in names}
    for n in names:
        out[n] = {"metrics": _slim(evaluate(g, ranked[n], probabilistic=False, with_ci=True)), "vs_epss": None}
        if n != "epss" and "epss" in ranked and g["label"].sum():
            out[n]["vs_epss"] = paired_bootstrap(g, ranked[n], ranked["epss"], reps=1000)
    return out


def _fold_summary(f: Fold, graded: pd.DataFrame) -> dict:
    src = graded["snapshot_source"] if "snapshot_source" in graded else pd.Series(dtype=str)
    has_src = bool(len(src))
    return {
        "name": f.name, "start": f.start.isoformat(), "end": f.end.isoformat(),
        "train_before": f.train_before.isoformat(), "n": int(len(graded)),
        "positives": int(graded["label"].sum()),
        "day_one_share": round(float((src == "nvd_history").mean()), 3) if has_src else None,
        "cna_share": round(float(src.isin(["cna_record", "nvd_history_cna_desc"]).mean()), 3) if has_src else None,
        "epss_share": round(float(graded["epss"].notna().mean()), 3) if "epss" in graded else None,
    }


def _fold_scores(got: dict, graded: pd.DataFrame, base: list[str], seeds: list[str]) -> dict[str, np.ndarray]:
    """Stored scores aligned to the graded rows (NaN where missing), plus the combinations."""
    c = {m: np.array([np.nan if got[m].get(x) is None else got[m][x] for x in graded["cve_id"]], float)
         for m in base}
    return _combo_scores(c, seeds)


def _per_fold(fold_info: list[dict], frames: list, cols: list, names: list[str]) -> dict:
    by_fold = {n: {} for n in names}
    for f, g, c in zip(fold_info, frames, cols):
        for n in names:
            s = np.where(np.isfinite(c[n]), c[n], -np.inf)
            m = evaluate(g, s, probabilistic=False, with_ci=False) or {}
            by_fold[n][f["name"]] = {k: m.get(k) for k in ("recall_at_10pct", "avg_precision", "positives")}
    return by_fold


def _timing(runs) -> dict[str, dict]:
    timing: dict[str, dict] = {}
    for r in runs:
        p = json.loads(r["params"] or "{}")
        t = timing.setdefault(r["model"], {"fit_minutes": 0.0, "score_seconds": 0.0, "scored_rows": 0})
        t["fit_minutes"] += (p.get("fit_seconds") or 0) / 60
        t["score_seconds"] += p.get("score_seconds") or 0
        t["scored_rows"] += p.get("scored_rows") or 0
    return timing


def _family(n: str) -> str:
    if n in BASELINE_NAMES:
        return "baseline"
    if n in LEARNED_TABULAR:
        return "tabular"
    return "encoder" if n.startswith("encoder-s") else "ensemble"


def _folds_beating_epss(by_fold: dict, n: str, fold_info: list[dict]) -> int | None:
    if "epss" not in by_fold or n == "epss":
        return None
    recall = lambda m, f: by_fold[m][f["name"]]["recall_at_10pct"] or 0   # noqa: E731
    return int(sum(recall(n, f) > recall("epss", f) for f in fold_info))


def _model_entry(n: str, seeds, pooled: dict, pooled_d1: dict, by_fold: dict, fold_info, timing) -> dict:
    d1 = pooled_d1.get(n) or {}
    return {"family": _family(n), "members": seeds if n == "encoder-ens" else COMBOS.get(n),
            "pooled": pooled[n]["metrics"], "vs_epss": pooled[n]["vs_epss"],
            "pooled_day_one": d1.get("metrics"), "vs_epss_day_one": d1.get("vs_epss"),
            "by_fold": by_fold[n], "folds_beating_epss": _folds_beating_epss(by_fold, n, fold_info),
            "timing": timing.get(n)}


def _stored_folds():
    """(stored scores by fold, folds with any stored scores, rolling_runs rows)."""
    with connect(readonly=True) as conn:
        stored = {f.name: _stored(conn, f.name) for f in default_folds()}
        runs = conn.execute("SELECT fold, model, params, train_rows, train_positives FROM rolling_runs").fetchall()
    return stored, [f for f in default_folds() if stored[f.name]], runs


def _common_models(stored: dict, folds: list[Fold]) -> tuple[list[str], list[str]]:
    """(encoder seeds, base models): only those present in EVERY fold, so pooled numbers
    compare like with like."""
    common = set.intersection(*(set(stored[f.name]) for f in folds))
    seeds = sorted(m for m in common if m.startswith("encoder-s"))
    return seeds, [m for m in BASELINE_NAMES + LEARNED_TABULAR if m in common] + seeds


def _day_one_pooled(fold_info: list[dict], frames: list, cols: list, names: list[str]) -> tuple[list[int], dict]:
    day_one = [i for i, f in enumerate(fold_info) if (f["day_one_share"] or 0) >= DAY_ONE_SHARE]
    if not day_one:
        return day_one, {}
    return day_one, _pooled([frames[i] for i in day_one], [cols[i] for i in day_one], names)


def _train_val_frame() -> pd.DataFrame:
    with connect(readonly=True) as conn:
        return load_frame(conn, splits=("train", "val"))


def build_report(df: pd.DataFrame | None = None) -> dict:
    """Per-fold and pooled metrics for every stored model and combination."""
    df = _train_val_frame() if df is None else df
    stored, folds, runs = _stored_folds()
    if not folds:
        return {"folds": [], "models": {}}
    seeds, base = _common_models(stored, folds)
    frames = [fold_frames(df, f)[1] for f in folds]
    fold_info = [_fold_summary(f, g) for f, g in zip(folds, frames)]
    cols = [_fold_scores(stored[f.name], g, base, seeds) for f, g in zip(folds, frames)]
    names = list(cols[0])
    by_fold = _per_fold(fold_info, frames, cols, names)
    pooled = _pooled(frames, cols, names)
    day_one, pooled_d1 = _day_one_pooled(fold_info, frames, cols, names)
    timing = _timing(runs)
    models = {n: _model_entry(n, seeds, pooled, pooled_d1, by_fold, fold_info, timing) for n in names}
    report = {"created_at": utcnow(), "window": settings.primary_window, "folds": fold_info,
              "seeds": seeds, "day_one_folds": [fold_info[i]["name"] for i in day_one], "models": models}
    with connect() as conn:
        set_state(conn, "rolling_report", json.dumps(report, default=float))
    return report


def stored_report(conn) -> dict | None:
    raw = get_state(conn, "rolling_report")
    return json.loads(raw) if raw else None
