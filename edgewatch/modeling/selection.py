"""Pick, freeze and finally test the production model.

    edgewatch select   apply the selection rule to the rolling evaluation (no side effects
                       beyond storing the decision)
    edgewatch freeze   record the winner (active) and runner-up (shadow) as specific model
                       runs, with checksums of their weights
    edgewatch final    score the TEST split once for the frozen models and the baselines

The rule (project plan, fixed before training; rolling evaluation added in Week 4
because validation alone has 14 exploited CVEs):
 1. Primary: pooled recall at a 10% review budget across the rolling folds.
 2. Tie-break, within 2 points of the best: median days of warning, then average precision.
 3. Must beat EPSS by the PAIRED check: the 90% range of (model - EPSS), from
    resampling the same weeks, lies above zero. Otherwise production stays on the
    best baseline and the best learned model runs in shadow.
 4. Practical: scores a day's new CVEs (200) in under 10 minutes on the Mac.
"""
from __future__ import annotations

import hashlib
import json
import logging
from pathlib import Path

import numpy as np

from ..config import ROOT, settings
from ..db import connect, get_state, set_state, utcnow
from .rolling import BASELINE_NAMES, COMBOS, stored_report

log = logging.getLogger(__name__)

TIE_MARGIN = 0.02
DAILY_CVES, DAILY_LIMIT_S = 200, 600
# Rolling-evaluation name -> production model name (trained on the full train split).
# The production encoder ensemble (Week 3) averages four lr-1e-5 runs; rolling uses
# the same recipe with fewer seeds.
PRODUCTION = {"encoder-s0": "encoder-lr1e5", "encoder-s1": "encoder-lr1e5-s1", "encoder-s2": "encoder-lr1e5-s2"}


# ------------------------------------------------------------------ select

def _order(rows: list[dict]) -> list[dict]:
    """Rule 1 + 2: best primary first; within TIE_MARGIN of the leader, more warning then AP."""
    rows = sorted(rows, key=lambda r: -r["recall"])
    if not rows:
        return rows
    top = rows[0]["recall"]
    tied = [r for r in rows if r["recall"] >= top - TIE_MARGIN - 1e-9]
    rest = [r for r in rows if r not in tied]
    tied.sort(key=lambda r: (-(r["warning"] if r["warning"] is not None else -1), -r["ap"]))
    return tied + rest


def _daily_seconds(report: dict, name: str) -> float | None:
    """Projected seconds to score DAILY_CVES with this model (members add up)."""
    m = report["models"][name]
    leaves = [name] if m["family"] != "ensemble" else []
    if m["family"] == "ensemble":
        stack = list(m["members"] or [])
        while stack:
            x = stack.pop()
            if x in report["models"] and report["models"][x]["family"] == "ensemble":
                stack += report["models"][x]["members"] or []
            else:
                leaves.append(x)
    total = 0.0
    for leaf in set(leaves):
        t = (report["models"].get(leaf) or {}).get("timing")
        if t and t["scored_rows"]:
            total += t["score_seconds"] / t["scored_rows"] * DAILY_CVES
    return total


def select(report: dict | None = None) -> dict:
    if report is None:
        with connect(readonly=True) as conn:
            report = stored_report(conn)
    if not report or not report.get("models"):
        raise RuntimeError("no rolling evaluation yet: run `edgewatch rolling run` first")
    rows = []
    for name, m in report["models"].items():
        p = m["pooled"] or {}
        vs = m.get("vs_epss")
        secs = _daily_seconds(report, name)
        rows.append({
            "model": name, "family": m["family"], "recall": p.get("recall_at_10pct") or 0.0,
            "ap": p.get("avg_precision") or 0.0, "warning": (p.get("lead") or {}).get("median_days_warning"),
            "vs_epss": vs, "beats_epss_paired": bool(vs and vs["range"][0] > 0),
            "beats_epss_plain": bool(vs and vs["diff"] > 0),
            "daily_seconds": secs, "fast_enough": secs is None or secs < DAILY_LIMIT_S,
        })
    learned = _order([r for r in rows if r["family"] != "baseline"])
    baselines = _order([r for r in rows if r["family"] == "baseline"])
    # The tie-break applies among the models that clear the bar, not against ones that don't.
    eligible = _order([r for r in learned if r["beats_epss_paired"] and r["fast_enough"]])
    reasons = [f"pooled over {len(report['folds'])} folds "
               f"({', '.join(f['name'] for f in report['folds'])}): "
               f"{sum(f['positives'] for f in report['folds'])} exploited of "
               f"{sum(f['n'] for f in report['folds']):,} core edge CVEs"]
    if eligible:
        active = eligible[0]
        shadow = next((r for r in learned if r is not active), baselines[0] if baselines else None)
        reasons.append(f"{active['model']} leads the learned models that beat EPSS on the paired check "
                       f"(+{active['vs_epss']['diff'] * 100:.1f} pts, 90% range "
                       f"{active['vs_epss']['range'][0] * 100:+.0f} to {active['vs_epss']['range'][1] * 100:+.0f})")
    else:
        active = baselines[0] if baselines else None
        shadow = learned[0] if learned else None
        best = learned[0] if learned else None
        if best and best["vs_epss"]:
            reasons.append(f"no learned model clears the paired check: the best, {best['model']}, is "
                           f"{best['vs_epss']['diff'] * 100:+.1f} pts vs EPSS with a 90% range of "
                           f"{best['vs_epss']['range'][0] * 100:+.0f} to {best['vs_epss']['range'][1] * 100:+.0f}")
        reasons.append(f"rule 3: production stays on the best baseline ({active['model'] if active else 'none'}); "
                       f"{shadow['model'] if shadow else 'no model'} runs in shadow to keep collecting live evidence")
    if active and active["recall"] and shadow:
        reasons.append(f"primary metric: {active['model']} {active['recall'] * 100:.1f}% vs "
                       f"{shadow['model']} {shadow['recall'] * 100:.1f}% recall at 10% reviewed")
    decision = {"created_at": utcnow(), "rule": "paired", "active": active and active["model"],
                "shadow": shadow and shadow["model"], "reasons": reasons,
                "table": learned + baselines, "report_created_at": report["created_at"]}
    with connect() as conn:
        set_state(conn, "selection", json.dumps(decision, default=float))
    return decision


# ------------------------------------------------------------------ freeze

def _latest_run(conn, name: str) -> int | None:
    row = conn.execute("SELECT MAX(run_id) FROM model_runs WHERE model = ? AND label_days = ?",
                       (name, settings.primary_window)).fetchone()
    return row[0]


def _production_name(name: str) -> str:
    return PRODUCTION.get(name, name)


def _ensure_run(conn_ro, name: str) -> int:
    """Run id of the production model for `name`, building a missing combination
    from production members (scored on validation only)."""
    prod = _production_name(name)
    rid = _latest_run(conn_ro, prod)
    if rid:
        return rid
    from .baselines import BASELINES
    if name in BASELINES:   # cheap, deterministic: train it on the full train split now
        from .runner import fit_and_register, load_dataset
        log.info("no production run for %s yet: training it on the train split", name)
        df, info = load_dataset()
        return fit_and_register(BASELINES[name](), df, info)["run_id"]
    if name in COMBOS:
        from .ensemble import EnsembleModel
        from .runner import fit_and_register, load_dataset
        members = [_production_name(m) for m in COMBOS[name]]
        log.info("building %s from production runs of %s", prod, ", ".join(members))
        df, info = load_dataset()
        return fit_and_register(EnsembleModel(prod, members), df, info)["run_id"]
    raise RuntimeError(f"no production run for {name!r} (expected a model_runs entry named {prod!r}); "
                       f"train it on the full train split first")


def leaves(conn, run_id: int) -> list[int]:
    """The trained runs underneath a run (itself, unless it's an ensemble)."""
    row = conn.execute("SELECT family, params FROM model_runs WHERE run_id = ?", (run_id,)).fetchone()
    if row["family"] != "ensemble":
        return [run_id]
    out = []
    for rid in json.loads(row["params"])["members"].values():
        out += [x for x in leaves(conn, int(rid)) if x not in out]
    return out


def _descendants(conn, run_ids: list[int]) -> list[int]:
    out, stack = [], list(run_ids)
    while stack:
        row = conn.execute("SELECT family, params FROM model_runs WHERE run_id = ?", (stack.pop(),)).fetchone()
        if row and row["family"] == "ensemble":
            for rid in json.loads(row["params"])["members"].values():
                if int(rid) not in out:
                    out.append(int(rid))
                    stack.append(int(rid))
    return out


def _fingerprint(conn, run_id: int) -> dict:
    row = conn.execute("SELECT run_id, model, family FROM model_runs WHERE run_id = ?", (run_id,)).fetchone()
    out = {"run_id": run_id, "model": row["model"], "family": row["family"]}
    path = ROOT / "models" / f"{row['model']}-run{run_id}"
    weights = sorted(path.glob("*.safetensors")) if path.is_dir() else []
    if weights:
        h = hashlib.sha256()
        for w in weights:
            with open(w, "rb") as f:
                for chunk in iter(lambda: f.read(1 << 20), b""):
                    h.update(chunk)
        out["path"], out["sha256"] = str(path.relative_to(ROOT)), h.hexdigest()
    elif row["family"] in ("encoder", "llm"):
        raise RuntimeError(f"weights for run #{run_id} not found in {path}")
    return out


def freeze(active: str | None = None, shadow: str | None = None, force: bool = False,
           _promotion: dict | None = None) -> dict:
    with connect(readonly=True) as conn:
        if get_state(conn, "final_scored") and not force and not _promotion:
            raise RuntimeError("the test split was already scored for the frozen models; "
                               "re-freezing now would make the test result meaningless (use --force to override)")
        decision = json.loads(get_state(conn, "selection") or "null")
    if not (active and shadow) and not decision:
        raise RuntimeError("no selection yet: run `edgewatch select` (or pass --active and --shadow)")
    active = active or decision["active"]
    shadow = shadow or decision["shadow"]
    with connect(readonly=True) as conn:
        a_id = _ensure_run(conn, active)
    with connect(readonly=True) as conn:
        s_id = _ensure_run(conn, shadow) if shadow else None
    with connect(readonly=True) as conn:
        refs = {n: _latest_run(conn, n) for n in ("epss", "cvss")}
        frozen = {
            "frozen_at": utcnow(), "rule": "paired",
            "active": {"rolling_name": active, "model": _production_name(active), "run_id": a_id,
                       "leaves": [_fingerprint(conn, r) for r in leaves(conn, a_id)]},
            "shadow": s_id and {"rolling_name": shadow, "model": _production_name(shadow), "run_id": s_id,
                                "leaves": [_fingerprint(conn, r) for r in leaves(conn, s_id)]},
            "references": refs,
            "overridden": bool(not _promotion and decision
                               and (active != decision["active"] or shadow != decision["shadow"])),
            "promotion": _promotion,
            "selection_reasons": (decision or {}).get("reasons"),
        }
    with connect() as conn:
        set_state(conn, "frozen", json.dumps(frozen))
    return frozen


def verify_frozen(conn) -> list[str]:
    """Problems with the frozen weights on disk (empty list = all checksums match)."""
    frozen = json.loads(get_state(conn, "frozen") or "null")
    if not frozen:
        return ["nothing frozen"]
    problems = []
    for role in ("active", "shadow"):
        for leaf in (frozen.get(role) or {}).get("leaves", []):
            if "sha256" in leaf and _fingerprint(conn, leaf["run_id"]).get("sha256") != leaf["sha256"]:
                problems.append(f"{role}: weights of run #{leaf['run_id']} changed since freezing")
    return problems


# ------------------------------------------------------------------ final (test, once)

def _has_test(conn, run_id: int) -> bool:
    return conn.execute("SELECT 1 FROM predictions WHERE run_id = ? AND split = 'test' LIMIT 1",
                        (run_id,)).fetchone() is not None


def _score_run(conn, run_id: int, test, train):
    """Test scores for one stored run, from its saved weights or its definition."""
    from .baselines import BASELINES
    row = conn.execute("SELECT model, family, params FROM model_runs WHERE run_id = ?", (run_id,)).fetchone()
    core = (test["segment"] == "core").to_numpy()
    scores = np.full(len(test), np.nan)
    if row["family"] in ("baseline", "tabular", "logit"):   # deterministic: refit on train, score test
        m = BASELINES[row["model"]]()
        m.fit(train)
        return m.score(test), m.probabilistic
    if row["family"] == "encoder":
        from .encoder import EncoderModel
        m = EncoderModel.load(ROOT / "models" / f"{row['model']}-run{run_id}")
        scores[core] = m.score(test[core].reset_index(drop=True))
        return scores, True
    if row["family"] == "ensemble":
        from .ensemble import EnsembleModel
        p = json.loads(row["params"])
        m = EnsembleModel(row["model"], [str(r) for r in p["members"].values()], p["weights"], p["method"])
        scores[core] = m.score(test[core].reset_index(drop=True))
        return scores, m.probabilistic
    raise RuntimeError(f"run #{run_id} ({row['family']}) can't be scored on test here")


def final(df=None) -> dict:
    """Score the test split ONCE for the frozen active/shadow models and EPSS/CVSS."""
    from .metrics import evaluate
    from .runner import graded_frame, load_dataset, vs_reference

    with connect(readonly=True) as conn:
        done = get_state(conn, "final_scored")
        if done:
            return json.loads(done)
        frozen = json.loads(get_state(conn, "frozen") or "null")
        if not frozen:
            raise RuntimeError("freeze a model first: `edgewatch select` then `edgewatch freeze`")
        problems = verify_frozen(conn)
        if problems:
            raise RuntimeError("; ".join(problems))
        targets = [frozen["active"]["run_id"]] + ([frozen["shadow"]["run_id"]] if frozen.get("shadow") else [])
        targets += [r for r in frozen["references"].values() if r]
        # Every run involved, members included. Members always have smaller run ids
        # than the ensembles built from them, so ascending order scores members first.
        order = sorted(set(targets) | set(_descendants(conn, targets)))
    if df is None:
        df, _ = load_dataset()
    test = df[df["split"] == "test"].reset_index(drop=True)
    train = df[df["split"] == "train"]
    if test.empty:
        raise RuntimeError("no test rows")
    for rid in order:
        with connect(readonly=True) as conn:
            if _has_test(conn, rid):
                continue
            log.info("scoring test for run #%d", rid)
            scores, prob = _score_run(conn, rid, test, train)
        metrics = evaluate(test, scores, probabilistic=prob)
        with connect() as conn:
            m = json.loads(conn.execute("SELECT metrics FROM model_runs WHERE run_id = ?", (rid,)).fetchone()[0] or "{}")
            m["test"] = metrics
            conn.execute("UPDATE model_runs SET metrics = ?, final = 1 WHERE run_id = ?",
                         (json.dumps(m, default=float), rid))
            now = utcnow()
            conn.executemany("INSERT OR REPLACE INTO predictions VALUES (?,?,?,?,?)",
                             [(rid, c, "test", None if not np.isfinite(s) else float(s), now)
                              for c, s in zip(test["cve_id"], scores)])
    out = {"scored_at": utcnow(), "rows": {}}
    with connect(readonly=True) as conn:
        g = graded_frame(conn, "test")
        epss = frozen["references"].get("epss")
        for role, rid in [("active", frozen["active"]["run_id"]),
                          ("shadow", (frozen.get("shadow") or {}).get("run_id")),
                          ("epss", epss), ("cvss", frozen["references"].get("cvss"))]:
            if not rid:
                continue
            r = conn.execute("SELECT model, metrics FROM model_runs WHERE run_id = ?", (rid,)).fetchone()
            t = json.loads(r["metrics"])["test"] or {}
            out["rows"][role] = {
                "model": r["model"], "run_id": rid, "n": t.get("n"), "positives": t.get("positives"),
                "recall_at_10pct": t.get("recall_at_10pct"), "recall_at_20pct": t.get("recall_at_20pct"),
                "avg_precision": t.get("avg_precision"), "ci": (t.get("ci") or {}).get("recall_at_10pct"),
                "median_days_warning": (t.get("lead") or {}).get("median_days_warning"),
                "vs_epss": vs_reference(conn, rid, epss, "test") if epss and rid != epss and len(g) else None,
            }
    with connect() as conn:
        set_state(conn, "final_scored", json.dumps(out, default=float))
    return out


# ------------------------------------------------------------------ promotion (pre-registered 2026-11-08)

PROMOTE_LIVE_MIN_POSITIVES = 30
PROMOTION_RULE = (
    "Promote the shadow to active if (a) on the one-time test split its paired difference vs the "
    "active model has a 90% range above zero, or, failing that, (b) on the live scorecard, with at "
    f"least {PROMOTE_LIVE_MIN_POSITIVES} exploited CVEs in closed 30-day windows, the same paired "
    "check passes. Recorded before the test split was scored.")


def promotion_check(conn) -> dict:
    """Does the frozen shadow meet the pre-registered promotion rule?"""
    from .metrics import paired_bootstrap
    from .. import production
    frozen = json.loads(get_state(conn, "frozen") or "null")
    if not frozen or not frozen.get("shadow"):
        return {"eligible": False, "reasons": ["no frozen shadow model"], "rule": PROMOTION_RULE}
    a, sh = frozen["active"]["run_id"], frozen["shadow"]["run_id"]
    reasons, eligible, basis = [], False, None
    final = json.loads(get_state(conn, "final_scored") or "null")
    if final:
        from .runner import vs_reference
        vs = vs_reference(conn, sh, a, "test")
        if vs:
            ok = vs["range"][0] > 0
            reasons.append(f"test split: shadow vs active {vs['diff'] * 100:+.1f} pts recall@10% "
                           f"(90% range {vs['range'][0] * 100:+.0f} to {vs['range'][1] * 100:+.0f}): "
                           + ("passes" if ok else "does not pass"))
            if ok:
                eligible, basis = True, {"split": "test", **vs}
        else:
            reasons.append("test split scored, but no graded test rows to compare on")
    else:
        reasons.append("test split not scored yet (edgewatch final)")
    if not eligible:
        sc = production.scorecard(conn)
        if sc["closed_positives"] < PROMOTE_LIVE_MIN_POSITIVES:
            reasons.append(f"live: {sc['closed_positives']} exploited CVEs in closed windows, "
                           f"rule needs {PROMOTE_LIVE_MIN_POSITIVES}")
        else:
            import pandas as pd
            from datetime import date, timedelta
            g = pd.read_sql_query(
                f"""SELECT cve_id, published, label_{settings.primary_window} AS label FROM labels
                    WHERE split = 'live' AND segment = 'core' AND label_{settings.primary_window} IS NOT NULL
                    AND published <= ?""", conn, params=(sc["closed_through"],))
            g["published"] = pd.to_datetime(g["published"]).dt.date
            g["week"] = [d - timedelta(days=d.weekday()) for d in g["published"]]

            def scores(rid):
                got = dict(conn.execute("SELECT cve_id, score FROM predictions WHERE run_id = ? AND split = 'live'",
                                        (rid,)).fetchall())
                return np.array([got.get(c) if got.get(c) is not None else -np.inf for c in g["cve_id"]], float)
            vs = paired_bootstrap(g, scores(sh), scores(a), reps=2000)
            ok = vs["range"][0] > 0
            reasons.append(f"live ({sc['closed_positives']} exploited, closed through {sc['closed_through']}): "
                           f"shadow vs active {vs['diff'] * 100:+.1f} pts (90% range {vs['range'][0] * 100:+.0f} "
                           f"to {vs['range'][1] * 100:+.0f}): " + ("passes" if ok else "does not pass"))
            if ok:
                eligible, basis = True, {"split": "live", **vs}
    return {"eligible": eligible, "basis": basis, "reasons": reasons, "rule": PROMOTION_RULE,
            "active": frozen["active"]["model"], "shadow": frozen["shadow"]["model"]}


def promote() -> dict:
    """Swap active and shadow if, and only if, the pre-registered rule is met."""
    with connect(readonly=True) as conn:
        check = promotion_check(conn)
    if not check["eligible"]:
        raise RuntimeError("promotion rule not met: " + "; ".join(check["reasons"]))
    f = freeze(check["shadow"], check["active"],
               _promotion={"at": utcnow(), "rule": PROMOTION_RULE, "basis": check["basis"],
                           "previous_active": check["active"]})
    return {"check": check, "frozen": f}


def promote_exception(reason: str) -> dict:
    """Swap active and shadow OUTSIDE the pre-registered rule, as a documented exception.

    For when the active model's evaluation no longer applies (e.g. its input changed after
    freezing). Records the reason and the evidence at the time: the rule check, the live
    scorecard, the EPSS drift check and the test result. Weights are not retrained."""
    from .. import production
    if not reason or len(reason.strip()) < 20:
        raise RuntimeError("an exception needs a written reason (at least a sentence)")
    with connect(readonly=True) as conn:
        check = promotion_check(conn)
        if not check.get("shadow") or check["shadow"] == check.get("active"):
            raise RuntimeError("no distinct frozen shadow to promote")
        evidence = {"rule_check": check["reasons"], "scorecard": production.scorecard(conn),
                    "epss_drift": production.epss_drift(conn),
                    "test": json.loads(get_state(conn, "final_scored") or "null")}
    f = freeze(check["shadow"], check["active"],
               _promotion={"at": utcnow(), "type": "exception", "reason": reason.strip(),
                           "rule": PROMOTION_RULE, "rule_met": check["eligible"],
                           "previous_active": check["active"], "evidence": evidence})
    return {"check": check, "frozen": f}
