"""Day-to-day production commands: explain (briefs) and live (score, write briefs, scorecard)."""
from __future__ import annotations

import json

from ..db import connect, get_state
from .common import require


# ------------------------------------------------------------------ explain

def _explain_run_id(model: str | None) -> int:
    """The named model's latest run, or the frozen active model's."""
    from ..modeling.ensemble import resolve_members
    with connect(readonly=True) as conn:
        if model:
            return next(iter(resolve_members(conn, [model]).values()))
        frozen = json.loads(get_state(conn, "frozen") or "null")
    if not frozen:
        raise SystemExit("pass --model NAME (or freeze a model first)")
    return frozen["active"]["run_id"]


def _review(run_id: int, args) -> None:
    from ..modeling import explain as ex
    s = ex.review_sheet(run_id, args.split, args.review)
    print(f"wrote {args.review}: {s['rows']} briefs, {s['flagged_rows']} with automatic flags {s['flag_counts']}")
    print("Fill the REVIEW_ columns. Judge each brief on the day-one facts first; the HINDSIGHT columns are for the error analysis.")


def explain(args) -> None:
    from ..modeling import explain as ex
    run_id = _explain_run_id(args.model)
    if args.review:
        _review(run_id, args)
        return
    require(("mlx_lm",), "llm")
    out = ex.explain_run(run_id, args.split, args.budget, args.cves or None, ex.Explainer(args.llm), redo=args.redo)
    for r in out[: args.show]:
        print(f"\n{r['cve_id']}" + (f"   [flags: {', '.join(r['flags'])}]" if r["flags"] else ""))
        print(f"  {r['text']}")
    n_flag = sum(bool(r["flags"]) for r in out)
    print(f"\n{len(out)} briefs written for run #{run_id} ({args.split}); {n_flag} with automatic flags.")
    print(f"Spot-check sheet:  edgewatch explain --model {args.model or '<frozen>'} --split {args.split} "
          f"--review data/explanations_review.csv")


# ------------------------------------------------------------------ live

def _live_score() -> None:
    from .. import live_jobs
    n = live_jobs.step_score_live()   # same step the daily job runs, so System health sees it
    with connect(readonly=True) as conn:
        st = json.loads(get_state(conn, "live_scored") or "{}")
        integ = json.loads(get_state(conn, "frozen_integrity") or "{}")
    print(f"scored {n} new predictions:", ", ".join(f"run #{k}: {v}" for k, v in st.get("scored", {}).items()))
    print("frozen weights:", "; ".join(integ.get("problems") or []) or "checksums match")


def _live_explain() -> None:
    from .. import live_jobs
    print(f"{live_jobs.step_explain_live()} new briefs")


def _scorecard_line(r: dict) -> str:
    rec = "-" if r.get("recall_at_10pct") is None else f"{r['recall_at_10pct'] * 100:.0f}%"
    ap = "-" if r.get("avg_precision") is None else f"{r['avg_precision'] * 100:.0f}%"
    return (f"  {r['role']:<7} {r['model']:<22} scored {r['scored']:>5}  recall@10% {rec:>5}  avg prec {ap:>5}  "
            f"flagged now {r['flagged_now']:>3}  flagged & already in KEV: {', '.join(r['flagged_in_kev']) or '-'}")


def _live_scorecard() -> None:
    from .. import production
    with connect(readonly=True) as conn:
        sc = production.scorecard(conn)
    print(f"LIVE SCORECARD: core edge, {sc['closed']} CVEs with a closed {sc['window']}-day window "
          f"({sc['closed_positives']} exploited), {sc['open']} still open")
    for r in sc["rows"]:
        print(_scorecard_line(r))


def live(args) -> None:
    {"score": _live_score, "explain": _live_explain}.get(args.action, _live_scorecard)()


COMMANDS = {
    "explain": explain,
    "live": live,
}
