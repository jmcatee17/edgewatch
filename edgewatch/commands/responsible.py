"""Responsible AI commands: fairness (subgroup recall and calibration), problem reports and the
human review of briefs."""
from __future__ import annotations

from .common import pct

DIMENSIONS = {"vendor_size": "vendor size", "kev_history": "vendor KEV history",
              "category": "device category", "text_source": "day-one text source"}


def _range(r: dict) -> str:
    return f"{pct(r['range'][0])}-{pct(r['range'][1])}" if r["range"] else "-"


def _group_line(r: dict) -> str:
    calib = f"  mean score {r['mean_score']:.3f} vs rate {r['observed_rate']:.3f}" if "mean_score" in r else ""
    gap = f"  <- {r['gap'].upper()} overall" if r["gap"] else ""
    return (f"    {r['group']:<24} {r['n']:>5} {r['exploited']:>5} {r['caught']:>6.1f} {pct(r['recall']):>7} "
            f"{_range(r):>11} {pct(r['flag_share']):>7}{calib}{gap}")


def _view(name: str, t: dict | None) -> None:
    if not t:
        print(f"  {name}: no scores stored")
        return
    o = t["overall"]
    print(f"  {name}: {o['n']} CVEs, {o['exploited']} exploited, recall@10% {pct(o['recall'])} ({_range(o)})")
    print(f"    {'group':<24} {'CVEs':>5} {'expl':>5} {'caught':>6} {'recall':>7} {'90% range':>11} {'flagged':>7}")
    for dim, rows in t["groups"].items():
        print(f"   [{DIMENSIONS.get(dim, dim)}]")
        for r in rows:
            print(_group_line(r))


def fairness(args=None) -> None:
    from ..modeling.fairness import fairness as run_fairness
    rep = run_fairness()
    print(f"FAIRNESS: recall inside the overall top {rep['budget']:.0%} queue, by group "
          f"(large vendor = {rep['large_vendor']}+ core edge CVEs in training)")
    for role, m in rep["models"].items():
        print(f"\n{role.upper()} {m['model']} (run #{m['run_id']})")
        for view in ("test", "rolling"):
            _view(view, m.get(view))
        if m.get("coefficients"):
            print("  weights (standardized):", ", ".join(f"{k} {v:+.2f}" for k, v in m["coefficients"].items()))
    print("\nGaps beyond noise (group range wholly off the overall recall):")
    for line in rep["gaps"] or ["none"]:
        print(f"  - {line}")


def _list_reports() -> None:
    from ..db import connect
    from ..feedback import open_reports
    with connect(readonly=True) as conn:
        rows = open_reports(conn, limit=200)
    for r in rows:
        print(f"#{r['id']:<4} {r['at'][:16]} {r['kind']:<7} {r['cve_id'] or '-':<16} {r['note'][:100]}")
    print(f"{len(rows)} open report(s). Resolve one: edgewatch feedback --resolve ID --note \"what was done\"")


def feedback(args) -> None:
    if not args.resolve:
        _list_reports()
        return
    if not args.note:
        raise SystemExit("--resolve needs --note \"what was done\"")
    from ..db import connect
    from ..feedback import resolve
    with connect() as conn:
        ok = resolve(conn, args.resolve, args.note)
    print(f"report #{args.resolve} resolved" if ok else f"no open report #{args.resolve}")


def _accuracy(t: dict) -> str:
    if not t["reviewed"]:
        return "none judged yet"
    rng = f", 90% range {pct(t['range'][0]).strip()}-{pct(t['range'][1]).strip()}" if t["range"] else ""
    return f"{t['accurate']}/{t['reviewed']} accurate ({pct(t['accuracy']).strip()}{rng})"


def _tally_line(name: str, t: dict) -> str:
    use = f"mean usefulness {t['useful_mean']}/5 over {t['useful_n']}" if t["useful_mean"] is not None else "no usefulness scores"
    return f"  {name:<10} {t['reviewed']:>3}/{t['briefs']:<3} reviewed   {_accuracy(t)}   {use}"


def review(args) -> None:
    from pathlib import Path
    from .. import review as rv
    from ..config import settings
    path = Path(args.sheet) if args.sheet else settings.review_sheet
    if not path.exists():
        raise SystemExit(f"no review sheet at {path}: write one with edgewatch explain --review {path}")
    s = rv.summary(rv.load(path)[1])
    print(f"BRIEF REVIEW  {path}  (fill it on the Review page, /review)")
    for name, t in (("all", s), ("flagged", s["flagged"]), ("unflagged", s["unflagged"])):
        print(_tally_line(name, t))


def _errors_view(name: str, v: dict) -> None:
    s = v["summary"]
    if not s:
        print(f"\n{name}: no scores stored")
        return
    print(f"\n{name.upper()}: {s['cves']} core CVEs, {s['exploited']} exploited, recall@10% {pct(s['recall']).strip()}; "
          f"{s['missed']} missed, {s['false_alarms']} false alarms of {s['flagged']} flagged")
    for cls, n in s["miss_reasons"].items():
        print(f"  {n:>3}  {cls}")
    for m in v["misses"][:10]:
        print(f"    {m['cve_id']:<17} {str(m['edge_vendor']):<20} top {m['rank_top_pct']:>5}%  {m['reason']}")


def rai_errors(args=None) -> None:
    from ..modeling.errors import analyse
    rep = analyse()
    print(f"ERROR ANALYSIS: {rep['model']} (stored for the Responsible AI page, /responsible)")
    for name, v in rep["views"].items():
        _errors_view(name, v)


COMMANDS = {"fairness": fairness, "feedback": feedback, "review": review, "rai-errors": rai_errors}
