"""Small helpers shared by the command handlers."""
from __future__ import annotations

import importlib


def pct(x, signed: bool = False) -> str:
    if x is None:
        return "   -  "
    return f"{x * 100:+5.1f}" if signed else f"{x * 100:5.1f}%"


def require(modules: tuple[str, ...], extra: str) -> None:
    """Exit with the install hint when an optional library is missing."""
    try:
        for m in modules:
            importlib.import_module(m)
    except ImportError:
        what = "library" if len(modules) == 1 else "libraries"
        raise SystemExit(f'missing {what}: run  pip install -e ".[{extra}]"')


def print_result(r: dict, extra: str = "") -> None:
    """Validation summary for a newly trained run, with its paired check against EPSS."""
    from ..db import connect
    from ..modeling.runner import leaderboard
    m = r["val"]
    ci = (m.get("ci") or {}).get("recall_at_10pct")
    print(f"\n{r['model']} (run #{r['run_id']}), validation core edge, {m['positives']} exploited of {m['n']:,}:")
    print(f"  recall@10%    {m['recall_at_10pct'] * 100:5.1f}%" + (f"   90% range {ci[0] * 100:.0f}-{ci[1] * 100:.0f}%" if ci else ""))
    print(f"  recall@20%    {m['recall_at_20pct'] * 100:5.1f}%")
    print(f"  avg precision {m['avg_precision'] * 100:5.1f}%")
    if extra:
        print("  " + extra)
    with connect(readonly=True) as conn:
        row = next((x for x in leaderboard(conn) if x["run_id"] == r["run_id"]), None)
    vs = row and row.get("vs_epss")
    if vs:
        print(f"  vs EPSS       {vs['diff'] * 100:+5.1f} pts recall@10%   90% range {vs['range'][0] * 100:+.0f} to "
              f"{vs['range'][1] * 100:+.0f}   (better in {vs['p_better'] * 100:.0f}% of resamples)")
    print("\nCompare on the dashboard's Model performance page.")
