"""Production lifecycle commands: select, freeze, final, promote."""
from __future__ import annotations

from ..config import settings
from ..db import connect, get_state
from .common import pct


def select(args=None) -> None:
    from ..modeling.selection import select as run_select
    d = run_select()
    print("\nSELECTION (rule: paired check vs EPSS, on the rolling evaluation)")
    print(f"  {'model':<22} {'recall@10%':>10} {'avg prec':>9} {'median warn':>12} {'vs EPSS':>8} {'paired bar':>11} {'200 CVEs':>9}")
    for r in d["table"]:
        vs = r["vs_epss"]
        bar = "-" if not vs else ("passes" if r["beats_epss_paired"] else "fails")
        t = "-" if r["daily_seconds"] is None else f"{r['daily_seconds']:.0f} s"
        w = "-" if r["warning"] is None else f"{r['warning']:.0f} days"
        print(f"  {r['model']:<22} {pct(r['recall']):>10} {pct(r['ap']):>9} {w:>12} "
              f"{pct(vs['diff'], True) if vs else 'ref':>8} {bar:>11} {t:>9}")
    print(f"\n  ACTIVE  {d['active']}\n  SHADOW  {d['shadow']}")
    for r in d["reasons"]:
        print(f"  - {r}")
    print("\nNext: edgewatch freeze   (records these runs and their weight checksums)")


def freeze(args) -> None:
    from ..modeling.freeze import freeze as run_freeze
    f = run_freeze(args.active, args.shadow, force=args.force)
    for role in ("active", "shadow"):
        x = f.get(role)
        if not x:
            continue
        print(f"{role.upper():<7} {x['model']} (run #{x['run_id']})" + ("" if x["model"] == x["rolling_name"]
                                                                      else f"  [rolling name: {x['rolling_name']}]"))
        for leaf in x["leaves"]:
            print(f"          #{leaf['run_id']:<4} {leaf['model']:<22} {leaf.get('sha256', '')[:16]}")
    if f["overridden"]:
        print("NOTE: this overrides the selection rule's choice; the write-up should say why.")
    print("\nFrozen. Next, once: edgewatch final   (scores the test split)")


def _final_line(role: str, r: dict) -> str:
    ci = r["ci"]
    rng = f"{ci[0] * 100:3.0f}-{ci[1] * 100:3.0f}%" if ci else "-"
    vs = r["vs_epss"]
    vt = f"{vs['diff'] * 100:+5.1f} ({vs['range'][0] * 100:+.0f} to {vs['range'][1] * 100:+.0f})" if vs else "-"
    return (f"  {role:<7} {r['model']:<22} {pct(r['recall_at_10pct']):>10} {rng:>11} {pct(r['recall_at_20pct']):>10} "
            f"{pct(r['avg_precision']):>9} {vt:>22}")


def final(args=None) -> None:
    from ..modeling.finaltest import final as run_final
    with connect(readonly=True) as conn:
        already = get_state(conn, "final_scored")
    if not already:
        print("FINAL: scoring the test split once for the frozen models, EPSS and CVSS.\n")
    out = run_final()
    if already:
        print(f"The test split was already scored on {out['scored_at']}; showing the stored result.\n")
    first = next(iter(out["rows"].values()))
    print(f"TEST: core edge, {first['n']:,} CVEs, {first['positives']} exploited within {settings.primary_window} days")
    print(f"  {'role':<7} {'model':<22} {'recall@10%':>10} {'90% range':>11} {'recall@20%':>10} {'avg prec':>9} {'vs EPSS (paired)':>22}")
    for role, r in out["rows"].items():
        print(_final_line(role, r))


# ------------------------------------------------------------------ promote

def _promote_exception(args) -> None:
    from ..modeling.promotion import promote_exception
    if not args.yes:
        print("A documented exception promotes the shadow outside the pre-registered rule.")
        print(f"  reason: {args.exception}")
        print("Re-run with --yes to record it and swap active and shadow.")
        return
    f = promote_exception(args.exception)["frozen"]
    print(f"EXCEPTION recorded. Active is now {f['active']['model']} (run #{f['active']['run_id']}); "
          f"shadow {f['shadow']['model']} (run #{f['shadow']['run_id']}).")
    print(f"  reason: {f['promotion']['reason']}")
    print("  The rule check, live scorecard, EPSS drift and test result at this moment are stored with it.")
    print("Next: edgewatch live score && edgewatch live explain")


def promote(args) -> None:
    from ..modeling.promotion import promote as run_promote, promotion_check
    if args.exception:
        _promote_exception(args)
        return
    with connect(readonly=True) as conn:
        c = promotion_check(conn)
    print(f"PROMOTION CHECK: shadow {c.get('shadow')} vs active {c.get('active')}")
    print(f"  rule: {c['rule']}")
    for r in c["reasons"]:
        print(f"  - {r}")
    if not c["eligible"]:
        print("\nNot eligible: production stays as frozen.")
        return
    if not args.yes:
        print("\nEligible. Run `edgewatch promote --yes` to make the shadow the active model.")
        return
    out = run_promote()
    print(f"\nPromoted: active is now {out['frozen']['active']['model']} (run #{out['frozen']['active']['run_id']}), "
          f"shadow {out['frozen']['shadow']['model']}.")


COMMANDS = {
    "select": select,
    "freeze": freeze,
    "final": final,
    "promote": promote,
}
