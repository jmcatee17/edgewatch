"""Part 3 commands: structured advisory reading and the weekly threat summary."""
from __future__ import annotations


def _show_report(rep: dict) -> None:
    print(f"ADVISORY FIELDS ({rep['prompt_version']}): {rep['pages']} pages read, {rep['advisories']} are advisories"
          f" · ${rep['cost_usd']:.3f}")
    print("  field               given   kept   passed the quote check")
    for name, f in rep["fields"].items():
        rate = "-" if f["pass_rate"] is None else f"{f['pass_rate']:.0%}"
        print(f"  {name:<18} {f['given']:>6} {f['kept']:>6}   {rate}")
    print(f"  exploitation: {rep['exploitation']}")
    print(f"  fix:          {rep['fix']}")


def advisory_fields(args) -> None:
    from ..intel import advisories
    if args.action == "extract":
        out = advisories.extract(limit=args.limit, concurrency=args.concurrency, model=args.model)
        print(f"read {out['read']} of {out['attempted']} pages · ${out['cost_usd']:.3f}")
    _show_report(advisories.report())


def _checks_line(c: dict) -> str:
    state = "checked" if c["ok"] else "UNSUPPORTED: " + "; ".join(c["problems"])
    return f"[{state}{' (rewritten once)' if c.get('rewritten') else ''}]"


def weekly(args) -> None:
    from datetime import date
    from ..intel import weekly as wk
    out = wk.write(date.fromisoformat(args.week) if args.week else None, model=args.model)
    print(f"WEEKLY SUMMARY {out['week']} · ${out['cost_usd']:.4f}\n\n{out['text']}\n\n{_checks_line(out['checks'])}")


COMMANDS = {"advisory-fields": advisory_fields, "weekly": weekly}
