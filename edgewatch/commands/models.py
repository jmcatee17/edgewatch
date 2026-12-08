"""Model commands: evaluate baselines, train the encoder and LLM, ensembles, rolling evaluation."""
from __future__ import annotations

from ..config import settings
from ..db import connect
from .common import pct, print_result, require


# ------------------------------------------------------------------ evaluate

def _day_one_share(v: dict) -> float:
    return v.get("current_share", 1 - v["snapshot_share"])


def _coverage_warning(results: list[dict]) -> None:
    cov = results[0]["coverage"] if results else {}
    low = {k: 1 - _day_one_share(v) for k, v in cov.items() if k != "live" and _day_one_share(v) > 0.1}
    if low:
        print("WARNING: day-one snapshots missing for part of the data "
              + ", ".join(f"{k} {v * 100:.0f}% day-one" for k, v in low.items())
              + ".\n         Those rows use today's record, which can leak later information (extra"
              "\n         references, edited text). Treat these numbers as provisional; re-run after"
              "\n         `edgewatch snapshots` and `edgewatch cna-fallback` finish.\n")


def _eval_line(name: str, m: dict) -> str:
    ci = (m.get("ci") or {}).get("recall_at_10pct")
    rng = f"{ci[0] * 100:4.0f}-{ci[1] * 100:3.0f}%" if ci else "-"
    lead = m["lead"]
    med = "-" if lead["median_days_warning"] is None else f"{lead['median_days_warning']:.0f} days"
    return (f"  {name:<10} {pct(m['recall_at_10pct']):>11} {rng:>15} {pct(m['recall_at_20pct']):>11} "
            f"{pct(m['avg_precision']):>9} {lead['with_warning']:>3}/{lead['caught']:<3} {med:>12}")


def _eval_split(results: list[dict], split: str) -> None:
    first = next((r[split] for r in results if r[split]), None)
    if not first:
        print(f"no graded {split} rows")
        return
    print(f"\n{split.upper()}: core edge, {first['n']:,} CVEs, {first['positives']} exploited "
          f"within {settings.primary_window} days ({first['base_rate'] * 100:.1f}%)")
    print(f"  {'model':<10} {'recall@10%':>11} {'90% range':>15} {'recall@20%':>11} {'avg prec':>9} {'warned':>7} {'median warn':>12}")
    for r in sorted(results, key=lambda r: -((r[split] or {}).get('recall_at_10pct') or 0)):
        if r[split]:
            print(_eval_line(r["model"], r[split]))


def evaluate(args) -> None:
    from ..modeling.runner import run_models
    if args.final:
        print("FINAL run: the test split will be scored. Model choices should already be frozen.\n")
    results = run_models([n.strip() for n in args.models.split(",") if n.strip()], args.final)
    _coverage_warning(results)
    for split in ("val", "test") if args.final else ("val",):
        _eval_split(results, split)
    print("\nrecall@10%: share of exploited CVEs caught by reviewing the top-scored 10%.")
    print("warned: caught CVEs flagged before CISA listed them (rest were zero-days).")


# ------------------------------------------------------------------ training

def train_encoder(args) -> None:
    require(("torch", "transformers"), "encoder")
    from ..modeling.encoder import EncoderModel
    from ..modeling.runner import fit_and_register, load_dataset
    df, info = load_dataset()
    model = EncoderModel(name=args.name, base=args.base, epochs=args.epochs, lr=args.lr,
                         batch_size=args.batch_size, max_len=args.max_len, pos_share=args.pos_share,
                         train_from=args.train_from, seed=args.seed, device=args.device, limit=args.limit)
    r = fit_and_register(model, df, info, final=args.final)
    print_result(r, f"best epoch {model.params['best_epoch']} of {args.epochs} "
                    f"(chosen on the dev slice), {model.params['minutes']} min")


def train_llm(args) -> None:
    require(("mlx_lm",), "llm")
    from ..modeling.llm import LLMModel
    from ..modeling.runner import fit_and_register, load_dataset
    df, info = load_dataset()
    model = LLMModel(name=args.name, base=args.base, iters=args.iters, batch_size=args.batch_size, lr=args.lr,
                     rank=args.rank, num_layers=args.num_layers, max_seq_len=args.max_seq_len,
                     pos_share=args.pos_share, checkpoints=args.checkpoints, train_from=args.train_from,
                     seed=args.seed, limit=args.limit, grad_checkpoint=args.grad_checkpoint, reuse=args.reuse)
    r = fit_and_register(model, df, info, final=args.final)
    print_result(r, f"best checkpoint: iter {model.params['best_iter']} of {args.iters} "
                    f"(chosen on the dev slice), {model.params['minutes']} min")


def ensemble(args) -> None:
    from ..modeling.ensemble import EnsembleModel
    from ..modeling.runner import fit_and_register, load_dataset
    weights = [float(x) for x in args.weights.split(",")] if args.weights else None
    model = EnsembleModel(args.name, args.members.split(","), weights, args.method)
    df, info = load_dataset()
    r = fit_and_register(model, df, info, final=args.final)
    print_result(r, "members: " + ", ".join(model.members))


def show_text(args) -> None:
    from ..modeling.runner import load_dataset
    from ..modeling.text import build_text
    df, _ = load_dataset()
    cve_ids = args.cve_ids
    rows = df[df.cve_id.isin(cve_ids)] if cve_ids else df[(df.segment == "core") & (df.label == 1)].tail(3)
    for r in rows.to_dict("records"):
        print(f"=== {r['cve_id']}  (label: {r['label']})\n{build_text(r)}\n")


# ------------------------------------------------------------------ rolling

def rolling(args) -> None:
    from ..modeling import rolling as rl
    if args.action == "run":
        models = [m.strip() for m in args.models.split(",") if m.strip()]
        if "encoder" in models:
            require(("torch", "transformers"), "encoder")
        seeds = [int(x) for x in args.seeds.split(",")]
        folds = args.folds.split(",") if args.folds else None
        report = rl.run_rolling(models, seeds, folds, redo=args.redo)
    else:
        with connect(readonly=True) as conn:
            report = rl.stored_report(conn)
        report = report or rl.build_report()
    print_rolling(report)


def _share(x) -> str:
    return "-" if x is None else f"{x * 100:.0f}%"


def _fold_table(report: dict, folds: list[dict]) -> None:
    print(f"\nROLLING EVALUATION: core edge, exploited within {report['window']} days")
    print(f"  {'fold':<8} {'graded':>7} {'exploited':>10} {'trained before':>15} {'NVD day-one':>12} {'EPSS':>6}")
    for f in folds:
        print(f"  {f['name']:<8} {f['n']:>7,} {f['positives']:>10} {f['train_before']:>15} "
              f"{_share(f['day_one_share']):>12} {_share(f['epss_share']):>6}")
    tot_p = sum(f["positives"] for f in folds)
    print(f"  {'pooled':<8} {sum(f['n'] for f in folds):>7,} {tot_p:>10}   (validation alone: 14)")
    if report.get("seeds"):
        print(f"  encoder seeds: {', '.join(report['seeds'])}")


def _vs_text(vs: dict | None) -> str:
    if not vs:
        return "reference"
    return (f"{vs['diff'] * 100:+5.1f} ({vs['range'][0] * 100:+.0f} to {vs['range'][1] * 100:+.0f})"
            + (" *" if vs["range"][0] > 0 else "  "))


def _model_line(n: str, m: dict, folds: list[dict]) -> str:
    p = m["pooled"] or {}
    ci = (p.get("ci") or {}).get("recall_at_10pct")
    rng = f"{ci[0] * 100:3.0f}-{ci[1] * 100:3.0f}%" if ci else "-"
    fb = "-" if m["folds_beating_epss"] is None else f"{m['folds_beating_epss']}/{len(folds)}"
    byf = "".join(f"{pct(m['by_fold'][f['name']]['recall_at_10pct']):>8}" for f in folds)
    return (f"  {n:<22} {pct(p.get('recall_at_10pct')):>10} {rng:>11} {pct(p.get('avg_precision')):>9} "
            f"{_vs_text(m.get('vs_epss')):>24} {fb:>11}  {byf}")


def _day_one_lines(report: dict, names: list[str], folds: list[dict]) -> None:
    if not (report.get("day_one_folds") and len(report["day_one_folds"]) < len(folds)):
        return
    print(f"  Day-one-only folds ({', '.join(report['day_one_folds'])}):")
    for n in names[:6]:
        p = report["models"][n].get("pooled_day_one") or {}
        vs = report["models"][n].get("vs_epss_day_one")
        print(f"    {n:<22} recall@10% {pct(p.get('recall_at_10pct'))}  avg prec {pct(p.get('avg_precision'))}"
              + (f"  vs EPSS {vs['diff'] * 100:+.1f}" if vs else ""))


def print_rolling(report: dict) -> None:
    if not report.get("folds"):
        print("no rolling results yet: run  edgewatch rolling run")
        return
    folds = report["folds"]
    _fold_table(report, folds)
    names = sorted(report["models"], key=lambda n: -((report["models"][n]["pooled"] or {}).get("recall_at_10pct") or 0))
    head = "".join(f"{f['name']:>8}" for f in folds)
    print(f"\n  {'model':<22} {'recall@10%':>10} {'90% range':>11} {'avg prec':>9} {'vs EPSS (paired)':>24} {'folds>EPSS':>11}  recall@10% by fold")
    print(f"  {'':<22} {'':>10} {'':>11} {'':>9} {'':>24} {'':>11}  {head}")
    for n in names:
        print(_model_line(n, report["models"][n], folds))
    print("\n  * = 90% range of the paired difference vs EPSS is above zero (the selection rule's bar).")
    _day_one_lines(report, names, folds)
    print("\nNext: edgewatch select")


COMMANDS = {
    "evaluate": evaluate,
    "train-encoder": train_encoder,
    "train-llm": train_llm,
    "ensemble": ensemble,
    "show-text": show_text,
    "rolling": rolling,
}
