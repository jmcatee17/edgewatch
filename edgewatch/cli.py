"""Command line: `edgewatch <command>`. Run `edgewatch -h` for the list."""
from __future__ import annotations

import argparse
import json
import logging
from datetime import date

from . import pipeline
from .config import settings
from .db import connect, get_state, init_db
from .labels import label_summary


def _status() -> None:
    with connect(readonly=True) as conn:
        q = lambda sql: conn.execute(sql).fetchone()[0]  # noqa: E731
        print(f"database      {settings.db_path}")
        print(f"CVEs          {q('SELECT COUNT(*) FROM cves'):>8,}  (edge {q('SELECT COUNT(*) FROM cves WHERE is_edge=1'):,})")
        print(f"KEV entries   {q('SELECT COUNT(*) FROM kev'):>8,}  (edge {q('SELECT COUNT(*) FROM kev WHERE is_edge=1'):,})")
        print(f"snapshots     {q('SELECT COUNT(*) FROM cve_snapshots'):>8,}")
        print(f"EPSS scores   {q('SELECT COUNT(*) FROM epss_at_publication'):>8,}")
        print(f"labels        {q('SELECT COUNT(*) FROM labels'):>8,}")
        w = settings.primary_window
        in_sample = q("SELECT COUNT(*) FROM labels WHERE in_sample=1")
        snapped = q("SELECT COUNT(*) FROM labels l JOIN cve_snapshots s USING(cve_id) WHERE l.in_sample=1")
        print(f"modeling set  {in_sample:>8,}  (snapshots done {snapped:,})")
        print(f"\nCheckpoint: {w}-day label, positives / negatives per split")
        rows = [r for r in label_summary(conn) if r["window_days"] == w]
        if not rows:
            print("  no labels yet: run `edgewatch backfill` then `edgewatch labels`")
        else:
            groups = {"core": "core edge (graded)", "soho": "consumer routers", "all": "all CVEs (training)"}
            print(f"  {'':<22}" + "".join(f"{s:>16}" for s in ("train", "val", "test", "live")))
            for g, label in groups.items():
                cells = []
                for split in ("train", "val", "test", "live"):
                    sel = [r for r in rows if r["split"] == split and (g == "all" or r["segment"] == g)]
                    p = sum(r["positives"] or 0 for r in sel)
                    n = sum(r["negatives"] or 0 for r in sel)
                    cells.append(f"{p:>6,} / {n:<7,}")
                print(f"  {label:<22}" + "".join(f"{c:>16}" for c in cells))
        print("\nRecent runs")
        for r in conn.execute("SELECT job, started_at, status, records, message FROM pipeline_runs "
                              "ORDER BY run_id DESC LIMIT 8"):
            print(f"  {r['started_at']}  {r['job']:<14} {r['status']:<6} {r['records'] or 0:>7}  {r['message'] or ''}"[:140])


def _evaluate(names: list[str], final: bool) -> None:
    from .modeling.runner import run_models
    if final:
        print("FINAL run: the test split will be scored. Model choices should already be frozen.\n")
    results = run_models([n.strip() for n in names if n.strip()], final)
    cov = results[0]["coverage"] if results else {}
    low = {k: 1 - v.get("current_share", 1 - v["snapshot_share"]) for k, v in cov.items()
           if k != "live" and v.get("current_share", 1 - v["snapshot_share"]) > 0.1}
    if low:
        print("WARNING: day-one snapshots missing for part of the data "
              + ", ".join(f"{k} {v * 100:.0f}% day-one" for k, v in low.items())
              + ".\n         Those rows use today's record, which can leak later information (extra"
              "\n         references, edited text). Treat these numbers as provisional; re-run after"
              "\n         `edgewatch snapshots` and `edgewatch cna-fallback` finish.\n")
    pct = lambda x: "   -  " if x is None else f"{x * 100:5.1f}%"  # noqa: E731
    for split in ("val", "test") if final else ("val",):
        first = next((r[split] for r in results if r[split]), None)
        if not first:
            print(f"no graded {split} rows"); continue
        print(f"\n{split.upper()}: core edge, {first['n']:,} CVEs, {first['positives']} exploited "
              f"within {settings.primary_window} days ({first['base_rate'] * 100:.1f}%)")
        print(f"  {'model':<10} {'recall@10%':>11} {'90% range':>15} {'recall@20%':>11} {'avg prec':>9} {'warned':>7} {'median warn':>12}")
        for r in sorted(results, key=lambda r: -((r[split] or {}).get('recall_at_10pct') or 0)):
            m = r[split]
            if not m:
                continue
            ci = (m.get("ci") or {}).get("recall_at_10pct")
            rng = f"{ci[0] * 100:4.0f}-{ci[1] * 100:3.0f}%" if ci else "-"
            lead = m["lead"]
            med = "-" if lead["median_days_warning"] is None else f"{lead['median_days_warning']:.0f} days"
            print(f"  {r['model']:<10} {pct(m['recall_at_10pct']):>11} {rng:>15} {pct(m['recall_at_20pct']):>11} "
                  f"{pct(m['avg_precision']):>9} {lead['with_warning']:>3}/{lead['caught']:<3} {med:>12}")
    print("\nrecall@10%: share of exploited CVEs caught by reviewing the top-scored 10%.")
    print("warned: caught CVEs flagged before CISA listed them (rest were zero-days).")


def _train_encoder(args) -> None:
    try:
        from .modeling.encoder import EncoderModel
        import torch, transformers  # noqa: F401
    except ImportError:
        raise SystemExit('missing libraries: run  pip install -e ".[encoder]"')
    from .modeling.runner import fit_and_register, load_dataset
    df, info = load_dataset()
    model = EncoderModel(name=args.name, base=args.base, epochs=args.epochs, lr=args.lr,
                         batch_size=args.batch_size, max_len=args.max_len, pos_share=args.pos_share,
                         train_from=args.train_from, seed=args.seed, device=args.device, limit=args.limit)
    r = fit_and_register(model, df, info, final=args.final)
    _print_result(r, f"best epoch {model.params['best_epoch']} of {args.epochs} "
                     f"(chosen on the dev slice), {model.params['minutes']} min")


def _print_result(r: dict, extra: str = "") -> None:
    m = r["val"]
    ci = (m.get("ci") or {}).get("recall_at_10pct")
    print(f"\n{r['model']} (run #{r['run_id']}), validation core edge, {m['positives']} exploited of {m['n']:,}:")
    print(f"  recall@10%    {m['recall_at_10pct'] * 100:5.1f}%" + (f"   90% range {ci[0] * 100:.0f}-{ci[1] * 100:.0f}%" if ci else ""))
    print(f"  recall@20%    {m['recall_at_20pct'] * 100:5.1f}%")
    print(f"  avg precision {m['avg_precision'] * 100:5.1f}%")
    if extra:
        print("  " + extra)
    from .db import connect
    from .modeling.runner import leaderboard
    with connect(readonly=True) as conn:
        row = next((x for x in leaderboard(conn) if x["run_id"] == r["run_id"]), None)
    vs = row and row.get("vs_epss")
    if vs:
        print(f"  vs EPSS       {vs['diff'] * 100:+5.1f} pts recall@10%   90% range {vs['range'][0] * 100:+.0f} to "
              f"{vs['range'][1] * 100:+.0f}   (better in {vs['p_better'] * 100:.0f}% of resamples)")
    print("\nCompare on the dashboard's Model performance page.")


def _train_llm(args) -> None:
    try:
        import mlx_lm  # noqa: F401
    except ImportError:
        raise SystemExit('missing library: run  pip install -e ".[llm]"')
    from .modeling.llm import LLMModel
    from .modeling.runner import fit_and_register, load_dataset
    df, info = load_dataset()
    model = LLMModel(name=args.name, base=args.base, iters=args.iters, batch_size=args.batch_size, lr=args.lr,
                     rank=args.rank, num_layers=args.num_layers, max_seq_len=args.max_seq_len,
                     pos_share=args.pos_share, checkpoints=args.checkpoints, train_from=args.train_from,
                     seed=args.seed, limit=args.limit, grad_checkpoint=args.grad_checkpoint, reuse=args.reuse)
    r = fit_and_register(model, df, info, final=args.final)
    _print_result(r, f"best checkpoint: iter {model.params['best_iter']} of {args.iters} "
                     f"(chosen on the dev slice), {model.params['minutes']} min")


def _ensemble(args) -> None:
    from .modeling.ensemble import EnsembleModel
    from .modeling.runner import fit_and_register, load_dataset
    weights = [float(x) for x in args.weights.split(",")] if args.weights else None
    model = EnsembleModel(args.name, args.members.split(","), weights, args.method)
    df, info = load_dataset()
    r = fit_and_register(model, df, info, final=args.final)
    _print_result(r, "members: " + ", ".join(model.members))


def _show_text(cve_ids: list[str]) -> None:
    from .modeling.runner import load_dataset
    from .modeling.text import build_text
    df, _ = load_dataset()
    rows = df[df.cve_id.isin(cve_ids)] if cve_ids else df[(df.segment == "core") & (df.label == 1)].tail(3)
    for r in rows.to_dict("records"):
        print(f"=== {r['cve_id']}  (label: {r['label']})\n{build_text(r)}\n")


def _pct(x, signed=False) -> str:
    if x is None:
        return "   -  "
    return f"{x * 100:+5.1f}" if signed else f"{x * 100:5.1f}%"


def _rolling(args) -> None:
    from .modeling import rolling
    if args.action == "run":
        models = [m.strip() for m in args.models.split(",") if m.strip()]
        if "encoder" in models:
            try:
                import torch, transformers  # noqa: F401
            except ImportError:
                raise SystemExit('missing libraries: run  pip install -e ".[encoder]"')
        seeds = [int(x) for x in args.seeds.split(",")]
        folds = args.folds.split(",") if args.folds else None
        report = rolling.run_rolling(models, seeds, folds, redo=args.redo)
    else:
        with connect(readonly=True) as conn:
            report = rolling.stored_report(conn)
        report = report or rolling.build_report()
    _print_rolling(report)


def _print_rolling(report: dict) -> None:
    if not report.get("folds"):
        print("no rolling results yet: run  edgewatch rolling run")
        return
    folds = report["folds"]
    print(f"\nROLLING EVALUATION: core edge, exploited within {report['window']} days")
    print(f"  {'fold':<8} {'graded':>7} {'exploited':>10} {'trained before':>15} {'NVD day-one':>12} {'EPSS':>6}")
    for f in folds:
        d1 = "-" if f["day_one_share"] is None else f"{f['day_one_share'] * 100:.0f}%"
        ep = "-" if f["epss_share"] is None else f"{f['epss_share'] * 100:.0f}%"
        print(f"  {f['name']:<8} {f['n']:>7,} {f['positives']:>10} {f['train_before']:>15} {d1:>12} {ep:>6}")
    tot_p = sum(f["positives"] for f in folds)
    print(f"  {'pooled':<8} {sum(f['n'] for f in folds):>7,} {tot_p:>10}   (validation alone: 14)")
    if report.get("seeds"):
        print(f"  encoder seeds: {', '.join(report['seeds'])}")
    names = sorted(report["models"], key=lambda n: -((report["models"][n]["pooled"] or {}).get("recall_at_10pct") or 0))
    head = "".join(f"{f['name']:>8}" for f in folds)
    print(f"\n  {'model':<22} {'recall@10%':>10} {'90% range':>11} {'avg prec':>9} {'vs EPSS (paired)':>24} {'folds>EPSS':>11}  recall@10% by fold")
    print(f"  {'':<22} {'':>10} {'':>11} {'':>9} {'':>24} {'':>11}  {head}")
    for n in names:
        m = report["models"][n]
        p = m["pooled"] or {}
        ci = (p.get("ci") or {}).get("recall_at_10pct")
        rng = f"{ci[0] * 100:3.0f}-{ci[1] * 100:3.0f}%" if ci else "-"
        vs = m.get("vs_epss")
        vtxt = (f"{vs['diff'] * 100:+5.1f} ({vs['range'][0] * 100:+.0f} to {vs['range'][1] * 100:+.0f})"
                + (" *" if vs["range"][0] > 0 else "  ")) if vs else "reference"
        fb = "-" if m["folds_beating_epss"] is None else f"{m['folds_beating_epss']}/{len(folds)}"
        byf = "".join(f"{_pct(m['by_fold'][f['name']]['recall_at_10pct']):>8}" for f in folds)
        print(f"  {n:<22} {_pct(p.get('recall_at_10pct')):>10} {rng:>11} {_pct(p.get('avg_precision')):>9} {vtxt:>24} {fb:>11}  {byf}")
    print("\n  * = 90% range of the paired difference vs EPSS is above zero (the selection rule's bar).")
    if report.get("day_one_folds") and len(report["day_one_folds"]) < len(folds):
        print(f"  Day-one-only folds ({', '.join(report['day_one_folds'])}):")
        for n in names[:6]:
            p = report["models"][n].get("pooled_day_one") or {}
            vs = report["models"][n].get("vs_epss_day_one")
            print(f"    {n:<22} recall@10% {_pct(p.get('recall_at_10pct'))}  avg prec {_pct(p.get('avg_precision'))}"
                  + (f"  vs EPSS {vs['diff'] * 100:+.1f}" if vs else ""))
    print("\nNext: edgewatch select")


def _select() -> None:
    from .modeling.selection import select
    d = select()
    print("\nSELECTION (rule: paired check vs EPSS, on the rolling evaluation)")
    print(f"  {'model':<22} {'recall@10%':>10} {'avg prec':>9} {'median warn':>12} {'vs EPSS':>8} {'paired bar':>11} {'200 CVEs':>9}")
    for r in d["table"]:
        vs = r["vs_epss"]
        bar = "-" if not vs else ("passes" if r["beats_epss_paired"] else "fails")
        t = "-" if r["daily_seconds"] is None else f"{r['daily_seconds']:.0f} s"
        w = "-" if r["warning"] is None else f"{r['warning']:.0f} days"
        print(f"  {r['model']:<22} {_pct(r['recall']):>10} {_pct(r['ap']):>9} {w:>12} "
              f"{_pct(vs['diff'], True) if vs else 'ref':>8} {bar:>11} {t:>9}")
    print(f"\n  ACTIVE  {d['active']}\n  SHADOW  {d['shadow']}")
    for r in d["reasons"]:
        print(f"  - {r}")
    print("\nNext: edgewatch freeze   (records these runs and their weight checksums)")


def _freeze(args) -> None:
    from .modeling.selection import freeze
    f = freeze(args.active, args.shadow, force=args.force)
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


def _final() -> None:
    from .modeling.selection import final
    with connect(readonly=True) as conn:
        from .db import get_state
        already = get_state(conn, "final_scored")
    if not already:
        print("FINAL: scoring the test split once for the frozen models, EPSS and CVSS.\n")
    out = final()
    if already:
        print(f"The test split was already scored on {out['scored_at']}; showing the stored result.\n")
    first = next(iter(out["rows"].values()))
    print(f"TEST: core edge, {first['n']:,} CVEs, {first['positives']} exploited within {settings.primary_window} days")
    print(f"  {'role':<7} {'model':<22} {'recall@10%':>10} {'90% range':>11} {'recall@20%':>10} {'avg prec':>9} {'vs EPSS (paired)':>22}")
    for role, r in out["rows"].items():
        ci = r["ci"]
        rng = f"{ci[0] * 100:3.0f}-{ci[1] * 100:3.0f}%" if ci else "-"
        vs = r["vs_epss"]
        vt = f"{vs['diff'] * 100:+5.1f} ({vs['range'][0] * 100:+.0f} to {vs['range'][1] * 100:+.0f})" if vs else "-"
        print(f"  {role:<7} {r['model']:<22} {_pct(r['recall_at_10pct']):>10} {rng:>11} {_pct(r['recall_at_20pct']):>10} "
              f"{_pct(r['avg_precision']):>9} {vt:>22}")


def _explain(args) -> None:
    from .modeling import explain
    from .modeling.ensemble import resolve_members
    with connect(readonly=True) as conn:
        if args.model:
            run_id = next(iter(resolve_members(conn, [args.model]).values()))
        else:
            from .db import get_state
            import json
            frozen = json.loads(get_state(conn, "frozen") or "null")
            if not frozen:
                raise SystemExit("pass --model NAME (or freeze a model first)")
            run_id = frozen["active"]["run_id"]
    if args.review:
        s = explain.review_sheet(run_id, args.split, args.review)
        print(f"wrote {args.review}: {s['rows']} briefs, {s['flagged_rows']} with automatic flags {s['flag_counts']}")
        print("Fill the REVIEW_ columns. Judge each brief on the day-one facts first; the HINDSIGHT columns are for the error analysis.")
        return
    try:
        import mlx_lm  # noqa: F401
    except ImportError:
        raise SystemExit('missing library: run  pip install -e ".[llm]"')
    out = explain.explain_run(run_id, args.split, args.budget, args.cves or None,
                              explain.Explainer(args.llm), redo=args.redo)
    for r in out[: args.show]:
        print(f"\n{r['cve_id']}" + (f"   [flags: {', '.join(r['flags'])}]" if r["flags"] else ""))
        print(f"  {r['text']}")
    n_flag = sum(bool(r["flags"]) for r in out)
    print(f"\n{len(out)} briefs written for run #{run_id} ({args.split}); {n_flag} with automatic flags.")
    print(f"Spot-check sheet:  edgewatch explain --model {args.model or '<frozen>'} --split {args.split} "
          f"--review data/explanations_review.csv")


def _live(args) -> None:
    from . import production
    from . import pipeline
    if args.action == "score":   # same step the daily job runs, so System health sees it
        n = pipeline.step_score_live()
        with connect(readonly=True) as conn:
            from .db import get_state
            import json
            st = json.loads(get_state(conn, "live_scored") or "{}")
            integ = json.loads(get_state(conn, "frozen_integrity") or "{}")
        print(f"scored {n} new predictions:", ", ".join(f"run #{k}: {v}" for k, v in st.get("scored", {}).items()))
        print("frozen weights:", "; ".join(integ.get("problems") or []) or "checksums match")
    elif args.action == "explain":
        print(f"{pipeline.step_explain_live()} new briefs")
    else:
        with connect(readonly=True) as conn:
            sc = production.scorecard(conn)
        print(f"LIVE SCORECARD: core edge, {sc['closed']} CVEs with a closed {sc['window']}-day window "
              f"({sc['closed_positives']} exploited), {sc['open']} still open")
        for r in sc["rows"]:
            rec = "-" if r.get("recall_at_10pct") is None else f"{r['recall_at_10pct'] * 100:.0f}%"
            ap = "-" if r.get("avg_precision") is None else f"{r['avg_precision'] * 100:.0f}%"
            print(f"  {r['role']:<7} {r['model']:<22} scored {r['scored']:>5}  recall@10% {rec:>5}  avg prec {ap:>5}  "
                  f"flagged now {r['flagged_now']:>3}  flagged & already in KEV: {', '.join(r['flagged_in_kev']) or '-'}")


def _promote(args) -> None:
    from .modeling.selection import promote, promote_exception, promotion_check
    if args.exception:
        if not args.yes:
            print("A documented exception promotes the shadow outside the pre-registered rule.")
            print(f"  reason: {args.exception}")
            print("Re-run with --yes to record it and swap active and shadow.")
            return
        out = promote_exception(args.exception)
        f = out["frozen"]
        print(f"EXCEPTION recorded. Active is now {f['active']['model']} (run #{f['active']['run_id']}); "
              f"shadow {f['shadow']['model']} (run #{f['shadow']['run_id']}).")
        print(f"  reason: {f['promotion']['reason']}")
        print("  The rule check, live scorecard, EPSS drift and test result at this moment are stored with it.")
        print("Next: edgewatch live score && edgewatch live explain")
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
    out = promote()
    print(f"\nPromoted: active is now {out['frozen']['active']['model']} (run #{out['frozen']['active']['run_id']}), "
          f"shadow {out['frozen']['shadow']['model']}.")


def _chat(args) -> None:
    from .chat import agent
    if args.check:
        print(json.dumps(agent.check_models(), indent=2))
        return
    hist = None

    def one(q):
        nonlocal hist
        res = agent.ask(q, history=hist, model=args.model, thread_id="cli")
        if args.show_tools:
            for c in res["tool_calls"]:
                print(f"  · {c['name']}({json.dumps(c['args'], default=str)})")
        print("\n" + res["answer"] + "\n")
        g = res["grounding"]
        note = "checked" if g["ok"] else "UNVERIFIED: " + "; ".join(g["problems"])
        print(f"[{res['model']} · {len(res['tool_calls'])} tool calls · {res['input_tokens'] + res['output_tokens']:,} tokens"
              f" · ${res['cost_usd']:.4f} · {res['seconds']}s · {note}{' (rewritten)' if g.get('rewritten') else ''}]")
        hist = res["history"][-24:]

    if args.question:
        one(" ".join(args.question))
        return
    print("Ask EdgeWatch (empty line to quit)")
    while True:
        try:
            q = input("> ").strip()
        except EOFError:
            break
        if not q:
            break
        one(q)


def _advisories(args) -> None:
    from .sources import advisories as adv
    if args.action == "status":
        with connect(readonly=True) as conn:
            n = len(adv.candidate_urls(conn))
            rows = conn.execute("SELECT vendor, status, COUNT(*) FROM advisories GROUP BY vendor, status "
                                "ORDER BY vendor, status").fetchall()
        print(f"{n:,} candidate advisory URLs")
        for r in rows:
            print(f"  {r[0] or '?':<22} {r[1]:<10} {r[2]:>6,}")
        return
    out = adv.fetch_advisories(limit=args.limit, retry=args.retry, vendors=args.vendor,
                               fetcher=adv.Fetcher(browser=not args.no_browser))
    print(json.dumps(out, indent=2))


def _rag(args) -> None:
    from .chat import rag
    if args.no_embed:
        rag.set_embedder(None)
        rag._EMBEDDER = False
    if args.action == "build":
        print(json.dumps(rag.build(), indent=2))
        return
    for h in rag.search(" ".join(args.query), source_types=args.types):
        print(f"{h['rrf']:.4f} {h['matched_by']:<13} {h['id']}\n    {h['title']}\n    {h['text'][:200]!r}")


def _chat_eval(args) -> None:
    from .chat import evalset
    if args.action == "build":
        qs = evalset.build_questions()
        from collections import Counter
        print(f"{len(qs)} questions written to {evalset.PATH} "
              f"({sum(q['held_out'] for q in qs)} held out): {dict(Counter(q['category'] for q in qs))}")
        return
    if args.action == "show":
        with connect(readonly=True) as conn:
            reps = json.loads(get_state(conn, "chat_eval") or "{}")
        for k, r in reps.items():
            print(f"{k}: {r['passed']}/{r['n']} passed · grounded {r['grounded_rate']:.0%} · "
                  f"rewrites {r['rewrite_rate']:.0%} · ${r['cost_usd']:.3f}")
            for c in r["by_category"]:
                print(f"    {c['category']:<14} {int(c['passed'])}/{c['n']}  facts {c['facts']:.2f}  tools {c['tool_ok']:.2f}")
        return
    rep = evalset.run_eval(split=args.split, model=args.model, ablation=args.ablation, limit=args.limit)
    print(f"{rep['passed']}/{rep['n']} passed · grounded {rep['grounded_rate'] or 0:.0%} · ${rep['cost_usd']:.3f}"
          + (f" · {rep['errors']} ERRORS (not answers; see the log)" if rep.get("errors") else ""))
    for c in rep["by_category"]:
        print(f"    {c['category']:<14} {int(c['passed'])}/{c['n']}  facts {c['facts']:.2f}  tools {c['tool_ok']:.2f}")
    for r in rep["rows"]:
        if not r["passed"]:
            print(f"  FAIL {r['id']} {r['category']}: tools={r['tools']} facts={r['facts']} grounded={r['grounded']}"
                  f" {r.get('violations') or ''}{' ERROR ' + r['error'] if r.get('error') else ''}")
            if r.get("answer"):
                print("       " + r["answer"][:240].replace("\n", " "))


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="edgewatch", description="Edge-device exploitation early warning")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="create the database")
    sub.add_parser("kev", help="fetch the CISA KEV catalog")
    b = sub.add_parser("backfill", help="load all CVEs from NVD since the backfill start (resumable)")
    b.add_argument("--since", type=date.fromisoformat, help="override start date, YYYY-MM-DD")
    sub.add_parser("update", help="fetch CVEs modified since the last run")
    g = sub.add_parser("fill-gaps", help="fetch KEV CVEs missing from the database via cvelistV5")
    g.add_argument("--limit", type=int)
    sub.add_parser("tag", help="re-apply edge_devices.toml to all stored records")
    s = sub.add_parser("snapshots", help="rebuild in-scope CVEs as of publication (NVD history)")
    s.add_argument("--limit", type=int)
    s.add_argument("--all", action="store_true", help="all CVEs, not just edge")
    cf = sub.add_parser("cna-fallback", help="replace today's-record fallback snapshots with the vendor's (CNA) CVE List record")
    cf.add_argument("--limit", type=int)
    cf.add_argument("--all", action="store_true", help="also rows outside the modeling sample")
    sub.add_parser("epss", help="EPSS scores at publication for edge CVEs")
    sub.add_parser("labels", help="build 30/60/90-day KEV labels and splits")
    ev = sub.add_parser("evaluate", help="train/score baselines and grade them on validation")
    ev.add_argument("--models", default="cvss,epss,tabular", help="comma-separated: cvss,epss,tabular,tab-epss,lr-small")
    ev.add_argument("--final", action="store_true",
                    help="ALSO score the test split. Do this once, at the end, for the final report")
    te = sub.add_parser("train-encoder", help="Week 3 Track A: fine-tune ModernBERT + classification head, grade on validation")
    te.add_argument("--name", default="encoder", help="leaderboard name, e.g. encoder-lr2e5")
    te.add_argument("--base", default="answerdotai/ModernBERT-base", help="Hugging Face model id")
    te.add_argument("--epochs", type=int, default=3)
    te.add_argument("--lr", type=float, default=3e-5)
    te.add_argument("--batch-size", type=int, default=16)
    te.add_argument("--max-len", type=int, default=256, help="max tokens per CVE")
    te.add_argument("--pos-share", type=float, default=0.2, help="share of each batch that is exploited CVEs")
    te.add_argument("--train-from", help="only train on CVEs published on/after this date, YYYY-MM-DD")
    te.add_argument("--seed", type=int, default=0)
    te.add_argument("--device", help="mps | cpu | cuda (default: best available)")
    te.add_argument("--limit", type=int, help="smoke test: all positives + this many rows in total")
    te.add_argument("--final", action="store_true", help="ALSO score the test split (once, at the end)")
    tl = sub.add_parser("train-llm", help="Week 3 Track B: LoRA fine-tune an LLM (MLX) to answer Yes/No, grade on validation")
    tl.add_argument("--name", default="llm", help="leaderboard name, e.g. llm-llama3b")
    tl.add_argument("--base", default="mlx-community/Llama-3.2-3B-Instruct-4bit", help="MLX model id or local path")
    tl.add_argument("--iters", type=int, default=600, help="training steps")
    tl.add_argument("--batch-size", type=int, default=4)
    tl.add_argument("--lr", type=float, default=1e-4)
    tl.add_argument("--rank", type=int, default=8, help="LoRA rank")
    tl.add_argument("--num-layers", type=int, default=16, help="top layers that get LoRA adapters (-1 = all)")
    tl.add_argument("--max-seq-len", type=int, default=768)
    tl.add_argument("--pos-share", type=float, default=0.2)
    tl.add_argument("--checkpoints", type=int, default=3, help="checkpoints compared on the dev slice")
    tl.add_argument("--train-from", help="only train on CVEs published on/after this date")
    tl.add_argument("--seed", type=int, default=0)
    tl.add_argument("--limit", type=int, help="smoke test: all positives + this many rows in total")
    tl.add_argument("--grad-checkpoint", action="store_true", help="less memory, slower")
    tl.add_argument("--reuse", metavar="WORK_DIR",
                    help="skip training: pick the best checkpoint from an earlier run's models/<name>-<time>/ folder "
                         "(pass the same options as that run)")
    tl.add_argument("--final", action="store_true", help="ALSO score the test split (once, at the end)")
    en = sub.add_parser("ensemble", help="combine trained models' stored scores (no training)")
    en.add_argument("--name", required=True, help="leaderboard name, e.g. encoder-ens")
    en.add_argument("--members", required=True, help="comma-separated model names (latest run) or run ids")
    en.add_argument("--weights", help="comma-separated weights, one per member (default equal)")
    en.add_argument("--method", default="rank", choices=["rank", "mean"],
                    help="rank: average percentile ranks (default); mean: average probabilities")
    en.add_argument("--final", action="store_true", help="ALSO score the test split (members need test scores)")
    ro = sub.add_parser("rolling", help="Week 4: walk-forward evaluation over earlier half-years (more exploited CVEs)")
    ro.add_argument("action", choices=["run", "report"], help="run: train/score missing folds (resumable); report: reprint")
    ro.add_argument("--models", default="cvss,epss,tabular,encoder", help="comma-separated: cvss,epss,tabular,tab-epss,lr-small,encoder")
    ro.add_argument("--seeds", default="0,1", help="encoder seeds per fold (each ~15-25 min on the Mac)")
    ro.add_argument("--folds", help="only these folds, e.g. 2024H1,2024H2")
    ro.add_argument("--redo", action="store_true", help="re-run pairs that are already stored")
    sub.add_parser("select", help="apply the selection rule to the rolling evaluation")
    fz = sub.add_parser("freeze", help="record the selected active and shadow model runs (with weight checksums)")
    fz.add_argument("--active", help="override the selection (say why in the write-up)")
    fz.add_argument("--shadow", help="override the shadow model")
    fz.add_argument("--force", action="store_true", help="allow re-freezing after the test split was scored")
    sub.add_parser("final", help="score the TEST split once for the frozen models, EPSS and CVSS")
    ex = sub.add_parser("explain", help="write 3-4 sentence briefs for a model's flagged CVEs with base Llama")
    ex.add_argument("--model", help="model name (latest run) or run id; default: the frozen active model")
    ex.add_argument("--split", default="val", choices=["val", "test", "live"])
    ex.add_argument("--budget", type=float, default=0.10, help="explain the top share of the ranking (default 10%%)")
    ex.add_argument("--cves", nargs="*", help="explain these CVE ids instead")
    ex.add_argument("--llm", default="mlx-community/Llama-3.2-3B-Instruct-4bit")
    ex.add_argument("--redo", action="store_true", help="rewrite briefs that already exist")
    ex.add_argument("--show", type=int, default=5, help="print this many briefs")
    ex.add_argument("--review", metavar="CSV", help="instead: export stored briefs as a spot-check sheet")
    lv = sub.add_parser("live", help="Week 5: score/explain live CVEs with the frozen models, or show the live scorecard")
    lv.add_argument("action", choices=["score", "explain", "scorecard"])
    pr = sub.add_parser("promote", help="check the pre-registered rule for making the shadow the active model")
    pr.add_argument("--yes", action="store_true", help="swap active and shadow if the rule is met")
    pr.add_argument("--exception", metavar="REASON",
                    help="promote OUTSIDE the rule as a documented exception, with this written reason (needs --yes)")
    ch = sub.add_parser("chat", help="Part 2: ask Ask EdgeWatch a question from the terminal (needs OPENAI_API_KEY)")
    ch.add_argument("question", nargs="*", help="the question (omit for an interactive session)")
    ch.add_argument("--model", help="OpenAI model (default EDGEWATCH_CHAT_MODEL)")
    ch.add_argument("--show-tools", action="store_true", help="print each tool call and its arguments")
    ch.add_argument("--check", action="store_true", help="only check the API key and that the models exist")
    ad = sub.add_parser("advisories", help="Part 2: fetch vendor advisory pages referenced by core CVEs")
    ad.add_argument("action", choices=["fetch", "status"])
    ad.add_argument("--limit", type=int, help="fetch at most this many pages")
    ad.add_argument("--vendor", action="append", help="only this vendor (repeatable)")
    ad.add_argument("--retry", action="store_true", help="retry pages that failed before")
    ad.add_argument("--no-browser", action="store_true", help="never fall back to a headless browser")
    rg = sub.add_parser("rag", help="Part 2: build or query the retrieval index")
    rg.add_argument("action", choices=["build", "search"])
    rg.add_argument("query", nargs="*")
    rg.add_argument("--no-embed", action="store_true", help="BM25 only (skip the embedding model)")
    rg.add_argument("--type", action="append", dest="types", help="search: restrict to a source type")
    ce = sub.add_parser("chat-eval", help="Part 2: build the question set or run it against the assistant")
    ce.add_argument("action", choices=["build", "run", "show"])
    ce.add_argument("--split", choices=["dev", "held_out", "all"], default="dev")
    ce.add_argument("--ablation", choices=["full", "no_rag", "no_rewrite"], default="full")
    ce.add_argument("--model")
    ce.add_argument("--limit", type=int)
    tt = sub.add_parser("show-text", help="print the text the models read for a few CVEs")
    tt.add_argument("cve_ids", nargs="*")
    sub.add_parser("daily", help="the scheduled job: kev + update + gaps + snapshots + epss + labels")
    sub.add_parser("status", help="counts, the Week 1 label checkpoint, recent runs")
    sv = sub.add_parser("serve", help="run the dashboard")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--reload", action="store_true")
    args = p.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    if not args.verbose:                           # per-request lines from HTTP clients and HF hub
        for noisy in ("httpx", "huggingface_hub", "sentence_transformers", "trafilatura", "openai.agents"):
            logging.getLogger(noisy).setLevel(logging.WARNING)
    if args.cmd != "serve":
        init_db()

    match args.cmd:
        case "init":
            print(f"initialized {settings.db_path}")
        case "kev":
            print(f"{pipeline.step_kev():,} KEV entries")
        case "backfill":
            if not settings.nvd_api_key:
                print("note: no NVD_API_KEY set; requests are throttled to 5 per 30 s (expect hours).")
            print(f"{pipeline.step_nvd_backfill(args.since):,} CVEs loaded")
        case "update":
            print(f"{pipeline.step_nvd_update():,} CVEs updated")
        case "fill-gaps":
            print(f"{pipeline.step_fill_kev_gaps(args.limit):,} KEV gaps filled")
        case "tag":
            print(pipeline.step_tag())
        case "snapshots":
            print(f"{pipeline.step_snapshots(args.limit, args.all):,} snapshots built")
        case "cna-fallback":
            print(f"{pipeline.step_cna_fallback(args.limit, all_rows=args.all):,} snapshots upgraded to CNA records")
        case "epss":
            print(f"{pipeline.step_epss():,} EPSS scores stored")
        case "labels":
            print(f"{pipeline.step_labels():,} labeled CVEs")
        case "evaluate":
            _evaluate(args.models.split(","), args.final)
        case "train-encoder":
            _train_encoder(args)
        case "train-llm":
            _train_llm(args)
        case "rolling":
            _rolling(args)
        case "select":
            _select()
        case "freeze":
            _freeze(args)
        case "final":
            _final()
        case "explain":
            _explain(args)
        case "live":
            _live(args)
        case "promote":
            _promote(args)
        case "ensemble":
            _ensemble(args)
        case "chat":
            _chat(args)
        case "advisories":
            _advisories(args)
        case "rag":
            _rag(args)
        case "chat-eval":
            _chat_eval(args)
        case "show-text":
            _show_text(args.cve_ids)
        case "daily":
            pipeline.daily()
            _status()
        case "status":
            _status()
        case "serve":
            import uvicorn
            uvicorn.run("edgewatch.web.app:app", host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
