"""The argument parser: every `edgewatch` command and its options."""
from __future__ import annotations

import argparse
from datetime import date


def _data(sub) -> None:
    """Data pipeline steps."""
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


def _models(sub) -> None:
    """Evaluating and training models."""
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


def _lifecycle(sub) -> None:
    """Selection, freezing, the final test, briefs, live scoring and promotion."""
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


def _responsible(sub) -> None:
    """Responsible AI checks."""
    sub.add_parser("fairness", help="recall at the 10%% budget and calibration by vendor size, KEV history, "
                                    "device category and text source")
    fb = sub.add_parser("feedback", help="list open problem reports (wrong brief, answer or score), or resolve one")
    fb.add_argument("--resolve", type=int, metavar="ID", help="mark this report resolved")
    fb.add_argument("--note", help="what was done (needed with --resolve)")
    sub.add_parser("rai-errors", help="misses and false alarms of the production model, with reasons "
                                      "(validation and live; for the Responsible AI page)")
    rv = sub.add_parser("review", help="summarise the human review of briefs (filled on the Review page)")
    rv.add_argument("--sheet", metavar="CSV", help="review sheet (default EDGEWATCH_REVIEW_SHEET)")


def _assistant(sub) -> None:
    """Part 2: Ask EdgeWatch."""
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
    ce.add_argument("--split", choices=["dev", "held_out", "all", "redteam"], default="dev",
                    help="redteam: the adversarial set (build it with `chat-eval build --split redteam`)")
    ce.add_argument("--ablation", choices=["full", "no_rag", "no_rewrite"], default="full")
    ce.add_argument("--model")
    ce.add_argument("--limit", type=int)
    cj = sub.add_parser("chat-judge", help="Part 2: build or run the misreading set that measures the judge-model check")
    cj.add_argument("action", choices=["build", "run", "show", "redteam"],
                    help="redteam: can instructions planted in tool outputs fool the judge?")
    cj.add_argument("--model", help="judge model (default EDGEWATCH_CHAT_JUDGE_MODEL)")


def _intel(sub) -> None:
    """Part 3: generative intelligence features."""
    af = sub.add_parser("advisory-fields", help="Part 3: read versions, fixes, workarounds and exploitation "
                                                "from fetched vendor advisories (quote-checked)")
    af.add_argument("action", choices=["extract", "report"])
    af.add_argument("--limit", type=int, help="read at most this many pages")
    af.add_argument("--concurrency", type=int, default=8)
    af.add_argument("--model", help="OpenAI model (default EDGEWATCH_CHAT_MODEL)")
    wk = sub.add_parser("weekly", help="Part 3: write and check the weekly threat summary for edge devices")
    wk.add_argument("--week", metavar="YYYY-MM-DD", help="any day of the week to summarise (default: last full week)")
    wk.add_argument("--model", help="OpenAI model (default EDGEWATCH_CHAT_MODEL)")


def _other(sub) -> None:
    """Inspection, the daily job, status and the dashboard."""
    tt = sub.add_parser("show-text", help="print the text the models read for a few CVEs")
    tt.add_argument("cve_ids", nargs="*")
    sub.add_parser("daily", help="the scheduled job: kev + update + gaps + snapshots + epss + labels")
    sub.add_parser("status", help="counts, the Week 1 label checkpoint, recent runs")
    sv = sub.add_parser("serve", help="run the dashboard")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--reload", action="store_true")


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(prog="edgewatch", description="Edge-device exploitation early warning")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    for group in (_data, _models, _lifecycle, _responsible, _assistant, _intel, _other):
        group(sub)
    return p
