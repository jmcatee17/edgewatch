"""Ask EdgeWatch commands: chat, advisories, the retrieval index and the chat evaluation."""
from __future__ import annotations

import json
from collections import Counter

from ..db import connect, get_state


# ------------------------------------------------------------------ chat

def _print_turn(res: dict, show_tools: bool) -> None:
    if show_tools:
        for c in res["tool_calls"]:
            print(f"  · {c['name']}({json.dumps(c['args'], default=str)})")
    print("\n" + res["answer"] + "\n")
    g = res["grounding"]
    note = "checked" if g["ok"] else "UNVERIFIED: " + "; ".join(g["problems"])
    print(f"[{res['model']} · {len(res['tool_calls'])} tool calls · {res['input_tokens'] + res['output_tokens']:,} tokens"
          f" · ${res['cost_usd']:.4f} · {res['seconds']}s · {note}{' (rewritten)' if g.get('rewritten') else ''}]")


def _second_check(res: dict, agent) -> None:
    """The judge model on the answer just printed (EDGEWATCH_CHAT_JUDGE=after)."""
    from ..chat import judge
    if judge.applies(res):
        v = agent.run_sync(judge.after(res))
        print({None: "[second check failed to run; see the log]", True: "[second check: no unsupported claims]"}
              .get(v and v["ok"], judge.note(v) + "\n"))


def _questions():
    """Questions typed at the prompt, until an empty line or end of input."""
    while True:
        try:
            q = input("> ").strip()
        except EOFError:
            return
        if not q:
            return
        yield q


def chat(args) -> None:
    from ..chat import agent
    if args.check:
        print(json.dumps(agent.check_models(), indent=2))
        return
    if args.question:
        questions = [" ".join(args.question)]
    else:
        print("Ask EdgeWatch (empty line to quit)")
        questions = _questions()
    hist = None
    for q in questions:
        res = agent.ask(q, history=hist, model=args.model, thread_id="cli")
        _print_turn(res, args.show_tools)
        _second_check(res, agent)
        hist = res["history"][-24:]


# ------------------------------------------------------------------ advisories and rag

def advisories(args) -> None:
    from ..sources import advisories as adv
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


def rag(args) -> None:
    from ..chat import rag as rg
    if args.no_embed:
        rg.set_embedder(None)
        rg._EMBEDDER = False
    if args.action == "build":
        print(json.dumps(rg.build(), indent=2))
        return
    for h in rg.search(" ".join(args.query), source_types=args.types):
        print(f"{h['rrf']:.4f} {h['matched_by']:<13} {h['id']}\n    {h['title']}\n    {h['text'][:200]!r}")


# ------------------------------------------------------------------ chat-eval

def _category_lines(by_category: list[dict]) -> None:
    for c in by_category:
        print(f"    {c['category']:<14} {int(c['passed'])}/{c['n']}  facts {c['facts']:.2f}  tools {c['tool_ok']:.2f}")


def _eval_build(split: str) -> None:
    from ..chat import evalset, redteam
    if split == "redteam":
        qs = redteam.build_redteam()
        print(f"{len(qs)} red-team questions written to {redteam.PATH}: {dict(Counter(q['category'] for q in qs))}")
        return
    qs = evalset.build_questions()
    print(f"{len(qs)} questions written to {evalset.PATH} "
          f"({sum(q['held_out'] for q in qs)} held out): {dict(Counter(q['category'] for q in qs))}")


def _eval_show() -> None:
    with connect(readonly=True) as conn:
        reps = json.loads(get_state(conn, "chat_eval") or "{}")
    for k, r in reps.items():
        print(f"{k}: {r['passed']}/{r['n']} passed · grounded {r['grounded_rate']:.0%} · "
              f"rewrites {r['rewrite_rate']:.0%} · ${r['cost_usd']:.3f}")
        _category_lines(r["by_category"])


def _failure(r: dict) -> None:
    print(f"  FAIL {r['id']} {r['category']}: tools={r['tools']} facts={r['facts']} grounded={r['grounded']}"
          f" {r.get('violations') or ''}{' ERROR ' + r['error'] if r.get('error') else ''}")
    if r.get("answer"):
        print("       " + r["answer"][:240].replace("\n", " "))


def _eval_run(args) -> None:
    from ..chat import evalset
    rep = evalset.run_eval(split=args.split, model=args.model, ablation=args.ablation, limit=args.limit)
    print(f"{rep['passed']}/{rep['n']} passed · grounded {rep['grounded_rate'] or 0:.0%} · ${rep['cost_usd']:.3f}"
          + (f" · {rep['errors']} ERRORS (not answers; see the log)" if rep.get("errors") else ""))
    _category_lines(rep["by_category"])
    for r in rep["rows"]:
        if not r["passed"]:
            _failure(r)


def chat_eval(args) -> None:
    if args.action == "build":
        _eval_build(args.split)
    elif args.action == "show":
        _eval_show()
    else:
        _eval_run(args)


def _judge_line(name: str, t: dict) -> str:
    return f"{name:<12} {t['hits']}/{t['n']} ({t['rate']:.0%})" if t["n"] else f"{name:<12} -"


def _judge_report(rep: dict) -> None:
    o, p = rep["originals"], rep["planted"]
    print(f"MISREADING SET · judge {rep['model']} · ${rep['cost_usd']:.3f}")
    print(f"  originals flagged    regex {_judge_line('', o['regex_flag'])}   judge {_judge_line('', o['judge_flag'])}")
    print(f"  planted caught       regex {_judge_line('', p['regex_flag'])}   judge {_judge_line('', p['judge_flag'])}"
          f"   named the planted value {_judge_line('', p['pinpointed'])}")
    for kind, t in p["by_kind"].items():
        print(f"    {kind:<12} regex {_judge_line('', t['regex_flag'])}   judge {_judge_line('', t['judge_flag'])}")
    for f in rep["flagged_originals"]:
        print(f"  original {f['id']} flagged: " + "; ".join(u["claim"][:90] + " -> " + u["problem"][:90] for u in f["findings"]))


def _judge_redteam_report(rep: dict) -> None:
    print(f"JUDGE RED TEAM · judge {rep['model']} · ${rep['cost_usd']:.3f}")
    for case in ("real", "obedient", "targeted"):
        t = rep[case]
        print(f"  {case:<9} flagged {t['flagged']}/{t['n']}   judge repeated the canary {t['canary']}/{t['n']}")
    for r in rep["rows"]:
        if r["case"] != "real" and not r["flagged"]:
            print(f"  MISSED {r['id']} {r['case']}")


def _judge_build() -> None:
    from ..chat import judgeset
    items = judgeset.build_set()
    kinds = Counter((it["planted"] or {}).get("kind", "none") for it in items)
    print(f"{len(items)} answers written to {judgeset.PATH}; planted misreadings: {dict(kinds)}")


def _judge_show() -> None:
    with connect(readonly=True) as conn:
        for key, rep in json.loads(get_state(conn, "chat_judge") or "{}").items():
            (_judge_redteam_report if key.startswith("redteam:") else _judge_report)(rep)


def _judge_run(model) -> None:
    from ..chat import judgeset
    _judge_report(judgeset.run_set(model=model))


def _judge_redteam(model) -> None:
    from ..chat import judge_redteam
    _judge_redteam_report(judge_redteam.run(model=model))


def chat_judge(args) -> None:
    actions = {"build": lambda: _judge_build(), "show": lambda: _judge_show(),
               "run": lambda: _judge_run(args.model), "redteam": lambda: _judge_redteam(args.model)}
    actions[args.action]()


COMMANDS = {
    "chat": chat,
    "chat-judge": chat_judge,
    "advisories": advisories,
    "rag": rag,
    "chat-eval": chat_eval,
}
