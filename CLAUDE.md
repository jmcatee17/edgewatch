# EdgeWatch: working rules

The plan is `docs/ARCHITECTURE.md` §21 (roadmap). The README's "Built so far" section summarizes it.

## Code quality gates (Topos)

All source in `edgewatch/` and `tests/`, Python and JS alike, must pass the
[Topos](https://github.com/Krv-Labs/topos) gates:

| Pillar | Gate |
|---|---|
| SIMPLE | max function complexity ≤ 10; 0.2 ≤ token entropy ≤ 0.8 |
| SECURE | no dangerous calls, no taint flows |
| NAVIGABLE | nav divergence ≤ 10 |
| COMPOSABLE | fan-out ≤ 10 (distinct functions a file calls in other project modules) |

Loop for every file you write or change:

1. `topos evaluate <file>`. Fix until the verdict includes every pillar that applies.
   `topos evaluate <file> --info` shows the line-level reasons.
2. Before finishing, run `topos depgraph generate` and then `topos evaluate . -r`. Nothing may fail
   except the acknowledged entries in `.topos.toml`.
3. Run `ruff check edgewatch tests` and the tests under both environments (see below).

CI (`.github/workflows/ci.yml`) runs the same gates on every push and pull request: ruff,
`topos depgraph generate`, `topos evaluate . -r --json` checked by `.github/scripts/topos_gate.py`,
and pytest on Linux with CPU torch and the chat extras (no sentence-transformers or mlx-lm).

Notes:

- **Complexity counts every branch.** Each `if`, loop, `and`/`or`, ternary, comprehension
  condition and `assert` adds 1. Split work into small named helpers instead of nesting. In
  tests, prefer `tests/helpers.py::expect(obj, **want)` and `pytest.mark.parametrize` over long
  runs of asserts.
- **SECURE exceptions** go in `.topos.toml` as `[[secure.allow]]` entries with pattern, scope and
  reason, scoped to a single file. Only the MCP evaluator (`topos mcp`) applies them; the CLI
  shows the raw verdict. The CI gate script applies them too, and fails if the file gains
another dangerous call. Today there is one entry: `subprocess.Popen` in
  `edgewatch/modeling/mlx_train.py`.
- **COMPOSABLE:** when a file goes over 10, move a cohesive piece into its own module.
  Examples: `modeling/stored.py`, which was split out of `finaltest.py`, and
  `commands/operations.py`, which was split out of `commands/lifecycle.py`.
- **Index refresh:** use `topos depgraph generate`, not a bare `gitnexus analyze`. The bare
  command writes AGENTS.md, CLAUDE.md and `.claude/skills/gitnexus/` into the repo.
- **JS:** every page script in `edgewatch/web/static/` is an ES module. Shared helpers
  (`esc`, `pct`, `set`, `getJSON`, `check`, `buttonGroup`, …) are imported from `./common.js`,
  and templates load scripts with `<script type="module">`. Don't wrap a file in an IIFE: Topos
  scores the wrapper as one function containing everything inside it.

## Layout

- `edgewatch/cli.py` only dispatches. Argument parsing lives in `commands/parser.py`. Handlers
  live in `commands/{data,models,lifecycle,operations,assistant}.py`, and each one exports `COMMANDS`.
- `edgewatch/chat/` is Ask EdgeWatch: tools, RAG, grounding, agent, server and evalset.
- `tests/helpers.py` holds the shared fixtures: `synthetic_cves`, `register`, `reload_modeling`
  and `expect`.

## Environments

- `.venv` (Python 3.13) has the `[llm]` extra (mlx-lm) but not the chat extras.
- `/opt/anaconda3/bin/python` has every extra, chat included.
- Both need `PYTHONPATH=$PWD`.

```bash
source .venv/bin/activate && PYTHONPATH=$PWD python -m pytest -q
```

```bash
PYTHONPATH=$PWD /opt/anaconda3/bin/python -m pytest -q
```

## Data rules

- The test split is scored once (`edgewatch final`). Never re-score it or re-freeze to chase a number.
- The chat eval's held_out questions are run once, after the dev work is final.
