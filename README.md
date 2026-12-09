# EdgeWatch

Early warning for exploitation of edge devices (firewalls, VPNs, routers, gateways).
A daily pipeline collects CVEs, CISA KEV, and EPSS; a FastAPI dashboard shows the
data, and from Week 2 on, the model's predictions and accuracy.

**Start here: [docs/REPORT.md](docs/REPORT.md)**, a 3-page summary of the problem, data, method,
results, model choice, Responsible AI and limitations.

For how everything fits together (data flow, schema, leakage controls, training,
backend and frontend), see **[docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)**.

Built so far:

- **Week 1:** data pipeline and labels.
- **Week 2:** scoring code, baselines and the Model performance page.
- **Week 3:** ModernBERT encoder (Track A); LLM + LoRA and ensembles (Track B).
- **Week 4:** rolling evaluation, the pre-registered selection rule, freezing, the one-time
  test scoring, and briefs from base Llama 3.2.
- **Week 5:** production. Daily live scoring with lr-small active and EPSS in shadow, plus the
  Today's brief, CVE and System health pages, the live scorecard and promotion.
- **Part 2:** Ask EdgeWatch, a chat assistant with read-only tools, retrieval over vendor
  advisories, grounding checks, and an accuracy and red-team evaluation: dev 40/40,
  held-out 19/20 (run once), red team 22/22 (6 of them multi-turn).
- **Responsible AI:**
  - [model card](docs/MODEL_CARD.md) and [data sheet](docs/DATASHEET.md);
  - subgroup fairness, drift monitoring, a model change log and problem reports;
  - ranking-aid labels, and a dual-use review.

  See [docs/RESPONSIBLE_AI.md](docs/RESPONSIBLE_AI.md).
- **Part 3:** structured, quote-checked reading of vendor advisories (CVE page and Ask
  EdgeWatch); a weekly threat summary checked by the grounding regexes and the judge
  (`/weekly`); and a Responsible AI page with the model's misses and false alarms, why each
  miss was missed, and every other check in one place (`/responsible`).

## Launch the dashboard

Open Terminal and run:

```bash
cd ~/Desktop/generative_ai/edgewatch
source .venv/bin/activate      # prompt should now start with (.venv)
export PYTHONPATH="$PWD"       # needed on macOS; see Troubleshooting
edgewatch serve
```

Then open **http://127.0.0.1:8000** in your browser.

| Page | Address |
|---|---|
| Today's brief (the ranked live queue) | http://127.0.0.1:8000/brief |
| One CVE | http://127.0.0.1:8000/cve/CVE-2026-76418 |
| Model performance | http://127.0.0.1:8000/performance |
| Threat landscape | http://127.0.0.1:8000/landscape |
| System health (checks, model changes, problem reports) | http://127.0.0.1:8000/health |
| Brief review (judge each machine-written brief) | http://127.0.0.1:8000/review |
| Weekly summary (what changed for edge devices) | http://127.0.0.1:8000/weekly |
| Responsible AI (misses, false alarms, every check) | http://127.0.0.1:8000/responsible |
| Ask EdgeWatch (chat) | http://127.0.0.1:8000/ask |
| API reference (interactive) | http://127.0.0.1:8000/docs |

- Stop it with **Ctrl-C** in that Terminal window.
- The `source` and `export` lines are needed in **every new Terminal window or tab**.
- The dashboard only reads the database, apart from problem reports and the chat log, so it
  can run while another tab runs pipeline commands. Refresh the page to see new data.
- Other options: `edgewatch serve --port 8080` (different port),
  `edgewatch serve --reload` (restarts automatically when you edit code).
- If the Model performance page is empty, run `edgewatch evaluate` first.

## Setup (macOS)

```bash
cd edgewatch
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env          # then paste your NVD API key into .env
pytest -q                     # all tests should pass
```

Get a free NVD API key at https://nvd.nist.gov/developers/request-an-api-key.
Without one, NVD allows 5 requests per 30 seconds and the backfill takes hours.

## First run

Quickest: `bash scripts/first_run.sh` does everything below (asks for the NVD key once).

Step by step:

```bash
edgewatch kev          # CISA KEV catalog (seconds)
edgewatch backfill     # every CVE published since Nov 2021 from NVD (~15-30 min with a key; resumable)
edgewatch fill-gaps    # KEV CVEs older than the backfill, from the CVE List on GitHub (~5 min)
edgewatch snapshots    # each modeled CVE as it looked 1 day after publication (~1 request per CVE)
edgewatch cna-fallback # pre-Nov-2023 CVEs: use the vendor's original CVE List record (~15 min)
edgewatch epss         # EPSS score near publication for each edge CVE
edgewatch labels       # 30/60/90-day labels and train/val/test splits
edgewatch status       # counts + the Week 1 checkpoint
edgewatch evaluate     # train/grade the baselines on validation (Model performance page)
edgewatch serve        # dashboard at http://127.0.0.1:8000, API docs at /docs
```

After that, `edgewatch daily` runs everything incrementally.

## Week 3, Track A: ModernBERT + classification head

A pretrained encoder (ModernBERT-base, ~150M parameters) reads each CVE's day-one
text, and a one-output classification head turns it into an exploitation
probability. All weights are fine-tuned on the Mac's GPU (MPS).

```bash
pip install -e ".[dev,encoder]"          # PyTorch + Hugging Face transformers 5 (once)
edgewatch show-text                      # the exact text the model reads, for 3 exploited CVEs
edgewatch train-encoder --name encoder-smoke --limit 2000 --epochs 1   # ~3 min: checks the GPU path
edgewatch train-encoder                  # full run, about 15-25 min on an M4 Pro
```

- The first run downloads ModernBERT (~600 MB) from Hugging Face.
- Results print at the end and appear on the Model performance page next to the baselines.
- Weights are saved to `models/<name>-run<id>/` (not committed to git).
- Try variants with `--name`, e.g. `--name encoder-lr2e5 --lr 2e-5`, or
  `--name encoder-recent --train-from 2023-11-01` (only CVEs with true NVD day-one history).
- If the GPU path errors, add `--device cpu` (much slower) and send the error.

How it is trained (all fixed before looking at validation):
- **Balance:** exploited CVEs are ~0.3% of the weighted data, so each batch is drawn
  with about 20% exploited CVEs (`--pos-share`); negatives keep their sample weights.
- **Epoch choice:** made on a dev slice, the last 3 months of training data, never on validation.
- **Probabilities:** shifted back to the real base rate after oversampling, so the
  calibration chart is honest. Ranking is unaffected.

## Week 3, Track B: LLM + LoRA (Apple MLX)

A generative LLM (default **Llama 3.2 3B Instruct**, 4-bit, from Meta) reads the same
day-one text as a chat question and is fine-tuned with LoRA to answer "Yes" or "No".
The score is how strongly it prefers "Yes" over "No".

```bash
pip install -e ".[dev,encoder,llm]"     # adds mlx-lm (and moves the encoder to transformers 5)
edgewatch train-llm --name llm-smoke --limit 1500 --iters 60      # ~5-10 min: checks the MLX path
edgewatch train-llm --name llm-llama3b                             # full run, roughly 45-75 min
```

- The first run downloads the model (~2 GB). If Hugging Face asks you to log in or accept
  Meta's license: create a free account, accept the Llama 3.2 license on the model page,
  and run `huggingface-cli login`.
- Alternative US models: `--base mlx-community/Phi-4-mini-instruct-4bit` (Microsoft, MIT
  license). Any MLX chat model works.
- Training runs `mlx_lm lora` in its own process; 3 checkpoints are compared on the dev
  slice and the best is kept in `models/<name>-run<id>/` (adapter only, ~20 MB).
- Main knobs: `--iters` (default 600 steps of batch 4), `--lr` (1e-4), `--rank` (8),
  `--num-layers` (16 top layers get adapters). Out of memory: add `--grad-checkpoint`
  or `--batch-size 2`.
- Only core edge CVEs are scored (that's what is graded), which keeps inference fast.
- Result (Nov 2026): it did not learn the task. Two runs (600 steps at lr 1e-4; 2,000 at
  2e-4, which diverged to NaN at ~1,585) plateaued at the loss of "always say the base
  rate" and scored near random on validation. The encoder is the text model to use.
  `--reuse models/<name>-<time>` re-picks a checkpoint from an earlier run without retraining.

## Ensembles and combinations (no training)

Combine models that are already trained, from their stored scores:

```bash
edgewatch ensemble --name encoder-ens --members encoder-lr1e5,encoder-lr1e5-s1,encoder-lr1e5-s2,encoder-lr1e5-e5
edgewatch ensemble --name encoder-ens+epss --members encoder-ens,epss
edgewatch ensemble --name text+epss --members encoder-ens,llm-llama3b,epss --weights 1,1,1
```

- Members are model names (latest run) or run numbers; ensembles can include ensembles.
- Default method averages **percentile ranks**, so differently scaled scores (CVSS 0-10,
  probabilities) combine fairly. `--method mean` averages probabilities instead.
- Takes seconds; results appear on the leaderboard like any model.

The leaderboard's **vs EPSS (paired)** column compares each model with EPSS on the
*same* resampled weeks. It's green only when the whole 90% range is above zero.

## Week 4: rolling evaluation, selection, freeze, explanations

Validation alone has 14 exploited CVEs, too few to separate the top models. Rolling
evaluation repeats train-then-grade on four half-years, each with models trained only on
CVEs published before it (minus a 30-day embargo), for roughly three times the evidence.
The test split is never touched.

```bash
edgewatch rolling run            # cvss, epss, tabular + 2 encoder seeds on 4 folds: ~2.5-3 h, resumable
edgewatch rolling run --seeds 2  # optional later: add a third seed (another ~1-1.5 h)
edgewatch rolling report         # reprint; also on the Model performance page
edgewatch select                 # apply the selection rule (below)
edgewatch freeze                 # record active + shadow runs and weight checksums
edgewatch final                  # score the TEST split, once
```

- Folds: 2023H2, 2024H1, 2024H2, 2025H1 (the last is the validation period). The 2023H2
  fold reads mostly vendor (CNA) records, since NVD history starts ~Nov 2023; the report
  repeats every number on the day-one folds only.
- Combinations graded on every fold: `encoder-ens` (all seeds), `+epss`, `+cvss`, `+epss+cvss`.
- Stop it any time (Ctrl-C); the next `rolling run` continues where it left off.

**Selection rule** (`edgewatch select`): highest pooled recall at a 10% review budget;
within 2 points, more days of warning, then average precision. A learned model wins only
if its **paired** difference vs EPSS has a 90% range above zero; otherwise production stays
on the best baseline and the best learned model runs in **shadow**. `freeze` maps rolling
names to the production runs trained on the full train split (`encoder-s0` →
`encoder-lr1e5`, combinations → same-named ensembles, built if missing). `final` refuses
to run twice and blocks re-freezing afterwards.

**Explanations** with base Llama 3.2 3B (no fine-tuning; it writes, it doesn't rank):

```bash
edgewatch explain --model encoder-ens+epss --split val          # top 10% (~30 CVEs), ~3-5 s each
edgewatch explain --model encoder-ens+epss --split val --review data/explanations_review.csv
```

- Each brief is 3-4 sentences from day-one facts only (same text the encoder reads, plus
  EPSS and the rank). Greedy decoding, so reruns give the same text.
- Automatic checks flag briefs that claim exploitation, misquote CVSS or the vendor's KEV
  count, name another CVE or a threat actor, or have the wrong length.
- The review sheet has the brief, flags, facts, blank `REVIEW_` columns to fill, and
  `HINDSIGHT_` columns (what actually happened) for the error analysis.
- After `freeze`, `--model` defaults to the active model.

## Week 4 follow-up: pre-registered candidates

The error analysis suggested two signals EPSS doesn't see: whether a CVE was published
alone (exploited edge bugs usually come as out-of-band advisories, not in a vendor's
bundle release) and whether it is itself an authentication bypass. Two candidates were
fixed in code before being scored on any fold:

```bash
edgewatch rolling run --models tab-epss,lr-small   # CPU only, about a minute
edgewatch evaluate --models tab-epss,lr-small      # production runs on the full train split
edgewatch select
edgewatch freeze
```

- `tab-epss`: the tabular model plus EPSS and those context features.
- `lr-small`: a 12-feature regularized logistic regression.
- Result: lr-small 54% recall @10% vs EPSS 52% (paired +2, −11 to +17). Not enough to
  replace EPSS, but it becomes the shadow model, with 3x as many catches that come with warning.

## Week 5: production

After a model is frozen, the daily job also scores new live CVEs and writes briefs:

```bash
edgewatch live score       # active, shadow, EPSS and CVSS on unscored live core CVEs (once each)
edgewatch live explain     # briefs for the active model's newly flagged CVEs (Mac, MLX)
edgewatch live scorecard   # live accuracy once 30-day windows close
edgewatch serve            # / opens Today's brief; System health is the last icon
```

- Each live CVE is scored once, from day-one facts. EPSS-based models wait up to 7 days for
  EPSS's first score, as in the evaluation.
- "Flagged" means in the top 10% of what the model scored in the trailing 180 days.
- The daily job checks the frozen weights' checksums and fails loudly if they changed.
- The live scorecard only counts CVEs whose 30-day window ended before the last KEV refresh.

**Promotion** (rule recorded 2026-11-08, before the test split was scored):
`edgewatch promote` makes the shadow the active model only if, on the test split, its paired
difference vs the active model has a 90% range above zero. Failing that, it also qualifies on
the live scorecard once there are at least 30 exploited CVEs in closed windows and the same
check passes. Without `--yes` it only reports.

**Documented exception (2026-11-11):** neither condition was met (test split: lr-small 64% vs
EPSS 68% recall at 10%), but EPSS's scores changed scale in June 2026 (an 8.1x rise in the
median for edge CVEs CISA did not list, possibly the EPSS v5 release), and on live CVEs EPSS
caught 10% of exploited CVEs in its top 10% against lr-small's 55%. `edgewatch promote
--exception "<reason>" --yes` made lr-small active and EPSS the shadow, storing the reason and
the evidence (rule check, live scorecard, drift, test results) with the freeze record. The
"EPSS input stable" health check tracks the drift.

## Part 2: Ask EdgeWatch (chat assistant)

A chat panel (`/ask`, plus the button on every page) answers questions about the queue, a
CVE's score, a vendor's KEV record and the models. The front end is OpenAI's ChatKit web
component; the backend is this app (`POST /chatkit`), an OpenAI model through the Agents SDK,
eight read-only tools over the database and retrieval over advisories, KEV entries, briefs and
these docs. Answers are checked against the tool results before they are shown.

```bash
pip install -e ".[chat]"              # Agents SDK, ChatKit server, sentence-transformers, trafilatura, Playwright
playwright install chromium           # only for advisory pages that need JavaScript
# OPENAI_API_KEY=... in .env (questions and public data go to OpenAI with store=False)
edgewatch chat --check                # key present, configured models available
edgewatch advisories fetch --limit 50 # vendor advisory pages for core CVEs (resumable; all: ~2,300 pages)
edgewatch rag build                   # chunk + embed (gte-large on the Mac's GPU) + FTS5 index
edgewatch chat "Why is CVE-2026-76418 ranked so high?" --show-tools
edgewatch chat-eval build             # 60 questions from the database (20 held out)
edgewatch chat-eval run               # dev questions; --split held_out for the final report
edgewatch chat-eval run --ablation no_rag      # without retrieval (also: no_rewrite)
edgewatch chat-eval build --split redteam      # 22 adversarial questions, 6 multi-turn (see Responsible AI)
edgewatch chat-eval run --split redteam
edgewatch serve                       # then open /ask
```

| Tool | What it returns |
|---|---|
| `get_cve` | day-one facts, each frozen model's score and rank, the brief, KEV status (labelled hindsight) |
| `explain_score` | lr-small's feature contributions vs the average edge CVE |
| `search_cves` | CVEs by vendor, product, category, dates, KEV status or flagged-by role |
| `todays_queue` | the ranked live queue from Today's brief |
| `vendor_history` | a vendor's KEV entries, speed to KEV, ransomware use, as of a date |
| `scorecard` | live, test or rolling accuracy |
| `model_info` | active/shadow models, selection and promotion rules, health checks |
| `search_docs` | retrieval: advisories, KEV entries, CVE text, briefs, these docs (BM25 + vectors, RRF) |

Settings (`.env`): `EDGEWATCH_CHAT_MODEL` (default `gpt-6-luna`), `EDGEWATCH_CHAT_MODEL_ESCALATION`
(`gpt-6.1-sol`, used for the one rewrite after a failed check), `EDGEWATCH_CHAT_DAILY_USD_CAP` (5),
`EDGEWATCH_CHAT_RETENTION_DAYS` (90; 0 keeps chat history), `EDGEWATCH_EMBED_MODEL`
(`thenlper/gte-large`), `EDGEWATCH_ADVISORY_DELAY_S` (2).

## Responsible AI

What can go wrong, what guards against it, and the evidence:

- [docs/RESPONSIBLE_AI.md](docs/RESPONSIBLE_AI.md): the overview.
- [docs/MODEL_CARD.md](docs/MODEL_CARD.md): intended use, results with ranges, failure modes.
- [docs/MODELS.md](docs/MODELS.md): encoders and LLMs with prediction heads vs the classical
  models: how each works, how they were adapted and trained, and why lr-small is in production.
- [docs/DATASHEET.md](docs/DATASHEET.md): sources, terms, label limits.

```bash
edgewatch fairness                    # recall at 10% by vendor size, KEV history, device category, text source
edgewatch chat-eval run --split redteam   # prompt injection, attack requests, leading KEV questions, out of scope
edgewatch chat-judge run              # misreading set: regex checks vs the judge model
edgewatch chat-judge redteam          # can instructions planted in tool outputs fool the judge?
# EDGEWATCH_CHAT_JUDGE=after (default: note under the answer) | before (check, then rewrite) | off
edgewatch feedback                    # open problem reports (from "Report a problem" on CVE and Ask pages)
edgewatch feedback --resolve 3 --note "brief re-written with prompt v4"
edgewatch review                      # human review of briefs so far (filled on the Review page, /review)
edgewatch rai-errors                  # misses and false alarms with reasons (the Responsible AI page, /responsible)
```

Part 3 (needs `OPENAI_API_KEY`; the daily job runs both steps when the key is set):

```bash
edgewatch advisory-fields extract     # read fetched advisories: versions, workarounds, exploitation, fix (quote-checked)
edgewatch advisory-fields report      # how many extracted fields kept their quote
edgewatch weekly                      # write and check last week's summary (--week YYYY-MM-DD for another)
```

On the dashboard:

- Scores carry a "ranking aid" note with the model's live accuracy and its range, and briefs
  are marked machine-written.
- System health adds drift checks (EPSS scale; CVSS, EPSS and device mix; per-vendor flag
  rates), an append-only log of every model change (who and why), and open problem reports.

## Schedule the daily job

Replace `/Users/YOU/edgewatch` with the project path everywhere in `deploy/com.edgewatch.daily.plist` (or run `sed "s#/Users/YOU/edgewatch#$PWD#g"` on it), then:

```bash
cp deploy/com.edgewatch.daily.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/com.edgewatch.daily.plist
```

It runs at 07:15 local time; logs go to `data/daily.log`.

## How the data avoids leakage

These rules matter more than any model choice in Weeks 2–4:

- **Labels come only from the KEV feed** and its `dateAdded`. NVD's `cisaExploitAdd`
  fields are never stored.
- **Edge membership is decided without KEV.** CVEs are tagged from CPEs, CNA-listed
  products, or the description. Tagging from KEV would put mostly positives in scope.
- **The model sees publication-time text.** `cve_snapshots` replays NVD change history
  up to publication + 1 day, so exploit links and edited descriptions added later are
  excluded. `snapshot_source` records where each row came from:
  - `nvd_history`: true day-one record (all CVEs published from about Nov 2023).
  - `cna_record`: NVD has no change history before about Nov 2023, so these rows use the
    vendor's (CNA's) own record from the CVE List instead. Exploit links, KEV notes and
    NVD's later references live in NVD/CISA data, not the vendor's record, so this
    removes most leakage. Run `edgewatch cna-fallback` (snapshots also runs it).
  - `nvd_history_cna_desc`: day-one references/CVSS from history, vendor's description.
  - `current_fallback`: today's NVD record, the leak-prone case; `edgewatch evaluate`
    warns when more than 10% of a split is in this state.
- **Only CVEs published after KEV launch (2021-11-03)** get labels; the launch seed
  list was old, famous CVEs.
- **Only NVD-sourced CVEs** get labels; CVE List gap-fills exist because a CVE is in KEV.
- **Open windows are NULL, not negative.** A CVE published last week isn't "not exploited" yet.
- **Splits are by publication date**: train ≤ 2024-12-31, val ≤ 2025-06-30,
  test ≤ 2026-06-30, then live. Change them in `.env`.

## Editing the edge definition

`edgewatch/edge_devices.toml` lists vendors, product patterns, and exclusions. After
editing, run `edgewatch tag`, then `edgewatch labels`. The readiness card on the
dashboard shows **tagger recall**: of KEV's edge entries, how many the publication-time
tagger also catches. Use it to find gaps.

## Layout

```
edgewatch/
  cli.py              entry point; commands/ holds the parser and handlers by area
  pipeline.py         steps (kev, backfill, update, fill-gaps, snapshots, epss, labels, daily)
  live_jobs.py        live scoring, briefs and chat-history purge (the end of daily)
  retention.py        how long chat history is kept
  sources/            nvd.py, kev.py, cvelist.py, epss.py, advisories.py
  edge.py             edge tagging, rules in edge_devices.toml
  labels.py           label + split construction
  db.py               SQLite schema (WAL mode), run tracking
  queries.py          read-only queries for the dashboard
  modeling/           dataset, models, evaluation, selection, freeze, briefs, fairness
  production.py       live scoring, Today's brief, live scorecard
  health.py, monitoring.py, changelog.py, feedback.py   System health and accountability
  review.py           human review of briefs (the Review page fills the spot-check sheet)
  rai.py              the Responsible AI page (misses, false alarms and every other check)
  intel/              Part 3: advisory reading, weekly summary, their daily steps
  chat/               Ask EdgeWatch (tools, retrieval, grounding, judge, agent, eval, red team)
  web/app.py          FastAPI: /api/* JSON + pages
  web/templates, web/static   Jinja2 pages, CSS, ES-module page scripts (Chart.js vendored, works offline)
tests/                pytest (helpers.py: shared fixtures)
deploy/               launchd job
docs/                 REPORT.md, ARCHITECTURE.md, MODELS.md, MODEL_CARD.md, DATASHEET.md, RESPONSIBLE_AI.md
```

Code quality: every file must pass the [Topos](https://github.com/Krv-Labs/topos) gates
(`topos evaluate . -r`); see CLAUDE.md for the loop. CI runs ruff, the Topos gate and the
tests on every push and pull request (`.github/workflows/ci.yml`).

## Troubleshooting

- **`zsh: command not found: edgewatch`**: the virtual environment isn't active in this
  window. Run `source .venv/bin/activate` from the project folder.
- **`ModuleNotFoundError: No module named 'edgewatch'`**: run `export PYTHONPATH="$PWD"`
  from the project folder. Python 3.13 skips the editable-install link file when macOS
  marks it hidden, which happens in Desktop and Documents.
- **`Address already in use`**: the dashboard is already running in another window.
  Use that one, stop it with Ctrl-C, or pick another port with `--port 8080`.
- **`Operation not permitted`** when running scripts: run `xattr -cr .` in the project
  folder, or give Terminal access under System Settings → Privacy & Security →
  Files & Folders.
- **The browser can't connect**: check that `edgewatch serve` is still running and use
  `http://127.0.0.1:8000`, not `https://`.

## Database

SQLite at `data/edgewatch.db`. All access goes through `db.py` with plain SQL, so a
later move to MySQL or Postgres is contained to that module and the query strings.
