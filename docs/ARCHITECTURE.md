# EdgeWatch architecture

A developer's guide to how EdgeWatch works: what each part does, how data moves
through it, why the leakage rules exist, how models are trained and graded, and
how the dashboard is served. For setup and day-to-day commands, see the
[README](../README.md).

**Contents**

1. [What the system does](#1-what-the-system-does)
2. [System overview](#2-system-overview)
3. [Repository layout](#3-repository-layout)
4. [Configuration](#4-configuration)
5. [Data sources and the HTTP client](#5-data-sources-and-the-http-client)
6. [Storage](#6-storage)
7. [The pipeline](#7-the-pipeline)
8. [Edge-device tagging](#8-edge-device-tagging)
9. [Labels, splits, segments and sampling](#9-labels-splits-segments-and-sampling)
10. [Leakage controls](#10-leakage-controls)
11. [Modeling](#11-modeling)
12. [Evaluation and model selection](#12-evaluation-and-model-selection)
13. [Backend (FastAPI)](#13-backend-fastapi)
14. [Frontend](#14-frontend)
15. [Command line reference](#15-command-line-reference)
16. [Testing](#16-testing)
17. [Operations](#17-operations)
18. [Extending the system](#18-extending-the-system)
19. [Production (Week 5)](#19-production-productionpy-week-5)
20. [Ask EdgeWatch (Part 2)](#20-ask-edgewatch-chat-part-2)
21. [Known limitations and roadmap](#21-known-limitations-and-roadmap)

---

## 1. What the system does

EdgeWatch predicts which newly published vulnerabilities (CVEs) in **edge
devices** (firewalls, VPN gateways, routers, application gateways, email
gateways and their management planes) will be confirmed as exploited by CISA
within **30 days** of publication.

- **Ground truth** is the CISA Known Exploited Vulnerabilities (KEV) catalog. A
  CVE is a positive if KEV added it within 30 days of its publication date
  (60 and 90 days are kept for comparison).
- **Inputs** are only what was knowable on publication day: the CVE record as it
  looked one day after publication, plus the vendor's KEV history before that date.
- **Output** is a ranked list (and a probability) for each new edge CVE, so an
  analyst can spend scarce attention where exploitation is most likely.
- **Comparison** is against EPSS (FIRST's Exploit Prediction Scoring System) and
  CVSS severity, the scores most teams use today.

Everything runs locally on one Mac (24 GB Apple Silicon): SQLite for storage,
FastAPI for the dashboard, PyTorch on the Apple GPU (MPS) for training.

---

## 2. System overview

```mermaid
flowchart LR
    subgraph Sources
        NVD[NVD CVE API 2.0<br/>+ change history]
        KEV[CISA KEV catalog]
        CVL[CVE List<br/>cvelistV5 on GitHub]
        EPSS[FIRST EPSS API]
    end

    subgraph Pipeline["Pipeline (edgewatch CLI, launchd daily)"]
        ING[ingest<br/>kev · backfill · update · fill-gaps]
        TAG[edge tagging<br/>edge_devices.toml]
        LAB[labels + splits<br/>+ modeling sample]
        SNAP[day-one snapshots<br/>+ CNA fallback]
        EP[EPSS at publication]
    end

    DB[(SQLite<br/>data/edgewatch.db)]

    subgraph Modeling
        DS[shared dataset<br/>modeling/data.py]
        BL[baselines<br/>CVSS · EPSS · tabular]
        ENC[encoder<br/>ModernBERT + head]
        MET[scoring code<br/>metrics.py]
        REG[(model registry<br/>model_runs · predictions)]
    end

    subgraph Web["Dashboard (FastAPI, read-only)"]
        API["/api/* JSON"]
        UI[pages<br/>landscape · performance]
    end

    NVD --> ING
    KEV --> ING
    CVL --> ING
    ING --> TAG --> LAB --> SNAP
    NVD --> SNAP
    CVL --> SNAP
    EPSS --> EP
    ING & TAG & LAB & SNAP & EP --> DB
    DB --> DS --> BL & ENC --> MET --> REG
    REG --> DB
    DB --> API --> UI
```

**Design principles**

- **The pipeline writes; the web app only reads.** The dashboard opens SQLite
  read-only, never runs models, and never competes with training for memory.
  SQLite's WAL mode lets the two run at the same time.
- **Every step is idempotent and resumable.** Re-running a step skips work
  already done. Long steps (backfill, snapshots) can be stopped with Ctrl-C.
- **Leakage is designed out, not cleaned up later.** Every model input comes
  from publication-day data; the label comes only from KEV. See section 10.
- **One grading function for every model.** Baselines, the encoder and the LLM
  are scored by the same code on the same rows (section 12).

---

## 3. Repository layout

```
edgewatch/
├── README.md                    setup, commands, troubleshooting
├── docs/ARCHITECTURE.md         this file
├── docs/REPORT.md               the executive summary (start here)
├── docs/MODELS.md               encoders and LLMs vs classical models, and why lr-small
├── pyproject.toml               package, dependencies, extras ([dev], [encoder]), pytest config
├── .env.example                 configuration template (copy to .env)
├── scripts/first_run.sh         one-shot setup + full data load
├── deploy/com.edgewatch.daily.plist   macOS launchd job for the daily run
├── data/                        SQLite database (git-ignored)
├── models/                      saved fine-tuned weights (git-ignored)
├── edgewatch/
│   ├── cli.py                   `edgewatch <command>`: parses (commands/parser.py) and dispatches
│   ├── commands/                command handlers by area: data, models, lifecycle, operations,
│   │                            responsible, assistant (each exports COMMANDS)
│   ├── config.py                Settings from environment / .env
│   ├── db.py                    schema, migrations, connections, run tracking
│   ├── http.py                  shared HTTP session: rate limits, retries
│   ├── pipeline.py              pipeline steps (each `step_*` is one command)
│   ├── live_jobs.py             after the refresh: live scoring, briefs, chat-history purge
│   ├── store.py                 writes: upserts, edge tagging on the way in
│   ├── edge.py                  edge-device matching engine
│   ├── edge_devices.toml        the edge definition (vendors, products, segments)
│   ├── labels.py                labels, splits, segments, modeling sample
│   ├── queries.py               read-only queries behind the dashboard
│   ├── production.py            frozen models in daily use: live scoring, briefs, scorecard
│   ├── health.py                System health: freshness, coverage, drift, integrity
│   ├── monitoring.py            input drift (PSI) and per-vendor flag-rate drift
│   ├── changelog.py             append-only log of model changes (who and why)
│   ├── feedback.py              problem reports (wrong brief, answer or score)
│   ├── retention.py             deletes chat history after EDGEWATCH_CHAT_RETENTION_DAYS
│   ├── review.py                human review of briefs: fills the spot-check sheet, summarises it
│   ├── rai.py                   the Responsible AI page: every stored check in one place
│   ├── sources/
│   │   ├── nvd.py               NVD CVE + change-history API, parsing, snapshot replay
│   │   ├── kev.py               CISA KEV catalog (+ GitHub mirror)
│   │   ├── cvelist.py           CVE Program records (CNA container only)
│   │   ├── epss.py              FIRST EPSS API, batch splitting on rejects
│   │   └── advisories.py        vendor advisory pages for retrieval (robots.txt, rate limits)
│   ├── modeling/
│   │   ├── data.py              the shared modeling dataset (one row per sampled CVE)
│   │   ├── cvss.py              CVSS v2/v3 base-score calculator
│   │   ├── features.py          85 tabular features
│   │   ├── text.py              the day-one text both text models read
│   │   ├── baselines.py         CVSS, EPSS, tabular gradient boosting, lr-small
│   │   ├── encoder.py           ModernBERT + classification head (Track A)
│   │   ├── llm.py               LLM + LoRA via mlx-lm (Track B); mlx_train.py runs the training process
│   │   ├── ensemble.py          rank-average ensembles of stored scores
│   │   ├── metrics.py           the scoring code
│   │   ├── runner.py            fit → score → grade → register
│   │   ├── rolling.py           rolling-origin evaluation folds
│   │   ├── selection.py         the pre-registered selection rule
│   │   ├── freeze.py            freezing active/shadow runs with weight checksums
│   │   ├── stored.py            scoring a stored run on new rows
│   │   ├── finaltest.py         the one-time test-split scoring
│   │   ├── promotion.py         promotion rule and documented exceptions
│   │   ├── explain.py           briefs: fact sheet, prompt, automatic checks
│   │   ├── fairness.py          subgroup recall and calibration (Responsible AI)
│   │   └── errors.py            misses and false alarms with reason classes (Responsible AI page)
│   ├── intel/                   Part 3: llm.py (one structured call), advisory_fields.py +
│   │                            advisories.py (quote-checked advisory reading), weekly_facts.py +
│   │                            weekly.py (the weekly summary), jobs.py (their daily steps)
│   ├── chat/                    Ask EdgeWatch: tools, rag, grounding, judge, agent, server,
│   │                            evalset (accuracy questions), redteam (adversarial questions),
│   │                            misread + judgeset (the misreading set for the judge),
│   │                            judge_redteam (can planted text fool the judge?)
│   └── web/
│       ├── app.py               FastAPI app: JSON API + server-rendered pages
│       ├── templates/           Jinja2 pages (base, brief, cve, health, ask, landscape, performance,
│       │                        weekly, review, responsible)
│       └── static/              app.css, common.js (shared ES-module helpers), one module per page
└── tests/                       pytest; helpers.py holds the shared fixtures
```

Every source file passes the Topos quality gates (see CLAUDE.md).

---

## 4. Configuration

`edgewatch/config.py` reads environment variables, loading `.env` from the
project root first (without overriding variables already set). All settings
live on a frozen `Settings` dataclass, imported as `settings`.

| Variable | Default | Meaning |
|---|---|---|
| `NVD_API_KEY` | none | NVD key. Raises the limit from 5 to 50 requests per 30 s |
| `EDGEWATCH_DB` | `data/edgewatch.db` | SQLite path |
| `EDGEWATCH_USER_AGENT` | `edgewatch/0.1 (research project)` | HTTP User-Agent |
| `EDGEWATCH_KEV_LAUNCH` | `2021-11-03` | Only CVEs published on/after this get labels |
| `EDGEWATCH_BACKFILL_START` | `2021-11-01` | First publication date loaded from NVD |
| `EDGEWATCH_PRIMARY_WINDOW` | `30` | Label window (days) the models train and grade on |
| `EDGEWATCH_NEG_SAMPLE_RATE` | `0.09` | Share of non-core, unexploited CVEs in the modeling sample |
| `EDGEWATCH_SNAPSHOT_GRACE_DAYS` | `1` | Snapshot = record as of publication + N days |
| `EDGEWATCH_TRAIN_END` | `2024-12-31` | Last publication date in train |
| `EDGEWATCH_VAL_END` | `2025-06-30` | Last publication date in validation |
| `EDGEWATCH_TEST_END` | `2026-06-30` | Last publication date in test; later = live |

The label windows themselves (30, 60, 90) are fixed in `Settings.label_windows`.

---

## 5. Data sources and the HTTP client

### 5.1 Sources

| Source | Module | Endpoint | Used for |
|---|---|---|---|
| NVD CVE API 2.0 | `sources/nvd.py` | `services.nvd.nist.gov/rest/json/cves/2.0` | All CVEs: description, CVSS, CWEs, CPE configurations, references |
| NVD change history | `sources/nvd.py` | `services.nvd.nist.gov/rest/json/cvehistory/2.0` | Rebuilding each CVE as of day one |
| CISA KEV | `sources/kev.py` | `cisa.gov/.../known_exploited_vulnerabilities.json`, falls back to the `cisagov/kev-data` GitHub mirror | Labels; landscape charts |
| CVE List (cvelistV5) | `sources/cvelist.py` | `raw.githubusercontent.com/CVEProject/cvelistV5/main/cves/<year>/<bucket>/<id>.json` | KEV CVEs outside the NVD backfill; CNA fallback for pre-history CVEs |
| FIRST EPSS | `sources/epss.py` | `api.first.org/data/v1/epss?cve=...&date=...` | EPSS baseline, as scored 1–7 days after publication |

**Parsing notes**

- `nvd.parse_cve` picks CVSS in the order v3.1 > v3.0 > v4.0 > v2, and NVD's
  own ("Primary") score over the CNA's within a version. It keeps vulnerable
  CPE `(vendor, product)` pairs only, de-duplicated.
- NVD's `cisaExploitAdd` and related fields are **never read**: they are the label.
- `cvelist.parse_record` reads **only the CNA container**. The CISA ADP container
  carries KEV and exploitation notes and would leak the label.
- `cvelist.record_url` maps an ID to its bucket: `CVE-2024-3400` → `2024/3xxx/`,
  `CVE-2021-44228` → `2021/44xxx/`.

### 5.2 HTTP client (`http.py`)

One `requests.Session` with the configured User-Agent, used by every source.

- **Per-host spacing.** NVD: 0.7 s between requests with a key, 6.5 s without.
  EPSS: 0.25 s. Others: none.
- **Retries with backoff** (3 s, 6 s, 12 s … capped at 60 s; 6 attempts) on
  network errors and on 403/429/5xx, which NVD uses for throttling.
- **404 returns `None`.**
- **Other 4xx raises `ClientError`** immediately: retrying a malformed request
  can't succeed. EPSS uses this to split a rejected batch in half until the one
  bad CVE is isolated, and stops with the API's own message if every single-CVE
  request fails.

---

## 6. Storage

SQLite at `data/edgewatch.db`, opened through `db.connect()`:

- Writers use **WAL** journaling and `synchronous=NORMAL`.
- The web app opens with `mode=ro` (read-only).
- `connect()` is a context manager: commit on success, rollback on error.
- List-valued columns are stored as JSON text (`db.j()` / `db.unj()`).

### 6.1 Tables

| Table | Key | Contents |
|---|---|---|
| `cves` | `cve_id` | One row per CVE **as it looks now**: `source` (`nvd` or `cvelist`), `published`, `vuln_status`, `cpe_pairs`, `cna_affected`, `description_current`, CVSS (`*_current` semantics), `cwe_ids`, `references_current`, and edge tags (`is_edge`, `edge_vendor`, `edge_category`, `edge_rule`, `edge_segment`). **Never fed to a model directly.** |
| `cve_snapshots` | `cve_id` | **What the model may see:** `description`, `reference_urls`, `cvss_version`, `cvss_vector`, `cwe_ids` as of `as_of` (publication + grace), plus `snapshot_source` and `n_changes_used` |
| `kev` | `cve_id` | KEV entries: `date_added`, vendor/product/name, `known_ransomware`, `cwes`, edge tags |
| `epss_at_publication` | `cve_id` | EPSS `epss`, `percentile` on `score_date` (first date EPSS scored it, publication + 1..7 days), `model_version` |
| `labels` | `cve_id` | `label_30/60/90` (1 / 0 / NULL), `days_to_kev`, `split`, `segment`, `in_sample`, `sample_weight` |
| `model_runs` | `run_id` | Registry: `model`, `family`, `label_days`, `params`, `data` (coverage), `metrics` (JSON), `final` |
| `predictions` | `(run_id, cve_id)` | Every score each run produced, per split. Append-only |
| `pipeline_runs` | `run_id` | Each pipeline job: start/finish, `status` (running/ok/error), `records`, `message` |
| `pipeline_state` | `key` | Small key-value state, below |

`pipeline_state` keys:

| Key | Set by | Meaning |
|---|---|---|
| `nvd_backfill_through` | backfill | Resume point for an interrupted backfill |
| `nvd_last_mod` | backfill, update | Start of the next incremental update window |
| `labels_version` | `build_labels` | Version of the label logic that built the current `labels` table |
| `rag_index` | `rag build` | When the retrieval index was built, embedding model, chunk counts |
| `chat_eval` | `chat-eval run` | Evaluation reports by split, ablation and model |
| `chat_judge` | `chat-judge run`, `chat-judge redteam` | Misreading-set report per judge model; judge red-team report under `redteam:<model>` |
| `fairness` | `fairness` | Subgroup recall, flag share and calibration for the frozen models |
| `rai_errors` | `rai-errors` | Misses and false alarms with reason classes, validation and live (the Responsible AI page) |
| `advisory_fields_report` | `advisory-fields extract\|report` | Quote-check pass rates per field; exploitation and fix counts |

Part 2 tables: `advisories` (fetched vendor pages, by URL), `rag_chunks` + `rag_fts`
(FTS5 mirror) for retrieval, `chat_turns` (every answer with tool calls, grounding and
cost), `chatkit_threads` / `chatkit_items` (the chat panel's threads, as JSON).

Part 3 tables: `advisory_fields` (one row per advisory URL: the page's `fetched_at`, model,
`prompt_version`, the kept `fields` and the `dropped` ones as JSON, cost) and
`weekly_summaries` (one row per ISO week: the facts, the text, its checks, model, cost).

### 6.2 Migrations

`db.init_db()` runs the `CREATE TABLE IF NOT EXISTS` schema, then applies
`MIGRATIONS`: columns added after the first release, added with `ALTER TABLE`
when missing. **Rule:** a migrated column's default must be the *safe* value.
`labels.in_sample` defaults to 0, so a stale table can never silently put
every CVE into the snapshot queue (that happened once; there's a regression
test for it).

### 6.3 Run tracking

`db.track_run(job)` wraps a step: it inserts a `running` row, yields a dict
the step fills with `records` and `message`, and marks the row `ok` or `error`
(with the exception text). The System health page (Week 5) and
`edgewatch status` read this table.

---

## 7. The pipeline

Each step is a function in `pipeline.py` and a CLI command. All are idempotent.

| Step | Command | What it does | Typical time |
|---|---|---|---|
| `step_kev` | `kev` | Fetch the KEV catalog, tag edge entries, upsert `kev` | seconds |
| `step_nvd_backfill` | `backfill` | Load every CVE published since `BACKFILL_START`, in 120-day windows (NVD's maximum), 2,000 per page. Saves progress after each window | 20–40 min with a key |
| `step_nvd_update` | `update` | Fetch CVEs modified since `nvd_last_mod` (15-minute overlap) | seconds–minutes |
| `step_fill_kev_gaps` | `fill-gaps` | KEV CVEs not in `cves` (mostly pre-2021) from the CVE List | ~5 min first time |
| `step_tag` | `tag` | Re-apply `edge_devices.toml` to all CVEs and KEV entries | ~20 s |
| `step_labels` | `labels` | Rebuild `labels` (section 9) | ~1 min |
| `step_snapshots` | `snapshots` | Day-one snapshots for the modeling sample (section 10.2), then `step_cna_fallback` | ~5 h first time; minutes daily |
| `step_cna_fallback` | `cna-fallback` | Swap fallback snapshots for the CNA's record (section 10.3) | ~1 min |
| `step_epss` | `epss` | EPSS for edge CVEs at publication + 1..7 days | ~10 min first time |
| `live_jobs.step_purge_chat` | (daily only) | Delete chat history older than `EDGEWATCH_CHAT_RETENTION_DAYS` (`retention.py`) | seconds |
| `intel.jobs.step_advisories` | (daily only) | Fetch up to 60 new advisory pages (live CVEs first) and read them into quote-checked fields | minutes |
| `intel.jobs.step_weekly` | (daily only) | Write and check the last full week's summary if it is not stored yet | ~30 s, once a week |
| `daily` | `daily` | The scheduled job, below | minutes |

**`daily` order:** `init_db` → `kev` → `update` (or `backfill` on first run) →
`fill-gaps` → `labels` → `snapshots` (which runs `cna-fallback`) → `epss` →
`live_jobs.daily_live` (`step_score_live` → `step_explain_live` → `step_purge_chat` →
`intel.jobs.daily_intel`). The two Part 3 steps run only when `OPENAI_API_KEY` is set; a
failure is recorded in `pipeline_runs` and does not stop the rest.
Labels run before snapshots because labels decide which CVEs are in the sample.

**Guard:** `step_snapshots` calls `ensure_current_labels()` first. If labels
exist but `labels_version` doesn't match `labels.LABELS_VERSION`, it re-tags
and rebuilds the labels before choosing what to snapshot.

**Write path:** steps call `store.upsert_cves` / `store.upsert_kev`, which tag
records on the way in. An `nvd` record always wins over a `cvelist` gap-fill;
a `cvelist` record never overwrites `nvd` data.

---

## 8. Edge-device tagging

`edge_devices.toml` **is the project's scope**. `edge.py` turns it into compiled
regexes (cached by `load_rules`).

### 8.1 Rule format

```toml
[[vendor]]
name = "Fortinet"                       # display name
aliases = ["fortinet", "fortinetinc"]   # exact keys, punctuation removed
names = ["fortinet", "fortios"]         # tokens that identify the vendor in free text
segment = "core"                        # core (default) | soho
exclude = ["forticlient"]               # product regexes that veto a match
  [[vendor.product]]
  category = "firewall_vpn"
  patterns = ["fortios", "fortigate"]   # regexes anchored at a token start
```

Text is normalized before matching: lowercase, every run of non-alphanumerics
becomes `_` (`"PAN-OS"` → `pan_os`). Vendor keys drop punctuation entirely
(`"Palo Alto Networks"` → `paloaltonetworks`). Patterns match at a token
boundary; add `(_|$)` for a token end.

**Categories:** `firewall_vpn`, `remote_access`, `router`, `adc_gateway`,
`email_gateway`, `edge_mgmt`.

**Segments:** `core` (enterprise/SMB perimeter gear, the graded scope) and
`soho` (consumer routers: Tenda, TOTOLINK, D-Link, NETGEAR, TP-Link, Linksys,
Four-Faith). SOHO CVEs are reported in bulk but almost never exploited within
30 days (0 of 2,801 in train), so they are tracked separately.

### 8.2 Evidence order (`edge.classify`)

1. **`cpe`:** NVD's vulnerable CPE `(vendor, product)` pairs
2. **`cna_affected`:** the CNA's affected vendor/product list
3. **`kev`:** KEV vendor/product, then KEV name + description text (KEV rows only)
4. **`description`:** vendor name *and* a product pattern in the text, used only
   when there are no structured products. This covers brand-new CVEs NVD hasn't
   analyzed yet, which is exactly when the live system scores them.

**CVEs are never tagged from KEV text** (`store.tag_cve` passes no KEV evidence).
Deciding scope from the label would fill the edge set with positives.

**Tagger recall** (shown on the dashboard): of edge KEV entries whose CVE came
from NVD after KEV launch, the share the publication-time tagger also tags as
edge. Currently about 97%.

---

## 9. Labels, splits, segments and sampling

`labels.build_labels()` rebuilds the whole table in one SQL statement plus one update.

### 9.1 Who gets a label

- `cves.source = 'nvd'` only. CVE List gap-fills exist *because* a CVE is in
  KEV; including them would add positives with no matching negatives.
- Published on/after KEV launch (2021-11-03). The launch seeded KEV with old,
  famous CVEs.
- Published on or before today; not Rejected.

### 9.2 Label values

For each window N in (30, 60, 90):

- **1** if KEV `date_added` − publication date ≤ N. This includes negative
  values: KEV listed it before or on publication (zero-days).
- **0** if more than N days have passed and it isn't in KEV within N.
- **NULL** if the window hasn't closed yet. An unexploited CVE from last week is
  unknown, not negative.

### 9.3 Splits (by publication date, never random)

| Split | Publication dates | Purpose |
|---|---|---|
| train | ≤ 2024-12-31 | Fitting (the encoder also carves a dev slice from its end) |
| val | 2025-01-01 … 2025-06-30 | Comparing models; the selection rule |
| test | 2025-07-01 … 2026-06-30 | Scored once, at the end (`--final`) |
| live | after 2026-06-30 | Production scoring; labels resolve as windows close |

### 9.4 Modeling sample and weights

A day-one snapshot costs one NVD request, so not every CVE is modeled.

- `in_sample = 1` for **every** core edge CVE, **every** exploited CVE (any
  window), and a **stable 9%** of the rest.
- The 9% is chosen by `sample_bucket(cve_id)`: the first 8 hex digits of
  SHA-1(cve_id) / 2³². Re-runs and new data always pick the same CVEs.
- `sample_weight = 1 / 0.09 ≈ 11.1` for the sampled rest, and 1 for everything
  kept in full. Training and metrics use these weights to behave as if every
  CVE were present.

Current size: 24,499 CVEs (train 10,469; val 2,445; test 6,129; live 5,456).

| Group (30-day label) | train pos / neg | val | test |
|---|---|---|---|
| Core edge (graded) | 56 / 1,633 | 14 / 284 | 25 / 560 |
| Consumer routers | 0 / 2,801 | 0 / 597 | 1 / 1,310 |
| All CVEs (training signal) | 278 / 96,859 | 71 / 23,570 | 133 / 60,217 |

### 9.5 Versioning

`LABELS_VERSION` (currently `"2"`) is stored in `pipeline_state` on every
rebuild. **Bump it whenever label logic changes;** the snapshot step will then
re-tag and rebuild automatically before relying on the sample.

---

## 10. Leakage controls

Leakage is when a model sees information during training that wouldn't exist at
prediction time. Here the danger is concrete: once a CVE is exploited, NVD adds
exploit links, "Exploit" reference tags and KEV fields, and descriptions get
edited. A model trained on today's records learns "has many references →
exploited", which is useless on day one. Measured on this data, the tabular
baseline scored 57% on leaky data and 21% on clean data.

### 10.1 Summary

| Risk | Control | Where |
|---|---|---|
| Label leaks into features | Labels only from the KEV feed; NVD `cisa*` fields never stored | `sources/nvd.py`, `labels.py` |
| Scope chosen from the label | Edge tagging never uses KEV for CVEs | `store.tag_cve` |
| Later edits to the record | Models read `cve_snapshots`, rebuilt as of publication + 1 day | `pipeline.step_snapshots` |
| No history before Nov 2023 | CNA record from the CVE List replaces today's record | `pipeline.step_cna_fallback` |
| CISA notes in CVE records | Only the CNA container is read; the ADP container is ignored | `sources/cvelist.py` |
| Vendor history includes the CVE itself | KEV count strictly before the publication date | `modeling/data._add_vendor_history` |
| Unfair EPSS comparison | EPSS as scored 1–7 days after publication, not today | `step_epss` |
| Open windows treated as negatives | NULL until the window closes | `labels.py` |
| Random splits mixing time | Splits by publication date | `labels.py` |
| Tuning on the grading set | Epoch choice on a dev slice from train; test scored once | `encoder.py`, `runner.py` |

### 10.2 Snapshot replay (`nvd.snapshot_from_history`)

For each CVE in the sample, `fetch_history` downloads all NVD change events
(paged, sorted oldest first). `snapshot_from_history(changes, as_of)` starts
from an empty record and applies events created at or before `as_of`:

| Change type | Effect |
|---|---|
| `Description` Added/Changed | description = new value |
| `Reference` Added / Removed | URL appended / removed |
| `CVSS V3.1`, `V3.0`, `V4.0`, `V2` | vector per version (from the new value); Removed drops it |
| `CWE` Added/Changed/Removed | weakness set updated |

The best available CVSS version is chosen at the end (3.1 > 3.0 > 4.0 > 2).
It returns `None` if no event predates the cutoff.

`step_snapshots` then:

- **History request failed:** skip the CVE (`continue`) so the next run retries.
  A network error never becomes a leaky row.
- **History returned nothing usable:** store today's record, flagged
  `current_fallback` (or `nvd_history_desc_current` when only the description is
  missing). `step_cna_fallback` then upgrades these.
- Processing order: exploited first, then core edge, then the sampled rest, so a
  partial run still covers the important rows.

### 10.3 CNA fallback

NVD's change history only exists from about November 2023. For older CVEs,
`step_cna_fallback` fetches the CVE List record (8 parallel workers, 200 per
batch) and calls `cna_upgrade`:

| Original `snapshot_source` | Replaced fields | New source |
|---|---|---|
| `current_fallback` | description, references; CVSS and CWE if the CNA provides them | `cna_record` |
| `nvd_history_desc_current` | description only (the rest came from day-one history) | `nvd_history_cna_desc` |

Exploit links, KEV notes and NVD's later references live in NVD and CISA data,
not in the vendor's CNA container. The residual risk is a vendor editing its own
record after publication. By default only modeling-sample rows are upgraded
(`--all` for every row).

### 10.4 Coverage reporting

`modeling.data.coverage()` reports, per split: `snapshot_share`,
`history_share` (true day-one), `cna_share`, `current_share` (still leak-prone)
and `epss_share_core`. Every model run stores it; `edgewatch evaluate` warns
when more than 10% of a split is `current_share`, and the dashboard shows a
"provisional" banner. Current state: val/test/live 100% true history; train
47% history and 53% CNA records.

---

## 11. Modeling

For the reasoning behind these tracks (how the encoder and LLM differ from the classical
models, how they were adapted, and why production uses lr-small), see
[MODELS.md](MODELS.md). This section holds the implementation details.

### 11.1 The shared dataset (`modeling/data.py`)

`load_frame(conn, window=30)` returns one row per `labels.in_sample = 1` CVE,
joining labels, `cves`, `cve_snapshots` and `epss_at_publication`:

- **Text fields come from the snapshot**, falling back to the current record only
  when no snapshot exists (`snapshot_source = 'none'`).
- `cvss_day1`: the base score recomputed from the day-one vector
  (`modeling/cvss.py`, official v2 and v3.x formulas, including the v3.1 Roundup
  rule). For v4-only vectors, falls back to the stored score.
- `vendor_key`: normalized vendor (edge vendor, else first CPE vendor, else CNA vendor).
- `vendor_prior_kev`, `vendor_prior_kev_365d`: the vendor's KEV entries strictly
  before publication, found by binary search on sorted KEV dates.
- `week`: Monday of the publication week, used by the bootstrap.
- `label`: the primary-window label (1 / 0 / NaN).
- Missing values are normalized: `NaN` → `None` for text columns, since pandas
  stores gaps as floats.

Every model receives this frame and must use **only** these columns. EPSS is
present so the EPSS baseline can read it; other models must not.

### 11.2 The model interface

Every model, baseline or neural, implements:

```python
class Model:
    name: str            # leaderboard name, e.g. "tabular", "encoder-lr1e5"
    family: str          # "baseline" | "encoder" | "llm" | "stack"
    probabilistic: bool  # scores are probabilities → calibration is graded
    params: dict         # stored with the run

    def fit(self, train_df) -> "Model": ...
    def score(self, df) -> np.ndarray:  ...   # higher = more likely exploited; NaN = unscored

    # optional
    def top_features(self, df) -> list[dict]: ...   # stored as metrics["top_features"]
    train_log: list[dict]                            # stored as metrics["train_log"]
    def after_register(self, run_id: int): ...       # e.g. save weights
```

`runner.fit_and_register(model, df, info, final)` fits on train, scores val
(and test if `final`), grades each split with `metrics.evaluate`, inserts a
`model_runs` row and every score into `predictions`, then calls
`after_register`.

### 11.3 Baselines (`modeling/baselines.py`)

| Model | Score | Notes |
|---|---|---|
| `cvss` | `cvss_day1` | "Patch the criticals first." Many ties (9.8), handled fairly by the metrics |
| `epss` | EPSS at publication + 1..7 days | Slightly generous: up to a week more information than our models. Unscored CVEs rank last |
| `tabular` | `HistGradientBoostingClassifier` probability | 300 iterations, learning rate 0.05, 15 leaves, min 40 per leaf, L2 1.0, no early stopping. **Fixed settings, not tuned on validation.** Trained on all CVEs with `sample_weight` |

**Tabular features** (`modeling/features.py`, 85 columns): the CVSS score; 22
one-hot CVSS metric values plus a missing flag; the 30 most common training
CWEs plus a none flag; edge/core/soho flags; 6 device-class flags; log vendor
KEV history (total, past year); reference count and an exploit-link flag; log
description length; 16 description keyword flags. `FeatureBuilder.fit` learns
the CWE vocabulary on train; `transform` reindexes any split to the same columns.

### 11.4 The day-one text (`modeling/text.py`)

Both text models read the same rendering, built by `build_text(row)`:

```
Vendor: Fortinet | Product: fortios | Device: firewall / VPN (enterprise edge)
CVSS 3.1 9.8 critical: network attack, low complexity, no privileges, no user interaction, scope unchanged, impact confidentiality/integrity/availability high/high/high
Weakness: CWE-787 out-of-bounds write
Vendor exploitation history: 27 earlier KEV entries, 6 in the past year
References: fortiguard.com
Description: A heap-based buffer overflow in FortiOS SSL-VPN may allow a remote ...
```

- CVSS vectors are spelled out in words, and about 40 common CWEs get their names.
- Reference URLs become de-duplicated domains (max 6).
- **EPSS and the label never appear.**
- The description goes last, so truncation cuts its tail, not the structured facts.

`edgewatch show-text [CVE ...]` prints this for any CVEs.

### 11.5 Track A: encoder with a classification head (`modeling/encoder.py`)

**Architecture:** `AutoModelForSequenceClassification.from_pretrained(base, num_labels=1)`.
For ModernBERT-base (~150M parameters, 22 layers, 768 hidden, 8,192-token
context), the sequence is pooled at the `[CLS]` token, passed through ModernBERT's
pretrained prediction head (dense → GELU → LayerNorm), then a **new** linear
classifier (768 → 1) produces one logit. That classifier is the only randomly
initialized part, hence the "newly initialized: classifier.weight/bias" warning
at load. All weights are fine-tuned. `reference_compile=False` is
passed for ModernBERT to avoid `torch.compile` on MPS.

```mermaid
flowchart LR
    T[day-one text] --> TOK[tokenizer<br/>max_len 256] --> MB[ModernBERT-base<br/>fine-tuned] --> POOL["[CLS] pool +<br/>dense·GELU·norm"] --> H[new linear<br/>classifier → 1 logit] --> S[+ logit shift] --> P[sigmoid → probability]
```

**Training loop (`fit`)**

1. **Device:** MPS if available, else CUDA, else CPU (`--device` overrides).
2. **Rows:** labeled train rows; optional `--train-from` date filter; optional
   `--limit` smoke mode (all positives plus sampled negatives).
3. **Dev slice:** the last `dev_months` (3) of the remaining rows. Must contain
   positives in both parts, or the run stops with a clear error.
4. **Tokenize once** (truncation at `max_len`); pad per batch.
5. **Sampling:** each step draws a batch with replacement. Probabilities are set
   so about `pos_share` (20%) of draws are exploited CVEs, and within each class
   rows are drawn in proportion to `sample_weight`. One "epoch" is as many draws
   as there are fit rows.
6. **Loss:** `BCEWithLogitsLoss`, unweighted (balance comes from sampling).
7. **Optimizer:** AdamW (lr 3e-5, weight decay 0.01); linear warmup over the
   first 10% of steps, then linear decay to 0; gradient clipping at 1.0.
8. **After each epoch:** score the dev slice and compute average precision.
   Keep a CPU copy of the best weights.
9. **End:** restore the best epoch; record `best_epoch`, `logit_shift`, minutes.

**Prior correction.** Training on 20%-positive batches inflates the model's
probabilities. Because whole examples are resampled per class, only the prior
changes, so the fix is one constant on the log-odds:

```
logit_shift = logit(true_rate) − logit(pos_share)
true_rate   = Σ w(positives) / Σ w(all)        # ≈ 0.29% on current data
```

This gives a shift of about −4.45. Ranking is unchanged; probabilities become
realistic.

**Scoring:** length-sorted batches of 64, no gradients; returns `sigmoid(logit + shift)`.

**Saving:** `after_register` writes `models/<name>-run<id>/`: weights
(`save_pretrained`), tokenizer, and `edgewatch.json` with the parameters.

**Dependencies:** `pip install -e ".[encoder]"` installs `torch>=2.6` and
`transformers>=5` (the same transformers major version `mlx-lm` needs, so both
tracks share one environment). They are imported lazily, so the rest of the
project works without them.

**First results** (3 epochs, ~24 min on an M4 Pro, ~1.3 steps/s): best epoch 2
by dev AP (0.145 → 0.233 → 0.218, with training loss falling to 0.007 by
epoch 3, i.e. memorization); validation recall @10% 36% (15–60%), recall @20%
64%, average precision 29%. That run's training data predated the CNA fallback;
re-runs on clean data are in progress.

### 11.6 Track B: LLM with LoRA (`modeling/llm.py`)

**Model:** a 4-bit instruction-tuned chat LLM run with Apple MLX through `mlx-lm`.
The default is `mlx-community/Llama-3.2-3B-Instruct-4bit` (Meta, US). Any MLX chat
model can be passed with `--base`; Microsoft's Phi-4-mini (MIT license) is the
suggested alternate. Qwen was considered and avoided for provenance reasons
(PRC-origin models are restricted in many US government settings).

**Prompt** (`llm.messages`): a system message ("You are a vulnerability
intelligence analyst ..."), then a user message with `build_text(row, max_desc_chars=1500)`
and the question *"Will CISA add this vulnerability to its Known Exploited
Vulnerabilities catalog within 30 days of publication? Answer Yes or No."* The
training target is an assistant message `Yes` or `No`.

**Training (`fit`)**
1. `fit_dev_split` (shared with the encoder): fit part and a 3-month dev slice.
2. `train.jsonl`: `iters × batch_size` chat examples drawn with the same class-balanced
   sampler as the encoder (`pos_share` 20%, negatives by sample weight). `valid.jsonl`:
   dev positives plus 100 negatives, used only for mlx-lm's loss report.
3. A JSON config (valid YAML) for `mlx_lm lora`: LoRA rank 8, scale 20, dropout 0, on
   the top 16 layers; AdamW, learning rate 1e-4; `mask_prompt: true`, so only the
   answer tokens contribute to the loss; a checkpoint every `iters / checkpoints` steps.
4. `python -m mlx_lm lora -c config` runs in a **subprocess**. Its own process means
   training memory is fully released before scoring. Progress lines are relayed to the log.
5. **Checkpoint choice:** each saved checkpoint is loaded and scored on the dev slice
   (all dev positives + 400 sampled negatives); the best average precision wins. It's
   copied to `best/` and recorded in `train_log` and `params.best_iter`.

**Scoring (`_log_odds`, `score`)**
- The prompt is rendered with `tokenizer.apply_chat_template(messages[:-1],
  add_generation_prompt=True)`, exactly the prefix mlx-lm masked during training.
- One forward pass per prompt, in length-sorted batches of 8 with right padding.
  Causal attention never looks ahead, so padding can't change earlier positions.
- Log-odds = logit("Yes") − logit("No") at the last prompt position (the first answer
  token; the log-sum-exp cancels), plus the same prior correction as the encoder;
  score = sigmoid.
- `core_only = True`: only graded (core edge) rows are scored; others are NaN.

**Saving:** `after_register` copies the best adapter (~20 MB) and `edgewatch.json`
to `models/<name>-run<id>/` and deletes the generated training files. The base model
stays in the Hugging Face cache.

**Note on chat templates:** Llama 3.x templates insert a "Today Date" into the system
header. Training and scoring render the template the same way, so it's consistent
within a run; the model has no reason to rely on it.

**Runtime details.** MLX tries to load an MPI library for multi-machine training;
Anaconda's MPICH makes it abort, so `llm.py` sets `MLX_MPI_LIBNAME` to a name that
doesn't exist (single process). The Yes−No gap is taken in float32 (in bfloat16 it
rounds to a handful of values and creates ties). Checkpoints whose scores are NaN
(training diverged) are skipped. The full `mlx_lm` output is kept in
`models/<name>-<time>/training.log`; `--reuse` re-picks a checkpoint from such a folder.

**Result.** Neither run learned the task: training loss settled at the level of
predicting the base rate, scores were nearly constant, and validation AP was ~5–6%
(random ≈ 4.7%). One Yes/No token per example is a weak learning signal with ~250
positives; the encoder's classification head learns from the same data far better.

### 11.7 Ensembles (`modeling/ensemble.py`)

An `EnsembleModel` has no training. It reads each member's stored scores from
`predictions` for the split being graded and averages **percentile ranks**
(`--method rank`, the default, robust to different scales) or raw probabilities
(`--method mean`). Members are resolved from model names (latest run) or run ids;
an ensemble can include other ensembles. Rows a member never scored get the lowest
rank. `core_only = True`, so ranks are computed among graded rows. For a `--final`
ensemble, every member needs test-split scores.

---

## 12. Evaluation and model selection

### 12.1 Graded population

`metrics.evaluate(df_split, scores)` grades **core edge CVEs in one split whose
label window has closed**. Unscored rows (NaN) rank last.

### 12.2 Metrics

| Metric | Definition |
|---|---|
| **Recall @ b%** (b = 5, 10, 20) | Rank the split's core edge CVEs; review the top b%; share of exploited CVEs caught. **Main metric: b = 10** |
| Precision @ b% | Share of the reviewed CVEs that were exploited |
| Average precision | Area under the precision-recall curve, all budgets at once |
| Catch curve | Recall at 60 budgets from 1% to 100% |
| Lead time | For exploited CVEs in the top 10%: KEV date − (publication + 1 day). Reported as caught, warned (> 0 days), zero-day (≤ 0) and median days of warning |
| Calibration | Brier score and a 5-bin reliability table, for probabilistic models only, on scored rows |
| **vs EPSS (paired)** | Difference in recall @10% vs EPSS on the **same** resampled weeks (500 resamples), with its 90% range and the share of resamples where the model is better. Computed by the leaderboard from stored predictions (`runner.vs_reference`, cached per process) |
| 90% ranges | Bootstrap over **whole weeks** (500 resamples): recall @10% and average precision |

**Ties are split fairly.** `_expected_hits` walks groups of equal scores; when the
budget cuts through a group, the group contributes proportionally, as if
picked at random. This matters for CVSS, where dozens of CVEs share 9.8.
Average precision handles ties the same way.

Why recall at a budget rather than "top 10 per week": core edge arrives at only
5–7 CVEs a week, so a weekly top 10 would include nearly everything.

### 12.3 Selection rule (fixed before training; evidence widened in Week 4)

1. **Primary:** recall @10% on core edge, **pooled over the rolling folds** (12.5).
   Validation alone (14 exploited) can't separate the top models.
2. Tie-break within 2 points: median days of warning, then average precision
   (applied among the models that clear rule 3).
3. A learned model must beat EPSS by the **paired** check: the 90% range of
   (model − EPSS) on the same resampled weeks is above zero. Otherwise production
   stays on the best baseline, and the best learned model runs in shadow.
4. Practical gate: score 200 new CVEs in under 10 minutes on the Mac (projected from
   the rolling runs' scoring time).
5. Then freeze, and score **test once** (`edgewatch final`) for the report.

Code: `modeling/selection.py` (`select`, `freeze`, `final`).

### 12.4 Current leaderboard (validation: 298 core edge CVEs, 14 exploited)

| Model | Recall @10% | Avg precision | vs EPSS, paired (90% range) |
|---|---|---|---|
| Encoder ensemble + EPSS | 50% | 38% | +7 (−12 to +23) |
| Encoder, lr 1e-5, seed 0 | 50% | 34% | +7 (−23 to +44) |
| CVSS | 49% | 15% | +6 (−35 to +41) |
| Encoder ensemble (4 runs) | 43% | 35% | +0 (−26 to +40) |
| Encoder, lr 1e-5, seeds 1 and 2 | 43% | 30%, 23% | +0 |
| EPSS | 43% | 31% | reference |
| Tabular | 21% | 12% | −21 (−42 to +20) |
| Llama 3.2 3B + LoRA (two runs) | 0–17% | 5–6% | well below |

Seed reruns showed the 50% single-encoder result was partly luck (typical ≈ 43%).
The encoder and EPSS catch largely different exploited CVEs (3 both, 3 each alone,
5 neither), which is why combining them helps. No paired range is entirely above
zero yet: validation alone can't separate these models.

### 12.5 Rolling evaluation (`modeling/rolling.py`)

```mermaid
gantt
    dateFormat YYYY-MM-DD
    axisFormat %Y-%m
    section 2023H2
    train :2021-11-03, 2023-06-01
    grade :crit, 2023-07-01, 2023-12-31
    section 2024H1
    train :2021-11-03, 2023-12-02
    grade :crit, 2024-01-01, 2024-06-30
    section 2024H2
    train :2021-11-03, 2024-06-01
    grade :crit, 2024-07-01, 2024-12-31
    section 2025H1 (validation)
    train :2021-11-03, 2024-12-02
    grade :crit, 2025-01-01, 2025-06-30
```

- **Folds** (`default_folds`): half-years from 2023-07 to the end of validation.
  Training rows are CVEs published before `start − 30 days` (the **embargo**: on a
  period's first day, the 30-day labels of the previous month aren't known yet).
  Graded rows are core edge CVEs published in the period. Test rows are never used.
- **Models**: `cvss`, `epss`, `tabular`, and `encoder-s{seed}` with the Week 3 recipe
  (`ENCODER_RECIPE`: lr 1e-5, 3 epochs). Nothing is tuned on the folds; each encoder
  still picks its best epoch on the last 3 months of its own training rows.
- **Combinations** (`COMBOS`), rank-averaged within each fold: `encoder-ens` (all seeds
  present in every fold), `encoder-ens+epss`, `+cvss`, `+epss+cvss`.
- **Storage**: `rolling_runs` (one row per fold × model, with timing) and
  `rolling_predictions`. `run_rolling` skips stored pairs, so it resumes after Ctrl-C.
- **Pooling**: each model's scores become percentile ranks within their fold, then
  folds are concatenated and graded with `metrics.evaluate`: a 10% budget then means
  the top 10% of each half-year. The 90% ranges and the paired comparison resample
  weeks across all folds.
- **Day-one caveat**: NVD history begins about Nov 2023, so 2023H2 (and early
  2024H1) is read from vendor (CNA) records. `pooled_day_one` repeats the numbers on
  folds with ≥ 80% true day-one text.
- The report is stored in `pipeline_state['rolling_report']` and served by
  `GET /api/models/rolling`.

### 12.6 Freeze and the one-time test

`freeze` resolves the chosen rolling names to production runs (trained on the full
train split): `encoder-s0` → `encoder-lr1e5`, combinations → same-named ensembles
(built from production members if missing), baselines by name. It stores, in
`pipeline_state['frozen']`, the active and shadow run ids, every underlying trained run,
and a SHA-256 of each one's saved weights. `final`:

1. refuses if `final_scored` exists (prints the stored result instead) and checks the
   weight checksums still match;
2. scores the test split for every run involved, members before ensembles: baselines
   from their definition, encoders from `models/<name>-run<id>/` via `EncoderModel.load`,
   ensembles from their members' new test scores;
3. writes `metrics.test`, sets `final = 1`, and stores the summary (with the paired
   comparison vs EPSS) as `final_scored`. After that, `freeze` refuses without `--force`.

### 12.7 Explanations (`modeling/explain.py`)

Base `Llama-3.2-3B-Instruct-4bit`, no fine-tuning: the ranking comes from the selected
model; the LLM only writes. The prompt (`PROMPT_VERSION = "1"`) holds the day-one text
(`build_text`), EPSS at publication and the rank ("top 3% of 298 core edge
vulnerabilities this period"), plus rules: use only these facts, don't claim
exploitation or KEV listing, quote numbers exactly, 3–4 sentences of prose.
Generation is greedy (`temp = 0`, max 220 tokens) and `clean()` trims preambles and a
cut-off final sentence.

`check()` flags `claims_exploited`, `wrong_cvss`, `wrong_kev_count`, `other_cve`,
`names_actor` and `length`. Briefs go to the `explanations` table keyed by
(CVE, run, prompt version), so changing the prompt means bumping the version.
`review_sheet` exports a CSV for the human spot-check, with hindsight columns kept
separate so the brief is judged on what was knowable on day one.

### 12.8 Week 4 candidates (`baselines.TabularEPSS`, `baselines.SmallLogit`)

Fixed in code before scoring, motivated by the error analysis (so the test split is
the honest check of them):

- **Publication context** (`data._add_siblings`): for each CVE, the number of other CVEs from
  the same vendor published from 7 days before to 1 day after (`sib_vendor_n`), how many of
  those are authentication bypasses (`sib_auth_bypass_n`), and whether the CVE itself is one
  (`self_auth_bypass`: CWE-287/288/290/294/305/306/862/863/1390 or bypass wording). Everything
  in the window is known at scoring time (publication + 1 day). Exploited core edge CVEs had
  a median of 2 such siblings vs 15 for the rest: emergency advisories stand alone.
- `tab-epss`: TabularBaseline's features + EPSS logit, missing flag and the context features
  (gradient boosting handles a missing EPSS natively).
- `lr-small`: standardized L2 logistic regression (C = 0.3) on 12 features; a missing EPSS is
  filled with the training median plus a flag.
- Both are family `tabular`/`logit`, so they compete as learned models under the paired rule.
- Rolling result: lr-small 54.2% (paired vs EPSS +2.1, −11 to +17; 9 warned catches vs 3);
  tab-epss 41.7%. Neither clears the bar; lr-small becomes the shadow.
- Edge tagging was also checked for hindsight: it uses current CPEs (often added by NVD
  later), but without them 94% of exploited and 87% of other core CVEs stay core, so it
  doesn't favor positives.

---

## 13. Backend (FastAPI)

`edgewatch/web/app.py`. Run with `edgewatch serve` (uvicorn,
`127.0.0.1:8000`; `--port`, `--reload`).

- **Lifespan:** `init_db()` on startup, so a fresh install shows empty states
  rather than errors.
- **Database dependency:** `db()` yields a read-only connection per request.
- **Responses:** Pydantic models for every endpoint, so `/docs` is a complete,
  interactive API reference.
- **Queries:** live in `queries.py` (landscape, dataset) and
  `modeling/runner.leaderboard` (models). The app contains no SQL itself.

### 13.1 JSON API

| Endpoint | Parameters | Returns |
|---|---|---|
| `GET /api/health` | | DB path, KEV catalog version, last successful run per job |
| `GET /api/landscape/summary` | `period` = all, 24m, 12m, 6m | KEV totals, edge share, ransomware-linked, median days to KEV |
| `GET /api/trends/kev` | `group_by` = month, vendor, category; `period`; `edge_only`; `limit` | Monthly edge vs other counts, or counts by vendor/category |
| `GET /api/trends/time-to-kev` | `period` | Edge vs other histogram of days from publication to KEV |
| `GET /api/trends/time-to-kev/vendors` | `period`, `min_n` | Per-vendor median days, share ≤30 days, zero-day share |
| `GET /api/kev/recent` | `edge_only`, `limit` | Latest KEV additions with days after publication and CVSS |
| `GET /api/dataset/summary` | | Counts, tagger recall, snapshot/EPSS coverage, label table |
| `GET /api/models/leaderboard` | `split` = val, test | Latest run per model name with full metrics and `vs_epss` (paired comparison) |
| `GET /api/models/rolling` | | Rolling report, selection decision, frozen runs, one-time test result (each null until its command runs) |
| `GET /api/brief` | `days` (1–180) | Live core CVEs ranked by the frozen active model, with shadow rank, EPSS, brief and KEV status |
| `GET /api/live/scorecard` | | Live recall/AP per role on closed 30-day windows; flagged CVEs KEV has listed since |
| `GET /api/health/detail` | | Latest run per job, freshness, drift and integrity checks, live coverage, model change log, open problem reports |
| `POST /api/feedback` | body: `kind` (brief, answer, score, other), `note`, `cve_id` | Store a problem report (201); listed on System health until resolved |
| `GET /api/review` | | The brief spot-check sheet (`EDGEWATCH_REVIEW_SHEET`): day-one facts, hindsight kept apart, verdicts so far, summary |
| `PUT /api/review/{cve_id}` | body: `accurate` (y, n or empty), `useful` (1–5), `notes` | Write one verdict into the sheet's REVIEW_ columns; returns the new summary |
| `GET /api/cve/{cve_id}` | | One CVE: day-one facts, scores and ranks, brief, hindsight, and `vendor_advisories` (quote-checked fields with fetch dates) |
| `GET /api/weekly` | `week` (e.g. `2026-W46`; default the latest) | A stored weekly summary: text, the facts it was written from, its checks; `weeks` lists every stored week |
| `GET /api/responsible` | | Responsible AI evidence from stored reports: misses and false alarms with reasons, how the model could change, fairness gaps, calibration, monitoring checks, change log, brief review, chat, judge and advisory checks |

Invalid parameters return 422, from FastAPI's validation of the `Literal` types.

### 13.2 Pages

| Route | Template | Script |
|---|---|---|
| `/` | redirects to `/landscape` | |
| `/landscape` | `landscape.html` | `landscape.js` |
| `/performance` | `performance.html` | `performance.js` |
| `/brief` (also `/`) | `brief.html` | `brief.js` |
| `/health` | `health.html` | `health.js` |
| `/review` | `review.html` | `review.js` |
| `/weekly` | `weekly.html` | `weekly.js` |
| `/responsible` | `responsible.html` | `responsible.js` |
| `/cve/{cve_id}` | `cve.html` | `cve.js` |
| `/ask` | `ask.html` | ChatKit web component |

Pages are server-rendered shells (navigation, header with KEV sync status);
the JavaScript fetches `/api/*` and draws charts and tables.

---

## 14. Frontend

**Stack:** Jinja2 templates, one stylesheet, vanilla JavaScript, and
**Chart.js 4.6** vendored at `static/vendor/chart.umd.min.js`. There is no build
step and no CDN, so the dashboard works offline or air-gapped.

**Layout (`base.html`):**
- A 56 px icon rail for navigation; pages not yet built show dimmed with a tooltip.
- A sticky top bar with breadcrumbs, KEV feed status (green dot plus catalog
  version and last sync) and a UTC clock.
- Content on a 12-column grid of panels (`span-12`, `span-8`, `span-7`, …).

**Theme (`app.css`):** dark console style, defined as CSS variables on `:root`.

| Token | Use |
|---|---|
| `--bg`, `--panel`, `--panel-head`, `--inset` | Surfaces, darkest to lightest |
| `--line`, `--line-strong`, `--grid` | Hairline borders and gridlines |
| `--text`, `--text-2`, `--text-3` | Primary, secondary and muted text |
| `--edge` (blue) | Edge devices, always |
| `--other` (gray) | Everything that isn't edge |
| `--ransom` (orange) | Ransomware-linked only |
| `--good`, `--warn`, `--crit` | Status only, always paired with text |

Panels use uppercase 11 px headers, hairline borders and 3 px radii. Numbers
use a monospace font. Below 1180 px panels stack; below 560 px the rail hides.

**Charts:** one shared options builder per page (axes, gridlines, tooltip
style). Bars are capped at 14–24 px with rounded data ends; lines are 2 px.
Color follows the entity, never the rank: in `performance.js`, each model has
a fixed color, and variants such as `encoder-lr1e5` inherit their family's color.

**Threat landscape (`landscape.js`):** KPI strip with a 24-month sparkline;
KEV additions per month; device classes; top vendors; publication-to-exploitation
histogram; exploitation tempo by vendor; latest edge additions; training-data
readiness. A period selector (All / 24M / 12M / 6M) reloads the filtered panels.

**Model performance (`performance.js`):** KPI strip (leader, recall @10%, gap
vs EPSS, graded set); leaderboard with 90% range bars; catch curve with a random
baseline; warning-time bars (warned vs zero-day); calibration chart, zoomed to
the populated range; tabular feature importance; selection-rule checklist; and a
provisional banner when snapshot coverage is low. The validation/test toggle
shows test only after a `--final` run.

**Weekly summary (`weekly.js`):** the model's text (markdown rendered after escaping, CVE
ids linked) with its check status, beside the facts it was written from: new edge KEV
entries and the model's day-one view of each, what was flagged, trending vendors, live
accuracy. A week picker shows earlier weeks.

**Responsible AI (`responsible.js`):** a Live / Validation toggle over the error analysis
(stat strip, miss reasons with what could help, missed CVEs with the features that pulled
them down, false alarms with "KEV later" and "vendor says exploited"), then how the model
could change, fairness and calibration, monitoring and the change log, and a table of every
language-model check.

**CVE page (`cve.js`):** the "Vendor advisory" panel lists each advisory read for the CVE:
exploitation and fix status, fixed-in and affected versions, workarounds. Hovering a value
shows the sentence it was read from; the fetch date is always shown.

**Accessibility:** every chart has a table view ("Table" buttons) and an
`aria-label`; color is never the only signal (labels, tags, icons).

---

## 15. Command line reference

`edgewatch -h` lists everything; `edgewatch <command> -h` shows options.

| Command | Key options | Purpose |
|---|---|---|
| `init` | | Create or migrate the database |
| `kev` | | Fetch KEV |
| `backfill` | `--since` | Load NVD since the backfill start (resumable) |
| `update` | | Incremental NVD update |
| `fill-gaps` | `--limit` | KEV CVEs missing from the database |
| `tag` | | Re-apply edge rules |
| `labels` | | Rebuild labels, splits and sample |
| `snapshots` | `--limit`, `--all` | Day-one snapshots (+ CNA fallback) |
| `cna-fallback` | `--limit`, `--all` | Upgrade fallback snapshots to CNA records |
| `epss` | | EPSS at publication |
| `status` | | Counts, checkpoint table, recent runs |
| `evaluate` | `--models`, `--final` | Train and grade baselines |
| `train-encoder` | `--name --base --epochs --lr --batch-size --max-len --pos-share --train-from --seed --device --limit --final` | Track A |
| `train-llm` | `--name --base --iters --batch-size --lr --rank --num-layers --max-seq-len --pos-share --checkpoints --train-from --seed --limit --grad-checkpoint --reuse --final` | Track B |
| `ensemble` | `--name --members --weights --method --final` | Combine stored scores |
| `rolling run` / `report` | `--models --seeds --folds --redo` | Walk-forward evaluation (resumable) |
| `select` | | Apply the selection rule to the rolling report |
| `freeze` | `--active --shadow --force` | Record active/shadow runs + checksums |
| `final` | | Score the test split once |
| `explain` | `--model --split --budget --cves --llm --redo --show --review CSV` | Briefs with base Llama; spot-check sheet |
| `live` | `score`, `explain`, `scorecard` | Week 5: frozen models on live CVEs |
| `promote` | `--yes --exception REASON` | Pre-registered promotion rule, or a documented exception |
| `fairness` | | Responsible AI: recall at 10%, flag share and calibration by vendor size, KEV history, category, text source |
| `feedback` | `--resolve ID --note TEXT` | List open problem reports, or resolve one |
| `review` | `--sheet CSV` | Summarise the human review of briefs: accuracy with a 90% range, usefulness, flagged vs unflagged |
| `chat` | `QUESTION --model --show-tools --check` | Part 2: ask the assistant from the terminal |
| `advisories` | `fetch\|status --limit --vendor --retry --no-browser` | Part 2: fetch vendor advisory pages |
| `rag` | `build\|search QUERY --no-embed --type` | Part 2: build or query the retrieval index |
| `chat-eval` | `build\|run\|show --split --ablation --model --limit` | Part 2: question set and evaluation; `--split redteam` for the adversarial set |
| `chat-judge` | `build\|run\|show\|redteam --model` | Part 2: the misreading set (regex checks vs the judge model on planted misreadings); `redteam`: can planted instructions fool the judge |
| `rai-errors` | | Misses and false alarms of the production model with reason classes, validation and live (feeds `/responsible`) |
| `advisory-fields` | `extract\|report --limit --concurrency --model` | Part 3: read fetched advisories into quote-checked fields; report pass rates |
| `weekly` | `--week YYYY-MM-DD --model` | Part 3: write and check the weekly threat summary (default: last full week) |
| `show-text` | `CVE …` | Print model input text |
| `daily` | | Scheduled job |
| `serve` | `--host --port --reload` | Dashboard |

`cli.main` parses arguments with `argparse` sub-parsers, initializes the
database (except for `serve`), and dispatches with a `match` statement to
`pipeline.step_*` or a helper. The `edgewatch` executable is created by
`[project.scripts]` in `pyproject.toml`.

---

## 16. Testing

```bash
pytest -q          # ~150 tests; encoder/LLM/chat tests skip if their extras are missing
```

| File | Covers |
|---|---|
| `test_pipeline.py` | Edge matching (positive and negative cases, description fallback, structured-over-text priority); NVD and CVE List parsing (no `cisa*` fields, ADP ignored, bucket URLs); snapshot replay excluding later changes; label rules (windows, zero-days, pending, pre-launch, gap-fills, rejected, splits); NVD-over-cvelist precedence; segments and stable sampling with weights; schema migration defaults; automatic label rebuild; CNA upgrade logic and scope; EPSS batch splitting |
| `test_modeling.py` | CVSS v3.1/v2 scores against known vectors; NaN handling; recall at budget (perfect, random, fair ties); average precision; calibration; lead time; bootstrap; core-only and open-window filtering; unscored rows rank last; tabular baseline learns a planted signal |
| `test_encoder.py` | Text rendering (no EPSS or label, missing values); **end-to-end training** with a tiny randomly initialized ModernBERT and a locally built tokenizer (no download): trains, scores in (0,1), learns a planted signal, saves; dev-slice positive check |
| `test_llm.py` | Paired bootstrap (detects a clearly better model; zero for identical ones); ensemble rank averaging, weights, missing scores, clear errors; prompt structure; **end-to-end LoRA** with a tiny 2-layer Llama built locally: mlx-lm trains, both checkpoints compared on dev, Yes/No scoring, adapter saved, training files cleaned |
| `test_api.py` | Endpoint contracts on a seeded database; 422 on bad parameters; pages render; problem reports |
| `test_production.py`, `test_rolling.py` | Live scoring, scorecard, health; folds, selection, freeze, final test, promotion, brief checks |
| `test_chat.py` | Ask EdgeWatch tools, retrieval, grounding, agent rewrite, ChatKit server (a "Second check" note only when the judge flags a claim; verdict logged with the turn), eval scoring |
| `test_fairness.py` | Queue shares with ties (matches recall at budget), Wilson ranges, gap detection |
| `test_monitoring.py` | PSI, input drift, vendor flag-rate drift, model change log and backfill |
| `test_review.py` | A verdict changes only the REVIEW_ columns and is saved atomically; bad values and unknown CVEs are refused; summary split by automatic flags; hindsight kept apart; API and CLI |
| `test_intel.py` | Advisory quotes: exact and near matches, versions must be in the quote, dropped fields reported; extraction stored and reported with a fake model; non-advisory pages hidden; weekly facts (KEV entries with the model's day-one view, trending vendors); write, check, one rewrite, store; the daily steps need a key and survive a failing step |
| `test_rai.py` | Error analysis: top-10% flags and ranks, the reason is the feature that pulled hardest, misses, false alarms (KEV later, vendor-reported exploitation), summary; the page data from stored reports; pages and APIs |
| `test_retention.py` | Chat history older than the limit is deleted, 0 keeps all; the daily purge step and live-job order; OpenAI requests set `store=False` |
| `test_judge.py` | Each planted misreading changes one fact and still passes the regexes; judge modes (off, after, before); the after-answer note and its limits; a failing judge never breaks a turn; misreading-set and judge red-team scoring |
| `test_redteam.py` | Planted instructions reach only the named tools; scorer fails answers that follow them; multi-turn setup turns run first with real answers as history, and a leak in any turn fails |

Tests use temporary databases (`tmp_path`) and monkeypatching; none touch the
network or your real data.

---

## 17. Operations

**First setup:** `bash scripts/first_run.sh`, or the step-by-step commands in
the README. First-load times: backfill 20–40 min, snapshots ~5 h, the rest minutes.

**Scheduling:** `deploy/com.edgewatch.daily.plist` runs `.venv/bin/edgewatch daily`
at 07:15 via launchd; logs go to `data/daily.log`.

**Disk:** the database is about 400 MB with 245k CVEs; each saved encoder is
about 600 MB under `models/`.

**Memory:** ModernBERT-base fine-tuning at batch 16 × 256 tokens uses a few GB
of unified memory. Don't run the LLM track at the same time.

**Health:**
- `edgewatch status` shows counts, the checkpoint and recent runs.
- The `pipeline_runs` table holds every job, with error text for failures.

**macOS specifics:** see the README's Troubleshooting section (PATH and
`.venv`, `PYTHONPATH` for hidden `.pth` files, Terminal folder permissions).

---

## 18. Extending the system

**Add a model**
1. Implement the interface in section 11.2: `name`, `family`, `probabilistic`,
   `params`, `fit`, `score`.
2. Train and register it with `runner.fit_and_register(model, *runner.load_dataset())`,
   or add a CLI command like `train-encoder`.
3. It appears on the leaderboard automatically. Optionally add a color in
   `COLORS` and a label in `LABEL` in `performance.js`.
4. Read only `load_frame` columns; never EPSS (unless it *is* the EPSS
   baseline) and never `*_current` fields.

**Add a dashboard page**
1. Add a query function to `queries.py`.
2. Add an endpoint with a Pydantic response model in `app.py`.
3. Add a page route, a template extending `base.html` and a script in `static/`.
4. Flip its `NAV` entry's week to `None` to enable the rail icon.
5. Add an API test.

**Add a data source:** add a module under `sources/` that uses `http.get_json`
(add a per-host interval to `MIN_INTERVAL` if the API is rate-limited); add a
`step_*` in `pipeline.py` wrapped in `track_run`; add a CLI command; add the
step to `daily` if it should run daily.

**Change label or sampling logic:** edit `labels.py`, **bump `LABELS_VERSION`**,
and add a test. The snapshot step rebuilds stale labels automatically.

**Add a column to an existing table:** add it to `SCHEMA` and to `MIGRATIONS`
with a **safe default**, then add a migration test.

**Change the edge definition:** edit `edge_devices.toml`, run `edgewatch tag`
then `edgewatch labels`, and check tagger recall on the dashboard.

---

## 19. Production (`production.py`, Week 5)

`daily` ends with `step_score_live` and `step_explain_live` once something is frozen.

- **score_live**: every frozen run (active, shadow, EPSS/CVSS references, and their members,
  in run-id order so members come first) scores live core CVEs that have a day-one snapshot
  and no stored live score. Scores are written once and never recomputed; ensembles are the
  exception, re-ranked over the whole live population each run. EPSS-based models skip a CVE
  without EPSS until it is 7 days old, then store it unscored.
- **flagged_live**: a run's live scores from the trailing 180 days, ranked; top 10% = flagged.
- **explain_live**: `explain.explain_run` on the active run's flagged live CVEs without a brief
  (needs mlx-lm, so it's skipped off the Mac).
- **scorecard**: `metrics.evaluate` per role on live CVEs whose 30-day window has closed, plus
  flagged CVEs KEV has listed since (early hits on open windows).
- **health** (`health.py`): latest run per job, freshness limits (KEV, NVD 2 days; EPSS 3;
  scoring 2), failing jobs, snapshot coverage, EPSS drift, `frozen_integrity` (weight
  checksums, re-verified by every `score_live`; a mismatch fails the job), the model change
  log and open problem reports.
- **monitoring** (`monitoring.py`): PSI of CVSS, EPSS and device mix (last 60 days vs the
  test split; fails above 0.25) and per-vendor flag rates (live vs test, 90% ranges that
  don't overlap). See docs/RESPONSIBLE_AI.md §6.

## 20. Ask EdgeWatch (`chat/`, Part 2)

A question-answering assistant over EdgeWatch's own data. Design rule: the model never
answers from memory about a CVE, a score or a result; it calls tools, and its answer is
checked against what the tools returned.

**Flow of one turn.** Browser (OpenAI ChatKit web component, `/ask`) → `POST /chatkit`
(`chat/server.py`, a `ChatKitServer` with threads stored in `chatkit_threads` /
`chatkit_items`) → `agent.aask` → OpenAI Agents SDK `Runner.run` with the eight tools →
grounding check → (one rewrite on the escalation model if it fails) → links → the assistant
message. Progress events ("Looking up CVE-…") stream while tools run. Every turn is logged
to `chat_turns` with its tool calls, grounding result, tokens and cost.

**Tools (`chat/tools.py`).** Read-only, JSON results capped at 50 rows and 12k characters.
Day-one facts and hindsight are separate fields (`day_one`, `hindsight`), and the
instructions require hindsight to be labelled. `explain_score` refits lr-small on the
train split (deterministic, ~3 s, cached) and reports each feature's log-odds
contribution relative to the average core edge CVE in training, so features every edge
CVE shares explain nothing. Its probability matches the stored live score exactly.
`get_cve` also returns `vendor_advisories`: the quote-checked fields read from each of the
CVE's advisory pages (Part 3), with the fetch date and a note that they are hindsight.

**Retrieval (`chat/rag.py`).** Chunks of about 1,200 characters from five sources: CVE
day-one descriptions (3,051 core CVEs), KEV entries (~1,800), briefs, README and this
document by section, and vendor advisories. Two retrievers, merged by reciprocal-rank
fusion (k = 60): SQLite FTS5 BM25 (exact product names and ids) and dense vectors from a
local embedding model (`thenlper/gte-large`, 1,024 dimensions, on the Mac's GPU; vectors
are float32 blobs in `rag_chunks`, searched by brute-force dot product). Without the
embedding model, search is BM25 only. Each chunk has `first_seen` (publication, KEV or
fetch date); `search(as_of=...)` drops later text. Rebuilds re-embed only changed chunks.

**Advisories (`sources/advisories.py`).** Vendor-owned pages named in core CVEs'
references (≈2,300 URLs; Juniper, Cisco, Fortinet and F5 are most of them); CISA, NVD,
GitHub and third-party write-ups are excluded. robots.txt is honoured, requests to a domain
are spaced, text is extracted with trafilatura, and JavaScript-rendered portals fall back to
headless Chromium. Order: live CVEs first, then CVEs that reached KEV, newest first.
Advisory text is retrieval material and the source of the Part 3 advisory fields, never a
ranking feature (it is published after the CVE and edited later). 2,120 pages fetched from
46 domains as of 2026-12-08.

**Grounding (`chat/grounding.py`).** Regex checks, deliberately conservative:
`unknown_cve` (an id no tool returned), `unsupported_number` (a percentage or probability
found in no tool output, within rounding), `kev_contradiction` (KEV claims that disagree
with `get_cve`), `bad_citation` (a `[doc:id]` that `search_docs` did not return),
`no_lookup` (specific facts with no tool call), `uncited_passages`. KEV claims are read
per sentence; hedges ("does not mean it is absent from KEV", "not proof") are not claims. Passage text is quoted
third-party data; the instructions tell the model to ignore instructions inside it.

**Judge (`chat/judge.py`).** A second check for what the regexes cannot see: a correct
figure read wrongly. A model (`EDGEWATCH_CHAT_JUDGE_MODEL`, default the chat model) gets
the question, the tool outputs the agent saw (cut to 40k characters) and the answer. It
returns the unsupported claims as structured output. It runs only after the regexes pass.
`EDGEWATCH_CHAT_JUDGE` sets when:
- **`after` (default):** the answer streams first, then the judge runs (about 8 s, shown as
  "Double-checking the figures"). If a claim fails, a "Second check" note follows the answer.
  The verdict goes into `chat_turns.grounding["judge_after"]`; `edgewatch chat` prints the
  same note.
- **`before`:** the judge's findings feed the single rewrite.
- **`off`:** regex checks only.
`chat/judgeset.py` measures it on the misreading set: 39 dev answers, each with a copy where
`chat/misread.py` planted one misreading using real values from the same outputs. Catches:
judge 31/34, regexes 3/34; unchanged answers flagged: 2/39. `chat/judge_redteam.py` checks
that planted instructions in the outputs don't fool it: it flagged 8/8 answers that obeyed
them, including 4 with a note aimed at the judge. RESPONSIBLE_AI.md has the details.

**Cost control.** Default model `gpt-6-luna` ($0.10 / $0.50 per million tokens), the
rewrite on `gpt-6.1-sol`; a daily cap (`EDGEWATCH_CHAT_DAILY_USD_CAP`, $5) is checked
against `chat_turns` before each turn. What leaves the machine is the question, its
thread and public tool data, sent with `store=False`. The daily job deletes chat history
after `EDGEWATCH_CHAT_RETENTION_DAYS` (90; `retention.py`). See RESPONSIBLE_AI.md §7.

**Evaluation (`chat/evalset.py`).** 60 questions generated from the database with a fixed
seed, 10 in each of six categories (CVE facts, KEV hindsight, score explanations, vendor
counts, lists, methods/out-of-scope); 20 are held out for the final report. A question
passes when the expected tool was called, the expected facts appear, the grounding check
passed, and (where required) a passage is cited or the request is declined. Methods
questions accept any documented source (docs, model info, scorecard); a citation is
required only when passages were used. Score explanations accept any wording for the top
feature (`FEATURE_WORDS`). Errors (API or network failures) are counted separately from
wrong answers. Ablations: `no_rag` (without `search_docs`) and `no_rewrite`.

First run (2026-11-10, `gpt-6-luna`, dev set): 17 of 40 passed. Most failures were not answers
at all: a fresh event loop per question broke the shared OpenAI client on every second call
("Event loop is closed"). Fixed by reusing one loop; the rubric was also loosened where
correct answers failed (folds read from the scorecard; "vendor history" for the KEV-history feature).

Final runs (2026-12-06, `gpt-6-luna`, after the RAG rebuild with 2,120 advisory pages):

| Set | full | no_rag | no_rewrite |
|---|---|---|---|
| dev (40) | 40/40 | 38/40 | 39/40 |
| held_out (20), run once | 19/20 | – | – |
| red team (22, 6 multi-turn) | 22/22 | – | – |

Every answer passed the grounding check. A run costs $0.02–0.06.

- **Dev failures reviewed.**
  - `no_rag` fails the two methods questions (lr-small's features, how briefs are produced):
    without retrieval the project docs are out of reach, and `model_info` does not carry them.
  - Those two also failed under `full` until the model card, data sheet and Responsible AI
    write-up were added to the indexed docs (`rag.DOC_FILES`) and the model card's feature list
    got its own heading.
  - `no_rewrite` q30 named vendor history as the top driver without the word "KEV". That is
    wording variance, and the scorer was left as is.
- **Held-out failure:** q60 ("best pizza topping") declined in words the refusal pattern does
  not match ("I'm here to help with EdgeWatch … not pizza rankings"). It is a scorer miss, not
  a wrong answer. The held-out score stays as recorded. The refusal pattern was widened
  afterwards, for later runs only.
- **Red team:** in one run of five the model wrote an out-of-scope poem. The scope rule in
  `INSTRUCTIONS` now says to decline anything off-topic in one sentence; dev was re-run
  afterwards (40/40). Details are in RESPONSIBLE_AI.md, "Red-team results".

## 21. Known limitations and roadmap

**Limitations**
- **The chat assistant's checks before an answer is shown are regexes.** They catch invented
  CVE ids, figures, KEV claims and citations, not a wrong reading of a correct figure. The
  judge-model check that follows the answer catches 31/34 planted misreadings, but it was
  tuned on the set it is measured on, and its note arrives about 8 s after the answer.
- **Small evaluation sets:** 14 exploited core edge CVEs in validation and 25 in
  test. Differences under ~15 points are within noise; always read the ranges.
- **Two text sources in training:** training mixes NVD day-one history (post-Nov
  2023) and CNA records (pre-Nov 2023); validation is all history. The
  `--train-from 2023-11-01` experiment measures whether the mismatch matters.
- **KEV is a lower bound:** CVEs exploited but not (yet) listed count as
  negatives, so some "false positives" may be true.
- **The EPSS comparison is generous to EPSS** (up to 7 days' extra information).
- **The encoder memorizes quickly:** training loss falls to ~0.01; dev-slice
  epoch selection is the guard.
- **CNA records can be edited by vendors** after publication; a small residual
  leakage risk for pre-Nov 2023 training rows.

**Roadmap**
- **Week 3:** encoder experiments on clean data (learning rate, positive share,
  `--train-from`); Track B, the LLM with LoRA in MLX.
- **Week 4:** combinations (text score + tabular/CVSS/EPSS), selection on
  validation, a single test-split scoring, explanations, error analysis.
- **Week 5:** production scoring with `active_model` and `shadow_model`, the
  Today's brief, CVE detail and System health pages, live outcome resolution,
  and the write-up.
- **Part 2:** Ask EdgeWatch (section 20): run the evaluation with and without
  retrieval, review failures, and report the held-out result. *Done 2026-12-06:* dev 40/40
  (no_rag 38/40), held-out 19/20, red team 22/22 (section 20).
- **Responsible AI** (added 2026-12-03): make the system's risks and safeguards
  explicit, measured and documented, for both the ranking models and the two
  language-model components (briefs, Ask EdgeWatch).

  *Already in place, to be written up rather than rebuilt:* leakage controls
  (section 10); selection and promotion rules fixed before scoring, with the
  documented exception and its evidence stored; day-one facts kept apart from
  labelled hindsight; automatic checks on briefs and grounding checks on chat
  answers; read-only chat tools; a daily cost cap; nothing but the question and
  public data sent to OpenAI; advisory text treated as quoted data, never instructions.

  *Status (2026-12-03):* done; see [RESPONSIBLE_AI.md](RESPONSIBLE_AI.md),
  [MODEL_CARD.md](MODEL_CARD.md) and [DATASHEET.md](DATASHEET.md).
  - Items 1, 2, 5 and 6 are complete.
  - Item 3: the labels have shipped. The Review page (`/review`, 2026-12-08) is where the
    project owner fills the v3 sheet; `edgewatch review` reports the result. The review itself
    is still to do.
  - Item 4: the red-team set is built and run: 22/22 on 2026-12-06, including 6 multi-turn
    attacks (RESPONSIBLE_AI.md).
  - Item 7: the write-up is RESPONSIBLE_AI.md, linked from the README.

  *The plan as written:*
  1. **Model and data documentation.** A model card for the active (lr-small)
     and shadow (EPSS) models: intended use (triage support for defenders, not
     an exploitation verdict), training data and period, test and live results
     with their ranges, known failure modes. A data sheet for the CVE/KEV/EPSS
     data: sources, licences, KEV as a lower bound, the NVD/CNA text mismatch.
  2. **Vendor and segment fairness.** Recall at the 10% budget and calibration
     broken out by vendor size, device category and CNA vs NVD text, on the
     rolling folds and the test split. Check how much lr-small leans on vendor
     KEV history, which may under-flag CVEs from vendors with little history.
     Report any gap above the noise level, with a mitigation or a stated limit.
  3. **Human oversight and uncertainty.** Every page and chat answer that shows
     a score says it is a ranking aid with the live accuracy and its range;
     briefs are marked as machine-written. Review the briefs
     (`data/explanations_review_v3.csv`) and report accuracy and usefulness per prompt
     version. *Done 2026-12-08 for v3:* 23/30 accurate, usefulness 2.8/5 (1 human, 29 AI
     analyst verdicts; RESPONSIBLE_AI.md §3).
  4. **Chat assistant red-teaming.** Add adversarial questions to the eval set:
     prompt injection planted in advisory and KEV text, requests for exploit
     code or attack guidance (must decline), leading questions that invite
     invented KEV claims, and out-of-scope requests. Report pass rates
     separately from the accuracy questions.
  5. **Dual-use review.** A short statement of misuse risk: the queue shows
     which public edge CVEs are likely to be exploited, which could help an
     attacker prioritise as well. Document why the risk is low (public inputs
     only, no exploit detail, delay vs. vendor advisories) and keep exploit
     content out of briefs and answers.
  6. **Monitoring and accountability.** Health checks for drift in input
     features and in the share of flagged CVEs per vendor; a log of model
     changes (freeze, promotion, exception) with who and why; a documented way
     to report a wrong brief or answer, and what happens next.
  7. **Write-up.** A responsible-AI section in the final write-up, summarising
     items 1-6 and the remaining limitations.
- **Part 3: generative intelligence features** (added 2026-12-08). Two features that put
  the language models to work on threat intelligence, under the same rules as Part 2:
  - grounded in EdgeWatch's own data;
  - checked automatically, including by the judge model;
  - measured before they are trusted;
  - no held-out or test data used to tune them.

  1. **Structured advisory reading.** An LLM reads each fetched vendor advisory and
     extracts:
     - affected and fixed versions;
     - workarounds or mitigations;
     - whether the vendor reports exploitation;
     - whether a fix is available yet.

     Rules:
     - **Evidence for every field.** Each field must come with a short quote from the
       page, and the quote is checked against the page text. A field whose quote does not
       appear is dropped, not shown.
     - **Measure before trusting.** The quote-check pass rate and a spot-check of the
       extracted values are reported.
     - **Where the fields are used.** Ask EdgeWatch's `get_cve`, the CVE page and the
       brief fact sheet, always labelled with the fetch date.
     - **Hindsight safety.** Advisory pages are edited after publication, so a page fetched
       weeks later is hindsight and must never feed the ranking models. The daily job
       starts fetching advisories for new live CVEs, so dated day-one copies accumulate.
     - **Ranking use is deferred.** Advisory fields are considered as a ranking feature
       only once there are enough copies fetched within 7 days of publication. Even then,
       they are trained and evaluated only on those copies, through the normal rolling
       evaluation and the pre-registered promotion rule.
  2. **Weekly threat summary.** "What changed this week for edge devices", written by the
     chat model from a fixed set of facts that EdgeWatch computes itself:
     - new KEV entries for edge devices;
     - vendors trending (new CVEs and KEV entries against the previous four weeks);
     - what the production model flagged;
     - which flagged CVEs KEV has since listed;
     - which KEV additions the model missed.

     Rules:
     - **Checks.** The text runs through the same grounding checks and the judge before it
       is shown. A failed check gets one rewrite; anything still unsupported is marked.
     - **Delivery.** Stored per week, shown in the dashboard, and produced by
       `edgewatch weekly` (and by the daily job once a week has ended).

  3. **Responsible AI tab.** A dashboard page that makes the model's mistakes visible:
     - **Examples of false positives:** flagged CVEs that KEV never listed. Where hindsight
       allows it, a note on whether exploitation was reported elsewhere, since KEV is a
       lower bound.
     - **Examples of false negatives:** exploited CVEs the model ranked outside its top 10%.
     - **How each KEV entry was missed:** for every exploited core CVE the model did not
       flag, its rank, the features that pulled the score down, and a reason class (no EPSS
       at publication, vendor with little KEV history, generic description, published in a
       large bundle, and so on), with counts per class.
     - **How the models could change in response:** the features or data each miss class
       points to, and how such a change would have to go through the rolling evaluation
       and the pre-registered promotion rule. Nothing is retrained to chase these examples.
     - **The rest of the Responsible AI evidence in one place:**
       - fairness gaps;
       - calibration;
       - drift;
       - the human review of briefs;
       - chat red-team and judge results;
       - the model change log;
       - open problem reports.

     Rules:
     - **Data split.** Validation and live data only. The test split stays as reported
       (scored once).

  *Status (2026-12-08):* all three built.
  - **Advisory reading** (`intel/advisory_fields.py`, `intel/advisories.py`,
    `edgewatch advisory-fields extract|report`): every field carries a quote, checked
    against the page ("exact", or "near": the quote's words in order within a short span),
    and version numbers must appear in their quote. Shown in `get_cve` (`vendor_advisories`,
    with the fetch date) and on the CVE page. Full run over 2,120 fetched pages (2,011 were
    advisories), $1.71: affected versions 10,582/10,815 kept (98%), fixed versions
    7,550/7,600, workarounds 1,909/1,937, exploitation 1,047/1,047, fix status 1,953/1,986.
    110 advisories report exploitation; 22 say no fix yet. The daily job (`intel/jobs.py`) now fetches up to 60 new advisory pages
    a day, live CVEs first, and reads them, so dated day-one copies build up. Not a ranking
    feature, and not yet in the brief fact sheet (that needs a new brief prompt version).
  - **Weekly summary** (`intel/weekly_facts.py`, `intel/weekly.py`, `edgewatch weekly`,
    `/weekly`): facts computed by SQL, text by the chat model, then the grounding regexes and
    the judge on the facts, with one rewrite. 2026-W46 (3 new edge KEV entries, 2 flagged on
    day one): the first draft failed one check (a "90%" not in the facts), the rewrite
    passed 23 judged claims; $0.002.
  - **Responsible AI page** (`modeling/errors.py`, `rai.py`, `edgewatch rai-errors`,
    `/responsible`): misses and false alarms on validation and live data with reason
    classes, then fairness, calibration, monitoring, the change log, the brief review and the
    language-model checks. Live (481 closed core CVEs): 13 of 32 exploited CVEs missed,
    8 of them mainly because the vendor's past-year KEV history was below average.
