# EdgeWatch

Early warning for exploitation of edge devices (firewalls, VPNs, routers, gateways).
A daily pipeline collects CVEs, CISA KEV, and EPSS; a FastAPI dashboard shows the
data, and from Week 2 on, the model's predictions and accuracy.

This is the **Week 1** build: data pipeline, labels, and the Threat landscape page.

## Setup (macOS)

```bash
cd edgewatch
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
cp .env.example .env          # then paste your NVD API key into .env
pytest -q                     # 30 tests, all should pass
```

Get a free NVD API key at https://nvd.nist.gov/developers/request-an-api-key.
Without one, NVD allows 5 requests per 30 seconds and the backfill takes hours.

## First run

```bash
edgewatch kev          # CISA KEV catalog (seconds)
edgewatch backfill     # every CVE published since Nov 2021 from NVD (~15-30 min with a key; resumable)
edgewatch fill-gaps    # KEV CVEs older than the backfill, from the CVE List on GitHub (~5 min)
edgewatch snapshots    # each edge CVE as it looked 1 day after publication (~1 request per CVE)
edgewatch epss         # EPSS score near publication for each edge CVE
edgewatch labels       # 30/60/90-day labels and train/val/test splits
edgewatch status       # counts + the Week 1 checkpoint
edgewatch serve        # dashboard at http://127.0.0.1:8000, API docs at /docs
```

After that, `edgewatch daily` runs everything incrementally.

## Schedule the daily job

Edit the two paths in `deploy/com.edgewatch.daily.plist`, then:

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
  excluded. `snapshot_source` records where each row came from; `current_fallback`
  rows (no usable history) can be measured or dropped in Week 2.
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
  cli.py              commands
  pipeline.py         steps (kev, backfill, update, fill-gaps, snapshots, epss, labels, daily)
  sources/            nvd.py, kev.py, cvelist.py, epss.py
  edge.py             edge tagging, rules in edge_devices.toml
  labels.py           label + split construction
  db.py               SQLite schema (WAL mode), run tracking
  queries.py          read-only queries for the dashboard
  web/app.py          FastAPI: /api/* JSON + pages
  web/templates, web/static   Jinja2 pages, CSS, chart code (Chart.js vendored, works offline)
tests/
deploy/               launchd job
```

## Database

SQLite at `data/edgewatch.db`. All access goes through `db.py` with plain SQL, so a
later move to MySQL or Postgres is contained to that module and the query strings.
