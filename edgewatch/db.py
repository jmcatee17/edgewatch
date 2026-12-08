"""SQLite storage. WAL mode lets the dashboard read while the daily job writes.

List-valued columns (CPEs, CWEs, references) are stored as JSON text.
"""
from __future__ import annotations

import json
import sqlite3
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterator

from .config import settings

SCHEMA = """
-- One row per CVE, as it looks now. Never feed *_current columns to a model:
-- NVD adds exploit references and KEV notes after the fact.
CREATE TABLE IF NOT EXISTS cves (
    cve_id              TEXT PRIMARY KEY,
    published           TEXT NOT NULL,          -- ISO timestamp, UTC
    last_modified       TEXT,
    source              TEXT NOT NULL,          -- nvd | cvelist
    vuln_status         TEXT,
    assigner            TEXT,
    vendor              TEXT,                   -- best display vendor
    product             TEXT,                   -- best display product
    cpe_pairs           TEXT,                   -- JSON [[vendor, product], ...] (vulnerable CPEs)
    cna_affected        TEXT,                   -- JSON [[vendor, product], ...]
    description_current TEXT,
    cvss_version        TEXT,
    cvss_score          REAL,
    cvss_vector         TEXT,
    cvss_severity       TEXT,
    cwe_ids             TEXT,                   -- JSON list
    references_current  TEXT,                   -- JSON list of URLs
    is_edge             INTEGER NOT NULL DEFAULT 0,
    edge_vendor         TEXT,
    edge_category       TEXT,
    edge_rule           TEXT,                   -- cpe | cna_affected | kev | description
    edge_segment        TEXT,                   -- core | soho (NULL when not edge)
    ingested_at         TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_cves_published ON cves(published);
CREATE INDEX IF NOT EXISTS ix_cves_edge ON cves(is_edge, published);

-- What the model is allowed to see: the CVE as of publication + grace days.
CREATE TABLE IF NOT EXISTS cve_snapshots (
    cve_id          TEXT PRIMARY KEY REFERENCES cves(cve_id),
    as_of           TEXT NOT NULL,
    description     TEXT,
    reference_urls  TEXT,                       -- JSON list
    cvss_version    TEXT,
    cvss_vector     TEXT,
    cwe_ids         TEXT,                       -- JSON list
    snapshot_source TEXT NOT NULL,              -- nvd_history | cvelist_initial | current_fallback
    n_changes_used  INTEGER,
    built_at        TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS kev (
    cve_id             TEXT PRIMARY KEY,
    vendor_project     TEXT,
    product            TEXT,
    vulnerability_name TEXT,
    date_added         TEXT NOT NULL,            -- YYYY-MM-DD
    short_description  TEXT,
    required_action    TEXT,
    due_date           TEXT,
    known_ransomware   TEXT,
    cwes               TEXT,
    notes              TEXT,
    catalog_version    TEXT,
    is_edge            INTEGER NOT NULL DEFAULT 0,
    edge_vendor        TEXT,
    edge_category      TEXT,
    edge_rule          TEXT,
    edge_segment       TEXT,
    ingested_at        TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_kev_added ON kev(date_added);

-- EPSS as it stood around publication (the fair baseline), not today's score.
CREATE TABLE IF NOT EXISTS epss_at_publication (
    cve_id        TEXT PRIMARY KEY,
    score_date    TEXT NOT NULL,
    epss          REAL NOT NULL,
    percentile    REAL,
    model_version TEXT,
    fetched_at    TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS labels (
    cve_id         TEXT PRIMARY KEY,
    published      TEXT NOT NULL,               -- YYYY-MM-DD
    is_edge        INTEGER NOT NULL,
    kev_date_added TEXT,
    days_to_kev    INTEGER,
    label_30       INTEGER,                     -- 1 / 0 / NULL (window still open)
    label_60       INTEGER,
    label_90       INTEGER,
    split          TEXT NOT NULL,               -- train | val | test | live
    segment        TEXT NOT NULL DEFAULT 'non_edge',  -- core | soho | non_edge
    in_sample      INTEGER NOT NULL DEFAULT 0,  -- 1 = in the modeling sample (gets a snapshot)
    sample_weight  REAL NOT NULL DEFAULT 1,     -- 1 / sampling rate, to undo negative sampling
    built_at       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_labels_split ON labels(split, is_edge);

-- Model registry: every training/evaluation run and its metrics (JSON).
CREATE TABLE IF NOT EXISTS model_runs (
    run_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    model       TEXT NOT NULL,                  -- e.g. cvss, epss, tabular, encoder, llm
    family      TEXT NOT NULL,                  -- baseline | encoder | llm | stack
    label_days  INTEGER NOT NULL,
    created_at  TEXT NOT NULL,
    params      TEXT,                           -- JSON
    data        TEXT,                           -- JSON: row counts, snapshot coverage
    metrics     TEXT,                           -- JSON: {"val": {...}, "test": {...} | null}
    final       INTEGER NOT NULL DEFAULT 0,     -- 1 = test split was scored (the one-time final run)
    notes       TEXT
);

-- Scores each run gave (offline val/test now; live daily scores in Week 5).
CREATE TABLE IF NOT EXISTS predictions (
    run_id     INTEGER NOT NULL REFERENCES model_runs(run_id),
    cve_id     TEXT NOT NULL,
    split      TEXT NOT NULL,
    score      REAL,
    created_at TEXT NOT NULL,
    PRIMARY KEY (run_id, cve_id)
);
CREATE INDEX IF NOT EXISTS ix_predictions_cve ON predictions(cve_id);

CREATE TABLE IF NOT EXISTS pipeline_runs (
    run_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    job         TEXT NOT NULL,
    started_at  TEXT NOT NULL,
    finished_at TEXT,
    status      TEXT NOT NULL,                  -- running | ok | error
    records     INTEGER,
    message     TEXT
);

-- Rolling (walk-forward) evaluation: one row per (fold, model) trained, and the
-- scores it gave that fold's graded CVEs. See modeling/rolling.py.
CREATE TABLE IF NOT EXISTS rolling_runs (
    fold            TEXT NOT NULL,              -- e.g. 2024H1
    model           TEXT NOT NULL,              -- cvss | epss | tabular | encoder-s0 ...
    family          TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    params          TEXT,                       -- JSON, incl. fit/score timing
    train_rows      INTEGER,
    train_positives INTEGER,
    PRIMARY KEY (fold, model)
);
CREATE TABLE IF NOT EXISTS rolling_predictions (
    fold   TEXT NOT NULL,
    model  TEXT NOT NULL,
    cve_id TEXT NOT NULL,
    score  REAL,
    PRIMARY KEY (fold, model, cve_id)
);

-- Written briefs for flagged CVEs (base LLM, no fine-tuning). See modeling/explain.py.
CREATE TABLE IF NOT EXISTS explanations (
    cve_id         TEXT NOT NULL,
    run_id         INTEGER NOT NULL,           -- the model run whose ranking flagged it
    prompt_version TEXT NOT NULL,
    llm            TEXT NOT NULL,
    split          TEXT NOT NULL,
    rank_pct       REAL,                        -- position in that run's ranking (0 = top)
    text           TEXT NOT NULL,
    flags          TEXT,                        -- JSON list of automatic checks that failed
    seconds        REAL,
    created_at     TEXT NOT NULL,
    PRIMARY KEY (cve_id, run_id, prompt_version)
);

-- Ask EdgeWatch: vendor advisory pages fetched for core CVEs (sources/advisories.py).
CREATE TABLE IF NOT EXISTS advisories (
    url         TEXT PRIMARY KEY,
    domain      TEXT NOT NULL,
    cve_ids     TEXT NOT NULL,                  -- JSON list of CVEs whose references name it
    vendor      TEXT,
    status      TEXT NOT NULL,                  -- ok | http_<code> | robots | empty | error
    title       TEXT,
    text        TEXT,
    method      TEXT,                           -- http | browser
    fetched_at  TEXT NOT NULL
);

-- Structured fields read from each advisory by an LLM (intel/advisory_fields.py). Every kept
-- field has a quote found in the page text; fields whose quote was not found are in `dropped`.
CREATE TABLE IF NOT EXISTS advisory_fields (
    url            TEXT PRIMARY KEY,
    fetched_at     TEXT NOT NULL,                -- the advisories row this was read from
    model          TEXT NOT NULL,
    prompt_version TEXT NOT NULL,
    fields         TEXT NOT NULL,                -- JSON: the checked fields
    dropped        TEXT NOT NULL,                -- JSON: fields removed by the quote check
    cost_usd       REAL,
    extracted_at   TEXT NOT NULL
);

-- The weekly threat summary (intel/weekly.py): the facts, the text written from them, and the checks.
CREATE TABLE IF NOT EXISTS weekly_summaries (
    week        TEXT PRIMARY KEY,                -- ISO week, e.g. 2026-W46
    start       TEXT NOT NULL,
    end         TEXT NOT NULL,
    facts       TEXT NOT NULL,                   -- JSON (intel/weekly_facts.py)
    text        TEXT NOT NULL,
    checks      TEXT NOT NULL,                   -- JSON {ok, problems, judge, rewritten}
    model       TEXT NOT NULL,
    cost_usd    REAL,
    created_at  TEXT NOT NULL
);

-- Retrieval index (chat/rag.py): one row per chunk, plus an FTS5 mirror and vectors.
CREATE TABLE IF NOT EXISTS rag_chunks (
    chunk_id    TEXT PRIMARY KEY,               -- <source_type>:<key>:<n>
    source_type TEXT NOT NULL,                  -- cve | kev | brief | doc | advisory
    source_key  TEXT NOT NULL,                  -- CVE id, doc path or advisory URL
    cve_ids     TEXT,                           -- JSON list
    vendor      TEXT,
    title       TEXT,
    url         TEXT,
    text        TEXT NOT NULL,
    first_seen  TEXT,                           -- when this text became knowable
    embedding   BLOB,                           -- float32, L2-normalised
    built_at    TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_rag_type ON rag_chunks(source_type);
CREATE VIRTUAL TABLE IF NOT EXISTS rag_fts USING fts5(chunk_id UNINDEXED, title, text, tokenize='porter unicode61');

-- Every chat turn, with the tools it called and the grounding result.
CREATE TABLE IF NOT EXISTS chat_turns (
    turn_id      INTEGER PRIMARY KEY AUTOINCREMENT,
    thread_id    TEXT,
    question     TEXT NOT NULL,
    answer       TEXT,
    model        TEXT,
    tool_calls   TEXT,                          -- JSON [{name, args}]
    grounding    TEXT,                          -- JSON {ok, problems, rewritten}
    input_tokens INTEGER,
    output_tokens INTEGER,
    cost_usd     REAL,
    seconds      REAL,
    created_at   TEXT NOT NULL
);

-- ChatKit threads and items (chat/server.py), stored as JSON.
CREATE TABLE IF NOT EXISTS chatkit_threads (
    thread_id  TEXT PRIMARY KEY,
    created_at TEXT NOT NULL,
    data       TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS chatkit_items (
    item_id    TEXT PRIMARY KEY,
    thread_id  TEXT NOT NULL,
    created_at TEXT NOT NULL,
    data       TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_chatkit_items ON chatkit_items(thread_id, created_at);

CREATE TABLE IF NOT EXISTS pipeline_state (
    key   TEXT PRIMARY KEY,
    value TEXT
);

-- Append-only log of production model changes (freeze, promotion, exception): who and why.
CREATE TABLE IF NOT EXISTS model_changes (
    id      INTEGER PRIMARY KEY AUTOINCREMENT,
    at      TEXT NOT NULL,
    action  TEXT NOT NULL,
    active  TEXT,
    shadow  TEXT,
    by      TEXT,
    reason  TEXT
);

-- Reports of a wrong brief, chat answer or score, from the "Report a problem" forms.
CREATE TABLE IF NOT EXISTS feedback (
    id       INTEGER PRIMARY KEY AUTOINCREMENT,
    at       TEXT NOT NULL,
    kind     TEXT NOT NULL,
    cve_id   TEXT,
    note     TEXT NOT NULL,
    status   TEXT NOT NULL DEFAULT 'open',
    resolution TEXT
);
"""


def utcnow() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat()


def j(value) -> str | None:
    return None if value is None else json.dumps(value)


def unj(value: str | None, default=None):
    return default if value is None else json.loads(value)


def _connect(path: Path, readonly: bool = False) -> sqlite3.Connection:
    path = Path(path)
    if readonly:
        conn = sqlite3.connect(f"file:{path}?mode=ro", uri=True, timeout=30, check_same_thread=False)
    else:
        path.parent.mkdir(parents=True, exist_ok=True)
        conn = sqlite3.connect(path, timeout=30)
        conn.execute("PRAGMA journal_mode=WAL")
        conn.execute("PRAGMA synchronous=NORMAL")
    conn.row_factory = sqlite3.Row
    return conn


@contextmanager
def connect(path: Path | None = None, readonly: bool = False) -> Iterator[sqlite3.Connection]:
    conn = _connect(path or settings.db_path, readonly)
    try:
        yield conn
        if not readonly:
            conn.commit()
    except Exception:
        if not readonly:
            conn.rollback()
        raise
    finally:
        conn.close()


# Columns added after the first release: (table, column, declaration).
MIGRATIONS = [
    ("cves", "edge_segment", "TEXT"),
    ("kev", "edge_segment", "TEXT"),
    ("labels", "segment", "TEXT NOT NULL DEFAULT 'non_edge'"),
    ("labels", "in_sample", "INTEGER NOT NULL DEFAULT 0"),   # 0 until labels are rebuilt
    ("labels", "sample_weight", "REAL NOT NULL DEFAULT 1"),
]


def init_db(path: Path | None = None) -> None:
    with connect(path) as conn:
        conn.executescript(SCHEMA)
        for table, col, decl in MIGRATIONS:
            have = {r[1] for r in conn.execute(f"PRAGMA table_info({table})")}
            if col not in have:
                conn.execute(f"ALTER TABLE {table} ADD COLUMN {col} {decl}")


def get_state(conn: sqlite3.Connection, key: str) -> str | None:
    row = conn.execute("SELECT value FROM pipeline_state WHERE key = ?", (key,)).fetchone()
    return row["value"] if row else None


def set_state(conn: sqlite3.Connection, key: str, value: str) -> None:
    conn.execute(
        "INSERT INTO pipeline_state(key, value) VALUES (?, ?) "
        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
        (key, value),
    )


@contextmanager
def track_run(job: str, path: Path | None = None):
    """Record a job in pipeline_runs. Yields a dict; set result['records'] / ['message']."""
    with connect(path) as conn:
        run_id = conn.execute(
            "INSERT INTO pipeline_runs(job, started_at, status) VALUES (?, ?, 'running')",
            (job, utcnow()),
        ).lastrowid
    result: dict = {"records": None, "message": None}
    try:
        yield result
    except Exception as exc:
        with connect(path) as conn:
            conn.execute(
                "UPDATE pipeline_runs SET finished_at=?, status='error', message=? WHERE run_id=?",
                (utcnow(), f"{type(exc).__name__}: {exc}"[:2000], run_id),
            )
        raise
    with connect(path) as conn:
        conn.execute(
            "UPDATE pipeline_runs SET finished_at=?, status='ok', records=?, message=? WHERE run_id=?",
            (utcnow(), result["records"], result["message"], run_id),
        )
