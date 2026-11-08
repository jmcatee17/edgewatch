"""Pipeline steps. Each one is idempotent and safe to re-run; `daily` chains them."""
from __future__ import annotations

import logging
from collections import defaultdict
from datetime import date, datetime, time, timedelta, timezone

from . import store
from .config import settings
from .db import connect, get_state, init_db, j, set_state, track_run, unj, utcnow
from .labels import LABELS_VERSION, build_labels
from .sources import cvelist, epss, kev, nvd

log = logging.getLogger(__name__)
BATCH = 500


def _flush(batch: list[dict]) -> int:
    if not batch:
        return 0
    with connect() as conn:
        return store.upsert_cves(conn, batch)


def step_kev() -> int:
    with track_run("kev") as res:
        entries = kev.parse_entries(kev.fetch_catalog())
        with connect() as conn:
            res["records"] = store.upsert_kev(conn, entries)
            res["message"] = f"catalog {entries[0]['catalog_version'] if entries else '?'}"
    return res["records"]


def step_nvd_backfill(since: date | None = None) -> int:
    """Load every CVE published since `since`. Resumes where it stopped."""
    with track_run("nvd_backfill") as res:
        with connect() as conn:
            resume = get_state(conn, "nvd_backfill_through")
        start = datetime.combine(since or settings.nvd_backfill_start, time(), timezone.utc)
        if resume and not since:
            start = max(start, datetime.fromisoformat(resume))
        end = datetime.now(timezone.utc)
        total = 0
        for a, b in nvd._windows(start, end):
            batch = []
            for item in nvd.iter_published(a, b):
                batch.append(nvd.parse_cve(item))
                if len(batch) >= BATCH:
                    total += _flush(batch)
                    batch = []
            total += _flush(batch)
            with connect() as conn:
                set_state(conn, "nvd_backfill_through", b.isoformat())
                if not get_state(conn, "nvd_last_mod"):
                    set_state(conn, "nvd_last_mod", end.isoformat())
            log.info("backfill through %s: %d CVEs so far", b.date(), total)
        res["records"] = total
    return total


def step_nvd_update() -> int:
    """Fetch CVEs modified since the last run (new ones included)."""
    with track_run("nvd_update") as res:
        with connect() as conn:
            last = get_state(conn, "nvd_last_mod")
        if not last:
            raise RuntimeError("run `edgewatch backfill` first")
        start = datetime.fromisoformat(last) - timedelta(minutes=15)  # small overlap
        end = datetime.now(timezone.utc)
        total, batch = 0, []
        for item in nvd.iter_modified(start, end):
            rec = nvd.parse_cve(item)
            if rec["published"] and rec["published"][:10] >= settings.nvd_backfill_start.isoformat():
                batch.append(rec)
            if len(batch) >= BATCH:
                total += _flush(batch)
                batch = []
        total += _flush(batch)
        with connect() as conn:
            set_state(conn, "nvd_last_mod", end.isoformat())
        res["records"] = total
    return total


def step_fill_kev_gaps(limit: int | None = None) -> int:
    """KEV CVEs not in the database (mostly pre-2021): fetch from cvelistV5."""
    with track_run("fill_kev_gaps") as res:
        with connect() as conn:
            missing = [r[0] for r in conn.execute(
                "SELECT k.cve_id FROM kev k LEFT JOIN cves c ON c.cve_id = k.cve_id "
                "WHERE c.cve_id IS NULL ORDER BY k.date_added DESC").fetchall()]
        missing = missing[:limit] if limit else missing
        got, batch = 0, []
        for i, cve_id in enumerate(missing, 1):
            try:
                rec = cvelist.parse_record(cvelist.fetch_record(cve_id) or {})
            except Exception as exc:
                log.warning("%s: %s", cve_id, exc)
                rec = None
            if rec:
                batch.append(rec)
            if len(batch) >= 100:
                got += _flush(batch)
                batch = []
            if i % 200 == 0:
                log.info("gap fill %d/%d", i, len(missing))
        got += _flush(batch)
        res["records"] = got
        res["message"] = f"{len(missing)} missing, {got} filled"
    return got


def step_tag() -> dict:
    with track_run("tag") as res:
        with connect() as conn:
            out = store.retag_all(conn)
        res["records"] = out["cves"]
        res["message"] = str(out)
    return out


def ensure_current_labels() -> None:
    """Labels built by an older version lack segments and the modeling sample.
    Re-tag and rebuild them first, so snapshots cover the right CVEs."""
    with connect() as conn:
        version = get_state(conn, "labels_version")
        has_labels = conn.execute("SELECT 1 FROM labels LIMIT 1").fetchone()
    if has_labels and version != LABELS_VERSION:
        log.warning("labels were built by an older version: re-tagging and rebuilding them first")
        step_tag()
        step_labels()


def step_snapshots(limit: int | None = None, all_cves: bool = False) -> int:
    """Rebuild each in-scope CVE as it looked at publication + grace days."""
    if not all_cves:
        ensure_current_labels()
    with track_run("snapshots") as res:
        now = datetime.now(timezone.utc)
        grace = timedelta(days=settings.snapshot_grace_days)
        cols = """c.cve_id, c.published, c.source, c.description_current, c.references_current,
                  c.cvss_version, c.cvss_vector, c.cwe_ids"""
        with connect() as conn:
            if all_cves:
                todo = conn.execute(
                    f"""SELECT {cols} FROM cves c LEFT JOIN cve_snapshots s ON s.cve_id = c.cve_id
                        WHERE s.cve_id IS NULL AND date(c.published) >= ? ORDER BY c.published""",
                    (settings.kev_launch.isoformat(),)).fetchall()
            else:
                # The modeling sample (see labels.py), most valuable first, so a run
                # stopped part-way still leaves the important rows done:
                # exploited CVEs, then core edge, then the sampled rest.
                pos = " OR ".join(f"l.label_{n} = 1" for n in settings.label_windows)
                todo = conn.execute(
                    f"""SELECT {cols} FROM labels l JOIN cves c ON c.cve_id = l.cve_id
                        LEFT JOIN cve_snapshots s ON s.cve_id = c.cve_id
                        WHERE s.cve_id IS NULL AND l.in_sample = 1
                        ORDER BY CASE WHEN {pos} THEN 0 WHEN l.segment = 'core' THEN 1 ELSE 2 END,
                                 c.published""").fetchall()
                if not todo and not conn.execute("SELECT 1 FROM labels LIMIT 1").fetchone():
                    log.warning("no labels yet: run `edgewatch labels` first")
        todo = [r for r in todo if datetime.fromisoformat(r["published"]) + grace <= now]
        todo = todo[:limit] if limit else todo
        per = 0.7 if settings.nvd_api_key else 6.5
        log.info("%d CVEs to snapshot (about %d min); safe to stop and re-run", len(todo), len(todo) * per / 60)
        built = 0
        for i, r in enumerate(todo, 1):
            as_of = datetime.fromisoformat(r["published"]) + grace
            snap = None
            if r["source"] == "nvd":
                try:
                    snap = nvd.snapshot_from_history(nvd.fetch_history(r["cve_id"]), as_of)
                except Exception as exc:
                    log.warning("history %s: %s", r["cve_id"], exc)
                    continue  # retry next run rather than store a leaky fallback
                source = "nvd_history"
            else:
                source = "cvelist_cna"
            if snap is None or not snap.get("description"):
                # No usable history. Fall back to the current record and flag it so
                # Week 2 can measure (or exclude) these rows.
                fallback = {
                    "description": r["description_current"],
                    "reference_urls": unj(r["references_current"], []),
                    "cvss_version": r["cvss_version"],
                    "cvss_vector": r["cvss_vector"],
                    "cwe_ids": unj(r["cwe_ids"], []),
                    "n_changes_used": 0,
                }
                if snap:  # history had refs/CVSS but no description event
                    fallback.update({k: v for k, v in snap.items() if v and k != "description"})
                    source = "nvd_history_desc_current"
                elif r["source"] == "nvd":
                    source = "current_fallback"
                snap = fallback
            with connect() as conn:
                conn.execute(
                    """INSERT OR REPLACE INTO cve_snapshots
                       (cve_id, as_of, description, reference_urls, cvss_version, cvss_vector,
                        cwe_ids, snapshot_source, n_changes_used, built_at)
                       VALUES (?,?,?,?,?,?,?,?,?,?)""",
                    (r["cve_id"], as_of.isoformat(), snap["description"], j(snap["reference_urls"]),
                     snap["cvss_version"], snap["cvss_vector"], j(snap["cwe_ids"]), source,
                     snap["n_changes_used"], utcnow()))
            built += 1
            if i % 100 == 0:
                log.info("snapshots %d/%d", i, len(todo))
        res["records"] = built
    if built:
        step_cna_fallback()   # upgrade any rows that just fell back to today's record
    return built


# Rows the NVD history couldn't rebuild (mostly CVEs published before Nov 2023,
# when NVD's change history starts). For these, the CNA's own record from the
# CVE List is a much better stand-in than NVD's current record: exploit links,
# KEV notes and NVD's later reference additions live in NVD/CISA data, not in
# the vendor's (CNA's) container, and vendors rarely edit a record afterwards.
CNA_UPGRADES = {"current_fallback": "cna_record", "nvd_history_desc_current": "nvd_history_cna_desc"}


def cna_upgrade(snap: dict, cna: dict | None) -> dict | None:
    """Replace leak-prone fields of a fallback snapshot with the CNA's record.
    Returns the new snapshot fields, or None when the CNA record can't help."""
    if not cna or not cna.get("description_current"):
        return None
    source = snap["snapshot_source"]
    new = dict(snap)
    new["description"] = cna["description_current"]
    if source == "current_fallback":
        # Every field came from today's NVD record: take the CNA's versions where it
        # has them. CWE and CVSS are kept from NVD when the CNA gave none; both are
        # rarely changed because of exploitation.
        new["reference_urls"] = cna.get("references_current") or []
        if cna.get("cvss_vector"):
            new["cvss_vector"], new["cvss_version"] = cna["cvss_vector"], cna["cvss_version"]
        if cna.get("cwe_ids"):
            new["cwe_ids"] = cna["cwe_ids"]
    # nvd_history_desc_current: references/CVSS/CWE already came from day-one
    # history; only the description was current, so only it is replaced.
    new["snapshot_source"] = CNA_UPGRADES[source]
    return new


def step_cna_fallback(limit: int | None = None, workers: int = 8, all_rows: bool = False) -> int:
    """Swap today's-record fallbacks for the CNA's record from the CVE List (GitHub).
    Only rows in the modeling sample, unless all_rows (extra snapshots are unused)."""
    from concurrent.futures import ThreadPoolExecutor

    with track_run("cna_fallback") as res:
        scope = "" if all_rows else "AND s.cve_id IN (SELECT cve_id FROM labels WHERE in_sample = 1)"
        with connect() as conn:
            rows = [dict(r) for r in conn.execute(
                f"""SELECT s.cve_id, s.description, s.reference_urls, s.cvss_version, s.cvss_vector,
                           s.cwe_ids, s.snapshot_source FROM cve_snapshots s
                    WHERE s.snapshot_source IN ({",".join("?" * len(CNA_UPGRADES))}) {scope}
                    ORDER BY s.cve_id""", tuple(CNA_UPGRADES)).fetchall()]
        rows = rows[:limit] if limit else rows
        if rows:
            log.info("%d fallback snapshots to upgrade from the CVE List (CNA records)", len(rows))

        def fetch(cve_id: str):
            try:
                return cvelist.parse_record(cvelist.fetch_record(cve_id) or {})
            except Exception as exc:  # leave the row as is; the next run retries it
                log.warning("CVE List %s: %s", cve_id, exc)
                return None

        upgraded = 0
        for start in range(0, len(rows), 200):
            chunk = rows[start:start + 200]
            with ThreadPoolExecutor(max_workers=workers) as pool:
                records = list(pool.map(fetch, [r["cve_id"] for r in chunk]))
            updates = []
            for r, rec in zip(chunk, records):
                snap = {**r, "reference_urls": unj(r["reference_urls"], []), "cwe_ids": unj(r["cwe_ids"], [])}
                new = cna_upgrade(snap, rec)
                if new:
                    updates.append((new["description"], j(new["reference_urls"]), new["cvss_version"],
                                    new["cvss_vector"], j(new["cwe_ids"]), new["snapshot_source"],
                                    utcnow(), r["cve_id"]))
            with connect() as conn:
                conn.executemany(
                    """UPDATE cve_snapshots SET description=?, reference_urls=?, cvss_version=?,
                       cvss_vector=?, cwe_ids=?, snapshot_source=?, built_at=? WHERE cve_id=?""", updates)
            upgraded += len(updates)
            log.info("CNA upgrade %d/%d (%d upgraded)", min(start + 200, len(rows)), len(rows), upgraded)
        res["records"] = upgraded
        res["message"] = f"{len(rows)} fallback rows, {upgraded} upgraded"
    return upgraded


def step_epss(max_offset_days: int = 7) -> int:
    """EPSS for edge CVEs on the first day it was scored (publication + 1..7 days)."""
    with track_run("epss") as res:
        today = date.today()
        with connect() as conn:
            rows = conn.execute(
                """SELECT c.cve_id, date(c.published) AS pub FROM cves c
                   LEFT JOIN epss_at_publication e ON e.cve_id = c.cve_id
                   WHERE e.cve_id IS NULL AND c.is_edge = 1 AND date(c.published) >= ?""",
                (settings.kev_launch.isoformat(),)).fetchall()
        remaining = {r["cve_id"]: date.fromisoformat(r["pub"]) for r in rows}
        found = 0
        for offset in range(1, max_offset_days + 1):
            by_day: dict[date, list[str]] = defaultdict(list)
            for cve_id, pub in remaining.items():
                d = pub + timedelta(days=offset)
                if d < today:
                    by_day[d].append(cve_id)
            for d, ids in sorted(by_day.items()):
                scores = epss.fetch_scores(ids, d)
                if not scores:
                    continue
                with connect() as conn:
                    conn.executemany(
                        "INSERT OR REPLACE INTO epss_at_publication VALUES (?,?,?,?,?,?)",
                        [(c, d.isoformat(), s, p, epss.model_version(d), utcnow())
                         for c, (s, p) in scores.items()])
                for c in scores:
                    remaining.pop(c, None)
                found += len(scores)
            log.info("EPSS offset +%dd: %d found, %d remaining", offset, found, len(remaining))
            if not remaining:
                break
        res["records"] = found
        res["message"] = f"{len(remaining)} edge CVEs without an EPSS score yet"
    return found


def step_labels() -> int:
    with track_run("labels") as res:
        with connect() as conn:
            res["records"] = build_labels(conn)
    return res["records"]


def step_score_live() -> int:
    """Score new live CVEs with the frozen active/shadow models (skipped until a freeze)."""
    from . import production
    with connect(readonly=True) as conn:
        if not production.frozen(conn):
            log.info("score_live: nothing frozen yet, skipped")
            return 0
    with track_run("score_live") as res:
        counts = production.score_live()
        res["records"] = sum(counts.values())
        res["message"] = ", ".join(f"run #{k}: {v}" for k, v in counts.items())
        problems = production.check_integrity()
        if problems:
            raise RuntimeError("frozen weights changed: " + "; ".join(problems))
    return res["records"]


def step_explain_live() -> int:
    """Briefs for newly flagged live CVEs. Needs mlx-lm (Apple silicon); skipped otherwise."""
    from . import production
    try:
        import mlx_lm  # noqa: F401
    except ImportError:
        log.info("explain_live: mlx-lm not installed, skipped")
        return 0
    with track_run("explain_live") as res:
        res["records"] = production.explain_live()
    return res["records"]


def daily() -> None:
    """The scheduled job: refresh everything incrementally."""
    init_db()
    step_kev()
    with connect() as conn:
        has_backfill = get_state(conn, "nvd_last_mod") is not None
    if has_backfill:
        step_nvd_update()
    else:
        step_nvd_backfill()
    step_fill_kev_gaps()
    step_labels()      # labels pick the modeling sample that snapshots cover
    step_snapshots()
    step_epss()
    step_score_live()
    step_explain_live()
