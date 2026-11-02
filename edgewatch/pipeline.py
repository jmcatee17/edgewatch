"""Pipeline steps. Each one is idempotent and safe to re-run; `daily` chains them."""
from __future__ import annotations

import logging
from collections import defaultdict
from datetime import date, datetime, time, timedelta, timezone

from . import store
from .config import settings
from .db import connect, get_state, init_db, j, set_state, track_run, unj, utcnow
from .labels import build_labels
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


def step_snapshots(limit: int | None = None, all_cves: bool = False) -> int:
    """Rebuild each in-scope CVE as it looked at publication + grace days."""
    with track_run("snapshots") as res:
        now = datetime.now(timezone.utc)
        grace = timedelta(days=settings.snapshot_grace_days)
        edge_clause = "" if all_cves else "AND c.is_edge = 1"
        with connect() as conn:
            todo = conn.execute(
                f"""SELECT c.cve_id, c.published, c.source, c.description_current, c.references_current,
                           c.cvss_version, c.cvss_vector, c.cwe_ids
                    FROM cves c LEFT JOIN cve_snapshots s ON s.cve_id = c.cve_id
                    WHERE s.cve_id IS NULL AND date(c.published) >= ? {edge_clause}
                    ORDER BY c.published""",
                (settings.kev_launch.isoformat(),)).fetchall()
        todo = [r for r in todo if datetime.fromisoformat(r["published"]) + grace <= now]
        todo = todo[:limit] if limit else todo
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
    return built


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
    step_snapshots()
    step_epss()
    step_labels()
