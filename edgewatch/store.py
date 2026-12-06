"""Writes to the database, with edge tagging applied on the way in."""
from __future__ import annotations

import sqlite3

from . import edge
from .db import j, unj, utcnow

CVE_COLS = (
    "cve_id", "published", "last_modified", "source", "vuln_status", "assigner", "vendor", "product",
    "cpe_pairs", "cna_affected", "description_current", "cvss_version", "cvss_score", "cvss_vector",
    "cvss_severity", "cwe_ids", "references_current", "is_edge", "edge_vendor", "edge_category",
    "edge_rule", "edge_segment", "ingested_at",
)
KEV_COLS = (
    "cve_id", "vendor_project", "product", "vulnerability_name", "date_added", "short_description",
    "required_action", "due_date", "known_ransomware", "cwes", "notes", "catalog_version",
    "is_edge", "edge_vendor", "edge_category", "edge_rule", "edge_segment", "ingested_at",
)


def _upsert_sql(table: str, cols: tuple[str, ...], keep_existing: tuple[str, ...] = ()) -> str:
    updates = ", ".join(f"{c}=excluded.{c}" for c in cols if c != "cve_id" and c not in keep_existing)
    return (f"INSERT INTO {table} ({', '.join(cols)}) VALUES ({', '.join('?' * len(cols))}) "
            f"ON CONFLICT(cve_id) DO UPDATE SET {updates}")


def tag_cve(rec: dict) -> dict:
    """Tag a CVE using only facts available at publication: CPEs, CNA-listed
    products, and the description. KEV text is deliberately NOT used here:
    deciding edge membership from the label would bias the training set."""
    cpes = [tuple(p) for p in rec.get("cpe_pairs") or []]
    cna = [tuple(p) for p in rec.get("cna_affected") or []]
    m = edge.classify(cpes, cna, None, rec.get("description_current"))
    rec["is_edge"] = int(m is not None)
    rec.update(_edge_fields(m))
    pair = _display_pair(cpes or cna, m)
    rec["vendor"] = m.vendor if m else pair[0]
    rec["product"] = pair[1]
    return rec


def _edge_fields(m) -> dict:
    if m is None:
        return dict.fromkeys(("edge_vendor", "edge_category", "edge_rule", "edge_segment"))
    return {"edge_vendor": m.vendor, "edge_category": m.category, "edge_rule": m.rule, "edge_segment": m.segment}


def _display_pair(pairs: list[tuple], m) -> tuple:
    """The vendor/product pair to show: the one the edge rule matched, else the first listed."""
    if not pairs:
        return (None, None)
    if m is None:
        return pairs[0]
    return next((p for p in pairs if edge.match_pair(p[0], p[1], m.rule)), pairs[0])


def upsert_cves(conn: sqlite3.Connection, records: list[dict]) -> int:
    rows = []
    now = utcnow()
    for rec in records:
        if not rec or not rec.get("published"):
            continue
        rec = tag_cve(dict(rec))
        rec["ingested_at"] = now
        rows.append(tuple(
            j(rec.get(c)) if c in ("cpe_pairs", "cna_affected", "cwe_ids", "references_current") else rec.get(c)
            for c in CVE_COLS))
    # An NVD record always wins over a cvelist gap-fill; never overwrite NVD with cvelist.
    conn.executemany(
        _upsert_sql("cves", CVE_COLS) + " WHERE cves.source = 'cvelist' OR excluded.source = 'nvd'", rows)
    return len(rows)


def upsert_kev(conn: sqlite3.Connection, entries: list[dict]) -> int:
    now = utcnow()
    rows = []
    for e in entries:
        m = edge.classify(kev=(e["vendor_project"] or "", e["product"] or "",
                               f"{e['vulnerability_name']} {e['short_description']}"))
        e = {**e, "cwes": j(e["cwes"]), "is_edge": int(m is not None),
             "edge_vendor": m.vendor if m else None, "edge_category": m.category if m else None,
             "edge_rule": m.rule if m else None, "edge_segment": m.segment if m else None,
             "ingested_at": now}
        rows.append(tuple(e[c] for c in KEV_COLS))
    conn.executemany(_upsert_sql("kev", KEV_COLS), rows)
    return len(rows)


def retag_all(conn: sqlite3.Connection) -> dict:
    """Re-apply edge_devices.toml to every stored CVE and KEV entry."""
    kev_rows = conn.execute("SELECT * FROM kev").fetchall()
    upsert_kev(conn, [{**dict(r), "cwes": unj(r["cwes"], [])} for r in kev_rows])
    n = 0
    for r in conn.execute("SELECT * FROM cves").fetchall():
        rec = dict(r)
        for c in ("cpe_pairs", "cna_affected"):
            rec[c] = unj(rec[c], [])
        rec = tag_cve(rec)
        conn.execute(
            "UPDATE cves SET is_edge=?, edge_vendor=?, edge_category=?, edge_rule=?, edge_segment=?, "
            "vendor=?, product=? WHERE cve_id=?",
            (rec["is_edge"], rec["edge_vendor"], rec["edge_category"], rec["edge_rule"],
             rec["edge_segment"], rec["vendor"], rec["product"], rec["cve_id"]))
        n += 1
    edge_cves = conn.execute("SELECT COUNT(*) FROM cves WHERE is_edge=1").fetchone()[0]
    edge_kev = conn.execute("SELECT COUNT(*) FROM kev WHERE is_edge=1").fetchone()[0]
    return {"cves": n, "edge_cves": edge_cves, "kev": len(kev_rows), "edge_kev": edge_kev}
