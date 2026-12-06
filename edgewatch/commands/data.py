"""Data pipeline commands, `status`, the daily job and the dashboard server."""
from __future__ import annotations

from .. import pipeline
from ..config import settings
from ..db import connect
from ..labels import label_summary

SPLITS = ("train", "val", "test", "live")
LABEL_GROUPS = {"core": "core edge (graded)", "soho": "consumer routers", "all": "all CVEs (training)"}


def _counts(conn) -> None:
    q = lambda sql: conn.execute(sql).fetchone()[0]  # noqa: E731
    print(f"database      {settings.db_path}")
    print(f"CVEs          {q('SELECT COUNT(*) FROM cves'):>8,}  (edge {q('SELECT COUNT(*) FROM cves WHERE is_edge=1'):,})")
    print(f"KEV entries   {q('SELECT COUNT(*) FROM kev'):>8,}  (edge {q('SELECT COUNT(*) FROM kev WHERE is_edge=1'):,})")
    print(f"snapshots     {q('SELECT COUNT(*) FROM cve_snapshots'):>8,}")
    print(f"EPSS scores   {q('SELECT COUNT(*) FROM epss_at_publication'):>8,}")
    print(f"labels        {q('SELECT COUNT(*) FROM labels'):>8,}")
    in_sample = q("SELECT COUNT(*) FROM labels WHERE in_sample=1")
    snapped = q("SELECT COUNT(*) FROM labels l JOIN cve_snapshots s USING(cve_id) WHERE l.in_sample=1")
    print(f"modeling set  {in_sample:>8,}  (snapshots done {snapped:,})")


def _label_cell(rows: list[dict], group: str, split: str) -> str:
    sel = [r for r in rows if r["split"] == split and (group == "all" or r["segment"] == group)]
    p = sum(r["positives"] or 0 for r in sel)
    n = sum(r["negatives"] or 0 for r in sel)
    return f"{p:>6,} / {n:<7,}"


def _label_table(conn) -> None:
    w = settings.primary_window
    print(f"\nCheckpoint: {w}-day label, positives / negatives per split")
    rows = [r for r in label_summary(conn) if r["window_days"] == w]
    if not rows:
        print("  no labels yet: run `edgewatch backfill` then `edgewatch labels`")
        return
    print(f"  {'':<22}" + "".join(f"{s:>16}" for s in SPLITS))
    for g, label in LABEL_GROUPS.items():
        print(f"  {label:<22}" + "".join(f"{_label_cell(rows, g, s):>16}" for s in SPLITS))


def _recent_runs(conn) -> None:
    print("\nRecent runs")
    for r in conn.execute("SELECT job, started_at, status, records, message FROM pipeline_runs "
                          "ORDER BY run_id DESC LIMIT 8"):
        print(f"  {r['started_at']}  {r['job']:<14} {r['status']:<6} {r['records'] or 0:>7}  {r['message'] or ''}"[:140])


def status(args=None) -> None:
    with connect(readonly=True) as conn:
        _counts(conn)
        _label_table(conn)
        _recent_runs(conn)


def _backfill(args) -> None:
    if not settings.nvd_api_key:
        print("note: no NVD_API_KEY set; requests are throttled to 5 per 30 s (expect hours).")
    print(f"{pipeline.step_nvd_backfill(args.since):,} CVEs loaded")


def _daily(args) -> None:
    pipeline.daily()
    status()


def _serve(args) -> None:
    import uvicorn
    uvicorn.run("edgewatch.web.app:app", host=args.host, port=args.port, reload=args.reload)


COMMANDS = {
    "init": lambda a: print(f"initialized {settings.db_path}"),
    "kev": lambda a: print(f"{pipeline.step_kev():,} KEV entries"),
    "backfill": _backfill,
    "update": lambda a: print(f"{pipeline.step_nvd_update():,} CVEs updated"),
    "fill-gaps": lambda a: print(f"{pipeline.step_fill_kev_gaps(a.limit):,} KEV gaps filled"),
    "tag": lambda a: print(pipeline.step_tag()),
    "snapshots": lambda a: print(f"{pipeline.step_snapshots(a.limit, a.all):,} snapshots built"),
    "cna-fallback": lambda a: print(f"{pipeline.step_cna_fallback(a.limit, all_rows=a.all):,} snapshots upgraded "
                                    "to CNA records"),
    "epss": lambda a: print(f"{pipeline.step_epss():,} EPSS scores stored"),
    "labels": lambda a: print(f"{pipeline.step_labels():,} labeled CVEs"),
    "daily": _daily,
    "status": status,
    "serve": _serve,
}
