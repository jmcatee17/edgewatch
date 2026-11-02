"""Command line: `edgewatch <command>`. Run `edgewatch -h` for the list."""
from __future__ import annotations

import argparse
import logging
from datetime import date

from . import pipeline
from .config import settings
from .db import connect, init_db
from .labels import label_summary


def _status() -> None:
    with connect(readonly=True) as conn:
        q = lambda sql: conn.execute(sql).fetchone()[0]  # noqa: E731
        print(f"database      {settings.db_path}")
        print(f"CVEs          {q('SELECT COUNT(*) FROM cves'):>8,}  (edge {q('SELECT COUNT(*) FROM cves WHERE is_edge=1'):,})")
        print(f"KEV entries   {q('SELECT COUNT(*) FROM kev'):>8,}  (edge {q('SELECT COUNT(*) FROM kev WHERE is_edge=1'):,})")
        print(f"snapshots     {q('SELECT COUNT(*) FROM cve_snapshots'):>8,}")
        print(f"EPSS scores   {q('SELECT COUNT(*) FROM epss_at_publication'):>8,}")
        print(f"labels        {q('SELECT COUNT(*) FROM labels'):>8,}")
        print("\nWeek 1 checkpoint: edge positives per split (need a couple hundred in train)")
        rows = [r for r in label_summary(conn) if r["is_edge"] == 1]
        if not rows:
            print("  no labels yet: run `edgewatch backfill` then `edgewatch labels`")
        for r in rows:
            print(f"  {r['window_days']:>3}d  {r['split']:<6} positives {r['positives'] or 0:>5}  "
                  f"negatives {r['negatives'] or 0:>6}  pending {r['pending'] or 0:>5}")
        print("\nRecent runs")
        for r in conn.execute("SELECT job, started_at, status, records, message FROM pipeline_runs "
                              "ORDER BY run_id DESC LIMIT 8"):
            print(f"  {r['started_at']}  {r['job']:<14} {r['status']:<6} {r['records'] or 0:>7}  {r['message'] or ''}"[:140])


def main(argv: list[str] | None = None) -> None:
    p = argparse.ArgumentParser(prog="edgewatch", description="Edge-device exploitation early warning")
    p.add_argument("-v", "--verbose", action="store_true")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("init", help="create the database")
    sub.add_parser("kev", help="fetch the CISA KEV catalog")
    b = sub.add_parser("backfill", help="load all CVEs from NVD since the backfill start (resumable)")
    b.add_argument("--since", type=date.fromisoformat, help="override start date, YYYY-MM-DD")
    sub.add_parser("update", help="fetch CVEs modified since the last run")
    g = sub.add_parser("fill-gaps", help="fetch KEV CVEs missing from the database via cvelistV5")
    g.add_argument("--limit", type=int)
    sub.add_parser("tag", help="re-apply edge_devices.toml to all stored records")
    s = sub.add_parser("snapshots", help="rebuild in-scope CVEs as of publication (NVD history)")
    s.add_argument("--limit", type=int)
    s.add_argument("--all", action="store_true", help="all CVEs, not just edge")
    sub.add_parser("epss", help="EPSS scores at publication for edge CVEs")
    sub.add_parser("labels", help="build 30/60/90-day KEV labels and splits")
    sub.add_parser("daily", help="the scheduled job: kev + update + gaps + snapshots + epss + labels")
    sub.add_parser("status", help="counts, the Week 1 label checkpoint, recent runs")
    sv = sub.add_parser("serve", help="run the dashboard")
    sv.add_argument("--host", default="127.0.0.1")
    sv.add_argument("--port", type=int, default=8000)
    sv.add_argument("--reload", action="store_true")
    args = p.parse_args(argv)

    logging.basicConfig(level=logging.DEBUG if args.verbose else logging.INFO,
                        format="%(asctime)s %(levelname)s %(message)s", datefmt="%H:%M:%S")
    if args.cmd != "serve":
        init_db()

    match args.cmd:
        case "init":
            print(f"initialized {settings.db_path}")
        case "kev":
            print(f"{pipeline.step_kev():,} KEV entries")
        case "backfill":
            if not settings.nvd_api_key:
                print("note: no NVD_API_KEY set; requests are throttled to 5 per 30 s (expect hours).")
            print(f"{pipeline.step_nvd_backfill(args.since):,} CVEs loaded")
        case "update":
            print(f"{pipeline.step_nvd_update():,} CVEs updated")
        case "fill-gaps":
            print(f"{pipeline.step_fill_kev_gaps(args.limit):,} KEV gaps filled")
        case "tag":
            print(pipeline.step_tag())
        case "snapshots":
            print(f"{pipeline.step_snapshots(args.limit, args.all):,} snapshots built")
        case "epss":
            print(f"{pipeline.step_epss():,} EPSS scores stored")
        case "labels":
            print(f"{pipeline.step_labels():,} labeled CVEs")
        case "daily":
            pipeline.daily()
            _status()
        case "status":
            _status()
        case "serve":
            import uvicorn
            uvicorn.run("edgewatch.web.app:app", host=args.host, port=args.port, reload=args.reload)


if __name__ == "__main__":
    main()
