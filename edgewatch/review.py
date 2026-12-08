"""Human review of written briefs (Responsible AI §3), from the Review page or the CLI.

    load(path)                      header and rows of a sheet from `edgewatch explain --review`
    record(path, cve_id, ...)       save one reviewer's verdict into that sheet's REVIEW_ columns
    summary(rows)                   reviewed, accurate (with a 90% range), mean usefulness,
                                    split by whether the automatic checks flagged the brief

The CSV stays the record: the page only fills its REVIEW_ columns, so the sheet can still be
edited by hand. Saving writes a temporary file next to it and swaps it in, so a crash mid-save
never leaves half a sheet.
"""
from __future__ import annotations

import csv
import os
import tempfile
import threading
from pathlib import Path

from .modeling.fairness import wilson

ACCURATE = "REVIEW_accurate (y/n)"
USEFUL = "REVIEW_useful (1-5)"
NOTES = "REVIEW_notes"
HINDSIGHT = "HINDSIGHT_"
VERDICTS = ("y", "n", "")
MAX_NOTES = 2000

_lock = threading.Lock()   # the web app serves requests on several threads


def load(path: Path) -> tuple[list[str], list[dict]]:
    with open(path, newline="") as f:
        reader = csv.DictReader(f)
        return list(reader.fieldnames or []), list(reader)


def save(path: Path, header: list[str], rows: list[dict]) -> None:
    fd, tmp = tempfile.mkstemp(dir=Path(path).parent, prefix=".review-", suffix=".csv")
    with os.fdopen(fd, "w", newline="") as f:
        wr = csv.DictWriter(f, fieldnames=header)
        wr.writeheader()
        wr.writerows(rows)
    os.replace(tmp, path)


def _clean(accurate: str, useful: int | None, notes: str) -> dict:
    accurate = (accurate or "").strip().lower()
    if accurate not in VERDICTS:
        raise ValueError("accurate must be y, n or empty")
    if useful is not None and not 1 <= useful <= 5:
        raise ValueError("useful must be 1-5")
    return {ACCURATE: accurate, USEFUL: "" if useful is None else str(useful),
            NOTES: " ".join((notes or "").split())[:MAX_NOTES]}


def record(path: Path, cve_id: str, accurate: str, useful: int | None = None, notes: str = "") -> dict:
    """Write one verdict; returns the updated row. KeyError if the CVE is not in the sheet."""
    values = _clean(accurate, useful, notes)
    with _lock:
        header, rows = load(path)
        row = next((r for r in rows if r["cve_id"] == cve_id.strip().upper()), None)
        if row is None:
            raise KeyError(cve_id)
        row.update(values)
        save(path, header, rows)
    return row


def _tally(rows: list[dict]) -> dict:
    judged = [r for r in rows if r.get(ACCURATE) in ("y", "n")]
    good = sum(r[ACCURATE] == "y" for r in judged)
    scores = [int(r[USEFUL]) for r in rows if (r.get(USEFUL) or "").isdigit()]
    return {"briefs": len(rows), "reviewed": len(judged), "accurate": good,
            "accuracy": good / len(judged) if judged else None, "range": wilson(good, len(judged)),
            "useful_mean": round(sum(scores) / len(scores), 2) if scores else None, "useful_n": len(scores)}


def summary(rows: list[dict]) -> dict:
    """Overall tally plus the same split by automatic flags (do the checks catch what people do?)."""
    flagged = [r for r in rows if (r.get("auto_flags") or "").strip()]
    clean = [r for r in rows if not (r.get("auto_flags") or "").strip()]
    return {**_tally(rows), "flagged": _tally(flagged), "unflagged": _tally(clean)}


def _split_row(r: dict) -> dict:
    """One brief for the page: day-one facts, hindsight kept apart, and the review so far."""
    hindsight = {k[len(HINDSIGHT):]: v for k, v in r.items() if k.startswith(HINDSIGHT)}
    review = {"accurate": r.get(ACCURATE, ""), "useful": r.get(USEFUL, ""), "notes": r.get(NOTES, "")}
    facts = {k: v for k, v in r.items() if not k.startswith((HINDSIGHT, "REVIEW_"))}
    return {**facts, "hindsight": hindsight, "review": review}


def sheet(path: Path) -> dict:
    """Everything the Review page shows; `exists` is False when no sheet has been written."""
    if not Path(path).exists():
        return {"path": str(path), "exists": False, "rows": [], "summary": summary([])}
    _, rows = load(path)
    return {"path": str(path), "exists": True, "rows": [_split_row(r) for r in rows], "summary": summary(rows)}
