"""Human review of briefs: the sheet module, the API behind the Review page, and the CLI."""
import csv
import importlib
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient

from edgewatch import review
from tests.helpers import expect

HEADER = ["cve_id", "rank_top_pct", "brief", "auto_flags", "vendor", "product", "cvss_day1",
          "vendor_prior_kev", "epss", "description", "HINDSIGHT_exploited_30d", "HINDSIGHT_days_to_kev",
          review.ACCURATE, review.USEFUL, review.NOTES]


def _row(cve: str, flags: str = "") -> list:
    return [cve, "1.0", f"Brief for {cve}.", flags, "Fortinet", "fortios", "9.8", "17", "0.04", "desc", "1", "0.0", "", "", ""]


@pytest.fixture()
def sheet(tmp_path):
    path = tmp_path / "review.csv"
    with open(path, "w", newline="") as f:
        csv.writer(f).writerows([HEADER, _row("CVE-2024-1"), _row("CVE-2024-2", "invented_version"), _row("CVE-2024-3")])
    return path


def test_record_writes_only_review_columns(sheet):
    before = review.load(sheet)[1]
    review.record(sheet, "cve-2024-2", "N", 2, "invents\na patch  version")
    header, after = review.load(sheet)
    assert header == HEADER and len(after) == 3
    expect(after[1], **{review.ACCURATE: "n", review.USEFUL: "2", review.NOTES: "invents a patch version"})
    assert {k: v for k, v in after[1].items() if not k.startswith("REVIEW_")} == \
        {k: v for k, v in before[1].items() if not k.startswith("REVIEW_")}
    assert after[0] == before[0] and not list(sheet.parent.glob(".review-*"))


@pytest.mark.parametrize("args", [("maybe", None), ("y", 0), ("y", 6)])
def test_record_rejects_bad_values(sheet, args):
    with pytest.raises(ValueError):
        review.record(sheet, "CVE-2024-1", *args)


def test_record_unknown_cve(sheet):
    with pytest.raises(KeyError):
        review.record(sheet, "CVE-1999-0001", "y")


def test_summary_splits_by_automatic_flags(sheet):
    review.record(sheet, "CVE-2024-1", "y", 4)
    review.record(sheet, "CVE-2024-2", "n", 2)
    review.record(sheet, "CVE-2024-3", "", 5)          # usefulness only: not counted as reviewed
    s = review.summary(review.load(sheet)[1])
    expect(s, briefs=3, reviewed=2, accurate=1, accuracy=0.5, useful_mean=3.67, useful_n=3)
    assert 0 < s["range"][0] < 0.5 < s["range"][1] < 1
    expect(s["flagged"], reviewed=1, accurate=0)
    expect(s["unflagged"], reviewed=1, accurate=1)


def test_sheet_keeps_hindsight_apart(sheet, tmp_path):
    first = review.sheet(sheet)["rows"][0]
    assert first["hindsight"] == {"exploited_30d": "1", "days_to_kev": "0.0"}
    assert not any(k.startswith(("HINDSIGHT_", "REVIEW_")) for k in first)
    expect(review.sheet(tmp_path / "missing.csv"), exists=False, rows=[])


@pytest.fixture()
def client(tmp_path, sheet, monkeypatch):
    monkeypatch.setenv("EDGEWATCH_DB", str(tmp_path / "api.db"))
    monkeypatch.setenv("EDGEWATCH_REVIEW_SHEET", str(sheet))
    import edgewatch.config, edgewatch.db, edgewatch.queries, edgewatch.web.app  # noqa: E401
    for m in (edgewatch.config, edgewatch.db, edgewatch.queries, edgewatch.web.app):
        importlib.reload(m)
    with TestClient(edgewatch.web.app.app) as c:
        yield c


def test_review_api_round_trip(client):
    assert client.get("/review").status_code == 200
    assert client.get("/api/review").json()["summary"]["reviewed"] == 0
    r = client.put("/api/review/CVE-2024-3", json={"accurate": "y", "useful": 5, "notes": "clear"})
    expect(r.json(), reviewed=1, accurate=1, useful_mean=5.0)
    row = client.get("/api/review").json()["rows"][2]
    assert row["review"] == {"accurate": "y", "useful": "5", "notes": "clear"}


@pytest.mark.parametrize("cve, body, status", [
    ("CVE-2024-1", {"accurate": "maybe"}, 422),
    ("CVE-2024-1", {"accurate": "y", "useful": 9}, 422),
    ("CVE-2024-1", {"accurate": "y", "notes": "x" * 2001}, 422),
    ("CVE-1999-0001", {"accurate": "y"}, 404),
])
def test_review_api_rejects(client, cve, body, status):
    assert client.put(f"/api/review/{cve}", json=body).status_code == status


def test_review_command(sheet, capsys):
    from edgewatch.commands.responsible import review as cmd
    review.record(sheet, "CVE-2024-1", "y", 4)
    cmd(SimpleNamespace(sheet=str(sheet)))
    out = capsys.readouterr().out
    assert "1/3   reviewed   1/1 accurate (100" in out and "mean usefulness 4.0/5 over 1" in out
    with pytest.raises(SystemExit):
        cmd(SimpleNamespace(sheet=str(sheet) + ".missing"))
