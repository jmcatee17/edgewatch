"""API contract tests against a small seeded database."""
import importlib

import pytest
from fastapi.testclient import TestClient


@pytest.fixture()
def client(tmp_path, monkeypatch):
    monkeypatch.setenv("EDGEWATCH_DB", str(tmp_path / "api.db"))
    import edgewatch.config, edgewatch.db, edgewatch.queries, edgewatch.labels, edgewatch.web.app  # noqa: E401
    for m in (edgewatch.config, edgewatch.db, edgewatch.labels, edgewatch.queries, edgewatch.web.app):
        importlib.reload(m)
    from edgewatch import store
    from edgewatch.db import connect, init_db
    init_db()
    with connect() as conn:
        store.upsert_kev(conn, [
            {"cve_id": "CVE-2024-3400", "vendor_project": "Palo Alto Networks", "product": "PAN-OS",
             "vulnerability_name": "PAN-OS Command Injection", "date_added": "2024-04-12",
             "short_description": "x", "required_action": "", "due_date": "", "known_ransomware": "Unknown",
             "cwes": [], "notes": "", "catalog_version": "2026.10.30"},
            {"cve_id": "CVE-2024-1", "vendor_project": "Microsoft", "product": "Windows",
             "vulnerability_name": "Windows bug", "date_added": "2024-05-01", "short_description": "x",
             "required_action": "", "due_date": "", "known_ransomware": "Known", "cwes": [], "notes": "",
             "catalog_version": "2026.10.30"},
        ])
        store.upsert_cves(conn, [{"cve_id": "CVE-2024-3400", "published": "2024-04-12T08:15:06+00:00",
                                  "source": "nvd", "cpe_pairs": [["paloaltonetworks", "pan-os"]],
                                  "cna_affected": [], "description_current": "PAN-OS ..."}])
    with TestClient(edgewatch.web.app.app) as c:
        yield c


def test_summary(client):
    s = client.get("/api/landscape/summary").json()
    assert s["kev_total"] == 2 and s["kev_edge"] == 1 and s["edge_share"] == 0.5
    assert s["edge_median_days_to_kev"] == 0


def test_trends_and_tables(client):
    assert client.get("/api/trends/kev?group_by=month").json() == [
        {"month": "2024-04", "edge": 1, "non_edge": 0}, {"month": "2024-05", "edge": 0, "non_edge": 1}]
    assert client.get("/api/trends/kev?group_by=vendor").json()[0]["name"] == "Palo Alto Networks"
    h = client.get("/api/trends/time-to-kev").json()
    assert h["series"]["edge"]["counts"][0] == 1
    assert client.get("/api/kev/recent").json()[0]["cve_id"] == "CVE-2024-3400"
    d = client.get("/api/dataset/summary").json()
    assert d["tagger_recall"] == 1.0 and d["cves_nvd"] == 1


def test_bad_params_rejected(client):
    assert client.get("/api/trends/kev?group_by=nonsense").status_code == 422
    assert client.get("/api/landscape/summary?period=99y").status_code == 422


def test_pages(client):
    assert client.get("/landscape").status_code == 200
    assert client.get("/", follow_redirects=False).status_code in (302, 307)
    assert client.get("/performance").status_code == 200
    assert client.get("/api/models/leaderboard").json() == []
    assert client.get("/brief").status_code == 200
    assert client.get("/health").status_code == 200
    assert client.get("/api/brief").json()["rows"] == []                 # nothing frozen yet
    h = client.get("/api/health/detail").json()
    assert {c["check"] for c in h["checks"]} >= {"kev fresh", "frozen weights unchanged"}


@pytest.mark.parametrize("body", [{"kind": "brief", "note": "no"}, {"kind": "praise", "note": "a long enough note"},
                                  {"kind": "answer", "note": "x" * 2001}])
def test_feedback_rejects_bad_reports(client, body):
    assert client.post("/api/feedback", json=body).status_code == 422


def test_feedback_is_listed_on_health_until_resolved(client):
    r = client.post("/api/feedback", json={"kind": "brief", "note": "brief invents a patch", "cve_id": "cve-2024-3400"})
    assert r.status_code == 201
    (rep,) = client.get("/api/health/detail").json()["reports"]
    assert (rep["id"], rep["cve_id"], rep["kind"]) == (r.json()["id"], "CVE-2024-3400", "brief")
    from edgewatch.db import connect
    from edgewatch.feedback import resolve
    with connect() as conn:
        assert resolve(conn, rep["id"], "checked against the advisory; prompt v4 fixes it")
    assert client.get("/api/health/detail").json()["reports"] == []
