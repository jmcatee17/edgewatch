"""Tests for the parts where a silent bug would corrupt the dataset:
edge tagging, NVD parsing, publication snapshots (leakage), and labels."""
from datetime import date, datetime, timezone

import pytest

from edgewatch import edge, store
from edgewatch.db import connect, init_db
from edgewatch.labels import build_labels
from edgewatch.sources import cvelist, nvd


# ------------------------------------------------------------------ edge tagging

@pytest.mark.parametrize("vendor,product,category", [
    ("fortinet", "fortios", "firewall_vpn"),
    ("paloaltonetworks", "pan-os", "firewall_vpn"),
    ("cisco", "ios_xe", "router"),
    ("cisco", "adaptive_security_appliance_software", "firewall_vpn"),
    ("ivanti", "connect_secure", "remote_access"),
    ("citrix", "netscaler_gateway", "adc_gateway"),
    ("f5", "big-ip_access_policy_manager", "adc_gateway"),
    ("zyxel", "usg_flex_100w_firmware", "firewall_vpn"),
    ("d-link", "dir-820l_firmware", "router"),
    ("Palo Alto Networks", "PAN-OS", "firewall_vpn"),
])
def test_edge_products(vendor, product, category):
    m = edge.match_pair(vendor, product, "cpe")
    assert m and m.category == category


@pytest.mark.parametrize("vendor,product", [
    ("apple", "iphone_os"),              # "iOS" is not Cisco IOS
    ("cisco", "webex_meetings"),
    ("cisco", "anyconnect_secure_mobility_client"),  # VPN client, not the gateway
    ("d-link", "dcs-930l_firmware"),     # camera
    ("zyxel", "nas326_firmware"),        # NAS
    ("microsoft", "windows_10"),
])
def test_not_edge(vendor, product):
    assert edge.match_pair(vendor, product, "cpe") is None


def test_description_fallback_needs_vendor_and_product():
    assert edge.match_text("A vulnerability in Cisco IOS XE Software web UI allows ...").vendor == "Cisco"
    assert edge.match_text("An issue in Apple iOS 17 allows ...") is None
    assert edge.match_text("Cisco Webex Meetings allows XSS") is None


def test_structured_products_beat_description():
    # NVD says the affected product is a non-edge one; don't let the text override it
    m = edge.classify(cpe_pairs=[("cisco", "identity_services_engine")],
                      description="Cisco IOS XE and Identity Services Engine ...")
    assert m is None
    # no CPEs yet (NVD backlog): description decides
    assert edge.classify(description="Fortinet FortiOS SSL-VPN heap overflow").category == "firewall_vpn"


def test_kev_multiple_products_uses_name_text():
    m = edge.classify(kev=("Zyxel", "Multiple Products", "Zyxel firewalls (ATP, USG, VM) contain ..."))
    assert m and m.vendor == "Zyxel"


def test_cve_tagging_ignores_kev():
    rec = store.tag_cve({"cpe_pairs": [], "cna_affected": [], "description_current": "Something in a CMS"})
    assert rec["is_edge"] == 0


# ------------------------------------------------------------------ NVD parsing

NVD_ITEM = {
    "id": "CVE-2024-3400",
    "sourceIdentifier": "psirt@paloaltonetworks.com",
    "published": "2024-04-12T08:15:06.230",
    "lastModified": "2024-12-20T15:00:00.000",
    "vulnStatus": "Analyzed",
    "cisaExploitAdd": "2024-04-12",
    "descriptions": [{"lang": "en", "value": "A command injection in GlobalProtect of PAN-OS ..."},
                     {"lang": "es", "value": "..."}],
    "metrics": {"cvssMetricV31": [
        {"type": "Secondary", "cvssData": {"baseScore": 10.0, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H", "baseSeverity": "CRITICAL"}},
        {"type": "Primary", "cvssData": {"baseScore": 9.8, "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "baseSeverity": "CRITICAL"}},
    ]},
    "weaknesses": [{"description": [{"lang": "en", "value": "CWE-77"}]}],
    "configurations": [{"nodes": [{"cpeMatch": [
        {"vulnerable": True, "criteria": "cpe:2.3:o:paloaltonetworks:pan-os:10.2.0:*:*:*:*:*:*:*"},
        {"vulnerable": True, "criteria": "cpe:2.3:o:paloaltonetworks:pan-os:11.0.0:*:*:*:*:*:*:*"},
        {"vulnerable": False, "criteria": "cpe:2.3:h:paloaltonetworks:pa-220:-:*:*:*:*:*:*:*"},
    ]}]}],
    "references": [{"url": "https://security.paloaltonetworks.com/CVE-2024-3400"}],
}


def test_parse_nvd():
    r = nvd.parse_cve(NVD_ITEM)
    assert r["published"] == "2024-04-12T08:15:06+00:00"
    assert r["cvss_score"] == 9.8          # NVD's Primary score preferred
    assert r["cpe_pairs"] == [["paloaltonetworks", "pan-os"]]   # vulnerable only, de-duplicated
    assert r["cwe_ids"] == ["CWE-77"]
    assert not any("cisa" in k.lower() for k in r)  # KEV fields never stored
    assert store.tag_cve(dict(r))["edge_category"] == "firewall_vpn"


def test_parse_cvelist_skips_adp():
    rec = {"cveMetadata": {"cveId": "CVE-2024-1", "state": "PUBLISHED", "datePublished": "2024-01-01T00:00:00Z"},
           "containers": {"cna": {"descriptions": [{"lang": "en", "value": "Fortinet FortiOS ..."}],
                                  "affected": [{"vendor": "Fortinet", "product": "FortiOS"}]},
                          "adp": [{"title": "CISA ADP Vulnrichment", "metrics": [{"other": {"type": "kev"}}]}]}}
    r = cvelist.parse_record(rec)
    assert r["cna_affected"] == [["Fortinet", "FortiOS"]]
    assert cvelist.record_url("CVE-2024-3400").endswith("/cves/2024/3xxx/CVE-2024-3400.json")
    assert cvelist.record_url("CVE-2021-44228").endswith("/cves/2021/44xxx/CVE-2021-44228.json")


# ------------------------------------------------------------------ snapshots (leakage)

HISTORY = [
    {"created": "2024-04-12T08:15:06.230", "eventName": "New CVE Received", "details": [
        {"action": "Added", "type": "Description", "newValue": "Original text."},
        {"action": "Added", "type": "Reference", "newValue": "https://vendor/advisory"},
        {"action": "Added", "type": "CVSS V3.1", "newValue": "Palo Alto Networks AV:N/AC:L/PR:N/UI:N/S:C/C:H/I:H/A:H"},
        {"action": "Added", "type": "CWE", "newValue": "Palo Alto Networks CWE-77"}]},
    {"created": "2024-04-15T10:00:00.000", "eventName": "CVE Modified", "details": [
        {"action": "Added", "type": "Reference", "newValue": "https://github.com/x/poc-exploit"},
        {"action": "Changed", "type": "Description", "oldValue": "Original text.", "newValue": "Exploited in the wild."}]},
]


def test_snapshot_excludes_later_changes():
    as_of = datetime(2024, 4, 13, 8, 15, tzinfo=timezone.utc)
    s = nvd.snapshot_from_history(HISTORY, as_of)
    assert s["description"] == "Original text."
    assert s["reference_urls"] == ["https://vendor/advisory"]
    assert s["cvss_version"] == "3.1" and s["cvss_vector"].startswith("AV:N")
    assert s["cwe_ids"] == ["CWE-77"]
    late = nvd.snapshot_from_history(HISTORY, datetime(2024, 5, 1, tzinfo=timezone.utc))
    assert "https://github.com/x/poc-exploit" in late["reference_urls"]


def test_snapshot_none_when_no_history_before_cutoff():
    assert nvd.snapshot_from_history(HISTORY, datetime(2024, 1, 1, tzinfo=timezone.utc)) is None


# ------------------------------------------------------------------ labels

@pytest.fixture()
def tmpdb(tmp_path, monkeypatch):
    path = tmp_path / "t.db"
    monkeypatch.setattr("edgewatch.db.settings", type("S", (), {"db_path": path})())
    init_db(path)
    return path


def _cve(cve_id, published, source="nvd", desc="Fortinet FortiOS bug", status="Analyzed"):
    return {"cve_id": cve_id, "published": published, "source": source, "vuln_status": status,
            "cpe_pairs": [], "cna_affected": [], "description_current": desc}


def test_labels(tmpdb):
    with connect(tmpdb) as conn:
        store.upsert_cves(conn, [
            _cve("CVE-A", "2023-01-01T00:00:00+00:00"),                       # KEV day 10 -> pos
            _cve("CVE-B", "2023-01-01T00:00:00+00:00"),                       # KEV day 45 -> 30:0, 60:1
            _cve("CVE-C", "2023-01-01T00:00:00+00:00"),                       # never -> 0
            _cve("CVE-D", "2023-01-01T00:00:00+00:00"),                       # zero-day (KEV before pub)
            _cve("CVE-E", "2026-10-25T00:00:00+00:00"),                       # recent -> pending
            _cve("CVE-OLD", "2020-05-01T00:00:00+00:00"),                     # before KEV launch
            _cve("CVE-GAP", "2023-01-01T00:00:00+00:00", source="cvelist"),   # gap-fill excluded
            _cve("CVE-REJ", "2023-01-01T00:00:00+00:00", status="Rejected"),
            _cve("CVE-NONEDGE", "2025-03-01T00:00:00+00:00", desc="WordPress plugin XSS"),
        ])
        conn.executemany("INSERT INTO kev (cve_id, date_added, ingested_at) VALUES (?, ?, 'x')",
                         [("CVE-A", "2023-01-11"), ("CVE-B", "2023-02-15"), ("CVE-D", "2022-12-30"),
                          ("CVE-OLD", "2021-11-03"), ("CVE-GAP", "2023-01-05")])
        build_labels(conn, today=date(2026, 11, 1))
        rows = {r["cve_id"]: dict(r) for r in conn.execute("SELECT * FROM labels")}

    assert set(rows) == {"CVE-A", "CVE-B", "CVE-C", "CVE-D", "CVE-E", "CVE-NONEDGE"}
    assert (rows["CVE-A"]["label_30"], rows["CVE-A"]["days_to_kev"]) == (1, 10)
    assert (rows["CVE-B"]["label_30"], rows["CVE-B"]["label_60"]) == (0, 1)
    assert (rows["CVE-C"]["label_30"], rows["CVE-C"]["label_90"]) == (0, 0)
    assert (rows["CVE-D"]["label_30"], rows["CVE-D"]["days_to_kev"]) == (1, -2)
    assert rows["CVE-E"]["label_30"] is None and rows["CVE-E"]["split"] == "live"
    assert rows["CVE-A"]["split"] == "train" and rows["CVE-NONEDGE"]["split"] == "val"
    assert rows["CVE-A"]["is_edge"] == 1 and rows["CVE-NONEDGE"]["is_edge"] == 0


def test_nvd_record_not_overwritten_by_cvelist(tmpdb):
    with connect(tmpdb) as conn:
        store.upsert_cves(conn, [_cve("CVE-X", "2023-01-01T00:00:00+00:00", desc="from nvd")])
        store.upsert_cves(conn, [_cve("CVE-X", "2023-01-02T00:00:00+00:00", source="cvelist", desc="from cvelist")])
        r = conn.execute("SELECT source, description_current FROM cves WHERE cve_id='CVE-X'").fetchone()
    assert tuple(r) == ("nvd", "from nvd")


def test_epss_splits_rejected_batches(monkeypatch):
    from datetime import date as d
    from edgewatch.http import ClientError
    from edgewatch.sources import epss

    calls = []

    def fake_get_json(url, params=None, **kw):
        ids = params["cve"].split(",")
        calls.append(len(ids))
        if "CVE-BAD" in ids:
            raise ClientError(422, url, "bad cve")
        return {"data": [{"cve": c, "epss": "0.5", "percentile": "0.9"} for c in ids]}

    monkeypatch.setattr(epss, "get_json", fake_get_json)
    ids = [f"CVE-2024-{i}" for i in range(7)] + ["CVE-BAD"]
    out = epss.fetch_scores(ids, d(2024, 1, 2))
    assert set(out) == set(ids) - {"CVE-BAD"}
    assert out["CVE-2024-0"] == (0.5, 0.9)


def test_segments_and_sampling(tmpdb):
    assert edge.match_pair("tenda", "ac15_firmware", "cpe").segment == "soho"
    assert edge.match_pair("fortinet", "fortios", "cpe").segment == "core"
    with connect(tmpdb) as conn:
        store.upsert_cves(conn, [
            _cve("CVE-CORE", "2023-01-01T00:00:00+00:00", desc="Fortinet FortiOS bug"),
            _cve("CVE-SOHO", "2023-01-01T00:00:00+00:00", desc="Tenda AC15 router overflow"),
            _cve("CVE-POS", "2023-01-01T00:00:00+00:00", desc="Microsoft Windows bug"),
        ] + [_cve(f"CVE-N{i}", "2023-01-01T00:00:00+00:00", desc="WordPress plugin XSS") for i in range(400)])
        conn.execute("INSERT INTO kev (cve_id, date_added, ingested_at) VALUES ('CVE-POS','2023-01-05','x')")
        build_labels(conn, today=date(2026, 11, 1))
        rows = {r["cve_id"]: dict(r) for r in conn.execute("SELECT * FROM labels")}
    assert rows["CVE-CORE"]["segment"] == "core" and rows["CVE-CORE"]["in_sample"] == 1
    assert rows["CVE-SOHO"]["segment"] == "soho"
    assert rows["CVE-POS"]["in_sample"] == 1 and rows["CVE-POS"]["sample_weight"] == 1
    sampled = [r for k, r in rows.items() if k.startswith("CVE-N") and r["in_sample"]]
    assert 10 < len(sampled) < 70              # about 9% of 400
    assert all(abs(r["sample_weight"] - 1 / 0.09) < 1e-9 for r in sampled)


def test_migration_adds_columns(tmp_path):
    import sqlite3
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.execute("CREATE TABLE labels (cve_id TEXT PRIMARY KEY, published TEXT NOT NULL, is_edge INTEGER NOT NULL, "
                "kev_date_added TEXT, days_to_kev INTEGER, label_30 INTEGER, label_60 INTEGER, label_90 INTEGER, "
                "split TEXT NOT NULL, built_at TEXT NOT NULL)")
    old.close()
    init_db(path)
    cols = {r[1] for r in sqlite3.connect(path).execute("PRAGMA table_info(labels)")}
    assert {"segment", "in_sample", "sample_weight"} <= cols


def test_old_labels_rebuilt_before_snapshots(tmp_path, monkeypatch):
    import sqlite3
    from edgewatch import pipeline
    path = tmp_path / "old.db"
    old = sqlite3.connect(path)
    old.execute("CREATE TABLE labels (cve_id TEXT PRIMARY KEY, published TEXT NOT NULL, is_edge INTEGER NOT NULL, "
                "kev_date_added TEXT, days_to_kev INTEGER, label_30 INTEGER, label_60 INTEGER, label_90 INTEGER, "
                "split TEXT NOT NULL, built_at TEXT NOT NULL)")
    old.execute("INSERT INTO labels VALUES ('CVE-1','2023-01-01',0,NULL,NULL,0,0,0,'train','x')")
    old.commit(); old.close()
    init_db(path)
    with connect(path) as conn:   # migrated rows must NOT default into the sample
        assert conn.execute("SELECT in_sample FROM labels").fetchone()[0] == 0
    calls = []
    monkeypatch.setattr(pipeline, "connect", lambda *a, **k: connect(path))
    monkeypatch.setattr(pipeline, "step_tag", lambda: calls.append("tag"))
    monkeypatch.setattr(pipeline, "step_labels", lambda: calls.append("labels"))
    pipeline.ensure_current_labels()
    assert calls == ["tag", "labels"]


# ------------------------------------------------------------------ CNA fallback upgrade

def _snap(source):
    return {"cve_id": "CVE-2022-1", "description": "Exploited in the wild (edited later).",
            "reference_urls": ["https://vendor/adv", "https://exploit-db.com/exploits/1"],
            "cvss_version": "3.1", "cvss_vector": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
            "cwe_ids": ["CWE-78"], "snapshot_source": source}


CNA = {"description_current": "Original vendor text.", "references_current": ["https://vendor/adv"],
       "cvss_vector": None, "cvss_version": None, "cwe_ids": []}


def test_cna_upgrade_replaces_leaky_fields():
    from edgewatch.pipeline import cna_upgrade
    new = cna_upgrade(_snap("current_fallback"), CNA)
    assert new["description"] == "Original vendor text."
    assert new["reference_urls"] == ["https://vendor/adv"]          # NVD-added exploit link gone
    assert new["cvss_vector"].startswith("CVSS:3.1") and new["cwe_ids"] == ["CWE-78"]  # kept: CNA gave none
    assert new["snapshot_source"] == "cna_record"


def test_cna_upgrade_desc_only_keeps_day_one_history_fields():
    from edgewatch.pipeline import cna_upgrade
    snap = _snap("nvd_history_desc_current")
    new = cna_upgrade(snap, CNA)
    assert new["description"] == "Original vendor text."
    assert new["reference_urls"] == snap["reference_urls"]          # these came from day-one history
    assert new["snapshot_source"] == "nvd_history_cna_desc"


def test_cna_upgrade_needs_a_description():
    from edgewatch.pipeline import cna_upgrade
    assert cna_upgrade(_snap("current_fallback"), None) is None
    assert cna_upgrade(_snap("current_fallback"), {**CNA, "description_current": None}) is None


def test_step_cna_fallback_updates_only_fallbacks(tmp_path, monkeypatch):
    from edgewatch import pipeline
    path = tmp_path / "s.db"
    init_db(path)
    with connect(path) as conn:
        for cid, src in (("CVE-2022-1", "current_fallback"), ("CVE-2024-2", "nvd_history"),
                         ("CVE-2022-3", "current_fallback")):
            conn.execute("INSERT INTO cve_snapshots VALUES (?,?,?,?,?,?,?,?,?,?)",
                         (cid, "x", "current text", '["https://exploit"]', "3.1", "CVSS:3.1/AV:N", '["CWE-1"]', src, 0, "x"))
        conn.executemany("INSERT INTO labels (cve_id, published, is_edge, split, built_at, in_sample) "
                         "VALUES (?, '2022-01-01', 0, 'train', 'x', 1)",
                         [("CVE-2022-1",), ("CVE-2024-2",), ("CVE-2022-3",)])
        conn.execute("INSERT INTO cve_snapshots VALUES ('CVE-2022-9','x','t','[]',NULL,NULL,'[]','current_fallback',0,'x')")
    monkeypatch.setattr(pipeline, "connect", lambda *a, **k: connect(path))
    monkeypatch.setattr(pipeline, "track_run", lambda job, path_=None: __import__("contextlib").nullcontext({}))
    monkeypatch.setattr(pipeline.cvelist, "fetch_record", lambda cid: {"cid": cid})
    monkeypatch.setattr(pipeline.cvelist, "parse_record",
                        lambda rec: None if rec.get("cid") == "CVE-2022-3" else {**CNA})
    assert pipeline.step_cna_fallback() == 1
    with connect(path) as conn:
        rows = {r[0]: (r[1], r[2]) for r in conn.execute("SELECT cve_id, snapshot_source, description FROM cve_snapshots")}
    assert rows["CVE-2022-1"] == ("cna_record", "Original vendor text.")
    assert rows["CVE-2024-2"] == ("nvd_history", "current text")          # untouched
    assert rows["CVE-2022-3"] == ("current_fallback", "current text")     # no CNA record: left for retry
    assert rows["CVE-2022-9"][0] == "current_fallback"                    # outside the sample: skipped
