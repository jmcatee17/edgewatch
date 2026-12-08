"""Vendor security advisories for core edge CVEs (Ask EdgeWatch retrieval source).

The URLs come from each CVE's own reference list; only pages on the vendor's own
domains are fetched (CISA, NVD and third-party write-ups are left out). Each page is
fetched once over HTTP and its main text extracted with trafilatura; pages that need
JavaScript to render (some vendor portals) are retried in a headless browser when
Playwright is installed. robots.txt is honoured and requests to one domain are spaced
by EDGEWATCH_ADVISORY_DELAY_S seconds.

Advisory text is published after the CVE and may be updated later, so it is labelled
with its fetch date. It is retrieval material for the chat assistant, never a model feature.
"""
from __future__ import annotations

import json
import logging
import time
import urllib.robotparser
from collections import defaultdict
from urllib.parse import urlparse

import requests

from ..config import settings
from ..db import connect, utcnow

log = logging.getLogger(__name__)

MAX_TEXT = 40_000
BROWSER_GIVE_UP = 3           # consecutive browser failures before a domain is skipped for the run

# domain suffix -> vendor (vendor-owned advisory sites only)
VENDOR_DOMAINS = {
    "cisco.com": "Cisco", "juniper.net": "Juniper", "fortiguard.com": "Fortinet", "fortinet.com": "Fortinet",
    "f5.com": "F5", "paloaltonetworks.com": "Palo Alto Networks", "sonicwall.com": "SonicWall",
    "ivanti.com": "Ivanti", "citrix.com": "Citrix", "netscaler.com": "Citrix", "cloud.com": "Citrix",
    "sophos.com": "Sophos", "checkpoint.com": "Check Point", "zyxel.com": "Zyxel",
    "watchguard.com": "WatchGuard", "arubanetworks.com": "HPE Aruba", "hpe.com": "HPE Aruba",
    "barracuda.com": "Barracuda", "barracudanetworks.com": "Barracuda", "array-networks.com": "Array Networks",
    "arraynetworks.com": "Array Networks", "pulsesecure.net": "Ivanti", "f5networks.com": "F5",
    "mikrotik.com": "MikroTik", "ubiquiti.com": "Ubiquiti", "ui.com": "Ubiquiti", "tp-link.com": "TP-Link",
    "netgear.com": "Netgear", "dlink.com": "D-Link", "d-link.com": "D-Link", "draytek.com": "DrayTek",
    "sangfor.com": "Sangfor", "hillstonenet.com": "Hillstone", "huawei.com": "Huawei",
    "ruckuswireless.com": "Ruckus", "commscope.com": "Ruckus", "forcepoint.com": "Forcepoint",
    "vmware.com": "VMware", "broadcom.com": "Broadcom", "citrite.net": "Citrix",
    "siemens.com": "Siemens", "versa-networks.com": "Versa Networks", "arraynetworks.net": "Array Networks",
}
SKIP_HOSTS = ("cisa.gov", "nvd.nist.gov", "cve.org", "mitre.org", "github.com", "exploit-db.com")


def vendor_for(url: str) -> str | None:
    host = (urlparse(url).hostname or "").lower()
    if any(host == s or host.endswith("." + s) for s in SKIP_HOSTS):
        return None
    for dom, v in VENDOR_DOMAINS.items():
        if host == dom or host.endswith("." + dom):
            return v
    return None


def candidate_urls(conn) -> list[dict]:
    """Vendor advisory URLs referenced by core CVEs, highest priority first:
    live CVEs, then CVEs that reached KEV, then newest first."""
    rows = conn.execute(
        """SELECT l.cve_id, l.split, l.kev_date_added, substr(l.published, 1, 10) AS p,
                  c.references_current AS refs, s.reference_urls AS day1_refs
           FROM labels l JOIN cves c USING (cve_id) LEFT JOIN cve_snapshots s USING (cve_id)
           WHERE l.segment = 'core'""").fetchall()
    by_url: dict[str, dict] = {}
    for r in rows:
        urls = set(json.loads(r["refs"] or "[]")) | set(json.loads(r["day1_refs"] or "[]"))
        for u in urls:
            u = u.strip().split("#")[0]
            v = vendor_for(u)
            if not v or not u.startswith("http"):
                continue
            e = by_url.setdefault(u, {"url": u, "vendor": v, "domain": urlparse(u).hostname, "cve_ids": set(),
                                      "live": False, "kev": False, "newest": ""})
            e["cve_ids"].add(r["cve_id"])
            e["live"] |= r["split"] == "live"
            e["kev"] |= bool(r["kev_date_added"])
            e["newest"] = max(e["newest"], r["p"])
    out = sorted(by_url.values(), key=lambda e: (not e["live"], not e["kev"], [-ord(c) for c in e["newest"]]))
    for e in out:
        e["cve_ids"] = sorted(e["cve_ids"])
    return out


def _title_text(title) -> str | None:
    """trafilatura sometimes returns the title as a list of strings (seen on draytek.com)."""
    if isinstance(title, (list, tuple)):
        title = " ".join(str(x) for x in title if x)
    return (str(title).strip() or None) if title else None


class Fetcher:
    def __init__(self, delay: float | None = None, browser: bool = True, session: requests.Session | None = None):
        self.delay = settings.advisory_delay_s if delay is None else delay
        self.s = session or requests.Session()
        self.s.headers["User-Agent"] = settings.user_agent
        self.robots: dict[str, urllib.robotparser.RobotFileParser | None] = {}
        self.last: dict[str, float] = defaultdict(float)
        self.browser = browser
        self.browser_fail: dict[str, int] = defaultdict(int)
        self._pw = None

    def allowed(self, url: str) -> bool:
        p = urlparse(url)
        base = f"{p.scheme}://{p.netloc}"
        if base not in self.robots:
            rp = urllib.robotparser.RobotFileParser()
            try:
                r = self.s.get(base + "/robots.txt", timeout=15)
                rp.parse(r.text.splitlines() if r.status_code == 200 else [])
                self.robots[base] = rp
            except requests.RequestException:
                self.robots[base] = None          # unreachable robots.txt: treat as allowed
        rp = self.robots[base]
        return True if rp is None else rp.can_fetch(settings.user_agent, url)

    def _wait(self, domain: str) -> None:
        gap = time.monotonic() - self.last[domain]
        if gap < self.delay:
            time.sleep(self.delay - gap)
        self.last[domain] = time.monotonic()

    @staticmethod
    def extract(html: str, url: str) -> tuple[str | None, str | None]:
        import trafilatura
        text = trafilatura.extract(html, url=url, include_tables=True, include_comments=False, favor_recall=True)
        meta = trafilatura.extract_metadata(html)
        return _title_text(meta.title if meta else None), text

    def _browser_html(self, url: str) -> str | None:
        try:
            from playwright.sync_api import sync_playwright
        except ImportError:
            return None
        if self._pw is None:
            self._pw = sync_playwright().start()
            self._b = self._pw.chromium.launch()
        domain = urlparse(url).hostname or ""
        if self.browser_fail[domain] >= BROWSER_GIVE_UP:
            return None
        page = self._b.new_page(user_agent=settings.user_agent)
        try:
            # Portals built on Salesforce and similar (Juniper, F5) keep connections open, so
            # "networkidle" never comes: load the document, then wait for text to render.
            page.goto(url, timeout=25_000, wait_until="domcontentloaded")
            try:
                page.wait_for_function("document.body && document.body.innerText.length > 1500", timeout=15_000)
            except Exception:  # noqa: BLE001 - short pages are fine; take what rendered
                pass
            html = page.content()
            self.browser_fail[domain] = 0
            return html
        except Exception as e:  # noqa: BLE001
            self.browser_fail[domain] += 1
            log.info("browser fetch failed for %s (%s)%s", url, str(e).splitlines()[0][:120],
                     "; no more browser attempts on this domain this run"
                     if self.browser_fail[domain] >= BROWSER_GIVE_UP else "")
            return None
        finally:
            page.close()

    def close(self):
        if self._pw is not None:
            self._b.close()
            self._pw.stop()
            self._pw = None

    def _rendered(self, url: str, title, text):
        """(title, text, method), taking the headless browser's text when it found more."""
        html = self._browser_html(url)
        if not html:
            return title, text, "http"
        t2, x2 = self.extract(html, url)
        if x2 and len(x2) > len(text or ""):
            return t2 or title, x2, "browser"
        return title, text, "http"

    def fetch(self, url: str) -> dict:
        domain = urlparse(url).hostname or ""
        if not self.allowed(url):
            return {"status": "robots"}
        self._wait(domain)
        try:
            r = self.s.get(url, timeout=30)
        except requests.RequestException as e:
            return {"status": "error", "text": None, "title": str(e)[:200]}
        title, text, method = None, None, "http"
        if r.status_code == 200 and "html" in r.headers.get("content-type", "html"):
            title, text = self.extract(r.text, url)
        if (not text or len(text) < 300) and self.browser and r.status_code in (200, 403):
            title, text, method = self._rendered(url, title, text)
        return _outcome(r.status_code, title, text, method)


def _outcome(status_code: int, title, text, method: str) -> dict:
    if status_code != 200 and not text:
        return {"status": f"http_{status_code}"}
    if not text or len(text) < 200:
        return {"status": "empty", "title": title, "method": method}
    return {"status": "ok", "title": title, "text": text[:MAX_TEXT], "method": method}


def _advisory_todo(limit: int | None, retry: bool, vendors: list[str] | None) -> tuple[list, list]:
    """(candidate URLs, those to fetch now: never fetched, or failed when retrying)."""
    with connect() as conn:
        cands = _for_vendors(candidate_urls(conn), vendors)
        done = {r["url"]: r["status"] for r in conn.execute("SELECT url, status FROM advisories")}
    todo = [c for c in cands if c["url"] not in done or (retry and done[c["url"]] != "ok")]
    return cands, todo[:limit] if limit else todo


def _for_vendors(cands: list[dict], vendors: list[str] | None) -> list[dict]:
    if not vendors:
        return cands
    vl = {v.lower() for v in vendors}
    return [c for c in cands if c["vendor"].lower() in vl]


def _store_advisory(c: dict, res: dict) -> None:
    with connect() as conn:
        conn.execute(
            """INSERT OR REPLACE INTO advisories (url, domain, cve_ids, vendor, status, title, text, method,
                   fetched_at) VALUES (?,?,?,?,?,?,?,?,?)""",
            (c["url"], c["domain"], json.dumps(c["cve_ids"]), c["vendor"], res["status"], res.get("title"),
             res.get("text"), res.get("method"), utcnow()))


def fetch_advisories(limit: int | None = None, retry: bool = False, fetcher: Fetcher | None = None,
                     vendors: list[str] | None = None) -> dict:
    """Fetch advisory pages not fetched yet (and, with retry, those that failed)."""
    cands, todo = _advisory_todo(limit, retry, vendors)
    f = fetcher or Fetcher()
    counts: dict[str, int] = defaultdict(int)
    try:
        for i, c in enumerate(todo, 1):
            res = f.fetch(c["url"])
            counts[res["status"]] += 1
            _store_advisory(c, res)
            if i % 25 == 0 or i == len(todo):
                log.info("advisories: %d / %d (%s)", i, len(todo), dict(counts))
    finally:
        f.close()
    return {"candidates": len(cands), "attempted": len(todo), "by_status": dict(counts)}
