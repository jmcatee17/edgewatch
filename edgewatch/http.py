"""Polite HTTP: a shared session, a per-host minimum interval, and retries."""
from __future__ import annotations

import logging
import time
from urllib.parse import urlparse

import requests

from .config import settings

log = logging.getLogger(__name__)

_session: requests.Session | None = None
_last_call: dict[str, float] = {}

# Minimum seconds between requests per host.
# NVD: 5 requests / 30 s without a key, 50 / 30 s with one.
MIN_INTERVAL = {
    "services.nvd.nist.gov": 0.7 if settings.nvd_api_key else 6.5,
    "api.first.org": 0.25,
}


def session() -> requests.Session:
    global _session
    if _session is None:
        _session = requests.Session()
        _session.headers["User-Agent"] = settings.user_agent
    return _session


class ClientError(RuntimeError):
    """A 4xx answer other than 429: retrying the same request won't help."""

    def __init__(self, status: int, url: str, body: str):
        super().__init__(f"HTTP {status} from {url}: {body[:300]}")
        self.status, self.body = status, body


def get_json(url: str, params: dict | None = None, headers: dict | None = None,
             retries: int = 6, timeout: int = 60):
    host = urlparse(url).hostname or ""
    wait = MIN_INTERVAL.get(host, 0.0)
    for attempt in range(retries):
        elapsed = time.monotonic() - _last_call.get(host, 0.0)
        if elapsed < wait:
            time.sleep(wait - elapsed)
        _last_call[host] = time.monotonic()
        try:
            r = session().get(url, params=params, headers=headers, timeout=timeout)
        except requests.RequestException as exc:
            log.warning("%s: %s (attempt %d)", host, exc, attempt + 1)
        else:
            if r.status_code == 200:
                return r.json()
            if r.status_code == 404:
                return None
            if 400 <= r.status_code < 500 and r.status_code not in (403, 429):
                raise ClientError(r.status_code, r.url, r.text)
            # NVD answers 403/429/503 when throttling or busy
            log.warning("%s: HTTP %s (attempt %d)", host, r.status_code, attempt + 1)
        time.sleep(min(60, 2 ** attempt * 3))
    raise RuntimeError(f"giving up on {url} after {retries} attempts")
