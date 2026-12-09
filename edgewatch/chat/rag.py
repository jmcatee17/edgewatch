"""Retrieval for Ask EdgeWatch: chunk, embed, index and search EdgeWatch's text.

Sources (source_type):
    cve       day-one description of each core edge CVE (as the model saw it)
    kev       CISA KEV catalog entries (name, description, required action)
    brief     the written briefs for flagged CVEs
    doc       the project's own docs: README, ARCHITECTURE, model card, data sheet, Responsible AI
    advisory  vendor advisory pages fetched by sources/advisories.py

Search runs two retrievers and merges them with reciprocal-rank fusion (RRF):
SQLite FTS5 (BM25, exact terms such as product names and CVE ids) and dense vectors
from a local embedding model (gte-large by default; meaning rather than wording).
Without the embedding model (not installed, or tests) search falls back to BM25 only.

Every chunk records `first_seen`, when its text became knowable (publication date,
KEV date, fetch date). `search(as_of=...)` drops later chunks, so an evaluation can
ask "what was known then" without hindsight leaking in.
"""
from __future__ import annotations

import hashlib
import json
import logging
import re
from functools import lru_cache
from pathlib import Path

import numpy as np

from ..config import ROOT, settings
from ..db import connect, utcnow

log = logging.getLogger(__name__)

CHUNK_CHARS = 1200
OVERLAP = 150
RRF_K = 60
SOURCE_TYPES = ("cve", "kev", "brief", "doc", "advisory")
DOC_FILES = ("README.md", "docs/ARCHITECTURE.md", "docs/MODEL_CARD.md", "docs/DATASHEET.md", "docs/RESPONSIBLE_AI.md",
             "docs/MODELS.md", "docs/REPORT.md")


# ------------------------------------------------------------------ embedders

class Embedder:
    """sentence-transformers model, loaded on first use (GPU via MPS on the Mac)."""

    def __init__(self, name: str | None = None):
        self.name = name or settings.embed_model
        self._m = None

    def _model(self):
        if self._m is None:
            from sentence_transformers import SentenceTransformer
            import torch
            dev = "mps" if torch.backends.mps.is_available() else "cuda" if torch.cuda.is_available() else "cpu"
            try:                              # cached copy first: no network round-trips per load
                self._m = SentenceTransformer(self.name, device=dev, local_files_only=True)
            except Exception:  # noqa: BLE001 - not downloaded yet
                self._m = SentenceTransformer(self.name, device=dev)
            log.info("embedding model %s on %s", self.name, dev)
        return self._m

    def encode(self, texts: list[str], batch_size: int = 32) -> np.ndarray:
        v = self._model().encode(texts, batch_size=batch_size, normalize_embeddings=True,
                                 show_progress_bar=len(texts) > 500, convert_to_numpy=True)
        return v.astype(np.float32)


class HashEmbedder:
    """Deterministic bag-of-words hashing embedder: for tests and offline use."""
    name = "hash-256"

    def __init__(self, dim: int = 256):
        self.dim = dim

    def encode(self, texts: list[str], batch_size: int = 0) -> np.ndarray:
        out = np.zeros((len(texts), self.dim), np.float32)
        for i, t in enumerate(texts):
            for w in re.findall(r"[a-z0-9]+", t.lower()):
                out[i, int(hashlib.md5(w.encode()).hexdigest(), 16) % self.dim] += 1
        n = np.linalg.norm(out, axis=1, keepdims=True)
        return out / np.where(n == 0, 1, n)


_EMBEDDER: Embedder | HashEmbedder | None = None


def set_embedder(e) -> None:
    """Swap the embedder (tests use HashEmbedder). None disables dense retrieval."""
    global _EMBEDDER
    _EMBEDDER = e
    _vectors.cache_clear()


def get_embedder():
    global _EMBEDDER
    if _EMBEDDER is None:
        try:
            import sentence_transformers  # noqa: F401
            _EMBEDDER = Embedder()
        except ImportError:
            log.warning("sentence-transformers not installed: search uses BM25 only")
            _EMBEDDER = False
    return _EMBEDDER or None


# ------------------------------------------------------------------ chunking

def _cut_giant(p: str, size: int, overlap: int) -> tuple[list[str], str]:
    """Hard-cut pieces off a paragraph longer than `size`; returns (pieces, remainder)."""
    heads = []
    while len(p) > size:
        heads.append(p[:size])
        p = p[size - overlap:]
    return heads, p


def _append(chunks: list[str], cur: str, p: str, size: int, overlap: int) -> str:
    """Add paragraph `p` to the current chunk, or close it (into `chunks`) and start the next."""
    if not cur:
        return p
    if len(cur) + len(p) + 1 <= size:
        return cur + "\n" + p
    chunks.append(cur)
    return cur[-overlap:].split(" ", 1)[-1] + " " + p if overlap else p


def split_text(text: str, size: int = CHUNK_CHARS, overlap: int = OVERLAP) -> list[str]:
    """Split on paragraph then sentence boundaries into chunks of about `size` characters."""
    text = re.sub(r"[ \t]+", " ", text or "").strip()
    if len(text) <= size:
        return [text] if text else []
    parts = [p.strip() for p in re.split(r"(?<=\n)\n+|(?<=[.!?])\s+(?=[A-Z0-9])", text)]
    chunks, cur = [], ""
    for p in filter(None, parts):
        heads, p = _cut_giant(p, size, overlap)        # a single giant paragraph
        if heads:
            chunks += ([cur] if cur else []) + heads
            cur = ""
        cur = _append(chunks, cur, p, size, overlap)
    return chunks + ([cur] if cur else [])


def _section(heads: list[str], body: list[str]) -> list[tuple[str, str]]:
    return [(" > ".join(heads), "\n".join(body).strip())] if body and "".join(body).strip() else []


def _doc_sections(path: Path) -> list[tuple[str, str]]:
    """(heading path, body) per markdown section."""
    out, heads, body = [], [], []
    for line in path.read_text(encoding="utf-8").splitlines():
        m = re.match(r"^(#{1,4})\s+(.*)", line)
        if not m:
            body.append(line)
            continue
        out += _section(heads, body)
        heads = heads[: len(m.group(1)) - 1] + [m.group(2).strip()]
        body = []
    return out + _section(heads, body)


def _chunk(stype: str, key: str, text: str | None, n: int = 0, **kw) -> list[dict]:
    if not (text and text.strip()):
        return []
    return [dict(chunk_id=f"{stype}:{key}:{n}", source_type=stype, source_key=key, text=text.strip(), **kw)]


def _cve_chunks(conn) -> list[dict]:
    core = conn.execute(
        """SELECT l.cve_id, substr(l.published, 1, 10) AS p, c.edge_vendor, c.product,
                  COALESCE(s.description, c.description_current) AS d
           FROM labels l JOIN cves c USING (cve_id) LEFT JOIN cve_snapshots s USING (cve_id)
           WHERE l.segment = 'core'""").fetchall()
    return [x for r in core for x in _chunk(
        "cve", r["cve_id"], r["d"], cve_ids=[r["cve_id"]], vendor=r["edge_vendor"],
        title=f"{r['cve_id']} ({r['edge_vendor'] or ''} {r['product'] or ''})".strip(),
        url=f"/cve/{r['cve_id']}", first_seen=r["p"])]


def _kev_text(r) -> str:
    return (f"{r['vulnerability_name']}. {r['short_description'] or ''}\n"
            f"Required action: {r['required_action'] or ''}\n"
            f"Added to KEV {r['date_added']}. Known ransomware use: {r['known_ransomware'] or 'Unknown'}.")


def _kev_chunks(conn) -> list[dict]:
    rows = conn.execute("""SELECT cve_id, vendor_project, product, vulnerability_name, date_added,
                                  short_description, required_action, known_ransomware, notes, edge_vendor
                           FROM kev""").fetchall()
    return [x for r in rows for x in _chunk(
        "kev", r["cve_id"], _kev_text(r), cve_ids=[r["cve_id"]], vendor=r["edge_vendor"] or r["vendor_project"],
        title=f"KEV: {r['cve_id']} {r['vendor_project']} {r['product']}",
        url=f"https://www.cisa.gov/known-exploited-vulnerabilities-catalog?search_api_fulltext={r['cve_id']}",
        first_seen=r["date_added"])]


def _brief_chunks(conn) -> list[dict]:
    rows = conn.execute(
        """SELECT e.cve_id, e.text, e.created_at, c.edge_vendor FROM explanations e
           JOIN cves c USING (cve_id)
           WHERE e.prompt_version = (SELECT MAX(CAST(prompt_version AS INTEGER)) FROM explanations x
                                     WHERE x.cve_id = e.cve_id)
           GROUP BY e.cve_id""").fetchall()
    return [x for r in rows for x in _chunk(
        "brief", r["cve_id"], r["text"], cve_ids=[r["cve_id"]], vendor=r["edge_vendor"],
        title=f"EdgeWatch brief: {r['cve_id']}", url=f"/cve/{r['cve_id']}", first_seen=r["created_at"][:10])]


def _doc_chunks() -> list[dict]:
    rows = []
    for rel in (r for r in DOC_FILES if (ROOT / r).exists()):
        for si, (head, body) in enumerate(_doc_sections(ROOT / rel)):
            rows += [x for n, piece in enumerate(split_text(body)) for x in _chunk(
                "doc", f"{rel}#{si}", f"{head}\n{piece}", n, cve_ids=[], vendor=None,
                title=f"{rel}: {head}", url=None, first_seen=None)]
    return rows


def _advisory_chunks(conn) -> list[dict]:
    if not conn.execute("SELECT name FROM sqlite_master WHERE name = 'advisories'").fetchall():
        return []
    rows = conn.execute("SELECT url, cve_ids, vendor, title, text, fetched_at FROM advisories "
                        "WHERE status = 'ok' AND text IS NOT NULL").fetchall()
    return [x for r in rows for n, piece in enumerate(split_text(r["text"])) for x in _chunk(
        "advisory", r["url"], piece, n, cve_ids=json.loads(r["cve_ids"]), vendor=r["vendor"],
        title=r["title"] or r["url"], url=r["url"], first_seen=r["fetched_at"][:10])]


def gather(conn) -> list[dict]:
    """Every chunk the index should hold, from the database and the docs."""
    return (_cve_chunks(conn) + _kev_chunks(conn) + _brief_chunks(conn) + _doc_chunks()
            + _advisory_chunks(conn))


# ------------------------------------------------------------------ build

def _remove_gone(conn, gone: list[str]) -> None:
    for i in range(0, len(gone), 500):
        q = ",".join("?" * len(gone[i:i + 500]))
        conn.execute(f"DELETE FROM rag_chunks WHERE chunk_id IN ({q})", gone[i:i + 500])


def _needs_write(r: dict, old: dict, emb) -> bool:
    """New chunk, changed text, or (with an embedder) a stored chunk without a vector."""
    prev = old.get(r["chunk_id"])
    return prev is None or prev[0] != r["text"] or bool(emb and not prev[1])


def _write(conn, part: list[dict], emb, now: str) -> None:
    vecs = emb.encode([f"{r['title']}\n{r['text']}" for r in part]) if emb else [None] * len(part)
    conn.executemany(
        """INSERT OR REPLACE INTO rag_chunks (chunk_id, source_type, source_key, cve_ids, vendor, title,
               url, text, first_seen, embedding, built_at) VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
        [(r["chunk_id"], r["source_type"], r["source_key"], json.dumps(r["cve_ids"]), r["vendor"],
          r["title"], r["url"], r["text"], r["first_seen"],
          None if v is None else np.asarray(v, np.float32).tobytes(), now) for r, v in zip(part, vecs)])


def _write_all(conn, todo: list[dict], emb, batch: int, now: str) -> None:
    for i in range(0, len(todo), batch):
        _write(conn, todo[i:i + batch], emb, now)
        if emb and len(todo) > batch:
            log.info("embedded %d / %d chunks", min(i + batch, len(todo)), len(todo))


def _meta(conn, now: str, emb, todo: int, gone: int) -> dict:
    counts = dict(conn.execute("SELECT source_type, COUNT(*) FROM rag_chunks GROUP BY source_type").fetchall())
    return {"built_at": now, "embed_model": getattr(emb, "name", None) if emb else None,
            "chunks": counts, "embedded_now": todo if emb else 0, "removed": gone}


def build(embedder=None, batch: int = 256) -> dict:
    """(Re)build the index. Unchanged chunks keep their embeddings; new or changed text is
    embedded; chunks that no longer exist are removed."""
    emb = embedder if embedder is not None else get_embedder()
    with connect() as conn:
        rows = gather(conn)
        old = {r["chunk_id"]: (r["text"], r["has_vec"]) for r in conn.execute(
            "SELECT chunk_id, text, embedding IS NOT NULL AS has_vec FROM rag_chunks")}
        want = {r["chunk_id"] for r in rows}
        gone = [k for k in old if k not in want]
        _remove_gone(conn, gone)
        todo = [r for r in rows if _needs_write(r, old, emb)]
        now = utcnow()
        _write_all(conn, todo, emb, batch, now)
        conn.execute("DELETE FROM rag_fts")
        conn.execute("INSERT INTO rag_fts (chunk_id, title, text) SELECT chunk_id, title, text FROM rag_chunks")
        meta = _meta(conn, now, emb, len(todo), len(gone))
        conn.execute("INSERT OR REPLACE INTO pipeline_state (key, value) VALUES ('rag_index', ?)", (json.dumps(meta),))
    _vectors.cache_clear()
    return meta


# ------------------------------------------------------------------ search

@lru_cache(maxsize=1)
def _vectors(db_path: str, built_at: str):
    with connect(readonly=True) as conn:
        rows = conn.execute("SELECT chunk_id, embedding FROM rag_chunks WHERE embedding IS NOT NULL").fetchall()
    if not rows:
        return [], None
    ids = [r[0] for r in rows]
    M = np.vstack([np.frombuffer(r[1], np.float32) for r in rows])
    return ids, M


def _fts_query(q: str) -> str:
    toks = re.findall(r"CVE-\d{4}-\d+|[A-Za-z0-9][A-Za-z0-9._-]*", q)
    stop = {"the", "a", "an", "of", "and", "or", "to", "in", "is", "for", "on", "what", "which", "how", "does",
            "do", "it", "this", "that", "with", "are", "was", "be", "by", "about", "me", "tell", "why"}
    toks = [t for t in toks if t.lower() not in stop]
    return " OR ".join('"' + t.replace('"', "") + '"' for t in toks[:24])


def _filters(source_types, cve_id, vendor, as_of) -> tuple[str, list]:
    """SQL condition (' AND ...' or '') and its parameters for the search filters."""
    st = [s for s in source_types or [] if s in SOURCE_TYPES]
    where, params = [], []
    if st:
        where.append(f"c.source_type IN ({','.join('?' * len(st))})")
        params += st
    for value, sql, param in ((cve_id, "c.cve_ids LIKE ?", lambda v: f'%"{v.strip().upper()}"%'),
                              (vendor, "LOWER(c.vendor) LIKE ?", lambda v: f"%{v.lower()}%"),
                              (as_of, "(c.first_seen IS NULL OR c.first_seen <= ?)", lambda v: v)):
        if value:
            where.append(sql)
            params.append(param(value))
    return (" AND " + " AND ".join(where)) if where else "", params


def _bm25_ranks(conn, query: str, filt: str, params: list, pool: int) -> list[str]:
    fq = _fts_query(query)
    if not fq:
        return []
    return [r[0] for r in conn.execute(
        f"""SELECT f.chunk_id FROM rag_fts f JOIN rag_chunks c ON c.chunk_id = f.chunk_id
            WHERE rag_fts MATCH ? {filt} ORDER BY bm25(rag_fts, 0, 2.0, 1.0) LIMIT ?""",
        [fq, *params, pool]).fetchall()]


def _dense_ranks(conn, query: str, built_at: str, filt: str, params: list, pool: int) -> list[str]:
    emb = get_embedder()
    ids, M = _vectors(str(settings.db_path), built_at) if emb else ([], None)
    if M is None or emb is None:
        return []
    qv = emb.encode([query])[0]
    if qv.shape[0] != M.shape[1]:
        log.warning("index embeddings (%d) do not match the embedder (%d): BM25 only; rebuild the index",
                    M.shape[1], qv.shape[0])
        return []
    sims = M @ qv
    if filt:
        allowed = {r[0] for r in conn.execute(f"SELECT c.chunk_id FROM rag_chunks c WHERE 1=1 {filt}", params)}
        sims = np.where(np.array([i in allowed for i in ids]), sims, -np.inf)
    return [ids[j] for j in np.argsort(-sims)[:pool] if np.isfinite(sims[j])]


def _rrf(ranks: list[int]) -> float:
    return sum(1 / (RRF_K + r + 1) for r in ranks)


def _passage(c: str, r, ranks: list[int]) -> dict:
    return {"id": c, "source_type": r["source_type"], "title": r["title"], "url": r["url"],
            "cve_ids": json.loads(r["cve_ids"] or "[]")[:10], "vendor": r["vendor"],
            "first_seen": r["first_seen"], "text": r["text"][:900],
            "rrf": round(_rrf(ranks), 4),
            "matched_by": ("bm25+dense" if len(ranks) > 1 else "one retriever")}


def search(query: str, k: int = 8, source_types: list[str] | None = None, cve_id: str | None = None,
           vendor: str | None = None, as_of: str | None = None, pool: int = 50) -> list[dict]:
    """Top-k passages for `query`, BM25 and dense rankings merged by RRF."""
    filt, params = _filters(source_types, cve_id, vendor, as_of)
    ranks: dict[str, list[int]] = {}
    with connect(readonly=True) as conn:
        meta = conn.execute("SELECT value FROM pipeline_state WHERE key = 'rag_index'").fetchone()
        if not meta:
            raise RuntimeError("no retrieval index: run `edgewatch rag build`")
        for ranking in (_bm25_ranks(conn, query, filt, params, pool),
                        _dense_ranks(conn, query, json.loads(meta[0])["built_at"], filt, params, pool)):
            for i, cid in enumerate(ranking):
                ranks.setdefault(cid, []).append(i)
        fused = sorted(ranks, key=lambda c: -_rrf(ranks[c]))[:k]
        if not fused:
            return []
        rows = {r["chunk_id"]: r for r in conn.execute(
            f"SELECT chunk_id, source_type, title, url, cve_ids, vendor, text, first_seen FROM rag_chunks "
            f"WHERE chunk_id IN ({','.join('?' * len(fused))})", fused)}
    return [_passage(c, rows[c], ranks[c]) for c in fused]


def chunk(chunk_id: str) -> dict | None:
    with connect(readonly=True) as conn:
        r = conn.execute("SELECT chunk_id, source_type, title, url, cve_ids, text, first_seen FROM rag_chunks "
                         "WHERE chunk_id = ?", (chunk_id,)).fetchone()
    return dict(r) if r else None
