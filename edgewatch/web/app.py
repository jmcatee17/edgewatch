"""FastAPI app: JSON API under /api, server-rendered pages at /.

The web app only reads, except for problem reports (POST /api/feedback), brief reviews
(PUT /api/review/{cve_id}, written to the review CSV) and Ask EdgeWatch's chat log. The pipeline writes; SQLite WAL lets both run at once.
"""
from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import date, timedelta
from pathlib import Path
from typing import Literal

from fastapi import Depends, FastAPI, HTTPException, Query, Request
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from fastapi.templating import Jinja2Templates
from pydantic import BaseModel, Field

from .. import queries
from ..config import settings
from ..db import connect, init_db

HERE = Path(__file__).parent


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()  # so a fresh install shows empty states instead of errors
    yield


app = FastAPI(title="EdgeWatch", version="0.1.0", lifespan=lifespan,
              description="Edge-device exploitation early warning: data, predictions, accuracy.")
app.mount("/static", StaticFiles(directory=HERE / "static"), name="static")
templates = Jinja2Templates(directory=HERE / "templates")

Period = Literal["all", "24m", "12m", "6m"]


def db():
    with connect(readonly=True) as conn:
        yield conn


def since_for(period: Period) -> str | None:
    months = {"24m": 24, "12m": 12, "6m": 6}.get(period)
    return (date.today() - timedelta(days=round(months * 30.44))).isoformat() if months else None


# ------------------------------------------------------------ response models

class Health(BaseModel):
    status: str
    db_path: str
    kev_catalog_version: str | None
    last_ok_runs: dict[str, str | None]


class Summary(BaseModel):
    since: str | None
    kev_total: int
    kev_edge: int
    edge_share: float | None
    edge_ransomware: int
    edge_median_days_to_kev: float | None
    edge_within_30d_share: float | None
    edge_days_sample: int


class MonthRow(BaseModel):
    month: str
    edge: int
    non_edge: int


class CountRow(BaseModel):
    name: str | None
    count: int
    ransomware: int | None


class HistogramSeries(BaseModel):
    n: int
    counts: list[int]
    shares: list[float]


class Histogram(BaseModel):
    buckets: list[str]
    series: dict[str, HistogramSeries]


class VendorTiming(BaseModel):
    vendor: str
    n: int
    median_days: float
    within_30d_share: float
    zero_day_share: float


class KevRow(BaseModel):
    cve_id: str
    date_added: str
    vendor: str | None
    product: str | None
    vulnerability_name: str | None
    edge_category: str | None
    known_ransomware: str | None
    published: str | None
    days_to_kev: int | None
    cvss_score: float | None


class LabelRow(BaseModel):
    window_days: int
    split: str
    segment: str
    is_edge: int
    total: int
    positives: int | None
    negatives: int | None
    pending: int | None


class DatasetSummary(BaseModel):
    rules_version: str
    label_windows: list[int]
    splits: dict[str, str]
    cves_total: int
    cves_nvd: int
    edge_in_scope: int
    tagger_recall: float | None
    tagger_recall_n: int
    snapshots: dict[str, int]
    epss_scored: int
    primary_window: int
    modeling_set: int
    modeling_snapshots: int
    labels: list[LabelRow]


# ------------------------------------------------------------ API

@app.get("/api/health", response_model=Health, tags=["system"])
def health(conn=Depends(db)):
    lu = queries.last_updated(conn)
    return Health(status="ok", db_path=str(settings.db_path),
                  kev_catalog_version=lu["kev_catalog_version"], last_ok_runs=lu["jobs"])


@app.get("/api/landscape/summary", response_model=Summary, tags=["landscape"])
def landscape_summary(period: Period = "all", conn=Depends(db)):
    return queries.summary(conn, since_for(period))


@app.get("/api/trends/kev", tags=["landscape"],
         response_model=list[MonthRow] | list[CountRow])
def kev_trends(group_by: Literal["month", "vendor", "category"] = "month",
               period: Period = "all", edge_only: bool = True,
               limit: int = Query(15, ge=1, le=100), conn=Depends(db)):
    since = since_for(period)
    if group_by == "month":
        return queries.kev_by_month(conn, since)
    return queries.kev_by(conn, group_by, since, edge_only, limit)


@app.get("/api/trends/time-to-kev", response_model=Histogram, tags=["landscape"])
def time_to_kev(period: Period = "all", conn=Depends(db)):
    return queries.time_to_kev_histogram(conn, since_for(period))


@app.get("/api/trends/time-to-kev/vendors", response_model=list[VendorTiming], tags=["landscape"])
def time_to_kev_vendors(period: Period = "all", min_n: int = Query(2, ge=1), conn=Depends(db)):
    return queries.time_to_kev_by_vendor(conn, since_for(period), min_n)


@app.get("/api/kev/recent", response_model=list[KevRow], tags=["landscape"])
def kev_recent(edge_only: bool = True, limit: int = Query(15, ge=1, le=200), conn=Depends(db)):
    return queries.recent_kev(conn, edge_only, limit)


@app.get("/api/dataset/summary", response_model=DatasetSummary, tags=["dataset"])
def dataset(conn=Depends(db)):
    return queries.dataset_summary(conn)


class LeaderboardRow(BaseModel):
    run_id: int
    model: str
    family: str
    created_at: str
    final: bool
    params: dict
    data: dict
    metrics: dict | None
    top_features: list[dict] | None
    vs_epss: dict | None = None


@app.get("/api/models/leaderboard", response_model=list[LeaderboardRow], tags=["models"])
def models_leaderboard(split: Literal["val", "test"] = "val", conn=Depends(db)):
    """Latest run of each model, graded on core edge, ranked by recall at a 10% review budget.
    The test split only has numbers after the one-time `edgewatch evaluate --final`."""
    from ..modeling.runner import leaderboard
    return leaderboard(conn, split)


class RollingView(BaseModel):
    report: dict | None = None        # per-fold and pooled metrics (edgewatch rolling run)
    selection: dict | None = None     # the rule's decision (edgewatch select)
    frozen: dict | None = None        # active / shadow runs (edgewatch freeze)
    final: dict | None = None         # one-time test result (edgewatch final)


@app.get("/api/models/rolling", response_model=RollingView, tags=["models"])
def models_rolling(conn=Depends(db)):
    """Week 4: rolling (walk-forward) evaluation, the selection decision, the frozen
    models and, once scored, the test result. Each part is null until its command runs."""
    import json
    from ..db import get_state
    load = lambda k: json.loads(get_state(conn, k) or "null")  # noqa: E731
    return {"report": load("rolling_report"), "selection": load("selection"),
            "frozen": load("frozen"), "final": load("final_scored")}


@app.get("/api/brief", tags=["production"])
def api_brief(days: int = Query(14, ge=1, le=180), conn=Depends(db)):
    """Live core edge CVEs from the last `days`, ranked by the frozen active model, with the
    shadow model's view, EPSS, the written brief and whether KEV has listed them since."""
    from .. import production
    return production.brief(conn, days)


@app.get("/api/live/scorecard", tags=["production"])
def api_scorecard(conn=Depends(db)):
    """Live accuracy of the active and shadow models vs EPSS/CVSS on closed 30-day windows."""
    from .. import production
    return production.scorecard(conn)


@app.get("/api/health/detail", tags=["system"])
def api_health_detail(conn=Depends(db)):
    """Pipeline jobs, data freshness, live coverage, drift and integrity checks, model change log."""
    from .. import health
    return health.health(conn)


class Report(BaseModel):
    kind: Literal["brief", "answer", "score", "other"]
    note: str = Field(min_length=5, max_length=2000)
    cve_id: str | None = Field(None, max_length=40)


@app.post("/api/feedback", tags=["system"], status_code=201)
def api_feedback(report: Report):
    """Report a wrong brief, chat answer or score; listed on System health until resolved."""
    from .. import feedback
    with connect() as conn:
        return {"id": feedback.add(conn, report.kind, report.note, report.cve_id)}


class Verdict(BaseModel):
    accurate: Literal["y", "n", ""]
    useful: int | None = Field(None, ge=1, le=5)
    notes: str = Field("", max_length=2000)


@app.get("/api/review", tags=["system"])
def api_review():
    """The brief spot-check sheet: each brief with its day-one facts, hindsight kept apart,
    the review so far, and a summary (accuracy with a 90% range, usefulness)."""
    from .. import review
    return review.sheet(settings.review_sheet)


@app.put("/api/review/{cve_id}", tags=["system"])
def api_review_save(cve_id: str, verdict: Verdict):
    """Record one human verdict in the sheet's REVIEW_ columns; returns the new summary."""
    from .. import review
    if not settings.review_sheet.exists():
        raise HTTPException(404, "no review sheet: run edgewatch explain --review first")
    try:
        review.record(settings.review_sheet, cve_id, verdict.accurate, verdict.useful, verdict.notes)
    except KeyError:
        raise HTTPException(404, f"{cve_id} is not in the review sheet")
    return review.summary(review.load(settings.review_sheet)[1])


@app.get("/api/weekly", tags=["production"])
def api_weekly(week: str | None = Query(None, pattern=r"^\d{4}-W\d{2}$"), conn=Depends(db)):
    """A stored weekly threat summary (the latest by default): the text, the facts it was written
    from, and its checks. `weeks` lists every stored week."""
    from ..intel import weekly
    return {"summary": weekly.get(conn, week), "weeks": weekly.weeks(conn)}


@app.get("/api/responsible", tags=["system"])
def api_responsible(conn=Depends(db)):
    """Responsible AI evidence from stored reports: misses and false alarms with reasons, subgroup
    gaps, calibration, monitoring checks, model change log, brief review, chat and judge checks."""
    from .. import rai
    return rai.page(conn)


# ------------------------------------------------------------ pages

NAV = [
    ("brief", "Today's brief", None),
    ("performance", "Model performance", None),
    ("landscape", "Threat landscape", None),
    ("health", "System health", None),
    ("weekly", "Weekly summary", None),
    ("review", "Brief review", None),
    ("responsible", "Responsible AI", None),
    ("ask", "Ask EdgeWatch", None),
]


@app.get("/", include_in_schema=False)
def index():
    return RedirectResponse("/brief")


@app.get("/landscape", response_class=HTMLResponse, include_in_schema=False)
def landscape_page(request: Request, conn=Depends(db)):
    lu = queries.last_updated(conn)
    return templates.TemplateResponse(request, "landscape.html", {
        "nav": NAV, "active": "landscape",
        "updated": lu["jobs"].get("kev"), "catalog": lu["kev_catalog_version"],
    })


@app.get("/performance", response_class=HTMLResponse, include_in_schema=False)
def performance_page(request: Request, conn=Depends(db)):
    lu = queries.last_updated(conn)
    return templates.TemplateResponse(request, "performance.html", {
        "nav": NAV, "active": "performance", "window": settings.primary_window,
        "updated": lu["jobs"].get("kev"), "catalog": lu["kev_catalog_version"],
    })


@app.get("/brief", response_class=HTMLResponse, include_in_schema=False)
def brief_page(request: Request, conn=Depends(db)):
    lu = queries.last_updated(conn)
    return templates.TemplateResponse(request, "brief.html", {
        "nav": NAV, "active": "brief", "window": settings.primary_window,
        "updated": lu["jobs"].get("kev"), "catalog": lu["kev_catalog_version"],
    })


@app.get("/health", response_class=HTMLResponse, include_in_schema=False)
def health_page(request: Request, conn=Depends(db)):
    lu = queries.last_updated(conn)
    return templates.TemplateResponse(request, "health.html", {
        "nav": NAV, "active": "health",
        "updated": lu["jobs"].get("kev"), "catalog": lu["kev_catalog_version"],
    })


@app.get("/weekly", response_class=HTMLResponse, include_in_schema=False)
def weekly_page(request: Request, conn=Depends(db)):
    lu = queries.last_updated(conn)
    return templates.TemplateResponse(request, "weekly.html", {
        "nav": NAV, "active": "weekly",
        "updated": lu["jobs"].get("kev"), "catalog": lu["kev_catalog_version"],
    })


@app.get("/responsible", response_class=HTMLResponse, include_in_schema=False)
def responsible_page(request: Request, conn=Depends(db)):
    lu = queries.last_updated(conn)
    return templates.TemplateResponse(request, "responsible.html", {
        "nav": NAV, "active": "responsible",
        "updated": lu["jobs"].get("kev"), "catalog": lu["kev_catalog_version"],
    })


@app.get("/review", response_class=HTMLResponse, include_in_schema=False)
def review_page(request: Request, conn=Depends(db)):
    lu = queries.last_updated(conn)
    return templates.TemplateResponse(request, "review.html", {
        "nav": NAV, "active": "review", "sheet": settings.review_sheet.name,
        "updated": lu["jobs"].get("kev"), "catalog": lu["kev_catalog_version"],
    })


# ------------------------------------------------------------ Ask EdgeWatch (Part 2)

@app.get("/api/cve/{cve_id}", tags=["production"])
def api_cve(cve_id: str):
    """Everything EdgeWatch knows about one CVE (the chat agent's get_cve tool)."""
    from ..chat import tools
    out = tools.get_cve(cve_id)
    if not out.get("found"):
        raise HTTPException(404, out.get("note", "not found"))
    return out


@app.get("/api/rag/chunk/{chunk_id:path}", tags=["chat"])
def api_chunk(chunk_id: str):
    """One indexed passage, as cited by Ask EdgeWatch."""
    from ..chat import rag
    c = rag.chunk(chunk_id)
    if not c:
        raise HTTPException(404, "passage not found")
    return c


@app.get("/api/chat/status", tags=["chat"])
def api_chat_status(conn=Depends(db)):
    """Is the chat assistant usable here (key, packages, index), and today's spend."""
    import importlib.util
    import json as _json
    import os
    from ..db import get_state
    pk = {m: importlib.util.find_spec(m) is not None for m in ("agents", "chatkit", "sentence_transformers")}
    idx = _json.loads(get_state(conn, "rag_index") or "null")
    spent = conn.execute("SELECT COALESCE(SUM(cost_usd), 0), COUNT(*) FROM chat_turns "
                         "WHERE substr(created_at, 1, 10) = ?", (date.today().isoformat(),)).fetchone()
    return {"api_key": bool(os.environ.get("OPENAI_API_KEY")), "packages": pk, "index": idx,
            "model": settings.chat_model, "escalation_model": settings.chat_model_escalation,
            "today": {"turns": spent[1], "cost_usd": round(spent[0], 4), "cap_usd": settings.chat_daily_usd_cap}}


@app.post("/chatkit", include_in_schema=False)
async def chatkit_endpoint(request: Request):
    from fastapi.responses import Response, StreamingResponse
    try:
        from chatkit.server import StreamingResult
        from ..chat.server import server
    except ImportError:
        raise HTTPException(503, "chat extras not installed: pip install -e '.[chat]'")
    result = await server().process(await request.body(), {"base": str(request.base_url).rstrip("/")})
    if isinstance(result, StreamingResult):
        return StreamingResponse(result, media_type="text/event-stream")
    return Response(content=result.json, media_type="application/json")


@app.get("/ask", response_class=HTMLResponse, include_in_schema=False)
def ask_page(request: Request, conn=Depends(db)):
    lu = queries.last_updated(conn)
    return templates.TemplateResponse(request, "ask.html", {
        "nav": NAV, "active": "ask", "model": settings.chat_model,
        "updated": lu["jobs"].get("kev"), "catalog": lu["kev_catalog_version"],
    })


@app.get("/cve/{cve_id}", response_class=HTMLResponse, include_in_schema=False)
def cve_page(request: Request, cve_id: str, conn=Depends(db)):
    lu = queries.last_updated(conn)
    return templates.TemplateResponse(request, "cve.html", {
        "nav": NAV, "active": None, "cve_id": cve_id.upper(),
        "updated": lu["jobs"].get("kev"), "catalog": lu["kev_catalog_version"],
    })


@app.get("/rag/chunk/{chunk_id:path}", response_class=HTMLResponse, include_in_schema=False)
def chunk_page(request: Request, chunk_id: str, conn=Depends(db)):
    from ..chat import rag
    c = rag.chunk(chunk_id)
    if not c:
        raise HTTPException(404, "passage not found")
    lu = queries.last_updated(conn)
    return templates.TemplateResponse(request, "chunk.html", {
        "nav": NAV, "active": None, "c": c,
        "updated": lu["jobs"].get("kev"), "catalog": lu["kev_catalog_version"],
    })


@app.get("/{page}", include_in_schema=False)
def coming_soon(page: str):
    for key, label, week in NAV:
        if key == page and week:
            raise HTTPException(404, f"{label} arrives in {week}.")
    raise HTTPException(404)
