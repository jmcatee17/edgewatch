"""Settings, read from environment variables (or a .env file in the project root)."""
from __future__ import annotations

import os
from dataclasses import dataclass
from datetime import date
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def _load_dotenv() -> None:
    env = ROOT / ".env"
    if not env.exists():
        return
    for line in env.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#") and "=" in line:
            k, v = line.split("=", 1)
            os.environ.setdefault(k.strip(), v.strip().strip('"').strip("'"))


_load_dotenv()


JUDGE_MODES = {"off": "off", "0": "off", "after": "after", "before": "before", "1": "before"}


def _judge_mode() -> str:
    """off; after: note under an answer already shown; before: check first, rewrite once (slower)."""
    return JUDGE_MODES.get(os.environ.get("EDGEWATCH_CHAT_JUDGE", "after").strip().lower(), "after")


def _date(name: str, default: str) -> date:
    return date.fromisoformat(os.environ.get(name, default))


@dataclass(frozen=True)
class Settings:
    db_path: Path = Path(os.environ.get("EDGEWATCH_DB", ROOT / "data" / "edgewatch.db"))
    nvd_api_key: str | None = os.environ.get("NVD_API_KEY") or None
    user_agent: str = os.environ.get("EDGEWATCH_USER_AGENT", "edgewatch/0.1 (research project)")

    # KEV launched 2021-11-03 seeded with ~290 older CVEs. Only CVEs published
    # after launch get labels, so the seed list can't leak into training.
    kev_launch: date = _date("EDGEWATCH_KEV_LAUNCH", "2021-11-03")
    nvd_backfill_start: date = _date("EDGEWATCH_BACKFILL_START", "2021-11-01")

    # Label windows (days from publication to KEV addition) to compare in Week 1.
    label_windows: tuple[int, ...] = (30, 60, 90)
    # The label the model is trained and graded on (the others stay for comparison).
    primary_window: int = int(os.environ.get("EDGEWATCH_PRIMARY_WINDOW", "30"))

    # Modeling sample: every core-edge CVE and every exploited CVE, plus this share
    # of everything else (chosen by a stable hash, so re-runs pick the same CVEs).
    # Sampled rows carry weight 1/rate so metrics and training can undo the sampling.
    neg_sample_rate: float = float(os.environ.get("EDGEWATCH_NEG_SAMPLE_RATE", "0.09"))

    # The model sees each CVE as it looked this many days after publication.
    snapshot_grace_days: int = int(os.environ.get("EDGEWATCH_SNAPSHOT_GRACE_DAYS", "1"))

    # Time-based splits (by publication date). Never split randomly.
    train_end: date = _date("EDGEWATCH_TRAIN_END", "2024-12-31")
    val_end: date = _date("EDGEWATCH_VAL_END", "2025-06-30")
    test_end: date = _date("EDGEWATCH_TEST_END", "2026-06-30")

    # Ask EdgeWatch (Part 2 chat assistant). The key itself is read by the OpenAI SDK.
    chat_model: str = os.environ.get("EDGEWATCH_CHAT_MODEL", "gpt-6-luna")
    chat_model_escalation: str = os.environ.get("EDGEWATCH_CHAT_MODEL_ESCALATION", "gpt-6.1-sol")
    chat_max_turns: int = int(os.environ.get("EDGEWATCH_CHAT_MAX_TURNS", "8"))
    chat_daily_usd_cap: float = float(os.environ.get("EDGEWATCH_CHAT_DAILY_USD_CAP", "5"))
    chat_retention_days: int = int(os.environ.get("EDGEWATCH_CHAT_RETENTION_DAYS", "90"))
    # Second check on answers: a model compares each answer with the tool outputs (chat/judge.py).
    chat_judge: str = _judge_mode()
    chat_judge_model: str = os.environ.get("EDGEWATCH_CHAT_JUDGE_MODEL", os.environ.get("EDGEWATCH_CHAT_MODEL", "gpt-6-luna"))
    # The brief spot-check sheet the Review page fills (written by `edgewatch explain --review`).
    review_sheet: Path = Path(os.environ.get("EDGEWATCH_REVIEW_SHEET", ROOT / "data" / "explanations_review_v3.csv"))
    embed_model: str = os.environ.get("EDGEWATCH_EMBED_MODEL", "thenlper/gte-large")
    advisory_delay_s: float = float(os.environ.get("EDGEWATCH_ADVISORY_DELAY_S", "2"))


settings = Settings()
