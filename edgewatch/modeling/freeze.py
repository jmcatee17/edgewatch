"""Freeze the selected models: record the active and shadow runs with weight checksums.

    edgewatch freeze   record the winner (active) and runner-up (shadow) as specific model
                       runs, with checksums of their weights

Rolling-evaluation names map to production runs trained on the full train split
(`encoder-s0` -> `encoder-lr1e5`; combinations -> same-named ensembles, built if missing).
"""
from __future__ import annotations

import hashlib
import json
import logging

from .. import changelog
from ..config import ROOT, settings
from ..db import connect, get_state, set_state, utcnow
from .rolling import COMBOS

log = logging.getLogger(__name__)

# Rolling-evaluation name -> production model name (trained on the full train split).
# The production encoder ensemble (Week 3) averages four lr-1e-5 runs; rolling uses
# the same recipe with fewer seeds.
PRODUCTION = {"encoder-s0": "encoder-lr1e5", "encoder-s1": "encoder-lr1e5-s1", "encoder-s2": "encoder-lr1e5-s2"}


def _latest_run(conn, name: str) -> int | None:
    row = conn.execute("SELECT MAX(run_id) FROM model_runs WHERE model = ? AND label_days = ?",
                       (name, settings.primary_window)).fetchone()
    return row[0]


def _production_name(name: str) -> str:
    return PRODUCTION.get(name, name)


def _build_run(name: str, prod: str) -> int:
    """Train a missing baseline, or assemble a missing combination, on the train split."""
    from .baselines import BASELINES
    from .ensemble import EnsembleModel
    from .runner import fit_and_register, load_dataset
    if name in BASELINES:   # cheap, deterministic: train it on the full train split now
        log.info("no production run for %s yet: training it on the train split", name)
        model = BASELINES[name]()
    else:
        members = [_production_name(m) for m in COMBOS[name]]
        log.info("building %s from production runs of %s", prod, ", ".join(members))
        model = EnsembleModel(prod, members)
    df, info = load_dataset()
    return fit_and_register(model, df, info)["run_id"]


def _ensure_run(conn_ro, name: str) -> int:
    """Run id of the production model for `name`, building a missing combination
    from production members (scored on validation only)."""
    from .baselines import BASELINES
    prod = _production_name(name)
    rid = _latest_run(conn_ro, prod)
    if rid:
        return rid
    if name in BASELINES or name in COMBOS:
        return _build_run(name, prod)
    raise RuntimeError(f"no production run for {name!r} (expected a model_runs entry named {prod!r}); "
                       f"train it on the full train split first")


def _members(conn, run_id: int) -> list[int] | None:
    """Member run ids of an ensemble run; None for any other run."""
    row = conn.execute("SELECT family, params FROM model_runs WHERE run_id = ?", (run_id,)).fetchone()
    if not row or row["family"] != "ensemble":
        return None
    return [int(rid) for rid in json.loads(row["params"])["members"].values()]


def leaves(conn, run_id: int) -> list[int]:
    """The trained runs underneath a run (itself, unless it's an ensemble)."""
    members = _members(conn, run_id)
    if members is None:
        return [run_id]
    out = []
    for rid in members:
        out += [x for x in leaves(conn, rid) if x not in out]
    return out


def descendants(conn, run_ids: list[int]) -> list[int]:
    """Every run underneath the given runs, intermediate ensembles included."""
    out, stack = [], list(run_ids)
    while stack:
        for rid in _members(conn, stack.pop()) or []:
            if rid not in out:
                out.append(rid)
                stack.append(rid)
    return out


def _sha256(files) -> str:
    h = hashlib.sha256()
    for w in files:
        with open(w, "rb") as f:
            for chunk in iter(lambda: f.read(1 << 20), b""):
                h.update(chunk)
    return h.hexdigest()


def _fingerprint(conn, run_id: int) -> dict:
    row = conn.execute("SELECT run_id, model, family FROM model_runs WHERE run_id = ?", (run_id,)).fetchone()
    out = {"run_id": run_id, "model": row["model"], "family": row["family"]}
    path = ROOT / "models" / f"{row['model']}-run{run_id}"
    weights = sorted(path.glob("*.safetensors")) if path.is_dir() else []
    if weights:
        out["path"], out["sha256"] = str(path.relative_to(ROOT)), _sha256(weights)
    elif row["family"] in ("encoder", "llm"):
        raise RuntimeError(f"weights for run #{run_id} not found in {path}")
    return out


def _prior_selection(force: bool, promotion: dict | None) -> dict | None:
    """The stored selection, after checking that freezing is still allowed."""
    with connect(readonly=True) as conn:
        if get_state(conn, "final_scored") and not force and not promotion:
            raise RuntimeError("the test split was already scored for the frozen models; "
                               "re-freezing now would make the test result meaningless (use --force to override)")
        return json.loads(get_state(conn, "selection") or "null")


def _role(conn, rolling_name: str, run_id: int) -> dict:
    return {"rolling_name": rolling_name, "model": _production_name(rolling_name), "run_id": run_id,
            "leaves": [_fingerprint(conn, r) for r in leaves(conn, run_id)]}


def _choices(active: str | None, shadow: str | None, decision: dict | None) -> tuple[str, str | None]:
    if not (active and shadow) and not decision:
        raise RuntimeError("no selection yet: run `edgewatch select` (or pass --active and --shadow)")
    return active or decision["active"], shadow or decision["shadow"]


def _run_ids(active: str, shadow: str | None) -> tuple[int, int | None]:
    # Separate connections: building a missing run writes to the database in between.
    with connect(readonly=True) as conn:
        a_id = _ensure_run(conn, active)
    with connect(readonly=True) as conn:
        s_id = _ensure_run(conn, shadow) if shadow else None
    return a_id, s_id


def freeze(active: str | None = None, shadow: str | None = None, force: bool = False,
           _promotion: dict | None = None) -> dict:
    decision = _prior_selection(force, _promotion)
    active, shadow = _choices(active, shadow, decision)
    a_id, s_id = _run_ids(active, shadow)
    overridden = bool(not _promotion and decision
                      and (active != decision["active"] or shadow != decision["shadow"]))
    with connect(readonly=True) as conn:
        frozen = {
            "frozen_at": utcnow(), "rule": "paired",
            "active": _role(conn, active, a_id),
            "shadow": s_id and _role(conn, shadow, s_id),
            "references": {n: _latest_run(conn, n) for n in ("epss", "cvss")},
            "overridden": overridden,
            "promotion": _promotion,
            "selection_reasons": (decision or {}).get("reasons"),
        }
    with connect() as conn:
        set_state(conn, "frozen", json.dumps(frozen))
        changelog.record(conn, frozen)
    return frozen


def verify_frozen(conn) -> list[str]:
    """Problems with the frozen weights on disk (empty list = all checksums match)."""
    frozen = json.loads(get_state(conn, "frozen") or "null")
    if not frozen:
        return ["nothing frozen"]
    return [f"{role}: weights of run #{leaf['run_id']} changed since freezing"
            for role in ("active", "shadow")
            for leaf in (frozen.get(role) or {}).get("leaves", [])
            if "sha256" in leaf and _fingerprint(conn, leaf["run_id"]).get("sha256") != leaf["sha256"]]
