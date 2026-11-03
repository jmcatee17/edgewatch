"""CVSS base scores computed from a vector string (v3.0/3.1 and v2).

Snapshots store the vector as it stood on publication day, not the score, so
the score is recomputed here from the official formulas.
"""
from __future__ import annotations

import math

_V3 = {
    "AV": {"N": 0.85, "A": 0.62, "L": 0.55, "P": 0.2},
    "AC": {"L": 0.77, "H": 0.44},
    "UI": {"N": 0.85, "R": 0.62},
    "CIA": {"H": 0.56, "L": 0.22, "N": 0.0},
}
_V3_PR = {"U": {"N": 0.85, "L": 0.62, "H": 0.27}, "C": {"N": 0.85, "L": 0.68, "H": 0.5}}


def parse_vector(vector) -> dict[str, str]:
    """'CVSS:3.1/AV:N/AC:L/...' -> {'AV': 'N', 'AC': 'L', ...}"""
    out: dict[str, str] = {}
    for part in (vector if isinstance(vector, str) else "").split("/"):
        if ":" in part and not part.startswith("CVSS"):
            k, v = part.split(":", 1)
            out[k] = v
    return out


def _roundup(x: float) -> float:
    """CVSS 3.1 Roundup: smallest one-decimal number >= x (floating-point safe)."""
    i = round(x * 100000)
    return i / 100000.0 if i % 10000 == 0 else (math.floor(i / 10000) + 1) / 10.0


def score_v3(vector: str) -> float | None:
    m = parse_vector(vector)
    try:
        scope = m["S"]
        iss = 1 - ((1 - _V3["CIA"][m["C"]]) * (1 - _V3["CIA"][m["I"]]) * (1 - _V3["CIA"][m["A"]]))
        impact = 6.42 * iss if scope == "U" else 7.52 * (iss - 0.029) - 3.25 * (iss - 0.02) ** 15
        expl = 8.22 * _V3["AV"][m["AV"]] * _V3["AC"][m["AC"]] * _V3_PR[scope][m["PR"]] * _V3["UI"][m["UI"]]
    except KeyError:
        return None
    if impact <= 0:
        return 0.0
    total = impact + expl if scope == "U" else 1.08 * (impact + expl)
    return _roundup(min(total, 10))


def score_v2(vector: str) -> float | None:
    m = parse_vector(vector)
    try:
        av = {"L": 0.395, "A": 0.646, "N": 1.0}[m["AV"]]
        ac = {"H": 0.35, "M": 0.61, "L": 0.71}[m["AC"]]
        au = {"M": 0.45, "S": 0.56, "N": 0.704}[m["Au"]]
        cia = [{"N": 0.0, "P": 0.275, "C": 0.660}[m[k]] for k in ("C", "I", "A")]
    except KeyError:
        return None
    impact = 10.41 * (1 - (1 - cia[0]) * (1 - cia[1]) * (1 - cia[2]))
    expl = 20 * av * ac * au
    f = 0 if impact == 0 else 1.176
    return round(((0.6 * impact) + (0.4 * expl) - 1.5) * f, 1)


def base_score(vector, version) -> float | None:
    # Missing values arrive from pandas as NaN (a float), not None.
    vector = vector if isinstance(vector, str) and vector else None
    version = version if isinstance(version, str) else None
    if not vector:
        return None
    if (version or "").startswith("3") or vector.startswith("CVSS:3"):
        return score_v3(vector)
    if version in ("2", "2.0") or vector.startswith("AV:"):
        return score_v2(vector)
    return None  # v4.0: no closed-form here; caller falls back to the stored score
