"""The three baselines every text model has to beat.

Each baseline exposes the same interface the Week 3 models will use:
    fit(train_df) -> self        (no-op for CVSS / EPSS)
    score(df) -> np.ndarray      (higher = more likely exploited)
    probabilistic: bool          (scores are probabilities, so calibration is graded)
"""
from __future__ import annotations

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier

from .features import FeatureBuilder


class CVSSBaseline:
    """Patch-the-criticals-first: rank by CVSS base score as of publication."""
    name, family, probabilistic = "cvss", "baseline", False
    params: dict = {"source": "publication-day vector, current score if no vector"}

    def fit(self, train: pd.DataFrame) -> "CVSSBaseline":
        return self

    def score(self, df: pd.DataFrame) -> np.ndarray:
        return df["cvss_day1"].astype(float).to_numpy()


class EPSSBaseline:
    """FIRST's EPSS on the first day it scored the CVE (publication + 1..7 days).

    Slightly generous to EPSS: it may have up to a week more information than our
    models, which see publication + 1 day. CVEs EPSS never scored rank last.
    """
    name, family, probabilistic = "epss", "baseline", True
    params: dict = {"source": "EPSS at publication + 1..7 days"}

    def fit(self, train: pd.DataFrame) -> "EPSSBaseline":
        return self

    def score(self, df: pd.DataFrame) -> np.ndarray:
        return df["epss"].astype(float).to_numpy()


class TabularBaseline:
    """Gradient boosting on structured day-one facts (see features.py).

    Trained on ALL CVEs in the modeling sample with their sample weights, so the
    learned probabilities reflect the real (un-sampled) exploitation rate.
    Settings are fixed, not tuned on validation, to keep validation numbers honest.
    """
    name, family, probabilistic = "tabular", "baseline", True

    def __init__(self, seed: int = 0):
        self.params = {"model": "HistGradientBoostingClassifier", "max_iter": 300, "learning_rate": 0.05,
                       "max_leaf_nodes": 15, "min_samples_leaf": 40, "l2_regularization": 1.0, "seed": seed}
        self.features = FeatureBuilder()
        self.clf = HistGradientBoostingClassifier(
            max_iter=300, learning_rate=0.05, max_leaf_nodes=15, min_samples_leaf=40,
            l2_regularization=1.0, early_stopping=False, random_state=seed)

    def fit(self, train: pd.DataFrame) -> "TabularBaseline":
        train = train[train["label"].notna()]
        X = self.features.fit(train).transform(train)
        self.clf.fit(X, train["label"].astype(int), sample_weight=train["sample_weight"].astype(float))
        return self

    def score(self, df: pd.DataFrame) -> np.ndarray:
        return self.clf.predict_proba(self.features.transform(df))[:, 1]

    def top_features(self, df: pd.DataFrame, n: int = 12) -> list[dict]:
        """Permutation importance on core edge rows (what the model leans on)."""
        from sklearn.inspection import permutation_importance
        g = df[(df["segment"] == "core") & df["label"].notna()]
        if g["label"].sum() == 0:
            return []
        r = permutation_importance(self.clf, self.features.transform(g), g["label"].astype(int),
                                   scoring="average_precision", n_repeats=5, random_state=0)
        order = np.argsort(-r.importances_mean)[:n]
        cols = self.features.columns
        return [{"feature": cols[i], "importance": float(r.importances_mean[i])} for i in order]


# ------------------------------------------------------------------ Week 4 candidates
# Pre-registered 2026-11-08, from the error analysis, BEFORE scoring them on any fold:
#   tab-epss   the tabular model plus EPSS and the publication-context features
#   lr-small   a small, regularized logistic regression on the strongest signals
# (plus their rank-average with the encoder ensemble, in rolling.COMBOS).
# Settings are fixed here and not tuned on the folds.

def _logit(p: pd.Series) -> np.ndarray:
    p = p.astype(float).clip(1e-5, 1 - 1e-5)
    return np.log(p / (1 - p)).to_numpy()


def context_features(df: pd.DataFrame) -> pd.DataFrame:
    """EPSS and how the CVE was published (alone or in a vendor bundle; auth bypass)."""
    f = pd.DataFrame(index=df.index)
    f["epss_logit"] = np.where(df["epss"].notna(), _logit(df["epss"].fillna(0.5)), np.nan)
    f["epss_missing"] = df["epss"].isna().astype(int)
    f["sib_vendor_log"] = np.log1p(df["sib_vendor_n"].astype(float))
    f["sib_auth_bypass_log"] = np.log1p(df["sib_auth_bypass_n"].astype(float))
    f["self_auth_bypass"] = df["self_auth_bypass"].astype(int)
    return f


class TabularEPSS(TabularBaseline):
    """Candidate C1: TabularBaseline's 85 features + EPSS + publication context.
    Gradient boosting handles a missing EPSS natively (no forced bottom rank)."""
    name, family, probabilistic = "tab-epss", "tabular", True

    def fit(self, train: pd.DataFrame) -> "TabularEPSS":
        train = train[train["label"].notna()]
        self.features.fit(train)
        self.clf.fit(self._X(train), train["label"].astype(int), sample_weight=train["sample_weight"].astype(float))
        return self

    def _X(self, df: pd.DataFrame) -> pd.DataFrame:
        return pd.concat([self.features.transform(df), context_features(df)], axis=1)

    def score(self, df: pd.DataFrame) -> np.ndarray:
        return self.clf.predict_proba(self._X(df))[:, 1]


class SmallLogit:
    """Candidate C2: L2 logistic regression on 12 hand-picked day-one signals.
    Few parameters, so it can't memorize ~280 positives. Missing EPSS is filled
    with the training median (plus a flag), not ranked last."""
    name, family, probabilistic = "lr-small", "logit", True
    COLS = ["epss_logit", "epss_missing", "sib_vendor_log", "sib_x_core", "self_auth_bypass", "net_noauth",
            "cvss10", "vendor_kev_365d_log", "seg_core", "kw_rce", "kw_memory", "kw_cmd_injection"]

    def __init__(self, C: float = 0.3):
        from sklearn.linear_model import LogisticRegression
        self.params = {"model": "LogisticRegression", "C": C, "features": self.COLS, "standardized": True}
        self.clf = LogisticRegression(C=C, max_iter=2000)
        self.fill: dict = {}

    def _X(self, df: pd.DataFrame) -> pd.DataFrame:
        from .cvss import parse_vector
        from .features import _KW
        c = context_features(df)
        parsed = [parse_vector(v) for v in df["cvss_vector"]]
        f = pd.DataFrame(index=df.index)
        f["epss_logit"], f["epss_missing"] = c["epss_logit"], c["epss_missing"]
        f["sib_vendor_log"], f["self_auth_bypass"] = c["sib_vendor_log"], c["self_auth_bypass"]
        f["seg_core"] = (df["segment"] == "core").astype(int)
        f["sib_x_core"] = f["sib_vendor_log"] * f["seg_core"]
        f["net_noauth"] = [int(p.get("AV") == "N" and p.get("PR") == "N") for p in parsed]
        f["cvss10"] = df["cvss_day1"].astype(float) / 10
        f["vendor_kev_365d_log"] = np.log1p(df["vendor_prior_kev_365d"].astype(float))
        for k in ("kw_rce", "kw_memory", "kw_cmd_injection"):
            f[k] = [int(bool(_KW[k].search(d or ""))) for d in df["description"]]
        return f[self.COLS]

    def fit(self, train: pd.DataFrame) -> "SmallLogit":
        train = train[train["label"].notna()]
        X = self._X(train)
        self.fill = {c: float(X[c].median()) for c in ("epss_logit", "cvss10")}
        X = X.fillna(self.fill)
        self.mu, self.sd = X.mean(), X.std().replace(0, 1)
        self.clf.fit((X - self.mu) / self.sd, train["label"].astype(int), sample_weight=train["sample_weight"].astype(float))
        self.params["coef"] = dict(zip(self.COLS, np.round(self.clf.coef_[0], 3).tolist()))
        return self

    def score(self, df: pd.DataFrame) -> np.ndarray:
        X = self._X(df).fillna(self.fill)
        return self.clf.predict_proba((X - self.mu) / self.sd)[:, 1]


BASELINES = {"cvss": CVSSBaseline, "epss": EPSSBaseline, "tabular": TabularBaseline,
             "tab-epss": TabularEPSS, "lr-small": SmallLogit}
