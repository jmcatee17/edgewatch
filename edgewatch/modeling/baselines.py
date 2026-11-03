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


BASELINES = {"cvss": CVSSBaseline, "epss": EPSSBaseline, "tabular": TabularBaseline}
