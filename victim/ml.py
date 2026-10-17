"""
ml.py — the anomaly scorer (advisory only; it never decides a block).

An Isolation Forest trained on BENIGN per-IP feature vectors. Anything that looks unlike
normal traffic gets a high anomaly score. Trained on the desktop; the model file is loaded
read-only at score time.

sklearn is needed to TRAIN and to SCORE, but NOT to extract features. On a machine without
sklearn (the victim runs Python 3.14), load() returns None and the pipeline simply runs
without ML — the score is advisory, so nothing else is affected.
"""

import os

from features import FEATURE_NAMES, extract

MODEL_VERSION = 1


def _require_sklearn():
    try:
        import numpy  # noqa: F401
        import sklearn  # noqa: F401
        return True
    except ImportError:
        return False


class Model:
    """Wraps a fitted scaler + IsolationForest and the threshold chosen on labelled data."""

    def __init__(self, scaler, forest, threshold, feature_names, meta=None):
        self.scaler = scaler
        self.forest = forest
        self.threshold = threshold
        self.feature_names = tuple(feature_names)
        self.meta = meta or {}

    def _raw(self, vectors):
        import numpy as np
        x = self.scaler.transform(np.asarray(vectors, dtype=float))
        # decision_function: higher = more normal. Flip so higher = more anomalous.
        return [-v for v in self.forest.decision_function(x)]

    def score(self, events):
        """Return (risk, is_anomaly). risk is 0..1 for display (0.5 at the decision threshold),
        rising with suspicion; is_anomaly is the raw-score decision."""
        import math
        raw = self._raw([extract(events)])[0]
        risk = 1.0 / (1.0 + math.exp(-25.0 * (raw - self.threshold)))
        return float(risk), bool(raw >= self.threshold)

    def score_vectors(self, vectors):
        return self._raw(vectors)


def train(benign_vectors, threshold_percentile=95, contamination=0.02, seed=0, meta=None):
    """Fit on benign feature vectors only. The threshold is the Nth percentile of benign
    anomaly scores, so about (100 - percentile)% of benign traffic is the tolerated noise."""
    import numpy as np
    from sklearn.ensemble import IsolationForest
    from sklearn.preprocessing import StandardScaler

    x = np.asarray(benign_vectors, dtype=float)
    scaler = StandardScaler().fit(x)
    forest = IsolationForest(n_estimators=200, contamination=contamination,
                             random_state=seed).fit(scaler.transform(x))
    model = Model(scaler, forest, threshold=0.0, feature_names=FEATURE_NAMES, meta=meta)
    benign_raw = model._raw(benign_vectors)
    model.threshold = float(np.percentile(benign_raw, threshold_percentile))
    return model


def save(model, path):
    import joblib
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    joblib.dump({"version": MODEL_VERSION, "scaler": model.scaler, "forest": model.forest,
                 "threshold": model.threshold, "feature_names": list(model.feature_names),
                 "meta": model.meta}, path)


def load(path):
    """Return a Model, or None if the file is absent or sklearn is unavailable."""
    if not _require_sklearn() or not os.path.exists(path):
        return None
    try:
        import joblib
        d = joblib.load(path)
        if d.get("version") != MODEL_VERSION or tuple(d["feature_names"]) != FEATURE_NAMES:
            return None
        return Model(d["scaler"], d["forest"], d["threshold"], d["feature_names"], d.get("meta"))
    except Exception:
        return None
