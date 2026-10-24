"""
ml.py — the two-stage ML: an anomaly detector and an attack classifier.

Stage 1, DETECT: an Isolation Forest trained on BENIGN per-IP feature vectors only. Anything
that looks unlike normal traffic gets a high anomaly score. It needs no attack examples, so it
can flag attack styles nobody labelled — but "unusual" is not the same as "malicious" (a long
admin session is unusual too).

Stage 2, DECIDE: a Random Forest trained on LABELLED benign and attack vectors. For an IP the
detector has flagged, it estimates P(attack). The responder blocks only when P(attack) reaches
the block threshold, which is calibrated on a separate validation set (see ml_train.py).

Trained on the desktop; the model file is loaded read-only at score time. sklearn is needed
to TRAIN and to SCORE, but NOT to extract features. On a machine without sklearn (the victim
runs Python 3.14), load() returns None and the pipeline simply runs rules-only.
"""

import os

from features import FEATURE_LABELS, FEATURE_NAMES, extract

MODEL_VERSION = 2
_LOADABLE = (1, 2)   # version 1 files have no classifier: detection only, AI never blocks


def _require_sklearn():
    try:
        import numpy  # noqa: F401
        import sklearn  # noqa: F401
        return True
    except ImportError:
        return False


class Model:
    """Wraps a fitted scaler + IsolationForest (detector) and, optionally, a fitted classifier
    with its calibrated block threshold (decider)."""

    def __init__(self, scaler, forest, threshold, feature_names, meta=None, classifier=None, block_prob=None):
        self.scaler = scaler
        self.forest = forest
        self.threshold = threshold
        self.feature_names = tuple(feature_names)
        self.meta = meta or {}
        self.classifier = classifier
        self.block_prob = block_prob

    def attack_probability(self, events):
        """P(attack) from the classifier, or None if this model has no classifier."""
        if self.classifier is None:
            return None
        return float(self.classifier.predict_proba([extract(events)])[0][1])

    def attack_probabilities(self, vectors):
        return [float(p[1]) for p in self.classifier.predict_proba(vectors)]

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

    def explain(self, events, top=3):
        """Which features of this IP's behaviour are furthest from normal (benign) traffic.

        Uses the scaler fitted on benign data: z = (value - benign mean) / benign std, so each
        factor says how many "normal spreads" away this IP is. Returns up to `top` dicts
        {feature, label, value, typical, z}, largest |z| first. Deterministic and model-derived,
        so it is safe to show and to hand to the LLM (no attacker-controlled text)."""
        values = extract(events)
        factors = []
        for name, v, mean, scale in zip(self.feature_names, values, self.scaler.mean_, self.scaler.scale_):
            z = (v - mean) / scale if scale else 0.0
            if abs(z) >= 1.0:
                factors.append({"feature": name, "label": FEATURE_LABELS.get(name, name),
                                "value": round(float(v), 2), "typical": round(float(mean), 2),
                                "z": round(float(z), 1)})
        factors.sort(key=lambda f: -abs(f["z"]))
        return factors[:top]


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


def train_classifier(vectors, labels, seed=0):
    """Supervised decider: Random Forest on labelled vectors (1 = attack). class_weight balances
    the classes so neither dominates; min_samples_leaf smooths the probabilities."""
    from sklearn.ensemble import RandomForestClassifier
    return RandomForestClassifier(n_estimators=200, min_samples_leaf=2, class_weight="balanced",
                                  random_state=seed).fit(vectors, labels)


def calibrate_block_prob(benign_probs, margin=0.05, floor=0.5, ceiling=0.95):
    """Block threshold = highest P(attack) seen on VALIDATION benign traffic, plus a margin, kept
    within [floor, ceiling]. Calibrated on data the classifier did not train on, so the
    "never block normal users" property is measured, not assumed."""
    worst = max(benign_probs) if benign_probs else 0.0
    return round(min(ceiling, max(floor, worst + margin)), 3)


def save(model, path):
    import joblib
    os.makedirs(os.path.dirname(os.path.abspath(path)), exist_ok=True)
    joblib.dump({"version": MODEL_VERSION, "scaler": model.scaler, "forest": model.forest,
                 "threshold": model.threshold, "feature_names": list(model.feature_names),
                 "meta": model.meta, "classifier": model.classifier, "block_prob": model.block_prob}, path)


def load(path):
    """Return a Model, or None if the file is absent or sklearn is unavailable."""
    if not _require_sklearn() or not os.path.exists(path):
        return None
    try:
        import joblib
        d = joblib.load(path)
        if d.get("version") not in _LOADABLE or tuple(d["feature_names"]) != FEATURE_NAMES:
            return None
        return Model(d["scaler"], d["forest"], d["threshold"], d["feature_names"], d.get("meta"),
                     d.get("classifier"), d.get("block_prob"))
    except Exception:
        return None
