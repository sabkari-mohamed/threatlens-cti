"""Optional ML risk scorer.

Loads a scikit-learn model trained by ``ml/train.py`` and predicts a risk
probability (0-1) from the same features used at training time. If the model
file is missing, the scorer degrades gracefully and tells the user to run the
trainer first — it never crashes the run.
"""

from __future__ import annotations

import os
from typing import Any, Dict, List, Optional

try:
    import joblib
except Exception:  # pragma: no cover - optional dependency
    joblib = None

from ml.features import FEATURE_NAMES, extract_features, features_to_vector

DEFAULT_MODEL_PATH = os.path.join(os.path.dirname(os.path.dirname(__file__)),
                                  "ml", "model.pkl")


class MLScorer:
    """Score IOC risk with a trained scikit-learn classifier."""

    def __init__(self, model_path: str = DEFAULT_MODEL_PATH) -> None:
        """:param model_path: path to the joblib-saved model bundle."""
        self.model_path = model_path
        self.model = None
        self.feature_names = FEATURE_NAMES
        self.importances: Dict[str, float] = {}
        self.model_name: Optional[str] = None
        self.load_error: Optional[str] = None
        self._load()

    def _load(self) -> None:
        """Load the model bundle; record (not raise) any failure."""
        if joblib is None:
            self.load_error = "joblib not installed"
            return
        if not os.path.isfile(self.model_path):
            self.load_error = (
                f"model not found at {self.model_path} — run "
                f"`python threatlens.py --train` first")
            return
        try:
            bundle = joblib.load(self.model_path)
        except Exception as exc:
            self.load_error = f"failed to load model: {exc}"
            return
        # Support both a bare estimator and a {'model', 'features'} bundle.
        if isinstance(bundle, dict):
            self.model = bundle.get("model")
            self.feature_names = bundle.get("features", FEATURE_NAMES)
            self.importances = dict(bundle.get("feature_importances", []) or [])
            self.model_name = bundle.get("model_name")
        else:
            self.model = bundle
            self.importances = {}
            self.model_name = type(bundle).__name__

    @property
    def available(self) -> bool:
        """Whether a usable model is loaded."""
        return self.model is not None

    def score(self, ioc: str, ioc_type: str,
              enrichment: Dict[str, Any]) -> Dict[str, Any]:
        """Predict risk probability for one IOC.

        :returns: dict with ``available`` and, on success,
            ``ml_risk_probability`` (0-1) and ``ml_verdict``. On failure,
            ``available=False`` and a ``reason``.
        """
        if not self.available:
            return {"available": False, "reason": self.load_error}

        feats = extract_features(ioc, ioc_type, enrichment)
        vector = [feats.get(name, 0.0) for name in self.feature_names] \
            if self.feature_names else features_to_vector(feats)

        try:
            proba = self._predict_proba(vector)
        except Exception as exc:
            return {"available": False, "reason": f"prediction failed: {exc}"}

        return {
            "available": True,
            "ml_risk_probability": round(float(proba), 4),
            "ml_verdict": self._verdict(proba),
            "ml_model": self.model_name,
            "ml_top_factors": self._top_factors(feats),
            "features": feats,
        }

    def _top_factors(self, feats: Dict[str, float], top: int = 3
                     ) -> List[Dict[str, Any]]:
        """Explain a prediction: the elevated features that matter most.

        Ranks each non-zero feature by ``global_importance * value`` so the
        analyst sees *which signals drove this score*, not just a number.
        """
        if not self.importances:
            return []
        scored = []
        for name, value in feats.items():
            if value and self.importances.get(name):
                scored.append({
                    "feature": name,
                    "value": round(float(value), 4),
                    "weight": round(float(self.importances[name]), 4),
                    "contribution": round(float(value) * float(self.importances[name]), 4),
                })
        scored.sort(key=lambda d: d["contribution"], reverse=True)
        return scored[:top]

    def _predict_proba(self, vector: list) -> float:
        """Return P(malicious) for a single feature vector."""
        X = [vector]
        if hasattr(self.model, "predict_proba"):
            classes = list(getattr(self.model, "classes_", [0, 1]))
            proba_row = self.model.predict_proba(X)[0]
            if 1 in classes:
                return float(proba_row[classes.index(1)])
            return float(proba_row[-1])
        # Fallback for estimators without predict_proba.
        return float(self.model.predict(X)[0])

    @staticmethod
    def _verdict(proba: float) -> str:
        """Coarse label for an ML probability (mirrors rule-based bands)."""
        if proba >= 0.75:
            return "Malicious"
        if proba >= 0.50:
            return "Suspicious"
        if proba >= 0.25:
            return "Low"
        return "Clean"
