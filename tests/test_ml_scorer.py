"""Tests for the ML scorer: load, predict, explain, and graceful absence."""

import os
import tempfile

import joblib
from sklearn.linear_model import LogisticRegression

from ml.features import FEATURE_NAMES, extract_features, features_to_vector
from modules.ml_scorer import MLScorer


def _tiny_bundle(path):
    """Train a trivial separable model and dump a ThreatLens bundle to ``path``."""
    benign = features_to_vector(extract_features("ok.com", "domain", {}))
    evil = features_to_vector(extract_features("evil.com", "domain", {
        "virustotal": {"malicious": 50, "total_engines": 70, "reputation": -60},
        "abuseipdb": {"abuse_confidence": 95, "total_reports": 100},
        "threatfox": {"threatfox_hit": True},
    }))
    X = [benign, evil] * 10
    y = [0, 1] * 10
    model = LogisticRegression(max_iter=500).fit(X, y)
    importances = sorted(
        zip(FEATURE_NAMES, (abs(c) for c in model.coef_[0])),
        key=lambda p: p[1], reverse=True)
    joblib.dump({"model": model, "features": FEATURE_NAMES,
                 "model_name": "LogisticRegression",
                 "feature_importances": [(f, float(v)) for f, v in importances]},
                path)


def test_missing_model_is_graceful():
    scorer = MLScorer(model_path=os.path.join(tempfile.gettempdir(), "nope_xyz.pkl"))
    assert scorer.available is False
    out = scorer.score("evil.com", "domain", {})
    assert out["available"] is False and "model not found" in out["reason"]


def test_predict_and_explain():
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "model.pkl")
        _tiny_bundle(path)
        scorer = MLScorer(model_path=path)
        assert scorer.available is True

        out = scorer.score("evil.com", "domain", {
            "virustotal": {"malicious": 48, "total_engines": 70, "reputation": -50},
            "abuseipdb": {"abuse_confidence": 90, "total_reports": 80},
            "threatfox": {"threatfox_hit": True},
        })
        assert out["available"] is True
        assert 0.0 <= out["ml_risk_probability"] <= 1.0
        assert out["ml_risk_probability"] > 0.5  # clearly malicious features
        assert out["ml_verdict"] in ("Suspicious", "Malicious")
        assert out["ml_model"] == "LogisticRegression"
        # Explainability: top factors present and well-formed.
        assert out["ml_top_factors"]
        top = out["ml_top_factors"][0]
        assert {"feature", "value", "weight", "contribution"} <= set(top)


def test_verdict_bands():
    assert MLScorer._verdict(0.1) == "Clean"
    assert MLScorer._verdict(0.3) == "Low"
    assert MLScorer._verdict(0.6) == "Suspicious"
    assert MLScorer._verdict(0.9) == "Malicious"
