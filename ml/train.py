"""Train the ThreatLens IOC risk model end-to-end, offline.

This script SHIPS a synthetic, clearly-labeled demo dataset generator so it
runs with zero external data. It trains a RandomForest and a LogisticRegression,
compares them on a held-out test split, prints metrics + a confusion matrix,
and saves the better model to ``ml/model.pkl`` as a bundle that records the
feature order.

    python ml/train.py            # train on synthetic demo data
    python ml/train.py --samples 4000 --seed 7

.. warning::
   The bundled dataset is SYNTHETIC / DEMO data, generated for reproducibility.
   It demonstrates the ML pipeline; it is NOT a real labeled threat corpus.
   Retrain on real labeled enrichment for production use.
"""

from __future__ import annotations

import argparse
import os
import random
import sys
from typing import List, Optional, Tuple

# Allow running both as `python ml/train.py` and `python -m ml.train`.
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import datetime as _dt  # noqa: E402
import json  # noqa: E402

import joblib  # noqa: E402
import numpy as np  # noqa: E402
from rich.console import Console  # noqa: E402
from rich.table import Table  # noqa: E402
from sklearn.ensemble import RandomForestClassifier  # noqa: E402
from sklearn.linear_model import LogisticRegression  # noqa: E402
from sklearn.metrics import (  # noqa: E402
    accuracy_score, average_precision_score, confusion_matrix, f1_score,
    precision_score, recall_score, roc_auc_score,
)
from sklearn.model_selection import cross_val_score, train_test_split  # noqa: E402
from sklearn.pipeline import make_pipeline  # noqa: E402
from sklearn.preprocessing import StandardScaler  # noqa: E402

from ml.features import (FEATURE_NAMES, features_to_vector,  # noqa: E402
                         shannon_entropy)

# UTF-8 console so rich box-drawing / em-dashes render on Windows cp1252 terminals.
for _stream in (sys.stdout, sys.stderr):
    try:
        _stream.reconfigure(encoding="utf-8")
    except (AttributeError, ValueError):
        pass

console = Console()
MODEL_PATH = os.path.join(os.path.dirname(os.path.abspath(__file__)), "model.pkl")


def _rand_name(rng: random.Random, length: int, alphabet: str) -> str:
    """A random host label of the given length over ``alphabet``."""
    return "".join(rng.choice(alphabet) for _ in range(length))


def _benign_row(rng: random.Random) -> List[float]:
    """Generate one SYNTHETIC benign feature vector (dict -> ordered vector)."""
    length = rng.randint(6, 18)
    name = _rand_name(rng, length, "abcdefghijklmnopqrstuvwxyz")
    feats = {
        "vt_malicious_count": float(rng.choice([0, 0, 0, 1])),
        "vt_suspicious_count": 0.0,
        "vt_total_engines": float(rng.randint(60, 75)),
        "vt_reputation": float(rng.randint(-1, 5)),
        "abuseipdb_confidence": float(rng.randint(0, 15)),
        "abuseipdb_reports": float(rng.randint(0, 2)),
        "otx_pulse_count": float(rng.choice([0, 0, 1])),
        "threatfox_hit": 0.0,
        "urlhaus_hit": 0.0,
        "malwarebazaar_hit": 0.0,
        "domain_age_days": float(rng.randint(200, 4000)),
        "newly_registered": 0.0,
        "entropy_of_domain": round(shannon_entropy(name), 4),
        "length_of_domain": float(length),
        "has_suspicious_tld": 0.0,
        "number_of_subdomains": float(rng.randint(0, 1)),
        "is_ip": float(rng.choice([0, 1])),
    }
    return features_to_vector(feats)


def _malicious_row(rng: random.Random) -> List[float]:
    """Generate one SYNTHETIC malicious feature vector (DGA-ish, flagged)."""
    length = rng.randint(12, 30)
    name = _rand_name(rng, length, "abcdefghijklmnopqrstuvwxyz0123456789")
    feats = {
        "vt_malicious_count": float(rng.randint(5, 60)),
        "vt_suspicious_count": float(rng.randint(0, 8)),
        "vt_total_engines": float(rng.randint(60, 75)),
        "vt_reputation": float(rng.randint(-80, -5)),
        "abuseipdb_confidence": float(rng.randint(60, 100)),
        "abuseipdb_reports": float(rng.randint(5, 400)),
        "otx_pulse_count": float(rng.randint(1, 30)),
        "threatfox_hit": float(rng.choice([0, 1, 1])),
        "urlhaus_hit": float(rng.choice([0, 1, 1])),
        "malwarebazaar_hit": float(rng.choice([0, 0, 1])),
        "domain_age_days": float(rng.randint(0, 60)),
        "newly_registered": float(rng.choice([0, 1, 1])),
        "entropy_of_domain": round(shannon_entropy(name), 4),
        "length_of_domain": float(length),
        "has_suspicious_tld": 1.0 if rng.random() < 0.6 else 0.0,
        "number_of_subdomains": float(rng.randint(0, 4)),
        "is_ip": float(rng.choice([0, 1])),
    }
    return features_to_vector(feats)


def _borderline_row(rng: random.Random) -> List[float]:
    """Generate one SYNTHETIC ambiguous row (weak/mixed signals).

    Borderline cases (a benign IP with one stray report, a quiet malicious
    domain) overlap the two classes so the dataset is not trivially separable
    and the reported metrics stay realistic rather than a perfect 1.0.
    """
    length = rng.randint(8, 22)
    name = _rand_name(rng, length, "abcdefghijklmnopqrstuvwxyz0123456789")
    feats = {
        "vt_malicious_count": float(rng.randint(0, 6)),
        "vt_suspicious_count": float(rng.randint(0, 4)),
        "vt_total_engines": float(rng.randint(60, 75)),
        "vt_reputation": float(rng.randint(-15, 5)),
        "abuseipdb_confidence": float(rng.randint(10, 65)),
        "abuseipdb_reports": float(rng.randint(0, 20)),
        "otx_pulse_count": float(rng.randint(0, 3)),
        "threatfox_hit": float(rng.choice([0, 1])),
        "urlhaus_hit": float(rng.choice([0, 1])),
        "malwarebazaar_hit": float(rng.choice([0, 1])),
        "domain_age_days": float(rng.randint(20, 400)),
        "newly_registered": float(rng.choice([0, 1])),
        "entropy_of_domain": round(shannon_entropy(name), 4),
        "length_of_domain": float(length),
        "has_suspicious_tld": float(rng.choice([0, 1])),
        "number_of_subdomains": float(rng.randint(0, 2)),
        "is_ip": float(rng.choice([0, 1])),
    }
    return features_to_vector(feats)


def generate_synthetic_dataset(n: int, seed: int,
                               borderline_frac: float = 0.18
                               ) -> Tuple[List[List[float]], List[int]]:
    """Build a balanced SYNTHETIC labeled dataset (label 1 = malicious).

    :param borderline_frac: fraction of samples drawn from an ambiguous,
        overlapping distribution (with a randomly assigned label) so the task
        is non-trivial and metrics are realistic.
    :returns: ``(X, y)`` feature matrix and integer labels.
    """
    rng = random.Random(seed)
    X: List[List[float]] = []
    y: List[int] = []
    for _ in range(n // 2):
        for _make, label in ((_benign_row, 0), (_malicious_row, 1)):
            if rng.random() < borderline_frac:
                X.append(_borderline_row(rng))
                y.append(rng.choice([0, 1]))
            else:
                X.append(_make(rng))
                y.append(label)
    # Shuffle together to avoid ordered classes.
    combined = list(zip(X, y))
    rng.shuffle(combined)
    X, y = zip(*combined)
    return list(X), list(y)


def _proba(model, X) -> Optional[np.ndarray]:
    """P(malicious) for each row, or ``None`` if the model can't do probs."""
    if not hasattr(model, "predict_proba"):
        return None
    classes = list(getattr(model, "classes_", [0, 1]))
    idx = classes.index(1) if 1 in classes else -1
    return model.predict_proba(X)[:, idx]


def _evaluate(name: str, model, X_test, y_test) -> Tuple[float, dict]:
    """Score a fitted model on the test split; return (f1, metrics).

    Metrics include ROC-AUC and PR-AUC (average precision) when the estimator
    exposes probabilities — the threshold-independent measures that matter on
    imbalanced threat data.
    """
    preds = model.predict(X_test)
    proba = _proba(model, X_test)
    metrics = {
        "accuracy": accuracy_score(y_test, preds),
        "precision": precision_score(y_test, preds, zero_division=0),
        "recall": recall_score(y_test, preds, zero_division=0),
        "f1": f1_score(y_test, preds, zero_division=0),
        "roc_auc": roc_auc_score(y_test, proba) if proba is not None else None,
        "pr_auc": average_precision_score(y_test, proba) if proba is not None else None,
        "confusion": confusion_matrix(y_test, preds),
    }
    return metrics["f1"], metrics


def _print_metrics(name: str, metrics: dict, cv_mean: float, cv_std: float) -> None:
    """Render a model's metrics + confusion matrix as rich tables."""
    table = Table(title=f"{name} — test metrics", header_style="bold cyan")
    table.add_column("Metric")
    table.add_column("Value", justify="right")
    for key in ("accuracy", "precision", "recall", "f1"):
        table.add_row(key.capitalize(), f"{metrics[key]:.4f}")
    if metrics.get("roc_auc") is not None:
        table.add_row("ROC-AUC", f"{metrics['roc_auc']:.4f}")
    if metrics.get("pr_auc") is not None:
        table.add_row("PR-AUC", f"{metrics['pr_auc']:.4f}")
    table.add_row("CV F1 (5-fold)", f"{cv_mean:.4f} ± {cv_std:.4f}")
    console.print(table)

    cm = metrics["confusion"]
    cm_table = Table(title=f"{name} — confusion matrix",
                     header_style="bold yellow")
    cm_table.add_column("")
    cm_table.add_column("Pred Benign", justify="right")
    cm_table.add_column("Pred Malicious", justify="right")
    cm_table.add_row("Actual Benign", str(cm[0][0]), str(cm[0][1]))
    cm_table.add_row("Actual Malicious", str(cm[1][0]), str(cm[1][1]))
    console.print(cm_table)


def _feature_importances(model) -> Optional[List[Tuple[str, float]]]:
    """Extract (feature, importance) pairs, sorted desc, if the model exposes them.

    Works for tree ensembles (``feature_importances_``) and linear models
    (absolute standardized coefficients inside a pipeline).
    """
    est = model
    if hasattr(model, "steps"):  # pipeline -> final estimator
        est = model.steps[-1][1]
    if hasattr(est, "feature_importances_"):
        vals = list(est.feature_importances_)
    elif hasattr(est, "coef_"):
        vals = list(np.abs(est.coef_[0]))
    else:
        return None
    pairs = list(zip(FEATURE_NAMES, (float(v) for v in vals)))
    return sorted(pairs, key=lambda p: p[1], reverse=True)


def _print_importances(name: str, pairs: List[Tuple[str, float]], top: int = 8) -> None:
    """Render the top feature importances as a rich table."""
    table = Table(title=f"{name} — top {top} feature importances",
                  header_style="bold green")
    table.add_column("Feature")
    table.add_column("Importance", justify="right")
    for feat, val in pairs[:top]:
        table.add_row(feat, f"{val:.4f}")
    console.print(table)


def train(samples: int = 3000, seed: int = 42,
          model_path: str = MODEL_PATH) -> str:
    """Generate data, train + compare models, save the best one.

    :returns: path to the saved model bundle.
    """
    console.rule("[bold cyan]ThreatLens ML training (synthetic demo data)")
    console.print("[yellow]NOTE:[/] dataset is SYNTHETIC/DEMO data for "
                  "reproducibility — not a real labeled corpus.\n")

    X, y = generate_synthetic_dataset(samples, seed)
    X_train, X_test, y_train, y_test = train_test_split(
        X, y, test_size=0.25, random_state=seed, stratify=y)
    console.print(f"Generated {len(X)} samples "
                  f"({sum(y)} malicious / {len(y) - sum(y)} benign). "
                  f"Train={len(X_train)} Test={len(X_test)}\n")

    candidates = {
        "RandomForest": RandomForestClassifier(
            n_estimators=200, random_state=seed, n_jobs=-1),
        "LogisticRegression": make_pipeline(
            StandardScaler(),
            LogisticRegression(max_iter=1000, random_state=seed)),
    }

    Xa, ya = np.array(X), np.array(y)
    best_name, best_model, best_f1, best_metrics = None, None, -1.0, {}
    for name, model in candidates.items():
        # 5-fold cross-validation on the full set for a stability estimate.
        cv_scores = cross_val_score(model, Xa, ya, cv=5, scoring="f1", n_jobs=-1)
        model.fit(X_train, y_train)
        f1, metrics = _evaluate(name, model, X_test, y_test)
        _print_metrics(name, metrics, float(cv_scores.mean()), float(cv_scores.std()))
        importances = _feature_importances(model)
        if importances:
            _print_importances(name, importances)
        if f1 > best_f1:
            best_name, best_model, best_f1, best_metrics = name, model, f1, metrics

    console.print(f"\n[bold green]Best model:[/] {best_name} (F1={best_f1:.4f})")

    importances = _feature_importances(best_model) or []
    bundle = {
        "model": best_model,
        "features": FEATURE_NAMES,
        "model_name": best_name,
        "synthetic": True,
        "n_samples": len(X),
        "feature_importances": importances,
        "trained_at": _dt.datetime.now().isoformat(timespec="seconds"),
    }
    os.makedirs(os.path.dirname(model_path), exist_ok=True)
    joblib.dump(bundle, model_path)
    console.print(f"[green]Saved model bundle -> {model_path}[/]")

    card_path = _write_model_card(model_path, best_name, best_metrics,
                                  importances, len(X), seed)
    console.print(f"[green]Saved model card  -> {card_path}[/]")
    return model_path


def _write_model_card(model_path: str, name: str, metrics: dict,
                      importances: List[Tuple[str, float]], n_samples: int,
                      seed: int) -> str:
    """Write a JSON 'model card' next to the model for documentation/audit."""
    card = {
        "model_name": name,
        "trained_at": _dt.datetime.now().isoformat(timespec="seconds"),
        "training_data": "SYNTHETIC / DEMO — generated for reproducibility, "
                         "not a real labeled corpus",
        "n_samples": n_samples,
        "seed": seed,
        "feature_names": FEATURE_NAMES,
        "test_metrics": {
            k: (round(float(v), 4) if isinstance(v, (int, float)) else None)
            for k, v in metrics.items() if k != "confusion"
        },
        "confusion_matrix": metrics.get("confusion").tolist()
        if metrics.get("confusion") is not None else None,
        "top_features": [{"feature": f, "importance": round(v, 4)}
                         for f, v in importances[:10]],
        "intended_use": "Decision-support risk scoring for IOC triage; "
                        "corroborate with analyst judgement.",
        "limitations": "Trained on synthetic data; retrain on real labeled "
                       "enrichment before operational reliance.",
    }
    card_path = os.path.join(os.path.dirname(model_path), "model_card.json")
    with open(card_path, "w", encoding="utf-8") as fh:
        json.dump(card, fh, indent=2)
    return card_path


def main(argv: List[str] = None) -> int:
    """CLI entry point for the trainer."""
    parser = argparse.ArgumentParser(
        description="Train the ThreatLens IOC risk model on synthetic demo data.")
    parser.add_argument("--samples", type=int, default=3000,
                        help="number of synthetic samples (default 3000)")
    parser.add_argument("--seed", type=int, default=42,
                        help="random seed for reproducibility (default 42)")
    parser.add_argument("--output", default=MODEL_PATH,
                        help="output model path (default ml/model.pkl)")
    args = parser.parse_args(argv)
    train(samples=args.samples, seed=args.seed, model_path=args.output)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
