"""Simple flow baseline used as the comparison model for fixture qualification.

The fit is a small NumPy logistic regression so the comparison does not require
scikit-learn to be installed in the local environment.
"""

from __future__ import annotations

from typing import Dict, List, Mapping, Optional, Sequence

import numpy as np

BASELINE_FEATURE_NAMES = (
    "packet_count",
    "total_bytes",
    "duration",
    "dst_port",
    "entropy",
    "size_mean",
    "inter_arrival_mean",
)


class NumpyLogistic:
    """Binary logistic regression with fixed-step gradient descent."""

    def __init__(self, seed: int = 7, steps: int = 250, learning_rate: float = 0.2):
        self.seed = seed
        self.steps = steps
        self.learning_rate = learning_rate
        self.weights: Optional[np.ndarray] = None
        self.bias = 0.0
        self.constant_probability: Optional[float] = None

    def fit(
        self,
        features: np.ndarray,
        labels: np.ndarray,
        positive_weight: float = 1.0,
    ) -> None:
        features = np.asarray(features, dtype=float)
        labels = np.asarray(labels, dtype=float)
        if labels.size == 0 or len(set(labels.tolist())) < 2:
            self.weights = None
            self.constant_probability = float(labels.mean()) if labels.size else 0.0
            return
        if positive_weight <= 0.0:
            raise ValueError("positive_weight must be positive")
        generator = np.random.default_rng(self.seed)
        weights = generator.normal(scale=0.01, size=int(features.shape[1]))
        bias = 0.0
        sample_weight = np.where(labels > 0.5, float(positive_weight), 1.0)
        weight_sum = float(sample_weight.sum()) or 1.0
        for _ in range(self.steps):
            probabilities = _sigmoid(features @ weights + bias)
            error = (probabilities - labels) * sample_weight
            weights = weights - self.learning_rate * (features.T @ error) / weight_sum
            bias = bias - self.learning_rate * float(error.sum()) / weight_sum
        self.weights = weights
        self.bias = float(bias)
        self.constant_probability = None

    def predict_proba(self, features: np.ndarray) -> np.ndarray:
        features = np.asarray(features, dtype=float)
        if self.weights is None:
            fill = 0.0 if self.constant_probability is None else self.constant_probability
            return np.full(features.shape[0], fill, dtype=float)
        return _sigmoid(features @ self.weights + self.bias)


class LogisticFlowBaseline:
    """Logistic regression on a fixed flow-feature allowlist.

    Fit records the row ids it sees. Prediction does not update those ids.
    """

    def __init__(self, seed: int = 7):
        self.seed = seed
        self.model = NumpyLogistic(seed=seed)
        self.fit_row_ids: List[str] = []

    def fit(self, rows: Sequence[Mapping], positive_weight: float = 1.0) -> None:
        self.fit_row_ids = [str(row["row_id"]) for row in rows]
        labels = np.asarray([int(row["label"]) for row in rows], dtype=int)
        self.model.fit(_matrix(rows), labels, positive_weight=positive_weight)

    def predict_proba(self, rows: Sequence[Mapping]) -> np.ndarray:
        return self.model.predict_proba(_matrix(rows))


def _matrix(rows: Sequence[Mapping]) -> np.ndarray:
    matrix = [
        [float(row["features"].get(name, 0.0)) for name in BASELINE_FEATURE_NAMES] for row in rows
    ]
    if not matrix:
        return np.zeros((0, len(BASELINE_FEATURE_NAMES)), dtype=float)
    return np.asarray(matrix, dtype=float)


def _sigmoid(logits: np.ndarray) -> np.ndarray:
    activated: np.ndarray = 1.0 / (1.0 + np.exp(-np.clip(logits, -30.0, 30.0)))
    return activated


def baseline_feature_record() -> Dict[str, object]:
    return {
        "name": "logistic_flow_baseline",
        "feature_names": list(BASELINE_FEATURE_NAMES),
        "fit": "training_split_only",
        "solver": "numpy_gradient_descent",
    }
