"""Fixed estimators for the deployable comparison.

Hyperparameters match the development campaign when ``tiny`` is false.
Logistic regression uses ``C=1.0`` so the Python 3.11 CI pin of
scikit-learn 1.9.1 can construct it. Thresholds are not chosen here.
"""

from __future__ import annotations

from typing import Any

import numpy as np
from sklearn.ensemble import ExtraTreesClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from xgboost import XGBClassifier

MODEL_SEED = 7
CAMPAIGN_JOBS = 8


def positive_weight(labels: np.ndarray) -> float:
    positive = int(np.sum(labels == 1))
    negative = int(labels.size - positive)
    if positive == 0:
        return 1.0
    return float(negative) / float(positive)


def make_estimator(name: str, labels: np.ndarray, *, tiny: bool) -> Any:
    """Return an unfitted estimator. ``labels`` only set the XGBoost weight."""
    if name == "logistic_regression":
        return LogisticRegression(
            C=1.0,
            solver="lbfgs",
            max_iter=40 if tiny else 400,
            class_weight="balanced",
            random_state=MODEL_SEED,
        )
    if name == "hist_gradient_boosting":
        return HistGradientBoostingClassifier(
            max_iter=8 if tiny else 200,
            learning_rate=0.2 if tiny else 0.08,
            max_depth=3 if tiny else 8,
            max_leaf_nodes=15 if tiny else 31,
            early_stopping=False,
            class_weight="balanced",
            random_state=MODEL_SEED,
        )
    if name == "xgboost":
        return XGBClassifier(
            n_estimators=8 if tiny else 200,
            max_depth=2 if tiny else 6,
            learning_rate=0.3 if tiny else 0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            objective="binary:logistic",
            tree_method="hist",
            device="cpu",
            n_jobs=1 if tiny else CAMPAIGN_JOBS,
            random_state=MODEL_SEED,
            scale_pos_weight=positive_weight(labels),
            eval_metric="logloss",
            verbosity=0,
        )
    if name == "extra_trees":
        return ExtraTreesClassifier(
            n_estimators=8 if tiny else 100,
            max_depth=4 if tiny else 16,
            min_samples_leaf=1 if tiny else 2,
            max_features="sqrt",
            class_weight="balanced_subsample",
            n_jobs=1 if tiny else CAMPAIGN_JOBS,
            random_state=MODEL_SEED,
        )
    raise ValueError(f"unknown estimator {name}")


def fit_scaler(matrix: np.ndarray) -> tuple[np.ndarray, np.ndarray]:
    """Moments of the fit slice only. Zero-variance columns stay at scale 1."""
    mean = np.mean(matrix, axis=0)
    std = np.std(matrix, axis=0)
    std = np.where(std > 0.0, std, 1.0)
    return mean.astype(np.float64), std.astype(np.float64)


def apply_scaler(matrix: np.ndarray, mean: np.ndarray, std: np.ndarray) -> np.ndarray:
    return np.asarray((matrix - mean) / std, dtype=np.float64)
