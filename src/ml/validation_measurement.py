"""Validation-only detection measurement on top of the existing trainers.

The final time holdout and the capture-environment holdout are withheld.
This module does not score them and does not claim a release measurement.
"""

from __future__ import annotations

import os
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

import numpy as np
import torch
import torch.nn as nn
from torch.utils.data import DataLoader

from ..utils.feature_engineering import (
    FeatureLeakageError,
    apply_normalization,
    assert_rows_unleaked,
    fit_normalization_stats,
)
from .baseline import BASELINE_FEATURE_NAMES, LogisticFlowBaseline
from .evaluation import (
    BETA_MODEL_CONFIG,
    PlattCalibrator,
    operating_counts,
    select_decision_threshold,
    split_rows,
)
from .graph_construction import TemporalLeakageError, build_isolated_temporal_graph
from .tgn_model import TemporalGraphNetwork
from .training import TemporalGraphDataset, TGNTrainer, collate_temporal_batch, set_training_seed

FitCallback = Callable[[str, Sequence[Mapping]], None]


def quantile_bounds(
    count: int, train_quantile: float, validation_quantile: float
) -> tuple[int, int]:
    """Match the index math in ``split_rows`` without copying feature payloads."""
    if not 0.0 < train_quantile < validation_quantile < 1.0:
        raise ValueError("quantiles must satisfy 0 < train < validation < 1")
    if count < 3:
        raise ValueError("time split needs at least 3 rows outside the held-out environments")
    train_end = min(max(int(count * train_quantile), 1), count - 2)
    val_end = min(max(int(count * validation_quantile), train_end + 1), count - 1)
    return train_end, val_end


def systematic_sample(items: Sequence[Any], limit: int) -> List[Any]:
    """Evenly spaced, order-preserving sample. The model seed is not used."""
    if limit < 1:
        raise ValueError("limit must be positive")
    count = len(items)
    if count <= limit:
        return list(items)
    if limit == 1:
        return [items[0]]
    chosen: List[Any] = []
    seen = set()
    for step in range(limit):
        position = int(round(step * (count - 1) / (limit - 1)))
        if position in seen:
            continue
        seen.add(position)
        chosen.append(items[position])
    return chosen


def positive_class_weight(labels: Sequence[int]) -> float:
    """Negative/positive ratio on the fit rows only. Returns 1 when a class is absent."""
    positive = sum(int(label) == 1 for label in labels)
    negative = len(labels) - positive
    if positive == 0 or negative == 0:
        return 1.0
    return float(negative) / float(positive)


def average_precision(labels: np.ndarray, scores: np.ndarray) -> Optional[float]:
    """Non-interpolated average precision. Undefined when there is no positive label."""
    labels = np.asarray(labels, dtype=int)
    scores = np.asarray(scores, dtype=float)
    positives = int(np.sum(labels == 1))
    if labels.size == 0 or positives == 0:
        return None
    order = np.argsort(-scores, kind="mergesort")
    ranked = labels[order]
    true_positive = 0
    total = 0.0
    for index, label in enumerate(ranked, start=1):
        if int(label) == 1:
            true_positive += 1
            total += true_positive / index
    return float(total / positives)


def category_counts(
    rows: Sequence[Mapping],
    scores: np.ndarray,
    threshold: float,
) -> Dict[str, Dict[str, int]]:
    predictions = np.asarray(scores, dtype=float) >= float(threshold)
    counts: Dict[str, Dict[str, int]] = {}
    for row, predicted in zip(rows, predictions):
        name = str(row.get("category") or ("BENIGN" if int(row["label"]) == 0 else "ATTACK"))
        bucket = counts.setdefault(
            name, {"rows": 0, "predicted_positive": 0, "labeled_positive": 0}
        )
        bucket["rows"] += 1
        bucket["predicted_positive"] += int(bool(predicted))
        bucket["labeled_positive"] += int(int(row["label"]) == 1)
    return counts


def assert_one_flow_graph(graph: Any) -> None:
    """A detection graph is one edge, so later flows cannot update its memory."""
    edges = int(graph.src.shape[0])
    if edges != 1:
        raise TemporalLeakageError(
            "detection graphs must contain one flow so future flows cannot update memory"
        )


def flow_from_row(row: Mapping) -> Dict[str, Any]:
    features = dict(row["features"])
    sources = dict(row["feature_sources"])
    sources["capture_ids_used"] = [str(item) for item in row["feature_sources"]["capture_ids_used"]]
    return {
        "src_ip": str(row.get("src_ip", "endpoint-not-in-export")),
        "dst_ip": str(row.get("dst_ip", "endpoint-not-in-export")),
        "src_port": int(row.get("src_port", 0)),
        "dst_port": _mapped_float(features, row, "dst_port"),
        "protocol": int(row.get("protocol", 0)),
        "timestamp": float(row["timestamp"]),
        "packet_count": _mapped_float(features, row, "packet_count"),
        "total_bytes": _mapped_float(features, row, "total_bytes"),
        "duration": _mapped_float(features, row, "duration"),
        "packet_size": int(float(row.get("packet_size", features.get("size_mean", 0)))),
        "features": features,
        "capture_id": str(row["capture_id"]),
        "split_role": row.get("split_role"),
        "feature_sources": sources,
    }


def isolated_graphs(rows: Sequence[Mapping]) -> tuple[list, list]:
    graphs = []
    labels = []
    for row in rows:
        if str(row.get("split_role")) == "held_out":
            raise FeatureLeakageError(f"graph build received held-out row {row.get('row_id')}")
        graph = build_isolated_temporal_graph([flow_from_row(row)])
        assert_one_flow_graph(graph)
        graphs.append(graph)
        labels.append(int(row["label"]))
    if not graphs:
        raise ValueError("no graphs were built")
    return graphs, labels


def run_detection_validation(
    rows: Sequence[Mapping],
    *,
    held_out_captures: Sequence[str],
    train_quantile: float = 0.5,
    validation_quantile: float = 0.75,
    seed: int = 7,
    epochs: int = 1,
    learning_rate: float = 1e-3,
    weight_decay: float = 1e-5,
    device: Optional[str] = None,
    metrics_population: str = "validation",
    include_row_ids: bool = True,
    on_fit: Optional[FitCallback] = None,
) -> Dict[str, Any]:
    """Split, then fit and score. Held-out rows never enter the measurer."""
    assert_rows_unleaked(rows)
    parts = split_rows(
        rows,
        held_out_captures=held_out_captures,
        train_quantile=train_quantile,
        validation_quantile=validation_quantile,
    )
    time_rows = parts["held_out_time"]
    environment_rows = parts["held_out_environment"]
    return measure_assigned_splits(
        parts["train"],
        parts["validation"],
        held_out_captures=held_out_captures,
        held_out_time_start=min(float(row["timestamp"]) for row in time_rows),
        held_out_time_count=len(time_rows),
        held_out_environment_count=len(environment_rows),
        held_out_row_ids=[str(row["row_id"]) for row in parts["held_out"]],
        train_quantile=train_quantile,
        validation_quantile=validation_quantile,
        seed=seed,
        epochs=epochs,
        learning_rate=learning_rate,
        weight_decay=weight_decay,
        device=device,
        metrics_population=metrics_population,
        include_row_ids=include_row_ids,
        on_fit=on_fit,
        split_parts=parts if include_row_ids else None,
    )


def measure_assigned_splits(
    train_rows: Sequence[Mapping],
    validation_rows: Sequence[Mapping],
    *,
    held_out_captures: Sequence[str],
    held_out_time_start: float,
    held_out_time_count: int,
    held_out_environment_count: int,
    held_out_row_ids: Sequence[str] = (),
    train_quantile: float = 0.5,
    validation_quantile: float = 0.75,
    seed: int = 7,
    epochs: int = 1,
    learning_rate: float = 1e-3,
    weight_decay: float = 1e-5,
    device: Optional[str] = None,
    metrics_population: str = "validation",
    include_row_ids: bool = False,
    verbose: bool = False,
    on_fit: Optional[FitCallback] = None,
    split_parts: Optional[Mapping[str, Sequence[Mapping]]] = None,
) -> Dict[str, Any]:
    """Fit the train rows and score the validation rows. Holdout rows are absent."""
    device_name = device or os.environ.get("TORCH_DEVICE", "cpu")
    audit: List[Dict[str, Any]] = []
    assert_rows_unleaked(list(train_rows) + list(validation_rows))
    _audit(audit, "leakage_check", result="passed")
    _reject_holdout_rows(train_rows, validation_rows, held_out_captures, held_out_row_ids)
    _assert_assigned_time(train_rows, validation_rows, held_out_time_start)
    _audit(audit, "split")
    _audit(
        audit,
        "holdout_withheld",
        held_out_time_count=held_out_time_count,
        held_out_environment_count=held_out_environment_count,
        scored=False,
        opened_for_fit=False,
    )

    _notify(on_fit, "normalizer", train_rows)
    fitted = fit_normalization_stats(train_rows, BASELINE_FEATURE_NAMES)
    _audit(audit, "fit_normalizer", row_count=len(train_rows))
    train_norm = [_with_features(row, fitted) for row in train_rows]
    validation_norm = [_with_features(row, fitted) for row in validation_rows]
    class_weight = positive_class_weight([int(row["label"]) for row in train_norm])

    baseline = LogisticFlowBaseline(seed=seed)
    _notify(on_fit, "baseline", train_norm)
    baseline.fit(train_norm, positive_weight=class_weight)
    _audit(audit, "fit_baseline", row_count=len(train_norm))

    _notify(on_fit, "tgn", train_norm)
    trainer = _train_isolated(
        train_norm,
        seed=seed,
        epochs=epochs,
        device=device_name,
        learning_rate=learning_rate,
        weight_decay=weight_decay,
        positive_weight=class_weight,
        verbose=verbose,
    )
    model = trainer.model
    _audit(audit, "fit_tgn", row_count=len(train_rows), validation_loader=False)

    baseline_scores = baseline.predict_proba(validation_norm)
    tgn_scores = _score_isolated(model, validation_norm, device_name)
    _audit(audit, "score_validation", row_count=len(validation_rows))
    train_ids = [str(row["row_id"]) for row in train_rows]
    validation_ids = [str(row["row_id"]) for row in validation_rows]
    held_ids = [str(row_id) for row_id in held_out_row_ids]
    if set(baseline.fit_row_ids) != set(train_ids):
        raise FeatureLeakageError("baseline fit rows are not the train split")
    if set(baseline.fit_row_ids) & set(held_ids):
        raise FeatureLeakageError("baseline fit included a held-out row")

    validation_labels = np.asarray([int(row["label"]) for row in validation_rows], dtype=int)
    tgn_calibrator = PlattCalibrator(seed)
    baseline_calibrator = PlattCalibrator(seed)
    tgn_calibrator.fit(tgn_scores, validation_labels, validation_ids)
    baseline_calibrator.fit(baseline_scores, validation_labels, validation_ids)
    _audit(audit, "calibrate_validation", row_count=len(validation_rows))
    if set(tgn_calibrator.row_ids) & set(held_ids):
        raise FeatureLeakageError("calibrator fit included a held-out row")
    tgn_calibrated = tgn_calibrator.transform(tgn_scores)
    baseline_calibrated = baseline_calibrator.transform(baseline_scores)

    frozen = {
        "tgn": _freeze("tgn", tgn_calibrated, validation_labels, audit),
        "logistic_flow_baseline": _freeze(
            "logistic_flow_baseline", baseline_calibrated, validation_labels, audit
        ),
    }
    comparison = {
        "tgn": _validation_metrics(
            validation_rows, validation_labels, tgn_calibrated, frozen["tgn"]["decision_threshold"]
        ),
        "logistic_flow_baseline": _validation_metrics(
            validation_rows,
            validation_labels,
            baseline_calibrated,
            frozen["logistic_flow_baseline"]["decision_threshold"],
        ),
    }
    return {
        "schema_version": "sentinel.detection_validation.v1",
        "metrics_split": "validation",
        "metrics_population": metrics_population,
        "holdout_evaluated": False,
        "final_holdout_evaluated": False,
        "release_metrics_claimed": False,
        "threshold_selected_on": "validation",
        "threshold_and_metrics_share_validation_rows": True,
        "validation_labels_used_during_fit": False,
        "graph_policy": "one_flow_per_graph_memory_reset_each_forward",
        "seed": seed,
        "seed_not_used_for": ["row_assignment", "systematic_sample"],
        "hyperparameters": {
            "epochs": epochs,
            "learning_rate": learning_rate,
            "weight_decay": weight_decay,
            "positive_class_weight": class_weight,
            "positive_class_weight_source": "train_rows_only",
            "train_quantile": train_quantile,
            "validation_quantile": validation_quantile,
            "held_out_captures": [str(item) for item in held_out_captures],
            "device": device_name,
            "model_config": dict(BETA_MODEL_CONFIG),
            "baseline_feature_names": list(BASELINE_FEATURE_NAMES),
            "held_out_time_start": float(held_out_time_start),
            "held_out_time_count": int(held_out_time_count),
            "held_out_environment_count": int(held_out_environment_count),
        },
        "split": _split_summary(split_parts, train_rows, validation_rows, include_row_ids),
        "usage": {
            "fit_row_ids": train_ids if include_row_ids else [],
            "fit_row_count": len(train_ids),
            "scored_row_ids": validation_ids if include_row_ids else [],
            "scored_row_count": len(validation_ids),
            "held_out_row_ids": held_ids if include_row_ids else [],
            "held_out_row_count": (
                len(held_ids)
                if held_ids
                else (int(held_out_time_count) + int(held_out_environment_count))
            ),
            "held_out_used_for_fit": False,
            "held_out_used_for_calibration": False,
            "held_out_scored": False,
            "calibration_row_ids": list(tgn_calibrator.row_ids) if include_row_ids else [],
        },
        "audit": audit,
        "frozen_thresholds": frozen,
        "comparison": {
            "same_split": True,
            "models": ["tgn", "logistic_flow_baseline"],
            "validation": comparison,
        },
        "model": model,
        "trainer": trainer,
    }


def _train_isolated(
    train_rows: Sequence[Mapping],
    *,
    seed: int,
    epochs: int,
    device: str,
    learning_rate: float,
    weight_decay: float,
    positive_weight: float,
    verbose: bool,
) -> TGNTrainer:
    for row in train_rows:
        if row.get("split_role") != "train":
            raise FeatureLeakageError(
                f"fit received row {row.get('row_id')} role {row.get('split_role')}"
            )
    set_training_seed(seed)
    model = TemporalGraphNetwork(**BETA_MODEL_CONFIG)
    trainer = TGNTrainer(
        model, device=device, learning_rate=learning_rate, weight_decay=weight_decay
    )
    if positive_weight != 1.0:
        trainer.criterion = nn.BCEWithLogitsLoss(
            pos_weight=torch.tensor(positive_weight, dtype=torch.float32, device=device)
        )
    graphs, labels = isolated_graphs(train_rows)
    loader = DataLoader(
        TemporalGraphDataset(graphs, labels),
        batch_size=min(4, len(graphs)),
        shuffle=False,
        collate_fn=collate_temporal_batch,
    )
    trainer.train(
        loader,
        val_loader=None,
        num_epochs=max(1, epochs),
        early_stopping_patience=10,
        verbose=verbose,
    )
    return trainer


def _score_isolated(
    model: TemporalGraphNetwork, rows: Sequence[Mapping], device: str
) -> np.ndarray:
    model.eval()
    scores: List[float] = []
    with torch.no_grad():
        for row in rows:
            if row.get("split_role") != "validation":
                raise FeatureLeakageError(
                    f"validation scoring received row {row.get('row_id')} "
                    f"role {row.get('split_role')}"
                )
            graph = build_isolated_temporal_graph([flow_from_row(row)]).to(device)
            assert_one_flow_graph(graph)
            logits, _ = model(graph)
            scores.append(float(torch.sigmoid(logits.mean()).item()))
    return np.asarray(scores, dtype=float)


def _validation_metrics(
    rows: Sequence[Mapping],
    labels: np.ndarray,
    scores: np.ndarray,
    threshold: float,
) -> Dict[str, Any]:
    counts = operating_counts(labels, scores, threshold)
    pr_auc = average_precision(labels, scores)
    counts["pr_auc"] = pr_auc
    counts["pr_auc_defined"] = pr_auc is not None
    counts["per_category"] = category_counts(rows, scores, threshold)
    counts["metrics_split"] = "validation"
    counts["final_holdout"] = False
    counts["positive_prevalence"] = _ratio(int(np.sum(labels == 1)), int(labels.size))
    counts["mean_score_labeled_positive"] = _mean_where(scores, labels == 1)
    counts["mean_score_labeled_negative"] = _mean_where(scores, labels == 0)
    return counts


def _freeze(
    model_name: str,
    scores: np.ndarray,
    labels: np.ndarray,
    audit: List[Dict[str, Any]],
) -> Dict[str, Any]:
    threshold = select_decision_threshold(scores, labels)
    frozen = {
        "model": model_name,
        "decision_threshold": threshold,
        "threshold_approval": "test",
        "selected_on": "validation",
        "held_out_rows_consulted": False,
        "config_default_0_5_is_release_approved": False,
    }
    _audit(audit, "freeze_threshold", model=model_name, decision_threshold=threshold)
    return frozen


def _mapped_float(features: Mapping, row: Mapping, name: str) -> float:
    if name in features:
        return float(features[name])
    return float(row.get(name, 0.0))


def _mean_where(scores: np.ndarray, mask: np.ndarray) -> Optional[float]:
    selected = np.asarray(scores, dtype=float)[np.asarray(mask)]
    if selected.size == 0:
        return None
    return float(selected.mean())


def _ratio(numerator: int, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return float(numerator) / float(denominator)


def _with_features(row: Mapping, fitted: Mapping) -> Dict[str, Any]:
    copied = dict(row)
    copied["features"] = apply_normalization(row["features"], fitted)
    return copied


def _reject_holdout_rows(
    train_rows: Sequence[Mapping],
    validation_rows: Sequence[Mapping],
    held_out_captures: Sequence[str],
    held_out_row_ids: Sequence[str],
) -> None:
    blocked_captures = {str(item) for item in held_out_captures}
    blocked_ids = {str(item) for item in held_out_row_ids}
    for row in list(train_rows) + list(validation_rows):
        if str(row["capture_id"]) in blocked_captures:
            raise FeatureLeakageError(
                f"row {row.get('row_id')} belongs to a held-out capture environment"
            )
        if str(row["row_id"]) in blocked_ids:
            raise FeatureLeakageError(f"row {row.get('row_id')} is a withheld holdout id")
        if str(row.get("split_role")) == "held_out":
            raise FeatureLeakageError(f"row {row.get('row_id')} is marked held out")


def _assert_assigned_time(
    train_rows: Sequence[Mapping],
    validation_rows: Sequence[Mapping],
    held_out_time_start: float,
) -> None:
    if not train_rows or not validation_rows:
        raise TemporalLeakageError("train and validation must both be non-empty")
    train_end = max(float(row["timestamp"]) for row in train_rows)
    validation_start = min(float(row["timestamp"]) for row in validation_rows)
    validation_end = max(float(row["timestamp"]) for row in validation_rows)
    if train_end > validation_start or validation_end > float(held_out_time_start):
        raise TemporalLeakageError("time split is not ordered train, then validation, then holdout")


def _split_summary(
    parts: Optional[Mapping[str, Sequence[Mapping]]],
    train_rows: Sequence[Mapping],
    validation_rows: Sequence[Mapping],
    include_row_ids: bool,
) -> Dict[str, Any]:
    if parts is not None:
        summary: Dict[str, Any] = {}
        for name, rows in parts.items():
            if name == "held_out":
                continue
            summary[name] = {
                "count": len(rows),
                "row_ids": [row["row_id"] for row in rows] if include_row_ids else [],
            }
        summary["applied_before_fit"] = True
        return summary
    return {
        "train": {"count": len(train_rows), "row_ids": []},
        "validation": {"count": len(validation_rows), "row_ids": []},
        "applied_before_fit": True,
    }


def _notify(on_fit: Optional[FitCallback], stage: str, rows: Sequence[Mapping]) -> None:
    if on_fit is not None:
        on_fit(stage, rows)


def _audit(audit: List[Dict[str, Any]], step: str, **extra: Any) -> None:
    event: Dict[str, Any] = {"sequence": len(audit) + 1, "step": step}
    event.update(extra)
    audit.append(event)
