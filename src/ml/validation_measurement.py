"""Validation-only detection measurement on top of the existing trainers.

The final time holdout and the capture-environment holdout are withheld.
This module does not score them and does not claim a release measurement.
The decision threshold is frozen on a calibration slice inside the training
period. Reported precision, recall, and false-positive rate use a disjoint
validation slice. The label is not a graph feature. A capture-calendar order
key is not fed to the graph encoder as a timestamp.

New measurements report ``corrected_average_precision`` and ROC-AUC.
``average_precision`` is the historical helper that produced
``eval/cicids2017_validation.json``. That file is not rewritten here.
"""

from __future__ import annotations

import hashlib
import math
import os
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence

import numpy as np
import torch
from sklearn.metrics import average_precision_score, roc_auc_score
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


def split_ordered_training_period(
    items: Sequence[Any], fraction: float
) -> tuple[List[Any], List[Any]]:
    """Cut a time-ordered training period into an earlier fit pool and a later slice.

    ``fraction`` is the later share reserved for threshold calibration. Both
    pieces stay inside the training period. The model seed is not used.
    """
    if not 0.0 < fraction < 1.0:
        raise ValueError("calibration fraction must satisfy 0 < fraction < 1")
    count = len(items)
    if count < 2:
        raise ValueError("training period needs a fit row and a calibration row")
    calibration_count = int(count * fraction)
    if calibration_count < 1:
        calibration_count = 1
    if calibration_count >= count:
        calibration_count = count - 1
    cut = count - calibration_count
    return list(items[:cut]), list(items[cut:])


def class_capped_training_sample(
    items: Sequence[Any],
    cap: int,
    category_of: Callable[[Any], str],
    *,
    benign_name: str = "BENIGN",
) -> List[Any]:
    """Deterministic class cap. The model seed is not used.

    Each category keeps a systematic sample of at most ``cap`` rows, in the
    order ``items`` already have. BENIGN is also capped by the number of
    selected attack rows, so a rare attack is not buried under a full benign cap.
    When the pool has no attacks, BENIGN is capped at ``cap`` and that limit is
    recorded by the caller.
    """
    if cap < 1:
        raise ValueError("cap must be positive")
    grouped: Dict[str, List[Any]] = {}
    for item in items:
        grouped.setdefault(str(category_of(item)), []).append(item)
    attacks: List[Any] = []
    for name in sorted(grouped):
        if name == benign_name:
            continue
        group = grouped[name]
        attacks.extend(systematic_sample(group, min(cap, len(group))))
    benign_rows = grouped.get(benign_name, [])
    if attacks:
        benign_cap = min(cap, len(attacks))
    else:
        benign_cap = min(cap, len(benign_rows))
    benign: List[Any] = []
    if benign_rows and benign_cap > 0:
        benign = systematic_sample(benign_rows, benign_cap)
    return benign + attacks


def positive_class_weight(labels: Sequence[int]) -> float:
    """Negative/positive ratio on the fit rows only. Returns 1 when a class is absent."""
    positive = sum(int(label) == 1 for label in labels)
    negative = len(labels) - positive
    if positive == 0 or negative == 0:
        return 1.0
    return float(negative) / float(positive)


def average_precision(labels: np.ndarray, scores: np.ndarray) -> Optional[float]:
    """Historical average precision used for ``eval/cicids2017_validation.json``.

    Ties keep the input order because the sort is stable. The value can change
    when rows are shuffled and can disagree with
    ``sklearn.metrics.average_precision_score``. New measurements use
    ``corrected_average_precision``. This helper is retained so the stored
    validation report stays interpretable. Do not recompute that report.
    """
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


def corrected_average_precision(labels: np.ndarray, scores: np.ndarray) -> Optional[float]:
    """Corrected average precision for new measurements.

    Matches ``sklearn.metrics.average_precision_score``. Samples that share a
    score are ranked together, so the result does not depend on row order.
    Returns None when there is no positive label. This does not revise
    ``eval/cicids2017_validation.json``.
    """
    labels = np.asarray(labels, dtype=int)
    scores = np.asarray(scores, dtype=float)
    if labels.size == 0 or int(np.sum(labels == 1)) == 0:
        return None
    value = float(average_precision_score(labels, scores))
    if not np.isfinite(value):
        return None
    return value


def corrected_roc_auc(labels: np.ndarray, scores: np.ndarray) -> Optional[float]:
    """ROC-AUC via ``sklearn.metrics.roc_auc_score``. None when only one class is present."""
    labels = np.asarray(labels, dtype=int)
    scores = np.asarray(scores, dtype=float)
    if labels.size == 0 or int(np.unique(labels).size) < 2:
        return None
    value = float(roc_auc_score(labels, scores))
    if not np.isfinite(value):
        return None
    return value


def ranking_claim(metrics: Mapping[str, Any]) -> Dict[str, Any]:
    """Ranking claim for one scored population.

    The claim is ROC-AUC. A comparison of mean scores is not a ranking metric
    and is not reported here. ``positives_rank_above_negatives`` is true only
    when ROC-AUC is defined and greater than one half.
    """
    roc_auc = metrics.get("roc_auc")
    pr_auc = metrics.get("pr_auc")
    prevalence = float(metrics["positive_prevalence"])
    ranks_above = roc_auc is not None and float(roc_auc) > 0.5
    return {
        "ranking_metric": "roc_auc",
        "roc_auc": roc_auc,
        "roc_auc_defined": roc_auc is not None,
        "positives_rank_above_negatives": ranks_above,
        "pr_auc": pr_auc,
        "pr_auc_method": metrics.get("pr_auc_method"),
        "positive_prevalence": prevalence,
        "pr_auc_beats_prevalence": pr_auc is not None and float(pr_auc) > prevalence,
    }


def evaluation_row_ids(rows: Sequence[Mapping]) -> List[str]:
    return [str(row["row_id"]) for row in rows]


def population_sha256(row_ids: Sequence[str]) -> str:
    payload = "\n".join(str(item) for item in row_ids).encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def assert_same_evaluation_population(populations: Mapping[str, Sequence[str]]) -> List[str]:
    """Require compared models to be scored on the same row ids, in the same order."""
    if len(populations) < 2:
        raise ValueError("two models are required to compare evaluation populations")
    names = list(populations)
    reference_name = names[0]
    reference = [str(item) for item in populations[reference_name]]
    if len(reference) != len(set(reference)):
        raise ValueError(f"{reference_name} evaluation population repeats a row id")
    for name in names[1:]:
        current = [str(item) for item in populations[name]]
        if current != reference:
            raise ValueError(f"{name} evaluation row ids differ from {reference_name}")
    return reference


_WILSON_Z = 1.959963984540054


def wilson_interval(
    successes: int, trials: int, *, z: float = _WILSON_Z
) -> Optional[Dict[str, Any]]:
    """95% Wilson score interval for a binomial proportion. None when there are no trials."""
    if trials <= 0:
        return None
    if successes < 0 or successes > trials:
        raise ValueError("successes must lie between 0 and trials")
    observed = successes / trials
    z2 = z * z
    denominator = 1.0 + z2 / trials
    center = (observed + z2 / (2.0 * trials)) / denominator
    margin = (
        z
        * math.sqrt(observed * (1.0 - observed) / trials + z2 / (4.0 * trials * trials))
        / denominator
    )
    return {
        "method": "wilson",
        "confidence": 0.95,
        "successes": successes,
        "trials": trials,
        "point": observed,
        "low": max(0.0, center - margin),
        "high": min(1.0, center + margin),
    }


def confusion_uncertainty(counts: Mapping[str, Any]) -> Dict[str, Any]:
    """Wilson intervals for precision and recall given confusion counts."""
    true_positive = int(counts["true_positive"])
    false_positive = int(counts["false_positive"])
    false_negative = int(counts["false_negative"])
    return {
        "method": "wilson",
        "confidence": 0.95,
        "precision": wilson_interval(true_positive, true_positive + false_positive),
        "recall": wilson_interval(true_positive, true_positive + false_negative),
    }


def bootstrap_interval(
    labels: np.ndarray,
    scores: np.ndarray,
    statistic: Callable[[np.ndarray, np.ndarray], Optional[float]],
    *,
    resamples: int = 200,
    seed: int = 0,
    alpha: float = 0.05,
) -> Dict[str, Any]:
    """Percentile bootstrap interval for a scalar score statistic on one sample."""
    if resamples < 1:
        raise ValueError("resamples must be positive")
    if not 0.0 < alpha < 1.0:
        raise ValueError("alpha must satisfy 0 < alpha < 1")
    labels = np.asarray(labels)
    scores = np.asarray(scores, dtype=float)
    if labels.shape[0] != scores.shape[0] or labels.size == 0:
        raise ValueError("labels and scores must be non-empty and aligned")
    point = statistic(labels, scores)
    generator = np.random.default_rng(seed)
    draws: List[float] = []
    count = int(labels.size)
    for _ in range(resamples):
        index = generator.integers(0, count, size=count)
        value = statistic(labels[index], scores[index])
        if value is None or not np.isfinite(value):
            continue
        draws.append(float(value))
    report: Dict[str, Any] = {
        "method": "bootstrap_percentile",
        "statistic": getattr(statistic, "__name__", "statistic"),
        "resamples_requested": resamples,
        "resamples_used": len(draws),
        "alpha": alpha,
        "point": None if point is None else float(point),
        "low": None,
        "high": None,
    }
    if not draws:
        return report
    ordered = np.sort(np.asarray(draws, dtype=float))
    last = ordered.size - 1
    low_at = int(math.floor((alpha / 2.0) * last))
    high_at = int(math.ceil((1.0 - alpha / 2.0) * last))
    report["low"] = float(ordered[low_at])
    report["high"] = float(ordered[high_at])
    return report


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


def _withhold_calendar_order_key(graph: Any, row: Mapping) -> None:
    """Keep a capture-calendar order key off the time encoder.

    The key orders the split. It is not a measured timestamp. Training,
    calibration scoring, and validation scoring all call this before the
    forward that reads ``graph.t``. A row with a real timestamp is unchanged.
    """
    if row.get("timestamp_kind") == "capture_calendar_and_row_order":
        graph.t = torch.zeros_like(graph.t)


def assert_one_flow_graph(graph: Any) -> None:
    """A detection graph is one edge, so later flows cannot update its memory."""
    edges = int(graph.src.shape[0])
    if edges != 1:
        raise TemporalLeakageError(
            "detection graphs must contain one flow so future flows cannot update memory"
        )


def flow_from_row(row: Mapping) -> Dict[str, Any]:
    features = dict(row["features"])
    if any(str(key).lower().startswith("label") for key in features):
        raise FeatureLeakageError(f"row {row.get('row_id')} uses the label as a feature")
    sources = dict(row["feature_sources"])
    if sources.get("uses_label"):
        raise FeatureLeakageError(f"row {row.get('row_id')} uses the label as a feature")
    sources["capture_ids_used"] = [str(item) for item in row["feature_sources"]["capture_ids_used"]]
    # The label stays off the flow. Missing export fields are not filled in here.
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
        _withhold_calendar_order_key(graph, row)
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
    calibration_fraction: float = 0.2,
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
        calibration_fraction=calibration_fraction,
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
    calibration_rows: Optional[Sequence[Mapping]] = None,
    calibration_fraction: float = 0.2,
    on_fit: Optional[FitCallback] = None,
    split_parts: Optional[Mapping[str, Sequence[Mapping]]] = None,
) -> Dict[str, Any]:
    """Fit the earlier training period, freeze a threshold, then score validation.

    Holdout rows are absent. The decision threshold is chosen on a calibration
    slice inside the training period, never on the rows whose metrics are reported.
    """
    device_name = device or os.environ.get("TORCH_DEVICE", "cpu")
    audit: List[Dict[str, Any]] = []
    supplied_calibration = list(calibration_rows or [])
    assert_rows_unleaked(list(train_rows) + list(validation_rows) + supplied_calibration)
    _audit(audit, "leakage_check", result="passed")
    _reject_holdout_rows(
        train_rows,
        validation_rows,
        held_out_captures,
        held_out_row_ids,
        calibration_rows=supplied_calibration,
    )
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
    if calibration_rows is None:
        fit_rows, calibration_slice = carve_calibration_slice(train_rows, calibration_fraction)
    else:
        fit_rows = [_retag(row, "train") for row in train_rows]
        calibration_slice = [_retag(row, "calibration") for row in calibration_rows]
    _assert_calibration_slice(fit_rows, calibration_slice, validation_rows, held_out_time_start)
    _assert_disjoint_ids(fit_rows, calibration_slice, validation_rows, held_out_row_ids)
    _audit(
        audit,
        "carve_calibration",
        fit_row_count=len(fit_rows),
        calibration_row_count=len(calibration_slice),
        selected_on="training_period_calibration",
    )

    _notify(on_fit, "normalizer", fit_rows)
    fitted = fit_normalization_stats(fit_rows, BASELINE_FEATURE_NAMES)
    _audit(audit, "fit_normalizer", row_count=len(fit_rows))
    fit_norm = [_with_features(row, fitted) for row in fit_rows]
    calibration_norm = [_with_features(row, fitted) for row in calibration_slice]
    validation_norm = [_with_features(row, fitted) for row in validation_rows]
    class_weight = positive_class_weight([int(row["label"]) for row in fit_norm])

    baseline = LogisticFlowBaseline(seed=seed)
    _notify(on_fit, "baseline", fit_norm)
    baseline.fit(fit_norm, positive_weight=class_weight)
    _audit(audit, "fit_baseline", row_count=len(fit_norm))

    _notify(on_fit, "tgn", fit_norm)
    trainer = _train_isolated(
        fit_norm,
        seed=seed,
        epochs=epochs,
        device=device_name,
        learning_rate=learning_rate,
        weight_decay=weight_decay,
        positive_weight=class_weight,
        verbose=verbose,
    )
    model = trainer.model
    _audit(audit, "fit_tgn", row_count=len(fit_rows), validation_loader=False)

    fit_ids = [str(row["row_id"]) for row in fit_rows]
    calibration_ids = [str(row["row_id"]) for row in calibration_slice]
    validation_ids = [str(row["row_id"]) for row in validation_rows]
    held_ids = [str(row_id) for row_id in held_out_row_ids]
    if set(baseline.fit_row_ids) != set(fit_ids):
        raise FeatureLeakageError("baseline fit rows are not the fit slice")
    if set(baseline.fit_row_ids) & set(held_ids):
        raise FeatureLeakageError("baseline fit included a held-out row")
    if set(baseline.fit_row_ids) & set(validation_ids):
        raise FeatureLeakageError("baseline fit included a validation row")

    baseline_calibration = baseline.predict_proba(calibration_norm)
    tgn_calibration = _score_isolated(model, calibration_norm, device_name, "calibration")
    _audit(audit, "score_calibration", row_count=len(calibration_slice))
    calibration_labels = np.asarray([int(row["label"]) for row in calibration_slice], dtype=int)
    tgn_calibrator = PlattCalibrator(seed)
    baseline_calibrator = PlattCalibrator(seed)
    tgn_calibrator.fit(tgn_calibration, calibration_labels, calibration_ids)
    baseline_calibrator.fit(baseline_calibration, calibration_labels, calibration_ids)
    _audit(audit, "calibrate_training_period", row_count=len(calibration_slice))
    if set(tgn_calibrator.row_ids) != set(calibration_ids):
        raise FeatureLeakageError("calibrator rows are not the training-period calibration slice")
    if set(tgn_calibrator.row_ids) & set(held_ids):
        raise FeatureLeakageError("calibrator fit included a held-out row")
    if set(tgn_calibrator.row_ids) & set(validation_ids):
        raise FeatureLeakageError("calibrator fit included a validation row")
    tgn_calibration_scaled = tgn_calibrator.transform(tgn_calibration)
    baseline_calibration_scaled = baseline_calibrator.transform(baseline_calibration)

    frozen = {
        "tgn": _freeze(
            "tgn",
            tgn_calibration_scaled,
            calibration_labels,
            audit,
            selected_on="training_period_calibration",
        ),
        "logistic_flow_baseline": _freeze(
            "logistic_flow_baseline",
            baseline_calibration_scaled,
            calibration_labels,
            audit,
            selected_on="training_period_calibration",
        ),
    }

    baseline_scores = baseline_calibrator.transform(baseline.predict_proba(validation_norm))
    tgn_scores = tgn_calibrator.transform(
        _score_isolated(model, validation_norm, device_name, "validation")
    )
    _audit(audit, "score_validation", row_count=len(validation_rows))
    validation_labels = np.asarray([int(row["label"]) for row in validation_rows], dtype=int)
    comparison = {
        "tgn": _validation_metrics(
            validation_rows, validation_labels, tgn_scores, frozen["tgn"]["decision_threshold"]
        ),
        "logistic_flow_baseline": _validation_metrics(
            validation_rows,
            validation_labels,
            baseline_scores,
            frozen["logistic_flow_baseline"]["decision_threshold"],
        ),
    }
    shared_ids = assert_same_evaluation_population(
        {name: item["evaluation_row_ids"] for name, item in comparison.items()}
    )
    if not include_row_ids:
        for item in comparison.values():
            del item["evaluation_row_ids"]
    comparison_report: Dict[str, Any] = {
        "same_split": True,
        "same_evaluation_population": True,
        "evaluation_population_sha256": population_sha256(shared_ids),
        "evaluation_row_count": len(shared_ids),
        "models": ["tgn", "logistic_flow_baseline"],
        "ranking": {name: item["ranking"] for name, item in comparison.items()},
        "validation": comparison,
    }
    if include_row_ids:
        comparison_report["evaluation_row_ids"] = shared_ids
    calendar_time = any(
        row.get("timestamp_kind") == "capture_calendar_and_row_order"
        for row in list(fit_rows) + list(calibration_slice) + list(validation_rows)
    )
    return {
        "schema_version": "sentinel.detection_validation.v2",
        "metrics_split": "validation",
        "metrics_population": metrics_population,
        "holdout_evaluated": False,
        "final_holdout_evaluated": False,
        "release_metrics_claimed": False,
        "threshold_selected_on": "training_period_calibration",
        "threshold_and_metrics_share_validation_rows": False,
        "validation_labels_used_during_fit": False,
        "validation_labels_used_for_threshold": False,
        "graphs_use_label_as_feature": False,
        "graph_policy": "one_flow_per_graph_memory_reset_each_forward",
        "graph_time_policy": (
            "calendar_order_key_withheld_from_the_encoder" if calendar_time else "row_timestamp"
        ),
        "seed": seed,
        "seed_not_used_for": [
            "row_assignment",
            "systematic_sample",
            "class_capped_training_sample",
        ],
        "hyperparameters": {
            "epochs": epochs,
            "learning_rate": learning_rate,
            "weight_decay": weight_decay,
            "positive_class_weight": class_weight,
            "positive_class_weight_source": "fit_rows_inside_training_period",
            "train_quantile": train_quantile,
            "validation_quantile": validation_quantile,
            "calibration_fraction": calibration_fraction,
            "held_out_captures": [str(item) for item in held_out_captures],
            "device": device_name,
            "model_config": dict(BETA_MODEL_CONFIG),
            "baseline_feature_names": list(BASELINE_FEATURE_NAMES),
            "held_out_time_start": float(held_out_time_start),
            "held_out_time_count": int(held_out_time_count),
            "held_out_environment_count": int(held_out_environment_count),
        },
        "split": _split_summary(
            split_parts,
            fit_rows,
            calibration_slice,
            validation_rows,
            include_row_ids,
        ),
        "usage": {
            "fit_row_ids": fit_ids if include_row_ids else [],
            "fit_row_count": len(fit_ids),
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
            "calibration_row_ids": calibration_ids if include_row_ids else [],
            "calibration_row_count": len(calibration_ids),
        },
        "audit": audit,
        "frozen_thresholds": frozen,
        "comparison": comparison_report,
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
    model: TemporalGraphNetwork, rows: Sequence[Mapping], device: str, role: str
) -> np.ndarray:
    model.eval()
    scores: List[float] = []
    with torch.no_grad():
        for row in rows:
            if row.get("split_role") != role:
                raise FeatureLeakageError(
                    f"{role} scoring received row {row.get('row_id')} "
                    f"role {row.get('split_role')}"
                )
            graph = build_isolated_temporal_graph([flow_from_row(row)]).to(device)
            assert_one_flow_graph(graph)
            _withhold_calendar_order_key(graph, row)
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
    pr_auc = corrected_average_precision(labels, scores)
    roc_auc = corrected_roc_auc(labels, scores)
    row_ids = evaluation_row_ids(rows)
    counts["pr_auc"] = pr_auc
    counts["pr_auc_defined"] = pr_auc is not None
    counts["pr_auc_method"] = "corrected_average_precision"
    counts["roc_auc"] = roc_auc
    counts["roc_auc_defined"] = roc_auc is not None
    counts["roc_auc_method"] = "sklearn.metrics.roc_auc_score"
    counts["per_category"] = category_counts(rows, scores, threshold)
    counts["metrics_split"] = "validation"
    counts["final_holdout"] = False
    counts["positive_prevalence"] = _ratio(int(np.sum(labels == 1)), int(labels.size))
    counts["mean_score_labeled_positive"] = _mean_where(scores, labels == 1)
    counts["mean_score_labeled_negative"] = _mean_where(scores, labels == 0)
    counts["uncertainty"] = confusion_uncertainty(counts)
    counts["evaluation_row_ids"] = row_ids
    counts["evaluation_population_sha256"] = population_sha256(row_ids)
    counts["ranking"] = ranking_claim(counts)
    return counts


def _freeze(
    model_name: str,
    scores: np.ndarray,
    labels: np.ndarray,
    audit: List[Dict[str, Any]],
    *,
    selected_on: str,
) -> Dict[str, Any]:
    threshold = select_decision_threshold(scores, labels)
    frozen = {
        "model": model_name,
        "decision_threshold": threshold,
        "threshold_approval": "test",
        "selected_on": selected_on,
        "held_out_rows_consulted": False,
        "validation_rows_consulted": False,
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
    calibration_rows: Sequence[Mapping] = (),
) -> None:
    blocked_captures = {str(item) for item in held_out_captures}
    blocked_ids = {str(item) for item in held_out_row_ids}
    for row in list(train_rows) + list(validation_rows) + list(calibration_rows):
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


def carve_calibration_slice(
    train_rows: Sequence[Mapping], fraction: float
) -> tuple[List[Dict[str, Any]], List[Dict[str, Any]]]:
    """Take the later fraction of a training period as the threshold slice."""
    ordered = sorted(train_rows, key=lambda row: (float(row["timestamp"]), str(row["row_id"])))
    fit_items, calibration_items = split_ordered_training_period(ordered, fraction)
    return (
        [_retag(row, "train") for row in fit_items],
        [_retag(row, "calibration") for row in calibration_items],
    )


def _retag(row: Mapping, role: str) -> Dict[str, Any]:
    copied = dict(row)
    copied["split_role"] = role
    return copied


def _assert_calibration_slice(
    fit_rows: Sequence[Mapping],
    calibration_rows: Sequence[Mapping],
    validation_rows: Sequence[Mapping],
    held_out_time_start: float,
) -> None:
    if not fit_rows or not calibration_rows or not validation_rows:
        raise TemporalLeakageError("fit, calibration, and validation must all be non-empty")
    fit_end = max(float(row["timestamp"]) for row in fit_rows)
    calibration_start = min(float(row["timestamp"]) for row in calibration_rows)
    calibration_end = max(float(row["timestamp"]) for row in calibration_rows)
    validation_start = min(float(row["timestamp"]) for row in validation_rows)
    validation_end = max(float(row["timestamp"]) for row in validation_rows)
    ordered = (
        fit_end < calibration_start
        and calibration_end < validation_start
        and validation_end <= float(held_out_time_start)
    )
    if not ordered:
        raise TemporalLeakageError(
            "calibration slice is not inside the training period before validation"
        )


def _assert_disjoint_ids(
    fit_rows: Sequence[Mapping],
    calibration_rows: Sequence[Mapping],
    validation_rows: Sequence[Mapping],
    held_out_row_ids: Sequence[str],
) -> None:
    held = {str(row_id) for row_id in held_out_row_ids}
    seen: Dict[str, str] = {}
    groups = (
        ("fit", fit_rows),
        ("calibration", calibration_rows),
        ("validation", validation_rows),
    )
    for name, rows in groups:
        ids = [str(row["row_id"]) for row in rows]
        if len(ids) != len(set(ids)):
            raise FeatureLeakageError(f"{name} contains duplicate row ids")
        for row_id in ids:
            previous = seen.get(row_id)
            if previous is not None:
                raise FeatureLeakageError(f"row {row_id} is in both {previous} and {name}")
            if row_id in held:
                raise FeatureLeakageError(f"row {row_id} is a withheld holdout id")
            seen[row_id] = name


def _split_summary(
    parts: Optional[Mapping[str, Sequence[Mapping]]],
    fit_rows: Sequence[Mapping],
    calibration_rows: Sequence[Mapping],
    validation_rows: Sequence[Mapping],
    include_row_ids: bool,
) -> Dict[str, Any]:
    def _ids(rows: Sequence[Mapping]) -> List[str]:
        return [str(row["row_id"]) for row in rows] if include_row_ids else []

    if parts is not None:
        summary: Dict[str, Any] = {}
        for name, rows in parts.items():
            if name == "held_out":
                continue
            summary[name] = {
                "count": len(rows),
                "row_ids": [row["row_id"] for row in rows] if include_row_ids else [],
            }
    else:
        summary = {
            "train": {"count": len(fit_rows) + len(calibration_rows), "row_ids": []},
            "validation": {"count": len(validation_rows), "row_ids": []},
        }
    summary["fit"] = {"count": len(fit_rows), "row_ids": _ids(fit_rows)}
    summary["calibration"] = {"count": len(calibration_rows), "row_ids": _ids(calibration_rows)}
    summary["applied_before_fit"] = True
    return summary


def _notify(on_fit: Optional[FitCallback], stage: str, rows: Sequence[Mapping]) -> None:
    if on_fit is not None:
        on_fit(stage, rows)


def _audit(audit: List[Dict[str, Any]], step: str, **extra: Any) -> None:
    event: Dict[str, Any] = {"sequence": len(audit) + 1, "step": step}
    event.update(extra)
    audit.append(event)
