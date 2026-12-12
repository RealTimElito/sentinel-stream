"""Fixture qualification: lineage, leakage checks, calibration, and held-out report.

Approved real data is not an input. Reports from this module stay unqualified.
"""

from __future__ import annotations

import hashlib
import importlib
import io
import json
import os
import platform
from datetime import datetime
from pathlib import Path
from typing import Any, Callable, Dict, List, Mapping, Optional, Sequence, Tuple, TypedDict, cast

import numpy as np
import pandas as pd
import torch
import torch_geometric
import yaml
from torch.utils.data import DataLoader

from ..utils.feature_engineering import (
    FEATURE_VERSION,
    FeatureLeakageError,
    apply_normalization,
    assert_rows_unleaked,
    feature_processing_record,
    fit_normalization_stats,
)
from .baseline import (
    BASELINE_FEATURE_NAMES,
    LogisticFlowBaseline,
    NumpyLogistic,
    baseline_feature_record,
)
from .graph_construction import build_isolated_temporal_graph
from .tgn_model import TemporalGraphNetwork
from .training import (
    TemporalGraphDataset,
    TGNTrainer,
    collate_temporal_batch,
    set_training_seed,
)

MODEL_VERSION = "sentinel.tgn.v1-beta-dims"


class _BetaModelConfig(TypedDict):
    node_dim: int
    edge_dim: int
    time_dim: int
    memory_dim: int
    message_dim: int
    num_layers: int
    num_heads: int
    dropout: float


BETA_MODEL_CONFIG: _BetaModelConfig = {
    "node_dim": 64,
    "edge_dim": 32,
    "time_dim": 16,
    "memory_dim": 64,
    "message_dim": 64,
    "num_layers": 2,
    "num_heads": 4,
    "dropout": 0.1,
}
SCORECARD_ROWS = (
    ("recall_ge_95_percent", "recall >= 95%"),
    ("precision_ge_90_percent", "precision >= 90%"),
    ("false_positives_le_1_percent", "false positives <= 1%"),
)
OPEN_SCORECARD_REASON = (
    "Approved real held-out data is pending. "
    "This fixture run does not measure the release scorecard."
)


class UnapprovedDataError(ValueError):
    """A path points at data/raw, which is not approved evaluation data."""


def local_timestamp() -> str:
    now = datetime.now().astimezone()
    return now.strftime("%Y-%m-%dT%H:%M:%S") + now.strftime("%z")


def dependency_versions() -> Dict[str, str]:
    versions = {
        "python": platform.python_version(),
        "torch": torch.__version__,
        "torch_geometric": torch_geometric.__version__,
        "numpy": np.__version__,
        "pandas": pd.__version__,
        "pyyaml": yaml.__version__,
    }
    for distribution, module_name in (("scikit-learn", "sklearn"),):
        versions[distribution] = _optional_version(module_name)
    return versions


def assert_path_not_unapproved_raw(path: str) -> None:
    """Refuse data/raw. Those files are not approved held-out data."""
    parts = Path(os.path.abspath(path)).parts
    for index, part in enumerate(parts[:-1]):
        if part == "data" and parts[index + 1] == "raw":
            raise UnapprovedDataError(
                "data/raw is not approved held-out data and is not a qualification input"
            )


def split_rows(
    rows: Sequence[Mapping],
    *,
    held_out_captures: Sequence[str],
    train_quantile: float,
    validation_quantile: float,
) -> Dict[str, List[Dict[str, Any]]]:
    """Split by capture environment and then by time, before any fit."""
    if not 0.0 < train_quantile < validation_quantile < 1.0:
        raise ValueError("quantiles must satisfy 0 < train < validation < 1")
    held_caps = {str(item) for item in held_out_captures}
    environment_rows = [row for row in rows if str(row["capture_id"]) in held_caps]
    eligible = [row for row in rows if str(row["capture_id"]) not in held_caps]
    eligible_sorted = sorted(
        eligible, key=lambda row: (float(row["timestamp"]), str(row["row_id"]))
    )
    count = len(eligible_sorted)
    if count < 3:
        raise ValueError("time split needs at least 3 rows outside the held-out environments")
    train_end = min(max(int(count * train_quantile), 1), count - 2)
    val_end = min(max(int(count * validation_quantile), train_end + 1), count - 1)
    train_rows = eligible_sorted[:train_end]
    validation_rows = eligible_sorted[train_end:val_end]
    time_rows = eligible_sorted[val_end:]
    if not train_rows or not validation_rows or not time_rows:
        raise ValueError("split produced an empty train, validation, or time holdout slice")
    tagged_train = _tag(train_rows, "train")
    tagged_validation = _tag(validation_rows, "validation")
    tagged_time = _tag(time_rows, "held_out")
    tagged_environment = _tag(environment_rows, "held_out")
    return {
        "train": tagged_train,
        "validation": tagged_validation,
        "held_out_time": tagged_time,
        "held_out_environment": tagged_environment,
        "held_out": tagged_time + tagged_environment,
    }


def run_qualification(
    fixture_path: str | Path,
    *,
    output_dir: str | Path | None = None,
    seed: int = 7,
    train_quantile: float = 0.5,
    validation_quantile: float = 0.75,
    held_out_captures: Sequence[str] = ("lab-c",),
    epochs: int = 1,
    device: Optional[str] = None,
    on_fit: Optional[Callable[[str, Sequence[Mapping]], None]] = None,
) -> Dict[str, Any]:
    """Qualify the training pipeline on one synthetic fixture.

    Leakage failures raise before fit. Held-out rows are not fit or calibrated.
    Thresholds are frozen on validation scores before the held-out report.
    """
    path = Path(fixture_path)
    payload = json.loads(path.read_text(encoding="utf-8"))
    if payload.get("input_class") != "synthetic_fixture":
        raise ValueError("qualification accepts synthetic_fixture inputs only")
    rows = payload["rows"]
    _validate_unique_ids(rows)
    device_name = device or os.environ.get("TORCH_DEVICE", "cpu")
    audit: List[Dict[str, Any]] = []
    # Reject leaked fixtures before split or fit so those rows cannot train a model.
    assert_rows_unleaked(rows)
    _append_audit(audit, "leakage_check", result="passed")
    parts = split_rows(
        rows,
        held_out_captures=held_out_captures,
        train_quantile=train_quantile,
        validation_quantile=validation_quantile,
    )
    _append_audit(audit, "split")
    lineage = _lineage(
        path,
        payload,
        seed=seed,
        train_quantile=train_quantile,
        validation_quantile=validation_quantile,
        held_out_captures=held_out_captures,
        parts=parts,
    )
    _append_audit(audit, "lineage")

    train_rows = parts["train"]
    validation_rows = parts["validation"]
    held_out_rows = parts["held_out"]
    _require_roles(train_rows, {"train"}, "fit")

    fitted = fit_normalization_stats(train_rows, BASELINE_FEATURE_NAMES)
    _notify_fit(on_fit, "normalizer", train_rows)
    _append_audit(audit, "fit_normalizer", row_count=len(train_rows))
    train_norm = [_with_normalized_features(row, fitted) for row in train_rows]
    validation_norm = [_with_normalized_features(row, fitted) for row in validation_rows]
    held_out_norm = [_with_normalized_features(row, fitted) for row in held_out_rows]

    _require_roles(train_norm, {"train"}, "fit")
    baseline = LogisticFlowBaseline(seed=seed)
    _notify_fit(on_fit, "baseline", train_norm)
    baseline.fit(train_norm)
    _append_audit(audit, "fit_baseline", row_count=len(train_norm))

    set_training_seed(seed)
    _notify_fit(on_fit, "tgn", train_rows)
    model = _train_tgn(train_rows, validation_rows, seed=seed, epochs=epochs, device=device_name)
    _append_audit(audit, "fit_tgn", row_count=len(train_rows))

    baseline_validation = baseline.predict_proba(validation_norm)
    tgn_validation = _score_tgn(model, validation_rows, device_name)
    _append_audit(audit, "score_validation", row_count=len(validation_rows))

    _require_roles(validation_rows, {"validation"}, "calibration")
    tgn_calibrator = PlattCalibrator(seed)
    baseline_calibrator = PlattCalibrator(seed)
    tgn_calibrator.fit(
        tgn_validation,
        _labels(validation_rows),
        [row["row_id"] for row in validation_rows],
    )
    baseline_calibrator.fit(
        baseline_validation,
        _labels(validation_rows),
        [row["row_id"] for row in validation_rows],
    )
    _append_audit(audit, "calibrate_validation", row_count=len(validation_rows))
    tgn_validation_calibrated = tgn_calibrator.transform(tgn_validation)
    baseline_validation_calibrated = baseline_calibrator.transform(baseline_validation)

    frozen = {
        "tgn": _freeze_threshold("tgn", tgn_validation_calibrated, _labels(validation_rows), audit),
        "logistic_flow_baseline": _freeze_threshold(
            "logistic_flow_baseline",
            baseline_validation_calibrated,
            _labels(validation_rows),
            audit,
        ),
    }

    tgn_held = _score_tgn(model, held_out_rows, device_name)
    baseline_held = baseline.predict_proba(held_out_norm)
    tgn_held_calibrated = tgn_calibrator.transform(tgn_held)
    baseline_held_calibrated = baseline_calibrator.transform(baseline_held)
    held_out_comparison = {
        "tgn": operating_counts(
            _labels(held_out_rows),
            tgn_held_calibrated,
            frozen["tgn"]["decision_threshold"],
        ),
        "logistic_flow_baseline": operating_counts(
            _labels(held_out_rows),
            baseline_held_calibrated,
            frozen["logistic_flow_baseline"]["decision_threshold"],
        ),
    }
    _append_audit(audit, "held_out_report", row_count=len(held_out_rows))
    for item in frozen.values():
        item["frozen_before_held_out"] = _step_before(audit, "freeze_threshold", "held_out_report")

    checkpoint = _build_checkpoint(
        model,
        decision_threshold=frozen["tgn"]["decision_threshold"],
        threshold_version=frozen["tgn"]["threshold_version"],
        evaluation_ref=_evaluation_ref(output_dir),
        created_at=local_timestamp(),
    )
    normalizer_ids = cast(Sequence[str], fitted["fit_row_ids"])
    fit_ids = list(
        dict.fromkeys(
            list(normalizer_ids)
            + list(baseline.fit_row_ids)
            + [row["row_id"] for row in train_rows]
        )
    )
    calibration_ids = list(
        dict.fromkeys(list(tgn_calibrator.row_ids) + list(baseline_calibrator.row_ids))
    )
    held_ids = [row["row_id"] for row in held_out_rows]
    report = {
        "schema_version": "sentinel.evaluation.v1",
        "input_class": "synthetic_fixture",
        "release_metrics_claimed": False,
        "approved_real_data": False,
        "approved_passive_replay": False,
        "github_written": False,
        "capture_live": False,
        "download_executed": False,
        "lineage": lineage,
        "split": _split_summary(parts, lineage["split_definition"]),
        "usage": {
            "fit_row_ids": fit_ids,
            "fit_stages": {
                "normalizer": list(normalizer_ids),
                "baseline": list(baseline.fit_row_ids),
                "tgn": [row["row_id"] for row in train_rows],
            },
            "calibration_row_ids": calibration_ids,
            "calibration_stages": {
                "tgn": list(tgn_calibrator.row_ids),
                "logistic_flow_baseline": list(baseline_calibrator.row_ids),
            },
            "held_out_row_ids": held_ids,
            "held_out_used_for_fit": not set(held_ids).isdisjoint(fit_ids),
            "held_out_used_for_calibration": not set(held_ids).isdisjoint(calibration_ids),
        },
        "audit": audit,
        "frozen_thresholds": frozen,
        "comparison": {
            "same_split": True,
            "models": ["tgn", "logistic_flow_baseline"],
            "feature_handling": {
                "tgn": "raw_flow_fields_from_the_same_split_rows",
                "logistic_flow_baseline": "train_split_normalization_applied",
            },
            "baseline": baseline_feature_record(),
            "validation": {
                "tgn": operating_counts(
                    _labels(validation_rows),
                    tgn_validation_calibrated,
                    frozen["tgn"]["decision_threshold"],
                ),
                "logistic_flow_baseline": operating_counts(
                    _labels(validation_rows),
                    baseline_validation_calibrated,
                    frozen["logistic_flow_baseline"]["decision_threshold"],
                ),
            },
            "held_out_fixture": held_out_comparison,
            "note": "Fixture counts are not release metrics.",
        },
        "scorecard": _open_scorecard(),
        "artifact": _artifact_metadata(checkpoint),
        "artifact_missing_fields": ["model_state_dict"],
    }
    if output_dir is not None:
        _write_outputs(Path(output_dir), report)
    return {"report": report, "checkpoint": checkpoint}


class PlattCalibrator:
    """Platt scaling fit on one score column. The caller supplies validation rows only."""

    def __init__(self, seed: int):
        self.seed = seed
        self.row_ids: List[str] = []
        self.model = NumpyLogistic(seed=seed)
        self._fitted = False

    def fit(self, scores: np.ndarray, labels: np.ndarray, row_ids: Sequence[str]) -> None:
        self.row_ids = [str(row_id) for row_id in row_ids]
        shaped = np.asarray(scores, dtype=float).reshape(-1, 1)
        self.model.fit(shaped, np.asarray(labels, dtype=int))
        self._fitted = True

    def transform(self, scores: np.ndarray) -> np.ndarray:
        if not self._fitted:
            raise RuntimeError("calibrator was used before it was fit")
        shaped = np.asarray(scores, dtype=float).reshape(-1, 1)
        return self.model.predict_proba(shaped)


def select_decision_threshold(scores: np.ndarray, labels: np.ndarray) -> float:
    """Choose a threshold from validation scores. This value is not release approval."""
    scores = np.asarray(scores, dtype=float)
    labels = np.asarray(labels, dtype=int)
    if scores.size == 0:
        return 1.0
    candidates = np.unique(scores)
    best_threshold = float(candidates[0])
    best_f1 = -1.0
    for threshold in candidates:
        predictions = (scores >= float(threshold)).astype(int)
        score = _f1(labels, predictions)
        if score > best_f1 or (score == best_f1 and float(threshold) > best_threshold):
            best_f1 = score
            best_threshold = float(threshold)
    return best_threshold


def operating_counts(labels: np.ndarray, scores: np.ndarray, threshold: float) -> Dict[str, Any]:
    labels = np.asarray(labels, dtype=int)
    scores = np.asarray(scores, dtype=float)
    predictions = (scores >= threshold).astype(int)
    true_positive = int(np.sum((predictions == 1) & (labels == 1)))
    false_positive = int(np.sum((predictions == 1) & (labels == 0)))
    true_negative = int(np.sum((predictions == 0) & (labels == 0)))
    false_negative = int(np.sum((predictions == 0) & (labels == 1)))
    return {
        "true_positive": true_positive,
        "false_positive": false_positive,
        "true_negative": true_negative,
        "false_negative": false_negative,
        "precision": _ratio(true_positive, true_positive + false_positive),
        "recall": _ratio(true_positive, true_positive + false_negative),
        "false_positive_rate": _ratio(false_positive, false_positive + true_negative),
        "decision_threshold": float(threshold),
        "count": int(labels.size),
        "release_gate": "open",
        "release_measurement": False,
    }


def checkpoint_digest(checkpoint: Mapping) -> str:
    """SHA-256 of the checkpoint bytes with manifest.digest removed."""
    payload = _digest_payload(checkpoint)
    buffer = io.BytesIO()
    torch.save(payload, buffer)
    return hashlib.sha256(buffer.getvalue()).hexdigest()


def state_dict_sha256(state_dict: Mapping[str, torch.Tensor]) -> str:
    cpu_state = {key: value.detach().cpu() for key, value in state_dict.items()}
    buffer = io.BytesIO()
    torch.save(cpu_state, buffer)
    return hashlib.sha256(buffer.getvalue()).hexdigest()


def _train_tgn(
    train_rows: Sequence[Mapping],
    validation_rows: Sequence[Mapping],
    *,
    seed: int,
    epochs: int,
    device: str,
) -> TemporalGraphNetwork:
    _require_roles(train_rows, {"train"}, "fit")
    _require_roles(validation_rows, {"validation"}, "validation")
    set_training_seed(seed)
    model = TemporalGraphNetwork(**BETA_MODEL_CONFIG)
    trainer = TGNTrainer(model, device=device, learning_rate=1e-3)
    train_graphs, train_labels = _graphs_for_rows(train_rows)
    train_loader = DataLoader(
        TemporalGraphDataset(train_graphs, train_labels),
        batch_size=min(2, len(train_graphs)),
        shuffle=False,
        collate_fn=collate_temporal_batch,
    )
    val_loader = None
    if validation_rows:
        val_graphs, val_labels = _graphs_for_rows(validation_rows)
        val_loader = DataLoader(
            TemporalGraphDataset(val_graphs, val_labels),
            batch_size=min(2, len(val_graphs)),
            shuffle=False,
            collate_fn=collate_temporal_batch,
        )
    trainer.train(
        train_loader,
        val_loader=val_loader,
        num_epochs=max(1, epochs),
        early_stopping_patience=10,
        verbose=False,
    )
    return model


def _graphs_for_rows(rows: Sequence[Mapping]) -> Tuple[list, list]:
    graphs = []
    labels = []
    group: List[Mapping] = []
    capture: Optional[str] = None

    def flush() -> None:
        nonlocal group, capture
        if not group:
            return
        flows = [_flow_from_row(row) for row in group]
        graphs.append(build_isolated_temporal_graph(flows))
        labels.append(1 if any(int(row["label"]) == 1 for row in group) else 0)
        group = []
        capture = None

    for row in rows:
        row_capture = str(row["capture_id"])
        if group and (row_capture != capture or len(group) >= 4):
            flush()
        group.append(row)
        capture = row_capture
    flush()
    if not graphs:
        raise ValueError("no graphs were built for the split slice")
    return graphs, labels


def _score_tgn(model: TemporalGraphNetwork, rows: Sequence[Mapping], device: str) -> np.ndarray:
    model.eval()
    scores: List[float] = []
    with torch.no_grad():
        for row in rows:
            graph = build_isolated_temporal_graph([_flow_from_row(row)]).to(device)
            logits, _ = model(graph)
            scores.append(float(torch.sigmoid(logits.mean()).item()))
    return np.asarray(scores, dtype=float)


def _flow_from_row(row: Mapping) -> Dict[str, Any]:
    features = dict(row["features"])
    size = int(float(row.get("packet_size", features.get("size_mean", 0))))
    return {
        "src_ip": str(row["src_ip"]),
        "dst_ip": str(row["dst_ip"]),
        "src_port": int(row["src_port"]),
        "dst_port": int(row["dst_port"]),
        "protocol": int(row["protocol"]),
        "timestamp": float(row["timestamp"]),
        "packet_count": float(row.get("packet_count", features.get("packet_count", 0))),
        "total_bytes": float(row.get("total_bytes", features.get("total_bytes", 0))),
        "duration": float(row.get("duration", features.get("duration", 0.0))),
        "packet_size": size,
        "size": size,
        "features": features,
        "capture_id": str(row["capture_id"]),
        "feature_sources": {
            "max_timestamp_used": float(row["feature_sources"]["max_timestamp_used"]),
            "capture_ids_used": list(row["feature_sources"]["capture_ids_used"]),
            "uses_label": bool(row["feature_sources"].get("uses_label", False)),
        },
        "split_role": row.get("split_role"),
        "packets": list(row.get("packets") or []),
    }


def _build_checkpoint(
    model: TemporalGraphNetwork,
    *,
    decision_threshold: float,
    threshold_version: str,
    evaluation_ref: str,
    created_at: str,
) -> Dict[str, Any]:
    config = dict(BETA_MODEL_CONFIG)
    config.update(
        {
            "node_dim": model.node_dim,
            "edge_dim": model.edge_dim,
            "time_dim": model.time_dim,
            "memory_dim": model.memory_dim,
            "message_dim": model.message_dim,
            "num_layers": len(model.gnn_layers),
        }
    )
    checkpoint: Dict[str, Any] = {
        "format": "sentinel.checkpoint.v1",
        "model_state_dict": {
            key: value.detach().cpu() for key, value in model.state_dict().items()
        },
        "model_config": config,
        "manifest": {
            "provenance": {
                "producer": "w02-evaluation",
                "input_class": "synthetic_fixture",
                "demo_only": True,
                "trusted": False,
                "created_at": created_at,
            },
            "model_version": MODEL_VERSION,
            "feature_version": FEATURE_VERSION,
            "threshold_version": threshold_version,
            "thresholds": {"decision_threshold": float(decision_threshold)},
            "threshold_approval": "test",
            "evaluation_ref": evaluation_ref,
        },
    }
    checkpoint["manifest"]["digest"] = checkpoint_digest(checkpoint)
    return checkpoint


def _artifact_metadata(checkpoint: Mapping) -> Dict[str, Any]:
    return {
        "format": checkpoint["format"],
        "model_config": dict(checkpoint["model_config"]),
        "model_state_dict_sha256": state_dict_sha256(checkpoint["model_state_dict"]),
        "missing_fields": ["model_state_dict"],
        "missing_reason": (
            "model_state_dict is present on the runtime sentinel.checkpoint.v1 object and "
            "hashed as model_state_dict_sha256. It is omitted from the committed JSON record "
            "because weight files matching *.pt are gitignored."
        ),
        "manifest": json.loads(json.dumps(checkpoint["manifest"])),
    }


def _digest_payload(checkpoint: Mapping) -> Dict[str, Any]:
    manifest = {key: value for key, value in checkpoint["manifest"].items() if key != "digest"}
    return {
        "format": checkpoint["format"],
        "model_state_dict": {
            key: value.detach().cpu() for key, value in checkpoint["model_state_dict"].items()
        },
        "model_config": dict(checkpoint["model_config"]),
        "manifest": manifest,
    }


def _lineage(
    path: Path,
    payload: Mapping,
    *,
    seed: int,
    train_quantile: float,
    validation_quantile: float,
    held_out_captures: Sequence[str],
    parts: Mapping[str, Sequence[Mapping]],
) -> Dict[str, Any]:
    train_rows = list(parts["train"])
    validation_rows = list(parts["validation"])
    time_rows = list(parts["held_out_time"])
    raw = path.read_bytes()
    try:
        display_path = path.resolve().relative_to(Path.cwd().resolve()).as_posix()
    except ValueError:
        display_path = path.as_posix()
    return {
        "schema_version": "sentinel.lineage.v1",
        "dataset": {
            "dataset_id": payload.get("dataset_id"),
            "input_class": payload.get("input_class"),
            "path": display_path,
            "content_sha256": hashlib.sha256(raw).hexdigest(),
            "row_count": len(payload["rows"]),
            "approved_real_data": False,
            "approved_passive_replay": False,
        },
        "seed": seed,
        "seed_used_for": ["model_initialization", "baseline_solver", "calibrator_solver"],
        "seed_not_used_for": ["row_assignment"],
        "dependency_versions": dependency_versions(),
        "feature_version": FEATURE_VERSION,
        "feature_processing": feature_processing_record(),
        "split_definition": {
            "method": "time_and_capture_environment",
            "applied_before_fit": True,
            "train_quantile": train_quantile,
            "validation_quantile": validation_quantile,
            "held_out_captures": [str(item) for item in held_out_captures],
            "train_end_timestamp": max(float(row["timestamp"]) for row in train_rows),
            "validation_end_timestamp": max(float(row["timestamp"]) for row in validation_rows),
            "time_holdout_start_timestamp": min(float(row["timestamp"]) for row in time_rows),
            "role_counts": {
                "train": len(train_rows),
                "validation": len(validation_rows),
                "held_out_time": len(time_rows),
                "held_out_environment": len(parts["held_out_environment"]),
                "held_out": len(parts["held_out"]),
            },
        },
    }


def _split_summary(parts: Mapping[str, Sequence[Mapping]], definition: Mapping) -> Dict[str, Any]:
    return {
        "definition": dict(definition),
        "train_row_ids": [row["row_id"] for row in parts["train"]],
        "validation_row_ids": [row["row_id"] for row in parts["validation"]],
        "held_out_row_ids": [row["row_id"] for row in parts["held_out"]],
        "held_out_time_row_ids": [row["row_id"] for row in parts["held_out_time"]],
        "held_out_environment_row_ids": [row["row_id"] for row in parts["held_out_environment"]],
    }


def _freeze_threshold(
    model_name: str,
    scores: np.ndarray,
    labels: np.ndarray,
    audit: List[Dict[str, Any]],
) -> Dict[str, Any]:
    threshold = select_decision_threshold(scores, labels)
    frozen = {
        "model": model_name,
        "decision_threshold": threshold,
        "threshold_version": f"fixture-validation-f1-{model_name}-test",
        "threshold_approval": "test",
        "selected_on": "validation",
        "held_out_rows_consulted": False,
        "frozen_at": local_timestamp(),
        "config_default_0_5_is_release_approved": False,
    }
    _append_audit(audit, "freeze_threshold", model=model_name, decision_threshold=threshold)
    frozen["audit_sequence"] = audit[-1]["sequence"]
    return frozen


def _open_scorecard() -> Dict[str, Any]:
    rows = {}
    for key, claim in SCORECARD_ROWS:
        rows[key] = {
            "status": "open",
            "measured": False,
            "claim": claim,
            "reason": OPEN_SCORECARD_REASON,
        }
    return {
        "status": "open",
        "measured": False,
        "rows": rows,
    }


def _tag(rows: Sequence[Mapping], role: str) -> List[Dict[str, Any]]:
    tagged = []
    for row in rows:
        copied = dict(row)
        copied["features"] = dict(row["features"])
        sources = dict(row["feature_sources"])
        sources["capture_ids_used"] = list(row["feature_sources"]["capture_ids_used"])
        copied["feature_sources"] = sources
        if row.get("packets") is not None:
            copied["packets"] = [dict(packet) for packet in row["packets"]]
        copied["split_role"] = role
        tagged.append(copied)
    return tagged


def _with_normalized_features(row: Mapping, fitted: Mapping) -> Dict[str, Any]:
    copied = dict(row)
    copied["features"] = apply_normalization(row["features"], fitted)
    return copied


def _require_roles(rows: Sequence[Mapping], allowed: set, stage: str) -> None:
    for row in rows:
        role = row.get("split_role")
        if role not in allowed:
            raise FeatureLeakageError(f"{stage} received row {row.get('row_id')} with role {role}")


def _notify_fit(
    on_fit: Optional[Callable[[str, Sequence[Mapping]], None]],
    stage: str,
    rows: Sequence[Mapping],
) -> None:
    if on_fit is not None:
        on_fit(stage, rows)


def _labels(rows: Sequence[Mapping]) -> np.ndarray:
    return np.asarray([int(row["label"]) for row in rows], dtype=int)


def _validate_unique_ids(rows: Sequence[Mapping]) -> None:
    seen = set()
    for row in rows:
        row_id = str(row["row_id"])
        if row_id in seen:
            raise ValueError(f"duplicate row_id {row_id}")
        seen.add(row_id)


def _append_audit(audit: List[Dict[str, Any]], step: str, **extra: Any) -> None:
    event = {"sequence": len(audit) + 1, "step": step, "at": local_timestamp()}
    event.update(extra)
    audit.append(event)


def _step_before(audit: Sequence[Mapping], earlier: str, later: str) -> bool:
    earlier_at = [item["sequence"] for item in audit if item["step"] == earlier]
    later_at = [item["sequence"] for item in audit if item["step"] == later]
    return bool(earlier_at and later_at and max(earlier_at) < min(later_at))


def _f1(labels: np.ndarray, predictions: np.ndarray) -> float:
    true_positive = int(np.sum((predictions == 1) & (labels == 1)))
    false_positive = int(np.sum((predictions == 1) & (labels == 0)))
    false_negative = int(np.sum((predictions == 0) & (labels == 1)))
    precision = _ratio(true_positive, true_positive + false_positive)
    recall = _ratio(true_positive, true_positive + false_negative)
    if precision + recall == 0.0:
        return 0.0
    return 2.0 * precision * recall / (precision + recall)


def _optional_version(module_name: str) -> str:
    try:
        module = importlib.import_module(module_name)
    except ImportError:
        return "not_installed"
    return str(getattr(module, "__version__", "unknown"))


def _ratio(numerator: int, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return float(numerator) / float(denominator)


def _evaluation_ref(output_dir: str | Path | None) -> str:
    if output_dir is None:
        return "eval/fixture_report.json"
    return str(Path(output_dir) / "fixture_report.json")


def _write_outputs(output_dir: Path, report: Mapping) -> None:
    output_dir.mkdir(parents=True, exist_ok=True)
    _dump(output_dir / "lineage.json", report["lineage"])
    _dump(output_dir / "fixture_report.json", report)
    _dump(output_dir / "fixture_artifact.json", report["artifact"])


def _dump(path: Path, payload: Mapping) -> None:
    path.write_text(
        json.dumps(_json_ready(payload), indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )


def _json_ready(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _json_ready(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_ready(item) for item in value]
    if isinstance(value, (np.floating, np.integer)):
        return value.item()
    return value
