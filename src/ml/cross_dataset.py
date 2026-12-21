"""Cross-dataset evaluation that refuses an unqualified real corpus.

The synthetic fixture uses only ``sentinel.flow`` v1 fields. This module does
not fetch a dataset, does not open the CIC-IDS2017 Friday holdout, and does
not fit until scikit-learn 1.9.1 and xgboost 3.4.1 are the imported versions.
``production_ready`` stays false. Mean recall is not a selection rule.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

import numpy as np
import sklearn
import xgboost

from src.detection.contract import (
    GAUSSIAN_ENTROPY_FEATURE,
    PORT_FEATURE,
    FeatureContract,
    FlowStatistics,
    contract_with_destination_port,
    contract_without_destination_port,
    vector_tuple,
)
from src.detection.estimators import apply_scaler, fit_scaler, make_estimator
from src.ml.development_folds import (
    HISTORICAL_VALIDATION_SHA256,
    bayes_precision,
    rates_at_threshold,
    threshold_at_target_fpr,
)

REQUIRED_SKLEARN = "1.9.1"
REQUIRED_XGBOOST = "3.4.1"
LOGISTIC_C = 1.0
ASSUMED_PREVALENCE = 0.001
VALIDATION_RELATIVE = Path("eval/cicids2017_validation.json")
QUALIFICATION_RELATIVE = Path("docs/research/CROSS_DATASET_QUALIFICATION.json")
SEALED_CORPUS_IDS = frozenset({"cic-ids2017", "cicids2017", "cic_ids2017"})
FPR_TARGETS = (
    ("0.01pct", 0.0001),
    ("0.1pct", 0.001),
    ("0.5pct", 0.005),
    ("1pct", 0.01),
)
CONTRACT_FIELDS = (
    "packet_count_log1p",
    "total_bytes_log1p",
    "fwd_packets_log1p",
    "bwd_packets_log1p",
    "fwd_bytes_log1p",
    "bwd_bytes_log1p",
    "fwd_packet_ratio",
    "fwd_byte_ratio",
    "duration_seconds_log1p",
    "inter_arrival_mean_seconds_log1p",
    "packet_length_mean_log1p",
    GAUSSIAN_ENTROPY_FEATURE,
    PORT_FEATURE,
)
CICIDS2017_BOT = {
    "class_name": "Bot",
    "split": "forward_chain",
    "development_rows": 122,
    "training_rows": 0,
    "test_rows": 122,
    "test_fold": "friday_pre_holdout",
    "recall_at_frozen_0_1pct": 0.0,
    "recall_at_frozen_1pct": 0.0,
    "unseen_class": True,
    "claim": False,
}


class QualificationError(ValueError):
    """The named dataset is not eligible to score, or the record is incomplete."""


class MeasurementPinError(RuntimeError):
    """The imported scikit-learn or xgboost version is not the measurement pin."""


@dataclass(frozen=True)
class FlowRow:
    """One synthetic or qualified flow. Times are not invented after the fact."""

    row_id: str
    capture_id: str
    order_key: float
    label: str
    fwd_packets: float
    bwd_packets: float
    fwd_bytes: float
    bwd_bytes: float
    duration_seconds: float
    inter_arrival_mean_seconds: float
    packet_length_mean_bytes: float
    packet_length_variance: float
    destination_port: int


@dataclass(frozen=True)
class FoldSplit:
    """Train, then calibration, then test, with keys fit on train only."""

    name: str
    train: tuple[FlowRow, ...]
    calibration: tuple[FlowRow, ...]
    test: tuple[FlowRow, ...]
    calibration_excluded: tuple[FlowRow, ...]
    test_rows_matching_training_keys: int


def half_nat_bucket(value: float) -> int:
    """``floor(log1p(value) * 2)``. Non-finite or non-positive values are 0."""
    if not math.isfinite(value) or value <= 0.0:
        return 0
    return int(math.floor(math.log1p(value) * 2.0))


def near_duplicate_key(row: FlowRow) -> tuple[int, int, int, int, int, int, int]:
    """Training-only key. It does not include the label or the order key."""
    return (
        _whole(row.fwd_packets),
        _whole(row.bwd_packets),
        half_nat_bucket(row.fwd_bytes),
        half_nat_bucket(row.bwd_bytes),
        half_nat_bucket(row.duration_seconds),
        half_nat_bucket(row.inter_arrival_mean_seconds),
        _whole(float(row.destination_port)),
    )


def fit_training_keys(train_rows: Sequence[FlowRow]) -> frozenset[tuple[int, ...]]:
    """Group keys from training rows only. Later rows are not an input."""
    return frozenset(near_duplicate_key(row) for row in train_rows)


def captures_in_order(rows: Sequence[FlowRow]) -> list[str]:
    """Capture order from each capture's own order keys. Interleaving is refused."""
    spans: dict[str, list[float]] = {}
    for row in rows:
        span = spans.setdefault(row.capture_id, [row.order_key, row.order_key])
        span[0] = min(span[0], row.order_key)
        span[1] = max(span[1], row.order_key)
    ordered = sorted(spans.items(), key=lambda item: (item[1][0], item[0]))
    for index in range(len(ordered) - 1):
        if ordered[index][1][1] >= ordered[index + 1][1][0]:
            raise QualificationError(
                "captures interleave in the order key; no timestamp is invented to separate them"
            )
    return [name for name, _span in ordered]


def make_fold(
    name: str,
    train: Sequence[FlowRow],
    calibration: Sequence[FlowRow],
    test: Sequence[FlowRow],
) -> FoldSplit:
    """Freeze partitions before any score. Future keys stay out of train and calibration."""
    train_rows = _sorted_rows(train)
    calibration_rows = _sorted_rows(calibration)
    test_rows = _sorted_rows(test)
    _assert_calibration_before_test(train_rows, calibration_rows, test_rows)
    keys = fit_training_keys(train_rows)
    kept: list[FlowRow] = []
    excluded: list[FlowRow] = []
    train_ids = {row.row_id for row in train_rows}
    for row in calibration_rows:
        if row.row_id in train_ids:
            raise QualificationError("a training row was repeated in calibration")
        if near_duplicate_key(row) in keys:
            excluded.append(row)
        else:
            kept.append(row)
    if not kept:
        raise QualificationError("calibration is empty after training-only duplicate exclusion")
    test_ids = {row.row_id for row in test_rows}
    if train_ids & test_ids or test_ids & {row.row_id for row in kept}:
        raise QualificationError("a future row was placed in training or calibration")
    matching = sum(1 for row in test_rows if near_duplicate_key(row) in keys)
    return FoldSplit(
        name=name,
        train=tuple(train_rows),
        calibration=tuple(kept),
        test=tuple(test_rows),
        calibration_excluded=tuple(excluded),
        test_rows_matching_training_keys=matching,
    )


def synthetic_rows() -> list[FlowRow]:
    """Contract fields only. Order keys are capture order, not invented clock times."""
    rows: list[FlowRow] = []
    order = 0
    for index in range(20):
        rows.append(_generated("capture-early", f"early-benign-{index}", order, "BENIGN", index))
        order += 1
    for index in range(20):
        rows.append(
            _generated("capture-early", f"early-attack-{index}", order, "ATTACK", 100 + index)
        )
        order += 1
    for index in range(110):
        rows.append(
            _generated("capture-early", f"early-cal-{index}", 40 + index, "BENIGN", 200 + index)
        )
    for index in range(100):
        rows.append(
            _generated(
                "capture-middle", f"middle-benign-{index}", 1000 + index, "BENIGN", 400 + index
            )
        )
    for index in range(20):
        rows.append(
            _generated(
                "capture-middle", f"middle-attack-{index}", 1100 + index, "ATTACK", 600 + index
            )
        )
    for index in range(40):
        rows.append(
            _generated("capture-late", f"late-benign-{index}", 2000 + index, "BENIGN", 800 + index)
        )
    for index in range(20):
        rows.append(
            _generated("capture-late", f"late-attack-{index}", 2040 + index, "ATTACK", 900 + index)
        )
    train_source = rows[0]
    calibration_source = next(row for row in rows if row.row_id == "middle-benign-0")
    rows.append(_clone_key(train_source, "probe-train-duplicate", "capture-late", 2060.0, "ATTACK"))
    rows.append(
        _clone_key(
            calibration_source,
            "probe-calibration-duplicate",
            "capture-late",
            2061.0,
            "ATTACK",
        )
    )
    rows[5] = _replace_variance(rows[5], 0.0)
    return rows


def synthetic_folds(rows: Sequence[FlowRow]) -> list[FoldSplit]:
    """Two forward folds. The later capture never calibrates an earlier one."""
    early = [row for row in rows if row.capture_id == "capture-early"]
    middle = [row for row in rows if row.capture_id == "capture-middle"]
    late = [row for row in rows if row.capture_id == "capture-late"]
    early_train = [row for row in early if row.order_key < 40.0]
    early_calibration = [row for row in early if row.order_key >= 40.0]
    return [
        make_fold("middle", early_train, early_calibration, middle),
        make_fold("late", early, middle, late),
    ]


def scoring_blockers(record: Mapping[str, Any]) -> list[str]:
    """Reasons a real dataset must not be scored. An empty list is not a fetch."""
    gaps = _structural_gaps(record)
    if gaps:
        return ["qualification record is incomplete: " + ", ".join(gaps)]
    license_record = _mapping(record["license"])
    redistribution = _mapping(record["redistribution"])
    label_timing = _mapping(record["label_timing"])
    feature_map = _mapping(record["feature_map"])
    blockers: list[str] = []
    if license_record["status"] != "verified":
        blockers.append(f"license status is {license_record['status']}")
    if license_record["permits_research_use"] is not True:
        blockers.append("license does not permit this research use")
    if license_record["noncommercial_only"] is True:
        blockers.append("license is non-commercial only")
    if (
        license_record["academic_use_only"] is True
        or license_record["academic_request_only"] is True
    ):
        blockers.append("license is academic-use only")
    if redistribution["status"] != "recorded":
        blockers.append("redistribution is not recorded")
    if redistribution["local_copy_permitted"] is not True:
        blockers.append("a local copy is not permitted")
    if label_timing["status"] != "recorded":
        blockers.append("label timing is not recorded")
    if label_timing["timezone_offset_published"] is not True:
        blockers.append("sensor timezone offset is not published")
    if label_timing["split_ready"] is not True:
        blockers.append("label timing is not split-ready")
    if feature_map["can_emit_contract"] is not True:
        blockers.append("feature map cannot emit the contract")
    return blockers


def assert_measurement_pins() -> None:
    """Refuse a fit unless the documented stack is what this process imported."""
    sklearn_version = sklearn.__version__
    xgboost_version = xgboost.__version__
    if sklearn_version != REQUIRED_SKLEARN or xgboost_version != REQUIRED_XGBOOST:
        raise MeasurementPinError(
            "measurement pin is scikit-learn=="
            f"{REQUIRED_SKLEARN} and xgboost=={REQUIRED_XGBOOST}; "
            f"imported scikit-learn {sklearn_version} and xgboost {xgboost_version}"
        )


def assert_validation_digest(root: Path) -> None:
    """Read the historical validation file and refuse to continue if it changed."""
    path = root / VALIDATION_RELATIVE
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    if digest != HISTORICAL_VALIDATION_SHA256:
        raise QualificationError("eval/cicids2017_validation.json digest changed")


def evaluate(dataset_id: str, qualification: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """Score the synthetic fixture, or refuse a real dataset id."""
    normalized = dataset_id.strip().lower()
    if normalized in SEALED_CORPUS_IDS:
        raise QualificationError(
            "CIC-IDS2017 is the sealed local corpus and is not a new dataset. "
            "This entry point does not open it."
        )
    if normalized == "synthetic":
        return evaluate_synthetic()
    if qualification is None:
        raise QualificationError("a real dataset needs its qualification record")
    datasets = qualification.get("datasets")
    if not isinstance(datasets, dict) or normalized not in datasets:
        raise QualificationError(f"unknown dataset {dataset_id}")
    record = datasets[normalized]
    if not isinstance(record, dict):
        raise QualificationError("qualification record is incomplete: dataset")
    blockers = scoring_blockers(record)
    if blockers:
        raise QualificationError(
            f"refusing {normalized}: " + "; ".join(blockers) + ". no dataset file was fetched"
        )
    raise QualificationError(
        f"refusing {normalized}: qualification is complete and this entry point does not fetch "
        "or open a real corpus"
    )


def evaluate_synthetic() -> dict[str, Any]:
    """Fit the pinned pair on the fixture. Real corpora are not an input."""
    assert_measurement_pins()
    rows = synthetic_rows()
    folds = synthetic_folds(rows)
    _assert_probe_placement(folds)
    schemas = {
        "with_port": contract_with_destination_port(),
        "without_port": contract_without_destination_port(),
    }
    paired: dict[str, Any] = {}
    for schema_name, contract in schemas.items():
        paired[schema_name] = {
            "schema_id": contract.schema_id,
            "feature_names": list(contract.feature_names),
            "includes_destination_port": contract.includes_destination_port,
            "models": {
                model_name: _fit_model(model_name, contract, folds)
                for model_name in ("logistic_regression", "xgboost")
            },
        }
    logistic = make_estimator("logistic_regression", np.array([0, 1]), tiny=False)
    return {
        "dataset_id": "synthetic",
        "fixture_only": True,
        "network_fetch": False,
        "production_ready": False,
        "scorecard_gates_claimed": False,
        "model_selected_by_mean_recall": False,
        "mean_recall_computed": False,
        "bot_claim": False,
        "unseen_attack_claim": False,
        "cicids2017_bot": CICIDS2017_BOT,
        "pins": {
            "scikit_learn": sklearn.__version__,
            "xgboost": xgboost.__version__,
            "logistic_regression_C": logistic.C,
        },
        "order_rule": (
            "Calibration uses only observations earlier than the test fold, by capture "
            "order or by an explicit time key the dataset actually has, and a later "
            "capture must not calibrate an earlier one."
        ),
        "grouping_rule": (
            "Duplicate and near-duplicate group keys are fit on training rows only, "
            "and a key match must not move a future observation into training or calibration."
        ),
        "schemas": paired,
        "probe_placement": _probe_placement(folds),
    }


def load_qualification(path: Path) -> dict[str, Any]:
    """Load the local qualification record. The path is not fetched."""
    if path.is_absolute():
        raise QualificationError("absolute paths are a protocol violation")
    text = str(path)
    if text.startswith("/") or "/home/" in text or "/mnt/" in text:
        raise QualificationError("absolute paths are a protocol violation")
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise QualificationError("qualification record is incomplete: root")
    return payload


def _fit_model(
    model_name: str, contract: FeatureContract, folds: Sequence[FoldSplit]
) -> dict[str, Any]:
    fold_reports = []
    for fold in folds:
        fold_reports.append(_fit_fold(model_name, contract, fold))
    return {
        "folds": fold_reports,
        "precision": _precision_across_folds(fold_reports),
        "selected_by_mean_recall": False,
    }


def _fit_fold(model_name: str, contract: FeatureContract, fold: FoldSplit) -> dict[str, Any]:
    train_matrix = _matrix(fold.train, contract)
    train_labels = _binary_labels(fold.train)
    model = make_estimator(model_name, train_labels, tiny=False)
    if model_name == "logistic_regression" and model.C != LOGISTIC_C:
        raise MeasurementPinError("LogisticRegression C is not 1.0")
    mean, std = fit_scaler(train_matrix)
    model.fit(apply_scaler(train_matrix, mean, std), train_labels)
    calibration_scores = _positive_scores(model, _matrix(fold.calibration, contract), mean, std)
    calibration_labels = _binary_labels(fold.calibration)
    targets: dict[str, Any] = {}
    for target_name, target_fpr in FPR_TARGETS:
        frozen = threshold_at_target_fpr(calibration_scores, calibration_labels, target_fpr)
        frozen["test_rows_consulted"] = False
        if frozen["estimable"] is not True:
            targets[target_name] = {"threshold": frozen, "test_scored": False}
            continue
        threshold = frozen["threshold"]
        if not isinstance(threshold, float):
            raise QualificationError("a frozen threshold is missing")
        test_scores = _positive_scores(model, _matrix(fold.test, contract), mean, std)
        rates = rates_at_threshold(test_scores, _binary_labels(fold.test), threshold)
        targets[target_name] = {
            "threshold": frozen,
            "test_scored": True,
            "test_scored_after_threshold": True,
            "rates": rates,
        }
    return {
        "fold": fold.name,
        "calibration_order_max": max(row.order_key for row in fold.calibration),
        "test_order_min": min(row.order_key for row in fold.test),
        "train_order_max": max(row.order_key for row in fold.train),
        "later_capture_calibrates_earlier": False,
        "training_keys_fit_on": "training_rows_only",
        "future_rows_in_training": 0,
        "future_rows_in_calibration": 0,
        "calibration_rows_excluded_as_training_duplicates": len(fold.calibration_excluded),
        "test_rows_matching_training_keys": fold.test_rows_matching_training_keys,
        "targets": targets,
    }


def _precision_across_folds(fold_reports: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Four precision numbers at the 1% target. They are not a model ranking."""
    per_fold: dict[str, Optional[float]] = {}
    adjusted: dict[str, Optional[float]] = {}
    true_positives = 0
    false_positives = 0
    scored = 0
    for fold in fold_reports:
        target = fold["targets"]["1pct"]
        name = str(fold["fold"])
        if target["test_scored"] is not True:
            per_fold[name] = None
            adjusted[name] = None
            continue
        rates = target["rates"]
        true_positive = int(rates["true_positive"])
        false_positive = int(rates["false_positive"])
        true_positives += true_positive
        false_positives += false_positive
        scored += 1
        per_fold[name] = _ratio(true_positive, true_positive + false_positive)
        recall = rates["recall"]
        false_positive_rate = rates["false_positive_rate"]
        if recall is None or false_positive_rate is None:
            adjusted[name] = None
        else:
            adjusted[name] = bayes_precision(
                float(recall), float(false_positive_rate), ASSUMED_PREVALENCE
            )
    defined = [value for value in per_fold.values() if value is not None]
    equal_fold_mean = None
    if scored == len(fold_reports) and len(defined) == len(per_fold):
        equal_fold_mean = float(sum(defined) / float(len(defined)))
    defined_adjusted = [value for value in adjusted.values() if value is not None]
    equal_adjusted = None
    if len(defined_adjusted) == len(adjusted) and defined_adjusted:
        equal_adjusted = float(sum(defined_adjusted) / float(len(defined_adjusted)))
    return {
        "target": "1pct",
        "assumed_prevalence": ASSUMED_PREVALENCE,
        "per_fold": per_fold,
        "equal_fold_mean": equal_fold_mean,
        "pooled": _ratio(true_positives, true_positives + false_positives) if scored else None,
        "prevalence_adjusted": {
            "per_fold": adjusted,
            "equal_fold_mean": equal_adjusted,
            "pooled": _pooled_adjusted(fold_reports),
        },
        "used_as_selection_rule": False,
    }


def _pooled_adjusted(fold_reports: Sequence[Mapping[str, Any]]) -> Optional[float]:
    true_positive = 0
    positives = 0
    false_positive = 0
    negatives = 0
    for fold in fold_reports:
        target = fold["targets"]["1pct"]
        if target["test_scored"] is not True:
            return None
        rates = target["rates"]
        true_positive += int(rates["true_positive"])
        positives += int(rates["positives"])
        false_positive += int(rates["false_positive"])
        negatives += int(rates["negatives"])
    if positives == 0 or negatives == 0:
        return None
    recall = true_positive / float(positives)
    false_positive_rate = false_positive / float(negatives)
    return bayes_precision(recall, false_positive_rate, ASSUMED_PREVALENCE)


def _structural_gaps(record: Mapping[str, Any]) -> list[str]:
    gaps: list[str] = []
    license_record = record.get("license")
    redistribution = record.get("redistribution")
    label_timing = record.get("label_timing")
    feature_map = record.get("feature_map")
    if not isinstance(license_record, dict):
        gaps.append("license")
    else:
        for key in (
            "status",
            "permits_research_use",
            "noncommercial_only",
            "academic_use_only",
            "academic_request_only",
            "spdx",
            "explicit_grant",
            "source_url",
        ):
            if key not in license_record:
                gaps.append(f"license.{key}")
        if not str(license_record.get("source_url", "")).startswith("https://"):
            gaps.append("license.source_url")
    if not isinstance(redistribution, dict):
        gaps.append("redistribution")
    else:
        for key in ("status", "terms", "local_copy_permitted", "source_url"):
            if key not in redistribution:
                gaps.append(f"redistribution.{key}")
    if not isinstance(label_timing, dict):
        gaps.append("label_timing")
    else:
        for key in (
            "status",
            "assigned_by",
            "available_at_decision_time",
            "after_flow_ends",
            "timezone_offset_published",
            "split_ready",
            "source_url",
        ):
            if key not in label_timing:
                gaps.append(f"label_timing.{key}")
    if not isinstance(feature_map, dict):
        gaps.append("feature_map")
    else:
        fields = feature_map.get("fields")
        if not isinstance(fields, dict):
            gaps.append("feature_map.fields")
        else:
            for name in CONTRACT_FIELDS:
                field = fields.get(name)
                if not isinstance(field, dict) or "contract_emits" not in field:
                    gaps.append(f"feature_map.fields.{name}")
            if "can_emit_contract" not in feature_map:
                gaps.append("feature_map.can_emit_contract")
            elif not gaps:
                emits = [bool(fields[name]["contract_emits"]) for name in CONTRACT_FIELDS]
                if bool(feature_map["can_emit_contract"]) != all(emits):
                    gaps.append("feature_map.can_emit_contract")
    return gaps


def _assert_calibration_before_test(
    train_rows: Sequence[FlowRow],
    calibration_rows: Sequence[FlowRow],
    test_rows: Sequence[FlowRow],
) -> None:
    if not train_rows or not calibration_rows or not test_rows:
        raise QualificationError("train, calibration, and test each need a row")
    train_max = max(row.order_key for row in train_rows)
    calibration_min = min(row.order_key for row in calibration_rows)
    calibration_max = max(row.order_key for row in calibration_rows)
    test_min = min(row.order_key for row in test_rows)
    if not train_max < calibration_min or not calibration_max < test_min:
        raise QualificationError(
            "calibration uses only observations earlier than the test fold, and a later "
            "capture must not calibrate an earlier one"
        )
    combined = list(train_rows) + list(calibration_rows) + list(test_rows)
    captures_in_order(combined)
    calibration_first = _capture_first(calibration_rows)
    test_first = _capture_first(test_rows)
    for calibration_id, calibration_order in calibration_first.items():
        for test_id, test_order in test_first.items():
            if calibration_order > test_order:
                raise QualificationError(
                    f"capture {calibration_id} is later than {test_id} and must not calibrate it"
                )


def _assert_probe_placement(folds: Sequence[FoldSplit]) -> None:
    placement = _probe_placement(folds)
    for row_id, partition in placement.items():
        if partition != "test":
            raise QualificationError(f"{row_id} was placed in {partition}")


def _probe_placement(folds: Sequence[FoldSplit]) -> dict[str, str]:
    placed: dict[str, str] = {}
    for fold in folds:
        for partition, rows in (
            ("train", fold.train),
            ("calibration", fold.calibration),
            ("test", fold.test),
        ):
            for row in rows:
                if not row.row_id.startswith("probe-"):
                    continue
                previous = placed.get(row.row_id)
                if previous is not None and previous != partition:
                    raise QualificationError(f"{row.row_id} appears in two partitions")
                placed[row.row_id] = partition
    return placed


def _capture_first(rows: Sequence[FlowRow]) -> dict[str, float]:
    first: dict[str, float] = {}
    for row in rows:
        current = first.get(row.capture_id)
        if current is None or row.order_key < current:
            first[row.capture_id] = row.order_key
    return first


def _generated(capture_id: str, row_id: str, order_key: float, label: str, serial: int) -> FlowRow:
    attack = label == "ATTACK"
    return FlowRow(
        row_id=row_id,
        capture_id=capture_id,
        order_key=float(order_key),
        label=label,
        fwd_packets=float(10 + serial),
        bwd_packets=8.0 if attack else 1.0,
        fwd_bytes=float((10 + serial) * (80 if attack else 40)),
        bwd_bytes=float((8 if attack else 1) * 30),
        duration_seconds=0.4 if attack else 0.05,
        inter_arrival_mean_seconds=0.02 if attack else 0.004,
        packet_length_mean_bytes=1200.0 if attack else 64.0,
        packet_length_variance=25.0 if attack else 4.0,
        destination_port=444 if attack else 443,
    )


def _clone_key(
    source: FlowRow, row_id: str, capture_id: str, order_key: float, label: str
) -> FlowRow:
    return FlowRow(
        row_id=row_id,
        capture_id=capture_id,
        order_key=order_key,
        label=label,
        fwd_packets=source.fwd_packets,
        bwd_packets=source.bwd_packets,
        fwd_bytes=source.fwd_bytes,
        bwd_bytes=source.bwd_bytes,
        duration_seconds=source.duration_seconds,
        inter_arrival_mean_seconds=source.inter_arrival_mean_seconds,
        packet_length_mean_bytes=source.packet_length_mean_bytes,
        packet_length_variance=source.packet_length_variance,
        destination_port=source.destination_port,
    )


def _replace_variance(row: FlowRow, variance: float) -> FlowRow:
    return FlowRow(
        row_id=row.row_id,
        capture_id=row.capture_id,
        order_key=row.order_key,
        label=row.label,
        fwd_packets=row.fwd_packets,
        bwd_packets=row.bwd_packets,
        fwd_bytes=row.fwd_bytes,
        bwd_bytes=row.bwd_bytes,
        duration_seconds=row.duration_seconds,
        inter_arrival_mean_seconds=row.inter_arrival_mean_seconds,
        packet_length_mean_bytes=row.packet_length_mean_bytes,
        packet_length_variance=variance,
        destination_port=row.destination_port,
    )


def _matrix(rows: Sequence[FlowRow], contract: FeatureContract) -> np.ndarray:
    return np.asarray([vector_tuple(_statistics(row), contract) for row in rows], dtype=np.float64)


def _statistics(row: FlowRow) -> FlowStatistics:
    return FlowStatistics(
        fwd_packets=row.fwd_packets,
        bwd_packets=row.bwd_packets,
        fwd_bytes=row.fwd_bytes,
        bwd_bytes=row.bwd_bytes,
        duration_seconds=row.duration_seconds,
        inter_arrival_mean_seconds=row.inter_arrival_mean_seconds,
        packet_length_mean_bytes=row.packet_length_mean_bytes,
        packet_length_variance=row.packet_length_variance,
        destination_port=row.destination_port,
        identity=row.row_id,
        identity_kind="capture_row",
    )


def _binary_labels(rows: Sequence[FlowRow]) -> np.ndarray:
    labels = []
    for row in rows:
        if row.label == "BENIGN":
            labels.append(0)
        elif row.label == "ATTACK":
            labels.append(1)
        else:
            raise QualificationError(f"synthetic label {row.label} is not BENIGN or ATTACK")
    return np.asarray(labels, dtype=int)


def _positive_scores(
    model: Any, matrix: np.ndarray, mean: np.ndarray, std: np.ndarray
) -> np.ndarray:
    probabilities = model.predict_proba(apply_scaler(matrix, mean, std))
    return np.asarray(probabilities[:, 1], dtype=np.float64)


def _sorted_rows(rows: Sequence[FlowRow]) -> list[FlowRow]:
    return sorted(rows, key=lambda row: (row.order_key, row.row_id))


def _whole(value: float) -> int:
    if not math.isfinite(value) or value < 0.0 or value != math.floor(value):
        raise QualificationError("a group key count is missing or not a whole number")
    return int(value)


def _ratio(numerator: int, denominator: int) -> Optional[float]:
    if denominator <= 0:
        return None
    return numerator / float(denominator)


def _mapping(value: object) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise QualificationError("qualification record is incomplete")
    return value
