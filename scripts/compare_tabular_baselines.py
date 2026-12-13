#!/usr/bin/env python3
"""Tabular detection baselines on a fresh CIC-IDS2017 development fold.

The final time holdout and the reported validation sample stay unscored.
Current indexing does not open Friday DDoS, Infiltration, or PortScan, and it
does not request Friday morning index 78426. The older calendar index did read
Friday morning and Friday DDoS to place the split. The historical inventory
pass, in the validation script, did open Infiltration and PortScan to count
labels. Feature loads use ``iter_bounded_csv_rows``. This is not a release
measurement.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import math
from collections import Counter
from pathlib import Path
from typing import Any, Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

import numpy as np
import sklearn
import xgboost
from sklearn.ensemble import (
    ExtraTreesClassifier,
    HistGradientBoostingClassifier,
    IsolationForest,
)
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import average_precision_score, roc_auc_score
from xgboost import XGBClassifier

from src.ml.baseline import BASELINE_FEATURE_NAMES
from src.ml.cicids2017 import (
    CAPTURE_CALENDAR,
    ENVIRONMENT_HOLDOUT_FILENAMES,
    SOURCE_COLUMNS,
    HoldoutCaptureError,
    IndexedFlow,
    assert_no_machine_paths,
    binary_label,
    capture_order_key,
    exclusive_scan_stop,
    index_eligible_captures,
    time_split_index,
)
from src.ml.development_folds import FORBIDDEN_ENTIRE_FILES, iter_bounded_csv_rows
from src.ml.validation_measurement import split_ordered_training_period, systematic_sample

SCHEMA_VERSION = "sentinel.cicids2017.tabular_baselines.v1"
BASE_COMMIT = "d84da752e8add8f4db772813ae688da8cf712de3"

SEALED_TRAIN_QUANTILE = 0.70
SEALED_VALIDATION_QUANTILE = 0.85
SEALED_CALIBRATION_FRACTION = 0.20
SEALED_VALIDATION_SAMPLE_ROWS = 4000
SEALED_CALIBRATION_SAMPLE_ROWS = 2000
HOLDOUT_START_FILENAME = "Friday-WorkingHours-Morning.pcap_ISCX.csv"
HOLDOUT_START_ROW_INDEX = 78426
HOLDOUT_ROW_COUNT = 338352
DEVELOPMENT_CALIBRATION_FRACTION = 0.20
FIT_SAMPLE_CAP = 80000
CALIBRATION_SAMPLE_CAP = 20000
DEVELOPMENT_TEST_SAMPLE_CAP = 40000
OPERATIONAL_PRECISION_FLOOR = 0.90
MODEL_SEED = 7
BOOTSTRAP_RESAMPLES = 200
BOOTSTRAP_SEED = 7
CPU_JOBS = 4

# Published partition counts from the sealed validation report. They lock the
# excluded ids to that report. They are not model scores.
PUBLISHED_VALIDATION_SAMPLE_COMPOSITION = {
    "BENIGN": 3911,
    "Bot": 3,
    "DoS GoldenEye": 54,
    "Web Attack - Brute Force": 22,
    "Web Attack - XSS": 10,
}
PUBLISHED_CALIBRATION_SAMPLE_COMPOSITION = {
    "BENIGN": 1762,
    "DoS GoldenEye": 41,
    "DoS Hulk": 197,
}
PUBLISHED_TIME_HOLDOUT_COMPOSITION = {
    "BENIGN": 208484,
    "Bot": 1841,
    "DDoS": 128027,
}

ABSENT_FIELDS = (
    "Source IP",
    "Destination IP",
    "Timestamp",
    "Protocol",
    "Source Port",
)
BLOCKED_FEATURE_NAMES = {
    "label",
    "timestamp",
    "source ip",
    "destination ip",
    "src ip",
    "dst ip",
}

ROW_RULE = (
    "Time order is the published capture calendar, then file row order. "
    "The environment-holdout captures "
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv and "
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv are not opened. "
    "Eligible rows are split with time_split_index at train_quantile 0.70 and "
    "validation_quantile 0.85. The time holdout is that split's held_out_time. "
    "On this export it must start at Friday-WorkingHours-Morning.pcap_ISCX.csv "
    "row 78426 and contain 338352 rows. The sealed validation sample is "
    "systematic_sample of the validation split with limit 4000. The sealed "
    "calibration slice is systematic_sample of the later calibration_fraction "
    "0.20 of the training period with limit 2000. The development fold is only "
    "the training period minus that sealed calibration slice. The entire "
    "validation split stays outside the fold, so the sealed 4000-row sample "
    "cannot overlap it. The time holdout stays outside the fold. Inside the "
    "fold, development-test rows are the sealed calibration pool minus the "
    "sealed 2000-row slice. The earlier fit pool is split with "
    "split_ordered_training_period at fraction 0.20 into an earlier fit pool "
    "and a later development-calibration pool. systematic_sample then caps fit "
    "at 80000, development calibration at 20000, and development-test at 40000. "
    "Those caps are constants and are not chosen from development-test scores. "
    "The decision threshold is selected on the development-calibration sample "
    "only. Development-test labels are not used for fitting, threshold "
    "selection, or model selection. The time holdout is not scored."
)

THRESHOLD_RULE = (
    "On the development-calibration scores only, choose the threshold that "
    "maximizes recall among thresholds with precision >= 0.90, then minimizes "
    "false-positive rate, then prefers the higher threshold. If no threshold "
    "reaches that precision floor, maximize F1 and then prefer the higher "
    "threshold. Development-test labels are not an input."
)

TGN_STATUS = (
    "Host identity and packet timestamps are absent from this export, and they "
    "are not invented. The temporal graph network builds nodes from source and "
    "destination addresses and orders interactions by time, so it cannot use "
    "relational structure here. It remains experimental until it beats these "
    "tabular models on a sealed comparison. This run does not retrain it."
)


def composition_of(items: Sequence[IndexedFlow]) -> Dict[str, int]:
    counts: Counter[str] = Counter(item.category for item in items)
    return dict(sorted(counts.items()))


def id_digest(row_ids: Iterable[str]) -> str:
    digest = hashlib.sha256()
    for row_id in sorted(row_ids):
        digest.update(row_id.encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


def _ids(items: Sequence[IndexedFlow]) -> set[str]:
    return {item.row_id for item in items}


def assert_published_time_holdout(holdout: Sequence[IndexedFlow]) -> None:
    """Fail unless the quantile holdout is the published Friday-morning anchor."""
    count = len(holdout)
    if count != HOLDOUT_ROW_COUNT:
        raise ValueError(
            f"time holdout has {count} rows; the published holdout has {HOLDOUT_ROW_COUNT}"
        )
    first = holdout[0]
    expected_key = capture_order_key(HOLDOUT_START_FILENAME, HOLDOUT_START_ROW_INDEX)
    if (
        first.capture_id != HOLDOUT_START_FILENAME
        or first.row_index != HOLDOUT_START_ROW_INDEX
        or float(first.order_key) != expected_key
    ):
        raise ValueError(
            "time holdout does not start at "
            f"{HOLDOUT_START_FILENAME} row {HOLDOUT_START_ROW_INDEX}"
        )
    published = composition_of(holdout)
    if published != PUBLISHED_TIME_HOLDOUT_COMPOSITION:
        raise ValueError(
            f"time holdout composition does not match the published partition: {published}"
        )


def assert_export_schema(header_names: Sequence[str]) -> None:
    """Refuse host identity, packet time, protocol, and source port when present.

    Those fields are absent on this export. They are not invented when absent.
    """
    present = set(header_names)
    found = [name for name in ABSENT_FIELDS if name in present]
    if found:
        raise RuntimeError(
            "export contains fields this comparison will not treat as measurements: "
            + ", ".join(found)
        )


def column_policy(header: Sequence[str]) -> Dict[str, Any]:
    """Inference features are CSV columns other than the label and blocked names."""
    stripped = [name.strip().lstrip("\ufeff") for name in header]
    assert_export_schema(stripped)
    seen: Dict[str, int] = {}
    features: List[str] = []
    indexes: List[int] = []
    for index, name in enumerate(stripped):
        if name.lower() in BLOCKED_FEATURE_NAMES:
            continue
        seen[name] = seen.get(name, 0) + 1
        feature_name = name if seen[name] == 1 else f"{name} [{seen[name]}]"
        features.append(feature_name)
        indexes.append(index)
    if any("label" in name.lower() for name in features):
        raise RuntimeError("label column leaked into inference features")
    return {
        "csv_columns": stripped,
        "inference_features": features,
        "inference_indexes": indexes,
        "label_excluded": "Label" in stripped and "Label" not in features,
        "host_identity_present": False,
        "packet_timestamps_present": False,
        "protocol_present": False,
        "source_port_present": False,
        "destination_port_present": "Destination Port" in features,
        "fields_not_invented": list(ABSENT_FIELDS),
        "duplicate_feature_names": [name for name, count in seen.items() if count > 1],
    }


def carve_development_slices(
    flows: Sequence[IndexedFlow],
    *,
    enforce_published_holdout: bool,
    sealed_validation_rows: int = SEALED_VALIDATION_SAMPLE_ROWS,
    sealed_calibration_rows: int = SEALED_CALIBRATION_SAMPLE_ROWS,
    fit_cap: int = FIT_SAMPLE_CAP,
    calibration_cap: int = CALIBRATION_SAMPLE_CAP,
    development_test_cap: int = DEVELOPMENT_TEST_SAMPLE_CAP,
) -> Dict[str, Any]:
    """Build disjoint fit, calibration, and development-test samples.

    The validation split and the time holdout are not sampled. The sealed
    calibration slice is removed before the development-test pool is taken
    from what remains of that pool.
    """
    if sealed_validation_rows < 1 or sealed_calibration_rows < 1:
        raise ValueError("sealed sample limits must be positive")
    parts = time_split_index(
        flows,
        train_quantile=SEALED_TRAIN_QUANTILE,
        validation_quantile=SEALED_VALIDATION_QUANTILE,
    )
    holdout = parts["held_out_time"]
    if enforce_published_holdout:
        assert_published_time_holdout(holdout)
    fit_pool, calibration_pool = split_ordered_training_period(
        parts["train"], SEALED_CALIBRATION_FRACTION
    )
    sealed_calibration = systematic_sample(calibration_pool, sealed_calibration_rows)
    sealed_validation = systematic_sample(parts["validation"], sealed_validation_rows)
    if enforce_published_holdout:
        if len(sealed_validation) != SEALED_VALIDATION_SAMPLE_ROWS:
            raise ValueError("sealed validation sample is not the published 4000 rows")
        if len(sealed_calibration) != SEALED_CALIBRATION_SAMPLE_ROWS:
            raise ValueError("sealed calibration slice is not the published 2000 rows")
        validation_composition = composition_of(sealed_validation)
        calibration_composition = composition_of(sealed_calibration)
        if validation_composition != PUBLISHED_VALIDATION_SAMPLE_COMPOSITION:
            raise ValueError(
                "sealed validation sample composition does not match: " f"{validation_composition}"
            )
        if calibration_composition != PUBLISHED_CALIBRATION_SAMPLE_COMPOSITION:
            raise ValueError(
                "sealed calibration slice composition does not match: " f"{calibration_composition}"
            )

    sealed_calibration_ids = _ids(sealed_calibration)
    sealed_validation_ids = _ids(sealed_validation)
    holdout_ids = _ids(holdout)
    validation_ids = _ids(parts["validation"])
    blocked = sealed_calibration_ids | sealed_validation_ids | holdout_ids | validation_ids

    development_test_pool = [
        item for item in calibration_pool if item.row_id not in sealed_calibration_ids
    ]
    fit_rows, development_calibration_rows = split_ordered_training_period(
        fit_pool, DEVELOPMENT_CALIBRATION_FRACTION
    )
    if not fit_rows or not development_calibration_rows or not development_test_pool:
        raise ValueError("development slices must all be non-empty before sampling")

    fit_sample = systematic_sample(fit_rows, fit_cap)
    calibration_sample = systematic_sample(development_calibration_rows, calibration_cap)
    development_test_sample = systematic_sample(development_test_pool, development_test_cap)
    slices = {
        "fit": fit_sample,
        "development_calibration": calibration_sample,
        "development_test": development_test_sample,
    }
    _assert_development_slices(
        slices,
        blocked=blocked,
        holdout_start=float(holdout[0].order_key),
    )
    protected = {
        "time_holdout": holdout_ids,
        "validation_split": validation_ids,
        "sealed_validation_sample": sealed_validation_ids,
        "sealed_calibration_sample": sealed_calibration_ids,
    }
    return {
        "slices": slices,
        "pool_counts": {
            "fit": len(fit_rows),
            "development_calibration": len(development_calibration_rows),
            "development_test": len(development_test_pool),
        },
        "pool_composition": {
            "fit": composition_of(fit_rows),
            "development_calibration": composition_of(development_calibration_rows),
            "development_test": composition_of(development_test_pool),
        },
        "sample_composition": {name: composition_of(rows) for name, rows in slices.items()},
        "protected_counts": {name: len(ids) for name, ids in protected.items()},
        "protected_composition": {
            "time_holdout": composition_of(holdout),
            "validation_split": composition_of(parts["validation"]),
            "sealed_validation_sample": composition_of(sealed_validation),
            "sealed_calibration_sample": composition_of(sealed_calibration),
        },
        "protected_id_sha256": {name: id_digest(ids) for name, ids in protected.items()},
        "slice_id_sha256": {name: id_digest(_ids(rows)) for name, rows in slices.items()},
        "holdout_start": {
            "capture": holdout[0].capture_id,
            "row_index": holdout[0].row_index,
            "order_key": float(holdout[0].order_key),
            "row_count": len(holdout),
        },
        "train_rows_in_split": len(parts["train"]),
        "validation_rows_in_split": len(parts["validation"]),
    }


def _assert_development_slices(
    slices: Mapping[str, Sequence[IndexedFlow]],
    *,
    blocked: set[str],
    holdout_start: float,
) -> None:
    seen: Dict[str, str] = {}
    previous_end: Optional[float] = None
    for name in ("fit", "development_calibration", "development_test"):
        rows = list(slices[name])
        if not rows:
            raise ValueError(f"{name} sample is empty")
        start = min(item.order_key for item in rows)
        end = max(item.order_key for item in rows)
        if previous_end is not None and not previous_end < start:
            raise ValueError(f"{name} is not strictly after the previous development slice")
        if end >= holdout_start:
            raise ValueError(f"{name} reaches the time holdout")
        for item in rows:
            if item.capture_id in ENVIRONMENT_HOLDOUT_FILENAMES:
                raise HoldoutCaptureError(item.capture_id)
            if item.row_id in blocked:
                raise ValueError(f"{item.row_id} is in a protected partition and in {name}")
            previous = seen.get(item.row_id)
            if previous is not None:
                raise ValueError(f"{item.row_id} is in both {previous} and {name}")
            seen[item.row_id] = name
        previous_end = end


def _refuse_holdout(filename: str) -> None:
    if filename in ENVIRONMENT_HOLDOUT_FILENAMES:
        raise HoldoutCaptureError(filename)


def read_calendar_header(raw_dir: Path) -> List[str]:
    """Read the Monday header. Other eligible files are checked when rows are loaded."""
    name = CAPTURE_CALENDAR[0]
    _refuse_holdout(name)
    path = Path(raw_dir) / name
    with path.open("r", encoding="utf-8", newline="") as handle:
        raw = next(csv.reader(handle))
    return [item.strip().lstrip("\ufeff") for item in raw]


def load_feature_matrix(
    raw_dir: Path,
    selected: Sequence[IndexedFlow],
    feature_names: Sequence[str],
    feature_indexes: Sequence[int],
    expected_header: Sequence[str],
) -> Tuple[np.ndarray, np.ndarray, List[str], List[str], int]:
    """Load inference columns for selected rows. Holdout captures are refused."""
    if len(feature_names) != len(feature_indexes):
        raise ValueError("feature names and indexes differ in length")
    by_file: Dict[str, Dict[int, int]] = {}
    for position, item in enumerate(selected):
        _refuse_holdout(item.capture_id)
        slots = by_file.setdefault(item.capture_id, {})
        if item.row_index in slots:
            raise ValueError(f"duplicate row index in {item.capture_id}")
        slots[item.row_index] = position
    matrix = np.zeros((len(selected), len(feature_names)), dtype=np.float64)
    labels = np.zeros(len(selected), dtype=np.int8)
    categories = [""] * len(selected)
    opened: List[str] = []
    replaced = 0
    # Resolve every stop before the first open, so a forbidden index cannot
    # be fetched after an earlier capture has already been parsed.
    scan_stops = {
        capture_id: exclusive_scan_stop(capture_id, wanted.keys())
        for capture_id, wanted in by_file.items()
    }
    for capture_id, wanted in by_file.items():
        path = Path(raw_dir) / capture_id
        opened.append(capture_id)
        replaced += _fill_capture(
            path,
            wanted,
            selected,
            feature_indexes,
            matrix,
            labels,
            categories,
            expected_header,
            scan_stops[capture_id],
        )
    if any(category == "" for category in categories):
        raise ValueError("failed to reload one or more selected rows")
    return matrix, labels, categories, opened, replaced


def _fill_capture(
    path: Path,
    wanted: Mapping[int, int],
    selected: Sequence[IndexedFlow],
    feature_indexes: Sequence[int],
    matrix: np.ndarray,
    labels: np.ndarray,
    categories: List[str],
    expected_header: Sequence[str],
    scan_stop: int,
) -> int:
    # Re-check immediately before open. A caller that skips the preflight
    # still cannot fetch the exclusive stop or a forbidden capture.
    confirmed = exclusive_scan_stop(path.name, wanted.keys())
    if confirmed != scan_stop:
        raise RuntimeError(f"{path.name} scan stop changed before open")
    replaced = 0
    found = 0
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader)
        header_names = [item.strip().lstrip("\ufeff") for item in header]
        if list(expected_header) != header_names:
            raise ValueError(f"{path.name} header does not match the Monday header")
        if "Label" not in header_names:
            raise ValueError(f"{path.name} has no Label column")
        label_index = header_names.index("Label")
        for row_index, record in iter_bounded_csv_rows(reader, scan_stop):
            position = wanted.get(row_index)
            if position is None:
                continue
            item = selected[position]
            raw_label = record[label_index].strip() if label_index < len(record) else ""
            label, category = binary_label(raw_label)
            if label != item.label or category != item.category:
                raise ValueError(f"label changed for {item.row_id}")
            for column, index in enumerate(feature_indexes):
                value, was_replaced = _parse_cell(record[index] if index < len(record) else "")
                matrix[position, column] = value
                replaced += int(was_replaced)
            labels[position] = label
            categories[position] = category
            found += 1
    if found != len(wanted):
        raise ValueError(f"{path.name} did not contain every selected row")
    return replaced


def _parse_cell(text: str) -> Tuple[float, bool]:
    stripped = text.strip()
    if not stripped:
        return 0.0, True
    try:
        value = float(stripped)
    except ValueError:
        return 0.0, True
    if not math.isfinite(value):
        return 0.0, True
    return value, False


def baseline_feature_matrix(matrix: np.ndarray, feature_names: Sequence[str]) -> np.ndarray:
    """Seven-feature allowlist. The transform is fixed and is not fit on a split."""
    index = {name: position for position, name in enumerate(feature_names)}
    missing = [name for name in SOURCE_COLUMNS if name not in index]
    if missing:
        raise ValueError("baseline allowlist is missing columns: " + ", ".join(missing))

    def column(name: str) -> np.ndarray:
        return matrix[:, index[name]].astype(np.float64, copy=False)

    packet_count = column("Total Fwd Packets") + column("Total Backward Packets")
    total_bytes = column("Total Length of Fwd Packets") + column("Total Length of Bwd Packets")
    variance = column("Packet Length Variance")
    entropy = np.zeros(matrix.shape[0], dtype=np.float64)
    positive = variance > 0.0
    entropy[positive] = 0.5 * np.log(2.0 * np.pi * np.e * variance[positive])
    stacked = np.column_stack(
        [
            _log1p_magnitude(packet_count),
            _log1p_magnitude(total_bytes),
            _log1p_magnitude(column("Flow Duration")),
            column("Destination Port"),
            entropy,
            _log1p_magnitude(column("Packet Length Mean")),
            _log1p_magnitude(column("Flow IAT Mean")),
        ]
    )
    if stacked.shape[1] != len(BASELINE_FEATURE_NAMES):
        raise RuntimeError("baseline matrix drifted from the allowlist")
    return stacked


def _log1p_magnitude(values: np.ndarray) -> np.ndarray:
    output = np.zeros(values.shape[0], dtype=np.float64)
    mask = values > 0.0
    output[mask] = np.log1p(values[mask])
    return output


def scale_from_fit(fit_matrix: np.ndarray, other: np.ndarray) -> Tuple[np.ndarray, np.ndarray]:
    """Standardize using fit-slice moments only."""
    mean = fit_matrix.mean(axis=0)
    std = fit_matrix.std(axis=0)
    std = np.where(std < 1e-8, 1.0, std)
    return (fit_matrix - mean) / std, (other - mean) / std


def select_operational_threshold(
    scores: np.ndarray,
    labels: np.ndarray,
    *,
    precision_floor: float = OPERATIONAL_PRECISION_FLOOR,
) -> Dict[str, Any]:
    """Pick an operating point. The arrays must be the calibration slice only."""
    scores = np.asarray(scores, dtype=float)
    labels = np.asarray(labels, dtype=int)
    if scores.shape != labels.shape or scores.size == 0:
        raise ValueError("calibration scores and labels must be the same non-empty shape")
    order = np.argsort(-scores, kind="mergesort")
    ranked_scores = scores[order]
    ranked_labels = labels[order]
    if ranked_scores.size == 1:
        ends = np.asarray([0], dtype=int)
    else:
        drops = np.flatnonzero(ranked_scores[1:] < ranked_scores[:-1])
        ends = np.append(drops, ranked_scores.size - 1)
    true_positive_prefix = np.cumsum(ranked_labels == 1)
    false_positive_prefix = np.cumsum(ranked_labels == 0)
    positives = int(np.sum(ranked_labels == 1))
    negatives = int(ranked_labels.size - positives)
    best_primary: Optional[Tuple[Tuple[float, ...], Dict[str, Any]]] = None
    best_f1: Optional[Tuple[Tuple[float, ...], Dict[str, Any]]] = None
    for end in ends:
        k = int(end)
        true_positive = int(true_positive_prefix[k])
        false_positive = int(false_positive_prefix[k])
        predicted = true_positive + false_positive
        if predicted == 0:
            continue
        precision = true_positive / predicted
        recall = true_positive / positives if positives else 0.0
        false_positive_rate = false_positive / negatives if negatives else 0.0
        f1 = 0.0
        if precision + recall > 0.0:
            f1 = 2.0 * precision * recall / (precision + recall)
        threshold = float(ranked_scores[k])
        payload = {
            "threshold": threshold,
            "precision": precision,
            "recall": recall,
            "false_positive_rate": false_positive_rate,
            "f1": f1,
            "true_positive": true_positive,
            "false_positive": false_positive,
            "predicted_positive": predicted,
        }
        primary_key = (
            1.0 if precision + 1e-12 >= precision_floor else 0.0,
            recall,
            -false_positive_rate,
            threshold,
        )
        if payload["precision"] + 1e-12 >= precision_floor:
            if best_primary is None or primary_key > best_primary[0]:
                best_primary = (primary_key, payload)
        f1_key = (f1, threshold)
        if best_f1 is None or f1_key > best_f1[0]:
            best_f1 = (f1_key, payload)
    if best_primary is not None:
        chosen = dict(best_primary[1])
        chosen["rule"] = "max_recall_subject_to_precision_floor"
    elif best_f1 is not None:
        chosen = dict(best_f1[1])
        chosen["rule"] = "max_f1_when_precision_floor_is_unreachable"
    else:
        chosen = {
            "threshold": 1.0,
            "precision": 0.0,
            "recall": 0.0,
            "false_positive_rate": 0.0,
            "f1": 0.0,
            "true_positive": 0,
            "false_positive": 0,
            "predicted_positive": 0,
            "rule": "no_positive_prediction",
        }
    chosen["precision_floor"] = precision_floor
    chosen["selected_on"] = "development_calibration"
    chosen["development_test_rows_consulted"] = False
    return chosen


def wilson_interval(successes: int, total: int, z: float = 1.96) -> Optional[List[float]]:
    """Wilson score interval. Returns None when the denominator count is zero."""
    if total <= 0:
        return None
    proportion = successes / total
    z2 = z * z
    denominator = 1.0 + z2 / total
    center = (proportion + z2 / (2.0 * total)) / denominator
    margin = z * math.sqrt(proportion * (1.0 - proportion) / total + z2 / (4.0 * total * total))
    margin /= denominator
    return [max(0.0, center - margin), min(1.0, center + margin)]


def ranking_scores(labels: np.ndarray, scores: np.ndarray) -> Dict[str, Optional[float]]:
    labels = np.asarray(labels, dtype=int)
    scores = np.asarray(scores, dtype=float)
    prevalence = float(labels.mean()) if labels.size else None
    if labels.size == 0 or int(labels.min()) == int(labels.max()):
        pr_auc = None
        roc_auc = None
    else:
        pr_auc = float(average_precision_score(labels, scores))
        roc_auc = float(roc_auc_score(labels, scores))
    beats = pr_auc is not None and prevalence is not None and pr_auc > prevalence
    return {
        "pr_auc": pr_auc,
        "roc_auc": roc_auc,
        "positive_prevalence": prevalence,
        "pr_auc_beats_prevalence": beats,
    }


def bootstrap_ranking(
    labels: np.ndarray,
    scores: np.ndarray,
    *,
    resamples: int,
    seed: int,
) -> Dict[str, Any]:
    """Percentile intervals on development-test rows. Models are not refit."""
    labels = np.asarray(labels, dtype=int)
    scores = np.asarray(scores, dtype=float)
    if resamples < 1:
        raise ValueError("bootstrap resamples must be positive")
    generator = np.random.default_rng(seed)
    pr_values: List[float] = []
    roc_values: List[float] = []
    count = int(labels.size)
    for _ in range(resamples):
        drawn = generator.integers(0, count, count)
        drawn_labels = labels[drawn]
        if int(drawn_labels.min()) == int(drawn_labels.max()):
            continue
        drawn_scores = scores[drawn]
        pr_values.append(float(average_precision_score(drawn_labels, drawn_scores)))
        roc_values.append(float(roc_auc_score(drawn_labels, drawn_scores)))
    return {
        "resamples_requested": resamples,
        "resamples_with_both_classes": len(pr_values),
        "pr_auc_95": _percentile_interval(pr_values),
        "roc_auc_95": _percentile_interval(roc_values),
        "seed": seed,
    }


def _percentile_interval(values: Sequence[float]) -> Optional[List[float]]:
    if not values:
        return None
    array = np.asarray(values, dtype=float)
    low, high = np.percentile(array, [2.5, 97.5])
    return [float(low), float(high)]


def operating_metrics(
    labels: np.ndarray,
    scores: np.ndarray,
    categories: Sequence[str],
    threshold: float,
) -> Dict[str, Any]:
    labels = np.asarray(labels, dtype=int)
    scores = np.asarray(scores, dtype=float)
    predicted = scores >= float(threshold)
    true_positive = int(np.sum(predicted & (labels == 1)))
    false_positive = int(np.sum(predicted & (labels == 0)))
    true_negative = int(np.sum(~predicted & (labels == 0)))
    false_negative = int(np.sum(~predicted & (labels == 1)))
    precision = _ratio(true_positive, true_positive + false_positive)
    recall = _ratio(true_positive, true_positive + false_negative)
    false_positive_rate = _ratio(false_positive, false_positive + true_negative)
    ranking = ranking_scores(labels, scores)
    return {
        "precision": precision,
        "recall": recall,
        "false_positive_rate": false_positive_rate,
        "pr_auc": ranking["pr_auc"],
        "roc_auc": ranking["roc_auc"],
        "positive_prevalence": ranking["positive_prevalence"],
        "pr_auc_beats_prevalence": ranking["pr_auc_beats_prevalence"],
        "counts": {
            "true_positive": true_positive,
            "false_positive": false_positive,
            "true_negative": true_negative,
            "false_negative": false_negative,
            "rows": int(labels.size),
        },
        "precision_wilson_95": wilson_interval(true_positive, true_positive + false_positive),
        "recall_wilson_95": wilson_interval(true_positive, true_positive + false_negative),
        "per_category": _per_category(categories, labels, predicted),
        "decision_threshold": float(threshold),
        "metrics_split": "development_test",
        "final_holdout": False,
    }


def _per_category(
    categories: Sequence[str], labels: np.ndarray, predicted: np.ndarray
) -> Dict[str, Dict[str, int]]:
    buckets: Dict[str, Dict[str, int]] = {}
    for category, label, flag in zip(categories, labels, predicted):
        bucket = buckets.setdefault(
            str(category), {"rows": 0, "labeled_positive": 0, "predicted_positive": 0}
        )
        bucket["rows"] += 1
        bucket["labeled_positive"] += int(int(label) == 1)
        bucket["predicted_positive"] += int(bool(flag))
    return dict(sorted(buckets.items()))


def _ratio(numerator: int, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return float(numerator) / float(denominator)


def _positive_weight(labels: np.ndarray) -> float:
    positive = int(np.sum(labels == 1))
    negative = int(labels.size - positive)
    if positive == 0 or negative == 0:
        return 1.0
    return float(negative) / float(positive)


def fit_supervised_scores(
    name: str,
    fit_matrix: np.ndarray,
    fit_labels: np.ndarray,
    calibration_matrix: np.ndarray,
    test_matrix: np.ndarray,
    *,
    seed: int,
    tiny: bool,
) -> Tuple[np.ndarray, np.ndarray, Dict[str, Any]]:
    """Fit on the fit slice and score calibration and development-test separately."""
    spec: Dict[str, Any] = {"name": name, "device": "cpu", "seed": seed, "trained_on_labels": True}
    fit_labels = np.asarray(fit_labels, dtype=int)
    if int(np.unique(fit_labels).size) < 2:
        constant = float(fit_labels.mean()) if fit_labels.size else 0.0
        spec["fit_status"] = "single_class_constant_score"
        fill_calibration = np.full(calibration_matrix.shape[0], constant, dtype=float)
        fill_test = np.full(test_matrix.shape[0], constant, dtype=float)
        return fill_calibration, fill_test, spec
    if name == "logistic_regression":
        scaled_fit, scaled_rest = scale_from_fit(
            fit_matrix, np.vstack([calibration_matrix, test_matrix])
        )
        model = LogisticRegression(
            # C = 1/alpha; alpha=1.0 was L2 strength, so C=1.0.
            C=1.0,
            solver="lbfgs",
            max_iter=50 if tiny else 400,
            class_weight="balanced",
            random_state=seed,
        )
        model.fit(scaled_fit, fit_labels)
        scored = model.predict_proba(scaled_rest)[:, 1]
        spec["hyperparameters"] = {
            "alpha": 1.0,
            "solver": "lbfgs",
            "max_iter": model.max_iter,
            "class_weight": "balanced",
            "standardize": "fit_slice_moments_only",
        }
        spec["n_iter"] = int(np.max(model.n_iter_))
    elif name == "xgboost":
        model = XGBClassifier(
            n_estimators=8 if tiny else 200,
            max_depth=2 if tiny else 6,
            learning_rate=0.3 if tiny else 0.1,
            subsample=0.8,
            colsample_bytree=0.8,
            objective="binary:logistic",
            tree_method="hist",
            device="cpu",
            n_jobs=1 if tiny else CPU_JOBS,
            random_state=seed,
            scale_pos_weight=_positive_weight(fit_labels),
            eval_metric="logloss",
            verbosity=0,
        )
        model.fit(fit_matrix, fit_labels)
        scored = model.predict_proba(np.vstack([calibration_matrix, test_matrix]))[:, 1]
        spec["hyperparameters"] = {
            "n_estimators": int(model.n_estimators),
            "max_depth": int(model.max_depth),
            "learning_rate": float(model.learning_rate),
            "tree_method": "hist",
            "device": "cpu",
            "scale_pos_weight": _positive_weight(fit_labels),
        }
    elif name == "extra_trees":
        model = ExtraTreesClassifier(
            n_estimators=8 if tiny else 100,
            max_depth=4 if tiny else 16,
            min_samples_leaf=1 if tiny else 2,
            max_features="sqrt",
            class_weight="balanced_subsample",
            n_jobs=1 if tiny else CPU_JOBS,
            random_state=seed,
        )
        model.fit(fit_matrix, fit_labels)
        scored = model.predict_proba(np.vstack([calibration_matrix, test_matrix]))[:, 1]
        spec["hyperparameters"] = {
            "n_estimators": int(model.n_estimators),
            "max_depth": model.max_depth,
            "min_samples_leaf": int(model.min_samples_leaf),
            "class_weight": "balanced_subsample",
        }
    elif name == "hist_gradient_boosting":
        model = HistGradientBoostingClassifier(
            max_iter=8 if tiny else 200,
            learning_rate=0.2 if tiny else 0.08,
            max_depth=3 if tiny else 8,
            max_leaf_nodes=15 if tiny else 31,
            early_stopping=False,
            class_weight="balanced",
            random_state=seed,
        )
        model.fit(fit_matrix, fit_labels)
        scored = model.predict_proba(np.vstack([calibration_matrix, test_matrix]))[:, 1]
        spec["hyperparameters"] = {
            "max_iter": int(model.max_iter),
            "learning_rate": float(model.learning_rate),
            "max_depth": model.max_depth,
            "early_stopping": False,
            "class_weight": "balanced",
        }
    else:
        raise ValueError(f"unknown supervised model {name}")
    calibration_count = calibration_matrix.shape[0]
    spec["fit_status"] = "fit"
    spec["fit_rows"] = int(fit_labels.size)
    spec["fit_positives"] = int(np.sum(fit_labels == 1))
    return scored[:calibration_count], scored[calibration_count:], spec


def fit_isolation_forest_scores(
    fit_matrix: np.ndarray,
    calibration_matrix: np.ndarray,
    test_matrix: np.ndarray,
    *,
    seed: int,
    tiny: bool,
) -> Tuple[np.ndarray, np.ndarray, Dict[str, Any]]:
    """Unsupervised scores. Higher means more anomalous. Labels are not fit."""
    max_samples = min(32 if tiny else 8192, int(fit_matrix.shape[0]))
    model = IsolationForest(
        n_estimators=8 if tiny else 200,
        max_samples=max_samples,
        contamination="auto",
        n_jobs=1 if tiny else CPU_JOBS,
        random_state=seed,
    )
    model.fit(fit_matrix)
    combined = np.vstack([calibration_matrix, test_matrix])
    # decision_function is higher for inliers. Negate it so attacks rank higher.
    scored = -model.decision_function(combined)
    calibration_count = calibration_matrix.shape[0]
    spec = {
        "name": "isolation_forest",
        "device": "cpu",
        "seed": seed,
        "trained_on_labels": False,
        "fit_status": "fit_without_labels",
        "score": "negative_decision_function",
        "hyperparameters": {
            "n_estimators": int(model.n_estimators),
            "max_samples": model.max_samples,
            "contamination": "auto",
        },
        "fit_rows": int(fit_matrix.shape[0]),
    }
    return scored[:calibration_count], scored[calibration_count:], spec


def evaluate_model(
    name: str,
    calibration_scores: np.ndarray,
    calibration_labels: np.ndarray,
    test_scores: np.ndarray,
    test_labels: np.ndarray,
    test_categories: Sequence[str],
    spec: Mapping[str, Any],
    *,
    family: str,
    bootstrap_resamples: int,
) -> Dict[str, Any]:
    chosen = select_operational_threshold(calibration_scores, calibration_labels)
    metrics = operating_metrics(
        test_labels, test_scores, test_categories, float(chosen["threshold"])
    )
    metrics["uncertainty"] = bootstrap_ranking(
        test_labels,
        test_scores,
        resamples=bootstrap_resamples,
        seed=BOOTSTRAP_SEED,
    )
    metrics["threshold_selection"] = {
        "selected_on": "development_calibration",
        "development_test_rows_consulted": False,
        "rule": chosen["rule"],
        "precision_floor": chosen["precision_floor"],
        "threshold": chosen["threshold"],
        "calibration_precision": chosen["precision"],
        "calibration_recall": chosen["recall"],
        "calibration_false_positive_rate": chosen["false_positive_rate"],
        "calibration_predicted_positive": chosen["predicted_positive"],
    }
    metrics["model"] = dict(spec)
    metrics["family"] = family
    metrics["name"] = name
    return metrics


def run_comparison(
    raw_dir: Path,
    *,
    enforce_published_holdout: bool = True,
    sealed_validation_rows: int = SEALED_VALIDATION_SAMPLE_ROWS,
    sealed_calibration_rows: int = SEALED_CALIBRATION_SAMPLE_ROWS,
    fit_cap: int = FIT_SAMPLE_CAP,
    calibration_cap: int = CALIBRATION_SAMPLE_CAP,
    development_test_cap: int = DEVELOPMENT_TEST_SAMPLE_CAP,
    bootstrap_resamples: int = BOOTSTRAP_RESAMPLES,
    tiny: bool = False,
) -> Dict[str, Any]:
    """Index eligible captures, fit tabular models, and score the development-test slice."""
    raw_dir = Path(raw_dir)
    print("read header", flush=True)
    header = read_calendar_header(raw_dir)
    policy = column_policy(header)
    print("index eligible captures", flush=True)
    flows, _stats = index_eligible_captures(raw_dir)
    carved = carve_development_slices(
        flows,
        enforce_published_holdout=enforce_published_holdout,
        sealed_validation_rows=sealed_validation_rows,
        sealed_calibration_rows=sealed_calibration_rows,
        fit_cap=fit_cap,
        calibration_cap=calibration_cap,
        development_test_cap=development_test_cap,
    )
    del flows
    slices = carved["slices"]
    selected = (
        list(slices["fit"])
        + list(slices["development_calibration"])
        + list(slices["development_test"])
    )
    print(
        "load features",
        f"fit={len(slices['fit'])}",
        f"calibration={len(slices['development_calibration'])}",
        f"development_test={len(slices['development_test'])}",
        flush=True,
    )
    matrix, labels, categories, opened, replaced = load_feature_matrix(
        raw_dir,
        selected,
        policy["inference_features"],
        policy["inference_indexes"],
        policy["csv_columns"],
    )
    if any(name in ENVIRONMENT_HOLDOUT_FILENAMES for name in opened):
        raise HoldoutCaptureError("feature loader opened an environment-holdout capture")
    if enforce_published_holdout and "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv" in opened:
        raise RuntimeError("time-holdout capture was materialized for features")
    fit_count = len(slices["fit"])
    calibration_count = len(slices["development_calibration"])
    fit_end = fit_count
    calibration_end = fit_count + calibration_count
    fit_matrix = matrix[:fit_end]
    calibration_matrix = matrix[fit_end:calibration_end]
    test_matrix = matrix[calibration_end:]
    fit_labels = labels[:fit_end]
    calibration_labels = labels[fit_end:calibration_end]
    test_labels = labels[calibration_end:]
    test_categories = categories[calibration_end:]
    feature_names = list(policy["inference_features"])
    supervised: Dict[str, Any] = {}
    for name in (
        "logistic_regression",
        "xgboost",
        "extra_trees",
        "hist_gradient_boosting",
    ):
        print("fit", name, flush=True)
        calibration_scores, test_scores, spec = fit_supervised_scores(
            name,
            fit_matrix,
            fit_labels,
            calibration_matrix,
            test_matrix,
            seed=MODEL_SEED,
            tiny=tiny,
        )
        supervised[name] = evaluate_model(
            name,
            calibration_scores,
            calibration_labels,
            test_scores,
            test_labels,
            test_categories,
            spec,
            family="supervised",
            bootstrap_resamples=bootstrap_resamples,
        )
    print("fit isolation_forest", flush=True)
    isolation_calibration, isolation_test, isolation_spec = fit_isolation_forest_scores(
        fit_matrix,
        calibration_matrix,
        test_matrix,
        seed=MODEL_SEED,
        tiny=tiny,
    )
    unsupervised = {
        "isolation_forest": evaluate_model(
            "isolation_forest",
            isolation_calibration,
            calibration_labels,
            isolation_test,
            test_labels,
            test_categories,
            isolation_spec,
            family="unsupervised",
            bootstrap_resamples=bootstrap_resamples,
        )
    }
    print("ablation hist_gradient_boosting baseline features", flush=True)
    ablation = _feature_ablation(
        feature_names,
        fit_matrix,
        fit_labels,
        calibration_matrix,
        calibration_labels,
        test_matrix,
        test_labels,
        test_categories,
        supervised["hist_gradient_boosting"],
        tiny=tiny,
        bootstrap_resamples=bootstrap_resamples,
    )
    file_sizes = _eligible_file_sizes(raw_dir)
    report = _report(
        policy=policy,
        carved=carved,
        opened=opened,
        nonfinite_replaced=replaced,
        file_sizes=file_sizes,
        supervised=supervised,
        unsupervised=unsupervised,
        ablation=ablation,
        bootstrap_resamples=bootstrap_resamples,
        tiny=tiny,
    )
    assert_no_machine_paths(report)
    return report


def _feature_ablation(
    feature_names: Sequence[str],
    fit_matrix: np.ndarray,
    fit_labels: np.ndarray,
    calibration_matrix: np.ndarray,
    calibration_labels: np.ndarray,
    test_matrix: np.ndarray,
    test_labels: np.ndarray,
    test_categories: Sequence[str],
    full_metrics: Mapping[str, Any],
    *,
    tiny: bool,
    bootstrap_resamples: int,
) -> Dict[str, Any]:
    reduced = baseline_feature_matrix(fit_matrix, feature_names)
    reduced_calibration = baseline_feature_matrix(calibration_matrix, feature_names)
    reduced_test = baseline_feature_matrix(test_matrix, feature_names)
    calibration_scores, test_scores, spec = fit_supervised_scores(
        "hist_gradient_boosting",
        reduced,
        fit_labels,
        reduced_calibration,
        reduced_test,
        seed=MODEL_SEED,
        tiny=tiny,
    )
    reduced_metrics = evaluate_model(
        "hist_gradient_boosting_baseline_features",
        calibration_scores,
        calibration_labels,
        test_scores,
        test_labels,
        test_categories,
        spec,
        family="ablation",
        bootstrap_resamples=bootstrap_resamples,
    )
    full_pr = full_metrics.get("pr_auc")
    reduced_pr = reduced_metrics.get("pr_auc")
    return {
        "model": "hist_gradient_boosting",
        "threshold_selected_on": "development_calibration",
        "development_test_rows_consulted_for_threshold": False,
        "full_inference_features": {
            "feature_count": len(feature_names),
            "pr_auc": full_pr,
            "precision": full_metrics.get("precision"),
            "recall": full_metrics.get("recall"),
            "false_positive_rate": full_metrics.get("false_positive_rate"),
            "roc_auc": full_metrics.get("roc_auc"),
            "pr_auc_beats_prevalence": full_metrics.get("pr_auc_beats_prevalence"),
        },
        "baseline_allowlist": {
            "feature_names": list(BASELINE_FEATURE_NAMES),
            "source_columns": list(SOURCE_COLUMNS),
            "metrics": reduced_metrics,
        },
        "development_test_pr_auc_full_minus_baseline": (
            None if full_pr is None or reduced_pr is None else float(full_pr) - float(reduced_pr)
        ),
    }


def _eligible_file_sizes(raw_dir: Path) -> List[Dict[str, Any]]:
    records = []
    for name in CAPTURE_CALENDAR:
        if name in FORBIDDEN_ENTIRE_FILES:
            continue
        _refuse_holdout(name)
        path = Path(raw_dir) / name
        records.append({"name": name, "bytes": path.stat().st_size})
    return records


def _report(
    *,
    policy: Mapping[str, Any],
    carved: Mapping[str, Any],
    opened: Sequence[str],
    nonfinite_replaced: int,
    file_sizes: Sequence[Mapping[str, Any]],
    supervised: Mapping[str, Any],
    unsupervised: Mapping[str, Any],
    ablation: Mapping[str, Any],
    bootstrap_resamples: int,
    tiny: bool,
) -> Dict[str, Any]:
    table = []
    any_supervised = False
    any_model = False
    for family_name, group in (("supervised", supervised), ("unsupervised", unsupervised)):
        for name, metrics in group.items():
            beats = bool(metrics["pr_auc_beats_prevalence"])
            any_model = any_model or beats
            if family_name == "supervised":
                any_supervised = any_supervised or beats
            table.append(
                {
                    "model": name,
                    "family": family_name,
                    "precision": metrics["precision"],
                    "recall": metrics["recall"],
                    "false_positive_rate": metrics["false_positive_rate"],
                    "pr_auc": metrics["pr_auc"],
                    "roc_auc": metrics["roc_auc"],
                    "positive_prevalence": metrics["positive_prevalence"],
                    "pr_auc_beats_prevalence": beats,
                    "rows": metrics["counts"]["rows"],
                }
            )
    opened_names = list(opened)
    leakage = {
        "label_is_a_feature": False,
        "feature_names_containing_label": [
            name for name in policy["inference_features"] if "label" in name.lower()
        ],
        "environment_holdout_files_opened": [
            name for name in opened_names if name in ENVIRONMENT_HOLDOUT_FILENAMES
        ],
        "environment_holdout_files_not_read": list(ENVIRONMENT_HOLDOUT_FILENAMES),
        "feature_files_opened": opened_names,
        "protected_ids_overlap_development_slices": False,
        "validation_split_overlap_development_slices": False,
        "time_holdout_scored": False,
        "development_test_used_for_threshold": False,
        "development_test_used_for_fit": False,
        "nonfinite_cells_replaced_with_zero": nonfinite_replaced,
    }
    if leakage["feature_names_containing_label"] or leakage["environment_holdout_files_opened"]:
        raise RuntimeError("leakage check failed")
    return {
        "schema_version": SCHEMA_VERSION,
        "base_commit": BASE_COMMIT,
        "branch": "detect/tabular-baselines",
        "metrics_split": "development_test",
        "final_holdout_evaluated": False,
        "holdout_scored": False,
        "sealed_validation_sample_used": False,
        "sealed_calibration_sample_used": False,
        "release_metrics_claimed": False,
        "production_ready": False,
        "this_is_not_the_final_holdout": True,
        "tiny_hyperparameters": tiny,
        "row_rule": ROW_RULE,
        "threshold_rule": THRESHOLD_RULE,
        "uncertainty_note": (
            "Counts are the development-test confusion matrix. Precision and recall "
            "intervals are Wilson 95 percent intervals. PR-AUC and ROC-AUC intervals "
            f"are percentile 2.5/97.5 over {bootstrap_resamples} bootstrap resamples "
            "of the development-test rows. Models are not refit inside the bootstrap."
        ),
        "split": {
            "fit": {
                "sample_rows": len(carved["slices"]["fit"]),
                "pool_rows": carved["pool_counts"]["fit"],
                "composition": carved["sample_composition"]["fit"],
                "pool_composition": carved["pool_composition"]["fit"],
                "id_sha256": carved["slice_id_sha256"]["fit"],
            },
            "development_calibration": {
                "sample_rows": len(carved["slices"]["development_calibration"]),
                "pool_rows": carved["pool_counts"]["development_calibration"],
                "composition": carved["sample_composition"]["development_calibration"],
                "pool_composition": carved["pool_composition"]["development_calibration"],
                "id_sha256": carved["slice_id_sha256"]["development_calibration"],
            },
            "development_test": {
                "sample_rows": len(carved["slices"]["development_test"]),
                "pool_rows": carved["pool_counts"]["development_test"],
                "composition": carved["sample_composition"]["development_test"],
                "pool_composition": carved["pool_composition"]["development_test"],
                "id_sha256": carved["slice_id_sha256"]["development_test"],
            },
            "excluded_unscored": {
                "time_holdout": carved["protected_counts"]["time_holdout"],
                "validation_split": carved["protected_counts"]["validation_split"],
                "sealed_validation_sample": carved["protected_counts"]["sealed_validation_sample"],
                "sealed_calibration_sample": carved["protected_counts"][
                    "sealed_calibration_sample"
                ],
                "protected_composition": carved["protected_composition"],
                "protected_id_sha256": carved["protected_id_sha256"],
                "holdout_start": carved["holdout_start"],
                "train_rows_in_split": carved["train_rows_in_split"],
                "validation_rows_in_split": carved["validation_rows_in_split"],
            },
        },
        "features": {
            "csv_columns": policy["csv_columns"],
            "inference_features": policy["inference_features"],
            "inference_feature_count": len(policy["inference_features"]),
            "label_excluded": policy["label_excluded"],
            "host_identity_present": False,
            "packet_timestamps_present": False,
            "protocol_present": False,
            "source_port_present": False,
            "destination_port_present": policy["destination_port_present"],
            "destination_port_used": policy["destination_port_present"],
            "fields_not_invented": list(ABSENT_FIELDS),
            "duplicate_feature_names": policy["duplicate_feature_names"],
            "available_at_inference": (
                "Every inference feature is a numeric column in the flow CSV other "
                "than Label. Destination Port is present in the export and is used. "
                "Host identity and packet timestamps are absent. Protocol and source "
                "port are absent and are not invented."
            ),
        },
        "eligible_files": list(file_sizes),
        "tgn": {
            "retrained": False,
            "status": "experimental",
            "reason": TGN_STATUS,
        },
        "development_test_table": table,
        "supervised": dict(supervised),
        "unsupervised": dict(unsupervised),
        "ablation": dict(ablation),
        "leakage_check": leakage,
        "any_supervised_model_beats_prevalence": any_supervised,
        "any_reported_model_beats_prevalence": any_model,
        "libraries": _library_versions(),
    }


def _library_versions() -> Dict[str, str]:
    return {
        "numpy": np.__version__,
        "scikit-learn": sklearn.__version__,
        "xgboost": xgboost.__version__,
        "device": "cpu",
    }


def write_portable(path: Path, payload: Mapping[str, Any]) -> None:
    ready = _json_ready(payload)
    assert_no_machine_paths(ready)
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(ready, indent=2, sort_keys=True, allow_nan=False) + "\n", encoding="utf-8"
    )


def _json_ready(value: Any) -> Any:
    if isinstance(value, Mapping):
        return {str(key): _json_ready(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_ready(item) for item in value]
    if isinstance(value, np.floating):
        number = float(value)
        return number if math.isfinite(number) else None
    if isinstance(value, np.integer):
        return int(value)
    if isinstance(value, float):
        return value if math.isfinite(value) else None
    if isinstance(value, (str, int, bool)) or value is None:
        return value
    raise TypeError(f"unsupported JSON value {type(value)!r}")


def format_table(report: Mapping[str, Any]) -> str:
    lines = [
        "model precision recall fpr pr_auc roc_auc prevalence beats_prevalence",
    ]
    for row in report["development_test_table"]:
        lines.append(
            " ".join(
                [
                    str(row["model"]),
                    _fmt(row["precision"]),
                    _fmt(row["recall"]),
                    _fmt(row["false_positive_rate"]),
                    _fmt(row["pr_auc"]),
                    _fmt(row["roc_auc"]),
                    _fmt(row["positive_prevalence"]),
                    str(bool(row["pr_auc_beats_prevalence"])),
                ]
            )
        )
    return "\n".join(lines)


def _fmt(value: object) -> str:
    if value is None:
        return "na"
    return f"{float(value):.6f}"


def main() -> None:
    args = _parse_args()
    report = run_comparison(Path(args.raw_dir), enforce_published_holdout=True)
    write_portable(Path(args.summary), report)
    evidence = {
        "role": "coordination-evidence",
        "branch": "detect/tabular-baselines",
        "base_commit": BASE_COMMIT,
        "metrics_path": "eval/cicids2017_tabular_baselines.json",
        "holdout_scored": False,
        "final_holdout_evaluated": False,
        "this_is_not_the_final_holdout": True,
        "metrics": report,
    }
    write_portable(Path(args.evidence), evidence)
    print(format_table(report), flush=True)
    print(
        "any_supervised_model_beats_prevalence",
        report["any_supervised_model_beats_prevalence"],
        flush=True,
    )
    print(
        "any_reported_model_beats_prevalence",
        report["any_reported_model_beats_prevalence"],
        flush=True,
    )
    print("holdout_scored", False, flush=True)


def _parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--raw-dir", required=True)
    parser.add_argument("--summary", default="eval/cicids2017_tabular_baselines.json")
    parser.add_argument("--evidence", default="coordination/evidence/DETECT/TABULAR.json")
    return parser.parse_args()


if __name__ == "__main__":
    main()
