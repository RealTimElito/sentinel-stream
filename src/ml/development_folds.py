"""Development-fold protocol for CIC-IDS2017.

The Friday time holdout and the sealed validation sample are excluded by
published row geometry. This module's current feature load does not score
those rows and does not open the holdout files. The historical inventory in
``cicids2017`` did open Infiltration and PortScan to count labels, and the
older calendar index did read Friday morning and Friday DDoS to place the
split. Thresholds are functions of calibration scores only.
"""

from __future__ import annotations

import csv
import hashlib
import itertools
import math
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, Iterable, Iterator, List, Mapping, Optional, Sequence, TextIO, Tuple

import numpy as np

from .cicids2017 import (
    ENVIRONMENT_HOLDOUT_FILENAMES,
    ORDER_STRIDE,
    HoldoutCaptureError,
    binary_label,
)

SCHEMA_VERSION = "sentinel.cicids2017.development_folds.v1"
HISTORICAL_VALIDATION_SHA256 = "0d4ce12f8de1bfca4dd403c3b7c0f8386f5dd39ecd1121a546d3de6fba194a0d"
PUBLISHED_SEALED_VALIDATION_ID_SHA256 = (
    "c74c0e8330ba532ed8843e5c9ab0434370bd20593b60d8d2dc7d3349a9e8d78a"
)
PUBLISHED_SEALED_CALIBRATION_ID_SHA256 = (
    "61be6a0a5d2965b72693ca8021740c87bc2eaa85ef6da01c8e6d538eda8fb888"
)
PUBLISHED_FIT_SAMPLE_ID_SHA256 = "8592ba7a6f49cd2c2fe0a52f1e09784b03aed43b17da43835d3d357390cb31ec"
PUBLISHED_DEVELOPMENT_CALIBRATION_ID_SHA256 = (
    "75bdb01c82f063223fba92f4c22a1fc722820911635f79f7ee4b2f3b2ee1e0cf"
)
PUBLISHED_DEVELOPMENT_TEST_ID_SHA256 = (
    "1559819e3f19c555a6636b0b1d5efa18fba6286091fbb29a604f86b652d1d147"
)

PUBLISHED_ELIGIBLE_ROWS = 2255674
PUBLISHED_TRAIN_QUANTILE = 0.70
PUBLISHED_VALIDATION_QUANTILE = 0.85
SEALED_VALIDATION_ROWS = 4000
SEALED_CALIBRATION_ROWS = 2000
SEALED_CALIBRATION_FRACTION = 0.20
HOLDOUT_START_FILENAME = "Friday-WorkingHours-Morning.pcap_ISCX.csv"
HOLDOUT_START_ROW_INDEX = 78426
HOLDOUT_ROW_COUNT = 338352
FRIDAY_DDOS_FILENAME = "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv"
FRIDAY_DDOS_ROWS = 225745
FRIDAY_MORNING_ROWS = 191033

# Published data_rows from the inventory. They are not recomputed by reading
# the holdout. Friday morning is listed in full; the loader stops at the boundary.
PUBLISHED_FILE_ROWS: Tuple[Tuple[str, int], ...] = (
    ("Monday-WorkingHours.pcap_ISCX.csv", 529918),
    ("Tuesday-WorkingHours.pcap_ISCX.csv", 445909),
    ("Wednesday-workingHours.pcap_ISCX.csv", 692703),
    ("Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv", 170366),
    (HOLDOUT_START_FILENAME, FRIDAY_MORNING_ROWS),
    (FRIDAY_DDOS_FILENAME, FRIDAY_DDOS_ROWS),
)

FORBIDDEN_ENTIRE_FILES: Tuple[str, ...] = (
    FRIDAY_DDOS_FILENAME,
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
)

FPR_TARGETS: Tuple[float, ...] = (0.0001, 0.001, 0.005, 0.01)
FPR_TARGET_NAMES: Tuple[str, ...] = ("0.01pct", "0.1pct", "0.5pct", "1pct")
SEALED_VALIDATION_PREVALENCE = 0.02225
DEPLOYMENT_PREVALENCES: Tuple[Tuple[str, float], ...] = (
    ("deployment_1pct", 0.01),
    ("deployment_0_1pct", 0.001),
    ("sealed_validation_scenario", SEALED_VALIDATION_PREVALENCE),
)
FIT_ROW_CAP = 80000
CALIBRATION_BENIGN_TARGET = 50000
PREVALENCE_MATCH_TOLERANCE = 0.02
MIN_CATEGORY_ROWS = 20
PORT_RECALL_DROP_LIMIT = 0.10
PORT_HOLDOUT_RECALL_RATIO = 0.5
RANKING_FOLDS: Tuple[str, ...] = (
    "wednesday_late",
    "thursday_web",
    "friday_pre_holdout",
)
FOLD_LABELS: Dict[str, str] = {
    "wednesday_late": "Wednesday",
    "thursday_web": "Thursday",
    "friday_pre_holdout": "Friday",
}
REPRO_ABSOLUTE_TOLERANCE = {
    "pr_auc": 0.005,
    "roc_auc": 0.005,
    "precision": 0.01,
    "recall": 0.01,
    "false_positive_rate": 0.01,
}

BLOCK_ORDER: Tuple[str, ...] = (
    "monday",
    "tuesday",
    "wednesday_early",
    "wednesday_late_dev",
    "wednesday_validation_remainder",
    "thursday_web",
    "friday_pre_holdout",
)

RAW_HEADER: Tuple[str, ...] = (
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Fwd Packet Length Max",
    "Fwd Packet Length Min",
    "Fwd Packet Length Mean",
    "Fwd Packet Length Std",
    "Bwd Packet Length Max",
    "Bwd Packet Length Min",
    "Bwd Packet Length Mean",
    "Bwd Packet Length Std",
    "Flow Bytes/s",
    "Flow Packets/s",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Flow IAT Max",
    "Flow IAT Min",
    "Fwd IAT Total",
    "Fwd IAT Mean",
    "Fwd IAT Std",
    "Fwd IAT Max",
    "Fwd IAT Min",
    "Bwd IAT Total",
    "Bwd IAT Mean",
    "Bwd IAT Std",
    "Bwd IAT Max",
    "Bwd IAT Min",
    "Fwd PSH Flags",
    "Bwd PSH Flags",
    "Fwd URG Flags",
    "Bwd URG Flags",
    "Fwd Header Length",
    "Bwd Header Length",
    "Fwd Packets/s",
    "Bwd Packets/s",
    "Min Packet Length",
    "Max Packet Length",
    "Packet Length Mean",
    "Packet Length Std",
    "Packet Length Variance",
    "FIN Flag Count",
    "SYN Flag Count",
    "RST Flag Count",
    "PSH Flag Count",
    "ACK Flag Count",
    "URG Flag Count",
    "CWE Flag Count",
    "ECE Flag Count",
    "Down/Up Ratio",
    "Average Packet Size",
    "Avg Fwd Segment Size",
    "Avg Bwd Segment Size",
    "Fwd Header Length",
    "Fwd Avg Bytes/Bulk",
    "Fwd Avg Packets/Bulk",
    "Fwd Avg Bulk Rate",
    "Bwd Avg Bytes/Bulk",
    "Bwd Avg Packets/Bulk",
    "Bwd Avg Bulk Rate",
    "Subflow Fwd Packets",
    "Subflow Fwd Bytes",
    "Subflow Bwd Packets",
    "Subflow Bwd Bytes",
    "Init_Win_bytes_forward",
    "Init_Win_bytes_backward",
    "act_data_pkt_fwd",
    "min_seg_size_forward",
    "Active Mean",
    "Active Std",
    "Active Max",
    "Active Min",
    "Idle Mean",
    "Idle Std",
    "Idle Max",
    "Idle Min",
    "Label",
)

SEVEN_FEATURE_NAMES: Tuple[str, ...] = (
    "packet_count",
    "total_bytes",
    "duration",
    "dst_port",
    "entropy",
    "size_mean",
    "inter_arrival_mean",
)

# Names emitted by extract_flow_features. dst_port is an event field, not one of these.
LIVE_EXTRACTED_FEATURES = frozenset(
    {
        "inter_arrival_mean",
        "inter_arrival_std",
        "inter_arrival_min",
        "inter_arrival_max",
        "size_mean",
        "size_std",
        "size_min",
        "size_max",
        "size_median",
        "size_p25",
        "size_p75",
        "entropy",
        "packet_count",
        "total_bytes",
        "duration",
        "unique_protocols",
        "protocol_diversity",
    }
)


def published_quantile_bounds() -> Tuple[int, int]:
    """Train and validation ends for the published eligible-row count."""
    count = PUBLISHED_ELIGIBLE_ROWS
    train_end = min(max(int(count * PUBLISHED_TRAIN_QUANTILE), 1), count - 2)
    val_end = min(
        max(int(count * PUBLISHED_VALIDATION_QUANTILE), train_end + 1),
        count - 1,
    )
    return train_end, val_end


def systematic_positions(count: int, limit: int) -> List[int]:
    """Evenly spaced positions. Same rounding as the published sampler."""
    if limit < 1:
        raise ValueError("limit must be positive")
    if count <= 0:
        raise ValueError("count must be positive")
    if count <= limit:
        return list(range(count))
    if limit == 1:
        return [0]
    chosen: List[int] = []
    seen = set()
    for step in range(limit):
        position = int(round(step * (count - 1) / (limit - 1)))
        if position in seen:
            continue
        seen.add(position)
        chosen.append(position)
    return chosen


def id_digest(row_ids: Iterable[str]) -> str:
    digest = hashlib.sha256()
    for row_id in sorted(row_ids):
        digest.update(row_id.encode("utf-8"))
        digest.update(b"\n")
    return digest.hexdigest()


def _file_offsets() -> List[Tuple[str, int, int]]:
    """Global [start, end) for each capture, using published row counts."""
    offset = 0
    spans: List[Tuple[str, int, int]] = []
    for name, rows in PUBLISHED_FILE_ROWS:
        spans.append((name, offset, offset + rows))
        offset += rows
    if offset != PUBLISHED_ELIGIBLE_ROWS:
        raise RuntimeError("published file rows do not sum to the eligible count")
    return spans


def locate_global_index(index: int) -> Tuple[str, int]:
    """Map a published global row index to a capture file and row index."""
    if index < 0 or index >= PUBLISHED_ELIGIBLE_ROWS:
        raise ValueError(f"global index {index} is outside the published export")
    for name, start, end in _file_offsets():
        if index < end:
            return name, index - start
    raise ValueError(f"global index {index} was not placed")


def _ids_for_global_positions(positions: Sequence[int]) -> List[str]:
    ids: List[str] = []
    for position in positions:
        name, row_index = locate_global_index(int(position))
        ids.append(f"{name}:{row_index}")
    return ids


def sealed_validation_ids() -> List[str]:
    """Row ids of the published 4000-row validation sample. Geometry only."""
    train_end, val_end = published_quantile_bounds()
    count = val_end - train_end
    positions = [
        train_end + offset for offset in systematic_positions(count, SEALED_VALIDATION_ROWS)
    ]
    return _ids_for_global_positions(positions)


def sealed_calibration_ids() -> List[str]:
    """Row ids of the published 2000-row calibration sample. Geometry only."""
    train_end, _val_end = published_quantile_bounds()
    calibration_count = int(train_end * SEALED_CALIBRATION_FRACTION)
    cut = train_end - calibration_count
    positions = [
        cut + offset for offset in systematic_positions(calibration_count, SEALED_CALIBRATION_ROWS)
    ]
    return _ids_for_global_positions(positions)


def historical_development_sample_ids() -> Dict[str, List[str]]:
    """Fit, calibration, and development-test ids from the published 80k fold."""
    train_end, _val_end = published_quantile_bounds()
    calibration_count = int(train_end * SEALED_CALIBRATION_FRACTION)
    cut = train_end - calibration_count
    sealed_offsets = set(systematic_positions(calibration_count, SEALED_CALIBRATION_ROWS))
    dev_cal_count = int(cut * SEALED_CALIBRATION_FRACTION)
    fit_count = cut - dev_cal_count
    fit_positions = systematic_positions(fit_count, FIT_ROW_CAP)
    cal_positions = systematic_positions(dev_cal_count, 20000)
    test_pool = [
        cut + offset for offset in range(calibration_count) if offset not in sealed_offsets
    ]
    test_positions = [test_pool[offset] for offset in systematic_positions(len(test_pool), 40000)]
    return {
        "fit": _ids_for_global_positions(fit_positions),
        "development_calibration": _ids_for_global_positions(
            [fit_count + offset for offset in cal_positions]
        ),
        "development_test": _ids_for_global_positions(test_positions),
    }


def assert_published_geometry() -> Dict[str, str]:
    """Confirm sealed ids match the published digests. Does not open a CSV."""
    train_end, val_end = published_quantile_bounds()
    if train_end != 1578971 or val_end != 1917322:
        raise RuntimeError("published quantile bounds drifted")
    if PUBLISHED_ELIGIBLE_ROWS - val_end != HOLDOUT_ROW_COUNT:
        raise RuntimeError("holdout row count drifted")
    friday_holdout_rows = FRIDAY_MORNING_ROWS - HOLDOUT_START_ROW_INDEX
    if friday_holdout_rows + FRIDAY_DDOS_ROWS != HOLDOUT_ROW_COUNT:
        raise RuntimeError("holdout composition drifted")
    validation = sealed_validation_ids()
    calibration = sealed_calibration_ids()
    if len(validation) != SEALED_VALIDATION_ROWS or len(calibration) != SEALED_CALIBRATION_ROWS:
        raise RuntimeError("sealed sample size drifted")
    if set(validation) & set(calibration):
        raise RuntimeError("sealed samples overlap")
    digests = {
        "sealed_validation": id_digest(validation),
        "sealed_calibration": id_digest(calibration),
    }
    if digests["sealed_validation"] != PUBLISHED_SEALED_VALIDATION_ID_SHA256:
        raise RuntimeError("sealed validation id digest does not match the published sample")
    if digests["sealed_calibration"] != PUBLISHED_SEALED_CALIBRATION_ID_SHA256:
        raise RuntimeError("sealed calibration id digest does not match the published sample")
    historical = historical_development_sample_ids()
    checks = {
        "fit": PUBLISHED_FIT_SAMPLE_ID_SHA256,
        "development_calibration": PUBLISHED_DEVELOPMENT_CALIBRATION_ID_SHA256,
        "development_test": PUBLISHED_DEVELOPMENT_TEST_ID_SHA256,
    }
    for name, expected in checks.items():
        digests[name] = id_digest(historical[name])
        if digests[name] != expected:
            raise RuntimeError(f"historical {name} id digest does not match")
    return digests


def row_stop_exclusive(filename: str) -> Optional[int]:
    """Return the first row index the loader must not read.

    ``None`` means the whole capture is inside the development geometry.
    Forbidden captures raise before any caller opens them.
    """
    if filename in FORBIDDEN_ENTIRE_FILES or filename in ENVIRONMENT_HOLDOUT_FILENAMES:
        raise HoldoutCaptureError(filename)
    if filename == FRIDAY_DDOS_FILENAME:
        raise HoldoutCaptureError(filename)
    if filename == HOLDOUT_START_FILENAME:
        return HOLDOUT_START_ROW_INDEX
    known = {name for name, _rows in PUBLISHED_FILE_ROWS}
    if filename not in known:
        raise HoldoutCaptureError(filename)
    return None


def pre_holdout_files() -> Tuple[Tuple[str, int], ...]:
    """Captures the loader may open, with the number of data rows it may scan."""
    files: List[Tuple[str, int]] = []
    for name, rows in PUBLISHED_FILE_ROWS:
        if name == FRIDAY_DDOS_FILENAME:
            continue
        if name == HOLDOUT_START_FILENAME:
            files.append((name, HOLDOUT_START_ROW_INDEX))
        else:
            files.append((name, rows))
    return tuple(files)


def natural_block(global_index: int) -> str:
    """Capture-calendar block for one pre-holdout global index."""
    _train_end, val_end = published_quantile_bounds()
    if global_index < 0 or global_index >= val_end:
        raise ValueError("block lookup is only defined before the time holdout")
    monday = 529918
    tuesday = monday + 445909
    wednesday = tuesday + 692703
    early_end = tuesday + (_train_end - tuesday) // 2
    if global_index < monday:
        return "monday"
    if global_index < tuesday:
        return "tuesday"
    if global_index < early_end:
        return "wednesday_early"
    if global_index < _train_end:
        return "wednesday_late_dev"
    if global_index < wednesday:
        return "wednesday_validation_remainder"
    thursday = wednesday + 170366
    if global_index < thursday:
        return "thursday_web"
    return "friday_pre_holdout"


def _bucket(value: float) -> int:
    if not math.isfinite(value) or value <= 0.0:
        return 0
    return int(math.floor(math.log1p(value) * 2.0))


def near_duplicate_token(
    capture: str,
    destination_port: float,
    fwd_packets: float,
    bwd_packets: float,
    fwd_bytes: float,
    bwd_bytes: float,
    duration: float,
    inter_arrival: float,
) -> Tuple[str, int, int, int, int, int, int, int]:
    """Group key from columns that exist. Capture file stays in the key.

    Packet counts and destination port are exact. Byte length, duration, and
    inter-arrival time use half-nat buckets so near-duplicate flows in one
    capture stay together. Internet addresses are not used.
    """

    def whole(value: float) -> int:
        if not math.isfinite(value) or value <= 0.0:
            return 0
        return int(value)

    return (
        capture,
        whole(destination_port),
        whole(fwd_packets),
        whole(bwd_packets),
        _bucket(fwd_bytes),
        _bucket(bwd_bytes),
        _bucket(duration),
        _bucket(inter_arrival),
    )


def assign_blocks(natural_blocks: Sequence[str], group_ids: Sequence[int]) -> List[str]:
    """Give every row in a group the block of that group's earliest row."""
    if len(natural_blocks) != len(group_ids):
        raise ValueError("block and group sequences differ in length")
    rank = {name: index for index, name in enumerate(BLOCK_ORDER)}
    earliest: Dict[int, Tuple[int, str]] = {}
    for block, group_id in zip(natural_blocks, group_ids):
        if block not in rank:
            raise ValueError(f"unknown block {block}")
        current = earliest.get(int(group_id))
        candidate = (rank[block], block)
        if current is None or candidate[0] < current[0]:
            earliest[int(group_id)] = candidate
    return [earliest[int(group_id)][1] for group_id in group_ids]


def bayes_precision(
    recall: float, false_positive_rate: float, prevalence: float
) -> Optional[float]:
    """Reweight precision to a stated prevalence without resampling rows.

    precision(pi) = recall * pi / (recall * pi + fpr * (1 - pi)).

    ``recall`` and ``false_positive_rate`` are class-conditional rates at a
    threshold that was frozen on calibration data. ``prevalence`` is a scenario
    weight. The sealed validation rows are not reread.
    """
    if not 0.0 < prevalence < 1.0:
        return None
    if recall < 0.0 or false_positive_rate < 0.0:
        return None
    denominator = recall * prevalence + false_positive_rate * (1.0 - prevalence)
    if denominator <= 0.0:
        return 0.0
    return float(recall * prevalence / denominator)


def iter_bounded_csv_rows(
    reader: Iterable[Sequence[str]],
    stop: Optional[int],
) -> Iterator[Tuple[int, Sequence[str]]]:
    """Yield ``(row_index, record)`` for indexes strictly below ``stop``.

    ``stop`` is exclusive. ``itertools.islice`` does not request that record
    from ``reader``. ``None`` yields every remaining row.
    """
    if stop is not None and stop < 0:
        raise ValueError("exclusive row stop must be non-negative")
    bounded: Iterable[Sequence[str]] = reader if stop is None else itertools.islice(reader, stop)
    yield from enumerate(bounded)


def _optional_float(value: object) -> Optional[float]:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number):
        return None
    return number


def _whole_count(value: object) -> Optional[int]:
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value


def _empirical_precision(true_positive: int, false_positive: int) -> float:
    total = true_positive + false_positive
    if total == 0:
        return 0.0
    return true_positive / total


def _mean_numbers(values: Sequence[float]) -> Optional[float]:
    if not values:
        return None
    return float(sum(values) / len(values))


def _classification_counts(
    fold: Mapping[str, object],
    point: Mapping[str, object],
    recall: float,
    false_positive_rate: float,
) -> Tuple[int, int, int, int]:
    """Prefer stored counts. Otherwise recover them from rates and fold size."""
    true_positive = _whole_count(point.get("true_positive"))
    false_positive = _whole_count(point.get("false_positive"))
    positives = _whole_count(point.get("positives"))
    negatives = _whole_count(point.get("negatives"))
    if None not in (true_positive, false_positive, positives, negatives):
        return (
            int(true_positive or 0),
            int(false_positive or 0),
            int(positives or 0),
            int(negatives or 0),
        )
    attacks = _whole_count(fold.get("test_attacks"))
    rows = _whole_count(fold.get("test_rows"))
    if attacks is None or rows is None:
        raise ValueError("fold is missing the test row counts needed for precision")
    recovered_positives = attacks
    recovered_negatives = rows - attacks
    return (
        int(round(recall * recovered_positives)),
        int(round(false_positive_rate * recovered_negatives)),
        recovered_positives,
        recovered_negatives,
    )


def precision_kinds(
    folds: Mapping[str, Mapping[str, object]],
    *,
    operating_point: str,
    population_prevalence: float,
    fold_order: Sequence[str] = RANKING_FOLDS,
) -> Dict[str, object]:
    """Separate the four precision aggregates at one frozen operating point.

    Per-fold precision is TP/(TP+FP) on that fold's own class mix.
    Prevalence-adjusted precision applies ``bayes_precision`` with each fold's
    own recall and empirical false-positive rate. The equal-fold mean is the
    unweighted mean of those fold values. Pooled precision sums the counts
    first, so larger folds weigh more. None of these is a model ranking.
    """
    scenarios: List[Tuple[str, float]] = [("development_prevalence", population_prevalence)]
    scenarios.extend(DEPLOYMENT_PREVALENCES)
    per_fold: Dict[str, Dict[str, object]] = {}
    per_fold_adjusted: Dict[str, Dict[str, Optional[float]]] = {}
    empirical_values: List[float] = []
    adjusted_values: Dict[str, List[float]] = {name: [] for name, _prevalence in scenarios}
    sum_tp = 0
    sum_fp = 0
    sum_pos = 0
    sum_neg = 0
    used: List[str] = []
    for fold_name in fold_order:
        fold = folds.get(fold_name)
        if not isinstance(fold, Mapping):
            continue
        points = fold.get("operating_points")
        if not isinstance(points, Mapping):
            continue
        point = points.get(operating_point)
        if not isinstance(point, Mapping) or point.get("estimable") is False:
            continue
        recall = _optional_float(point.get("recall"))
        false_positive_rate = _optional_float(point.get("false_positive_rate"))
        if recall is None or false_positive_rate is None:
            continue
        true_positive, false_positive, positives, negatives = _classification_counts(
            fold, point, recall, false_positive_rate
        )
        empirical = _empirical_precision(true_positive, false_positive)
        adjusted: Dict[str, Optional[float]] = {}
        for scenario, prevalence in scenarios:
            value = bayes_precision(recall, false_positive_rate, prevalence)
            adjusted[scenario] = value
            if value is not None:
                adjusted_values[scenario].append(value)
        per_fold[fold_name] = {
            "label": FOLD_LABELS.get(fold_name, fold_name),
            "recall": recall,
            "false_positive_rate": false_positive_rate,
            "true_positive": true_positive,
            "false_positive": false_positive,
            "positives": positives,
            "negatives": negatives,
            "empirical_precision": empirical,
            "prevalence_adjusted_precision": adjusted,
        }
        per_fold_adjusted[fold_name] = adjusted
        empirical_values.append(empirical)
        sum_tp += true_positive
        sum_fp += false_positive
        sum_pos += positives
        sum_neg += negatives
        used.append(fold_name)
    pooled_recall = (sum_tp / sum_pos) if sum_pos else None
    pooled_fpr = (sum_fp / sum_neg) if sum_neg else None
    pooled_adjusted: Dict[str, Optional[float]] = {}
    equal_adjusted: Dict[str, Optional[float]] = {}
    for scenario, prevalence in scenarios:
        if pooled_recall is None or pooled_fpr is None:
            pooled_adjusted[scenario] = None
        else:
            pooled_adjusted[scenario] = bayes_precision(pooled_recall, pooled_fpr, prevalence)
        equal_adjusted[scenario] = _mean_numbers(adjusted_values[scenario])
    return {
        "operating_point": operating_point,
        "folds_included": used,
        "not_a_model_ranking": True,
        "distinctions": {
            "per_fold_precision": "TP/(TP+FP) at each fold's own class mix",
            "equal_fold_mean_precision": "unweighted mean across ranking folds",
            "pooled_precision": "precision from summed true positives and false positives",
            "prevalence_adjusted_precision": (
                "precision(pi) = recall * pi / (recall * pi + fpr * (1 - pi)); "
                "each fold uses its own recall and empirical false-positive rate"
            ),
        },
        "per_fold_precision": per_fold,
        "equal_fold_mean_precision": {
            "empirical": _mean_numbers(empirical_values),
            "prevalence_adjusted": equal_adjusted,
        },
        "pooled_precision": {
            "true_positive": sum_tp,
            "false_positive": sum_fp,
            "positives": sum_pos,
            "negatives": sum_neg,
            "recall": pooled_recall,
            "false_positive_rate": pooled_fpr,
            "empirical": _empirical_precision(sum_tp, sum_fp),
            "prevalence_adjusted": pooled_adjusted,
        },
        "prevalence_adjusted_precision": {
            "formula": "precision(pi) = recall * pi / (recall * pi + fpr * (1 - pi))",
            "per_fold": per_fold_adjusted,
            "equal_fold_mean": equal_adjusted,
            "pooled": pooled_adjusted,
        },
    }


def minimum_achievable_fpr(benign_count: int) -> Optional[float]:
    if benign_count < 1:
        return None
    return 1.0 / float(benign_count)


def fpr_is_estimable(benign_count: int, target_fpr: float) -> bool:
    if benign_count < 1 or target_fpr <= 0.0:
        return False
    return benign_count * target_fpr >= 1.0


def threshold_at_target_fpr(
    scores: np.ndarray,
    labels: np.ndarray,
    target_fpr: float,
) -> Dict[str, object]:
    """Lowest threshold whose calibration benign FPR is at most the target.

    Only calibration scores and labels are arguments. A result with
    ``estimable`` false means the benign count cannot support that FPR.
    """
    scores = np.asarray(scores, dtype=float)
    labels = np.asarray(labels, dtype=int)
    if scores.shape != labels.shape or scores.ndim != 1:
        raise ValueError("calibration scores and labels must share one shape")
    benign = scores[labels == 0]
    benign_count = int(benign.size)
    minimum = minimum_achievable_fpr(benign_count)
    if not fpr_is_estimable(benign_count, target_fpr):
        return {
            "estimable": False,
            "threshold": None,
            "calibration_false_positive_rate": None,
            "minimum_achievable_fpr": minimum,
            "calibration_benign_rows": benign_count,
            "target_fpr": target_fpr,
            "selected_on": "development_calibration",
            "test_rows_consulted": False,
        }
    unique = np.unique(benign)
    best_threshold: Optional[float] = None
    best_fpr: Optional[float] = None
    lower = 0
    upper = int(unique.size)
    while lower < upper:
        mid = (lower + upper) // 2
        candidate = float(unique[mid])
        rate = float(np.mean(benign >= candidate))
        if rate <= target_fpr + 1e-15:
            best_threshold = candidate
            best_fpr = rate
            upper = mid
        else:
            lower = mid + 1
    if best_threshold is None:
        best_threshold = float(np.nextafter(float(unique[-1]), np.inf))
        best_fpr = float(np.mean(benign >= best_threshold))
    return {
        "estimable": True,
        "threshold": best_threshold,
        "calibration_false_positive_rate": best_fpr,
        "minimum_achievable_fpr": minimum,
        "calibration_benign_rows": benign_count,
        "target_fpr": target_fpr,
        "selected_on": "development_calibration",
        "test_rows_consulted": False,
    }


def rates_at_threshold(
    scores: np.ndarray,
    labels: np.ndarray,
    threshold: float,
) -> Dict[str, object]:
    """Recall and empirical FPR at a threshold that is already frozen."""
    scores = np.asarray(scores, dtype=float)
    labels = np.asarray(labels, dtype=int)
    predicted = scores >= threshold
    positives = labels == 1
    negatives = labels == 0
    positive_count = int(np.sum(positives))
    negative_count = int(np.sum(negatives))
    true_positive = int(np.sum(predicted & positives))
    false_positive = int(np.sum(predicted & negatives))
    recall = true_positive / positive_count if positive_count else None
    false_positive_rate = false_positive / negative_count if negative_count else None
    return {
        "true_positive": true_positive,
        "false_positive": false_positive,
        "positives": positive_count,
        "negatives": negative_count,
        "recall": recall,
        "false_positive_rate": false_positive_rate,
    }


def meets_target_fpr(empirical_fpr: Optional[float], target_fpr: float, negatives: int) -> bool:
    """True when the test FPR does not exceed the target by more than one benign row."""
    if empirical_fpr is None or negatives < 1:
        return False
    slack = 1.0 / float(negatives)
    return float(empirical_fpr) <= target_fpr + slack + 1e-15


def inference_feature_names(header: Sequence[str]) -> List[str]:
    """Rename duplicate CSV columns the way the tabular comparison does."""
    seen: Dict[str, int] = {}
    names: List[str] = []
    for name in header:
        if name == "Label":
            continue
        seen[name] = seen.get(name, 0) + 1
        names.append(name if seen[name] == 1 else f"{name} [{seen[name]}]")
    return names


def seven_feature_matrix(matrix: np.ndarray, feature_names: Sequence[str]) -> np.ndarray:
    """Fixed seven-feature transform. It is not fit on a split."""
    index = {name: position for position, name in enumerate(feature_names)}

    def column(name: str) -> np.ndarray:
        return matrix[:, index[name]].astype(np.float64, copy=False)

    packet_count = column("Total Fwd Packets") + column("Total Backward Packets")
    total_bytes = column("Total Length of Fwd Packets") + column("Total Length of Bwd Packets")
    variance = column("Packet Length Variance")
    entropy = np.zeros(matrix.shape[0], dtype=np.float64)
    positive = variance > 0.0
    entropy[positive] = 0.5 * np.log(2.0 * np.pi * np.e * variance[positive])

    def log1p_positive(values: np.ndarray) -> np.ndarray:
        output = np.zeros(values.shape[0], dtype=np.float64)
        mask = values > 0.0
        output[mask] = np.log1p(values[mask])
        return output

    stacked = np.column_stack(
        [
            log1p_positive(packet_count),
            log1p_positive(total_bytes),
            log1p_positive(column("Flow Duration")),
            column("Destination Port"),
            entropy,
            log1p_positive(column("Packet Length Mean")),
            log1p_positive(column("Flow IAT Mean")),
        ]
    )
    return stacked


def drop_named_column(
    matrix: np.ndarray,
    feature_names: Sequence[str],
    name: str,
) -> Tuple[np.ndarray, List[str]]:
    keep = [index for index, feature in enumerate(feature_names) if feature != name]
    kept_names = [feature_names[index] for index in keep]
    return matrix[:, keep], kept_names


def pipeline_gap(feature_names: Sequence[str]) -> Dict[str, object]:
    """Which model inputs the live extractor does not emit."""
    missing = [
        name for name in feature_names if name not in LIVE_EXTRACTED_FEATURES and name != "dst_port"
    ]
    return {
        "live_extractor_emits_dst_port": False,
        "dst_port_is_an_event_field": True,
        "predict_copies_dst_port_into_features": False,
        "csv_entropy_uses_packet_length_variance": True,
        "packet_length_variance_emitted_by_extractor": "Packet Length Variance"
        in LIVE_EXTRACTED_FEATURES,
        "live_entropy_is_histogram_shannon": True,
        "csv_seven_features_are_log1p_except_port_and_entropy": True,
        "missing_from_live_extractor": missing,
    }


@dataclass
class DevelopmentData:
    """Development rows only. Sealed ids and the time holdout are absent."""

    matrix: np.ndarray
    feature_names: List[str]
    labels: np.ndarray
    categories: List[str]
    row_ids: List[str]
    order_keys: np.ndarray
    ports: np.ndarray
    group_ids: np.ndarray
    assigned_blocks: List[str]
    files_opened: List[str]
    sealed_rows_skipped: int
    nonfinite_replaced: int

    @property
    def prevalence(self) -> float:
        if self.labels.size == 0:
            return 0.0
        return float(np.mean(self.labels == 1))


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


def _sealed_id_set() -> set[str]:
    return set(sealed_validation_ids()) | set(sealed_calibration_ids())


def open_development_capture(path: Path) -> Tuple[TextIO, Optional[int]]:
    """Reject a forbidden capture before the file is opened."""
    stop = row_stop_exclusive(path.name)
    handle = path.open("r", encoding="utf-8", newline="")
    return handle, stop


def load_development_matrix(raw_dir: Path) -> DevelopmentData:
    """Load pre-holdout rows except the two sealed samples.

    This load does not request Friday morning row 78426. It does not open
    Friday DDoS, Infiltration, or PortScan. The historical inventory pass did
    open Infiltration and PortScan to count labels, and the older calendar
    index did read Friday morning and Friday DDoS to place the split. Sealed
    validation and sealed calibration lines are counted and discarded before
    their feature cells are parsed.
    """
    digests = assert_published_geometry()
    if digests["sealed_validation"] != PUBLISHED_SEALED_VALIDATION_ID_SHA256:
        raise RuntimeError("refusing to load after a seal mismatch")
    sealed = _sealed_id_set()
    _train_end, val_end = published_quantile_bounds()
    expected_rows = val_end - len(sealed)
    header = list(RAW_HEADER)
    feature_names = inference_feature_names(header)
    feature_indexes = [index for index, name in enumerate(header) if name != "Label"]
    label_index = header.index("Label")
    name_to_pos = {name: position for position, name in enumerate(feature_names)}
    group_positions = [
        name_to_pos[name]
        for name in (
            "Destination Port",
            "Total Fwd Packets",
            "Total Backward Packets",
            "Total Length of Fwd Packets",
            "Total Length of Bwd Packets",
            "Flow Duration",
            "Flow IAT Mean",
        )
    ]
    matrix = np.zeros((expected_rows, len(feature_names)), dtype=np.float64)
    labels = np.zeros(expected_rows, dtype=np.int8)
    order_keys = np.zeros(expected_rows, dtype=np.float64)
    ports = np.zeros(expected_rows, dtype=np.float64)
    group_ids = np.zeros(expected_rows, dtype=np.int32)
    categories: List[str] = [""] * expected_rows
    row_ids: List[str] = [""] * expected_rows
    natural: List[str] = [""] * expected_rows
    token_to_id: Dict[Tuple[str, int, int, int, int, int, int, int], int] = {}
    files_opened: List[str] = []
    skipped = 0
    replaced = 0
    cursor = 0
    file_rank = {name: rank for rank, (name, _rows) in enumerate(PUBLISHED_FILE_ROWS)}
    global_base = 0
    for name, scan_rows in pre_holdout_files():
        if name in FORBIDDEN_ENTIRE_FILES:
            raise HoldoutCaptureError(name)
        stop = row_stop_exclusive(name)
        if stop is not None and scan_rows > stop:
            raise RuntimeError("scan window crosses the holdout boundary")
        path = Path(raw_dir) / name
        files_opened.append(name)
        seen = 0
        handle, stop = open_development_capture(path)
        with handle:
            reader = csv.reader(handle)
            try:
                found = next(reader)
            except StopIteration as exc:
                raise ValueError(f"{name} has no header") from exc
            found_names = [item.strip().lstrip("\ufeff") for item in found]
            if found_names != header:
                raise ValueError(f"{name} header does not match the published Monday header")
            for row_index, record in iter_bounded_csv_rows(reader, stop):
                seen += 1
                row_id = f"{name}:{row_index}"
                if row_id in sealed:
                    skipped += 1
                    continue
                if len(record) <= label_index:
                    raise ValueError(f"{row_id} has too few columns")
                raw_label = record[label_index].strip()
                if not raw_label:
                    raise ValueError(f"{row_id} has a blank label; the inventory recorded none")
                label, category = binary_label(raw_label)
                if cursor >= expected_rows:
                    raise RuntimeError("development matrix overflowed the sealed geometry")
                for column, index in enumerate(feature_indexes):
                    value, was_replaced = _parse_cell(record[index] if index < len(record) else "")
                    matrix[cursor, column] = value
                    replaced += int(was_replaced)
                labels[cursor] = label
                categories[cursor] = sys.intern(category)
                row_ids[cursor] = row_id
                order_keys[cursor] = float(file_rank[name] * ORDER_STRIDE + row_index)
                ports[cursor] = matrix[cursor, name_to_pos["Destination Port"]]
                token = near_duplicate_token(
                    name,
                    matrix[cursor, group_positions[0]],
                    matrix[cursor, group_positions[1]],
                    matrix[cursor, group_positions[2]],
                    matrix[cursor, group_positions[3]],
                    matrix[cursor, group_positions[4]],
                    matrix[cursor, group_positions[5]],
                    matrix[cursor, group_positions[6]],
                )
                group_id = token_to_id.get(token)
                if group_id is None:
                    group_id = len(token_to_id)
                    token_to_id[token] = group_id
                group_ids[cursor] = group_id
                natural[cursor] = natural_block(global_base + row_index)
                cursor += 1
        if seen != scan_rows:
            raise RuntimeError(f"{name} scanned {seen} rows; the published window is {scan_rows}")
        global_base += scan_rows
    if cursor != expected_rows or skipped != len(sealed):
        raise RuntimeError(
            f"stored {cursor} and skipped {skipped}; expected {expected_rows} and {len(sealed)}"
        )
    forbidden_opened = [name for name in files_opened if name in FORBIDDEN_ENTIRE_FILES]
    if forbidden_opened:
        raise HoldoutCaptureError(",".join(forbidden_opened))
    assigned = assign_blocks(natural, [int(item) for item in group_ids.tolist()])
    return DevelopmentData(
        matrix=matrix,
        feature_names=feature_names,
        labels=labels,
        categories=categories,
        row_ids=row_ids,
        order_keys=order_keys,
        ports=ports,
        group_ids=group_ids,
        assigned_blocks=assigned,
        files_opened=files_opened,
        sealed_rows_skipped=skipped,
        nonfinite_replaced=replaced,
    )


def load_selected_rows(
    raw_dir: Path,
    selected_ids: Sequence[str],
) -> Tuple[np.ndarray, np.ndarray, List[str], List[str]]:
    """Load an explicit development id list and stop at its last row in each file.

    Sealed ids are rejected. The scan of each capture stops at the first row
    the caller did not ask for after the last selected row, and it also stops
    at the Friday-morning holdout boundary.
    """
    if not selected_ids:
        raise ValueError("selected id list is empty")
    sealed = _sealed_id_set()
    wanted: Dict[str, Dict[int, int]] = {}
    for position, row_id in enumerate(selected_ids):
        if row_id in sealed:
            raise HoldoutCaptureError(row_id)
        name, _, index_text = row_id.rpartition(":")
        row_index = int(index_text)
        stop = row_stop_exclusive(name)
        if stop is not None and row_index >= stop:
            raise HoldoutCaptureError(row_id)
        slots = wanted.setdefault(name, {})
        if row_index in slots:
            raise ValueError(f"duplicate selected id {row_id}")
        slots[row_index] = position
    header = list(RAW_HEADER)
    feature_names = inference_feature_names(header)
    feature_indexes = [index for index, column in enumerate(header) if column != "Label"]
    label_index = header.index("Label")
    matrix = np.zeros((len(selected_ids), len(feature_names)), dtype=np.float64)
    labels = np.zeros(len(selected_ids), dtype=np.int8)
    categories = [""] * len(selected_ids)
    for name, _scan_rows in pre_holdout_files():
        selected = wanted.get(name)
        if not selected:
            continue
        path = Path(raw_dir) / name
        handle, boundary = open_development_capture(path)
        last = max(selected) + 1
        scan_stop = last if boundary is None else min(boundary, last)
        found = 0
        with handle:
            reader = csv.reader(handle)
            found_header = [item.strip().lstrip("\ufeff") for item in next(reader)]
            if found_header != header:
                raise ValueError(f"{name} header does not match the published Monday header")
            for row_index, record in iter_bounded_csv_rows(reader, scan_stop):
                slot = selected.get(row_index)
                if slot is None:
                    continue
                raw_label = record[label_index].strip() if label_index < len(record) else ""
                label, category = binary_label(raw_label)
                for column, index in enumerate(feature_indexes):
                    value, _replaced = _parse_cell(record[index] if index < len(record) else "")
                    matrix[slot, column] = value
                labels[slot] = label
                categories[slot] = category
                found += 1
        if found != len(selected):
            raise ValueError(f"{name} did not contain every selected development row")
    if any(category == "" for category in categories):
        raise ValueError("failed to load every selected development row")
    return matrix, labels, categories, feature_names


def _member_lists(
    indices: np.ndarray,
    group_ids: np.ndarray,
) -> Dict[int, np.ndarray]:
    if indices.size == 0:
        return {}
    groups = group_ids[indices]
    order = np.argsort(groups, kind="mergesort")
    sorted_indices = indices[order]
    sorted_groups = groups[order]
    splits = np.flatnonzero(np.diff(sorted_groups)) + 1
    members: Dict[int, np.ndarray] = {}
    start = 0
    boundaries = list(splits) + [sorted_groups.size]
    for end in boundaries:
        members[int(sorted_groups[start])] = sorted_indices[start:end]
        start = int(end)
    return members


def _systematic_row_sample(
    indices: np.ndarray,
    order_keys: np.ndarray,
    group_ids: np.ndarray,
    cap: int,
) -> np.ndarray:
    """Evenly sample rows, then keep each selected group together inside the pool."""
    if indices.size == 0 or cap < 1:
        return np.zeros(0, dtype=int)
    if indices.size <= cap:
        return np.sort(indices)
    order = np.argsort(order_keys[indices], kind="mergesort")
    ordered = indices[order]
    picked_positions = systematic_positions(int(ordered.size), cap)
    picked = ordered[np.asarray(picked_positions, dtype=int)]
    selected_groups = set(int(item) for item in group_ids[picked].tolist())
    mask = np.fromiter((int(group_ids[index]) in selected_groups for index in indices), dtype=bool)
    expanded = indices[mask]
    if expanded.size <= cap:
        return np.sort(expanded)
    expand_order = np.argsort(order_keys[expanded], kind="mergesort")
    limited_positions = systematic_positions(int(expanded.size), cap)
    return np.sort(expanded[expand_order][np.asarray(limited_positions, dtype=int)])


def _group_rows_toward(
    members: Mapping[int, np.ndarray],
    group_order: Sequence[int],
    labels: np.ndarray,
    target_rows: int,
    want_attack: bool,
) -> np.ndarray:
    """Take whole groups, evenly across the group order, until the row target."""
    eligible: List[int] = []
    for group_id in group_order:
        rows = members[group_id]
        has_attack = bool(np.any(labels[rows] == 1))
        if has_attack == want_attack:
            eligible.append(group_id)
    if not eligible or target_rows < 1:
        return np.zeros(0, dtype=int)
    total = sum(int(members[group_id].size) for group_id in eligible)
    if total <= target_rows:
        chosen = eligible
    else:
        mean = max(total / len(eligible), 1.0)
        limit = max(1, min(len(eligible), int(round(target_rows / mean))))
        positions = systematic_positions(len(eligible), limit)
        chosen = [eligible[position] for position in positions]
    parts = [members[group_id] for group_id in chosen]
    return np.concatenate(parts) if parts else np.zeros(0, dtype=int)


def _sample_rows(indices: np.ndarray, order_keys: np.ndarray, limit: int) -> np.ndarray:
    if indices.size == 0 or limit < 1:
        return np.zeros(0, dtype=int)
    if indices.size <= limit:
        return np.sort(indices)
    order = np.argsort(order_keys[indices], kind="mergesort")
    ordered = indices[order]
    positions = systematic_positions(int(ordered.size), limit)
    return np.sort(ordered[np.asarray(positions, dtype=int)])


def stratified_calibration_indices(
    indices: np.ndarray,
    *,
    labels: np.ndarray,
    group_ids: np.ndarray,
    order_keys: np.ndarray,
    target_prevalence: float,
) -> Tuple[np.ndarray, np.ndarray, Dict[str, object]]:
    """Return calibration rows and every row reserved by those groups.

    Leftover rows in a selected group are reserved, so they cannot fall into
    the training partition. The sealed test block is not an input.
    """
    empty = np.zeros(0, dtype=int)
    if indices.size == 0:
        return (
            empty,
            empty,
            {
                "rows": 0,
                "reserved_rows": 0,
                "prevalence": None,
                "matched": False,
                "reason": "no_earlier_rows",
            },
        )
    members = _member_lists(indices, group_ids)
    group_order = sorted(
        members,
        key=lambda group_id: (float(np.min(order_keys[members[group_id]])), group_id),
    )
    benign_available = int(np.sum(labels[indices] == 0))
    attack_available = int(np.sum(labels[indices] == 1))
    desired_benign = min(benign_available, CALIBRATION_BENIGN_TARGET)
    if not 0.0 < target_prevalence < 1.0 or attack_available == 0 or desired_benign == 0:
        reserved = _systematic_row_sample(
            indices, order_keys, group_ids, min(int(indices.size), desired_benign or 1)
        )
        prevalence = float(np.mean(labels[reserved] == 1)) if reserved.size else None
        return (
            reserved,
            reserved,
            {
                "rows": int(reserved.size),
                "reserved_rows": int(reserved.size),
                "benign_rows": int(np.sum(labels[reserved] == 0)) if reserved.size else 0,
                "attack_rows": int(np.sum(labels[reserved] == 1)) if reserved.size else 0,
                "prevalence": prevalence,
                "target_prevalence": target_prevalence,
                "matched": False,
                "reason": "attack_or_prevalence_unavailable",
            },
        )
    desired_attack = int(round(desired_benign * target_prevalence / (1.0 - target_prevalence)))
    matched = True
    reason = "stratified_to_development_prevalence"
    if desired_attack > attack_available:
        desired_attack = attack_available
        desired_benign = min(
            benign_available,
            int(round(desired_attack * (1.0 - target_prevalence) / target_prevalence)),
        )
        matched = False
        reason = "not_enough_attacks_to_match_prevalence"
    attack_rows = _group_rows_toward(members, group_order, labels, desired_attack, True)
    benign_rows = _group_rows_toward(members, group_order, labels, desired_benign, False)
    parts = [rows for rows in (attack_rows, benign_rows) if rows.size]
    reserved = np.unique(np.concatenate(parts)) if parts else empty
    positives = reserved[labels[reserved] == 1] if reserved.size else empty
    negatives = reserved[labels[reserved] == 0] if reserved.size else empty
    chosen_pos = _sample_rows(positives, order_keys, desired_attack)
    chosen_neg = _sample_rows(negatives, order_keys, desired_benign)
    chosen_parts = [rows for rows in (chosen_pos, chosen_neg) if rows.size]
    chosen = np.unique(np.concatenate(chosen_parts)) if chosen_parts else empty
    prevalence = float(np.mean(labels[chosen] == 1)) if chosen.size else None
    if prevalence is None or abs(prevalence - target_prevalence) > PREVALENCE_MATCH_TOLERANCE:
        matched = False
        if reason == "stratified_to_development_prevalence":
            reason = "achieved_mix_outside_tolerance"
    return (
        chosen,
        reserved,
        {
            "rows": int(chosen.size),
            "reserved_rows": int(reserved.size),
            "benign_rows": int(np.sum(labels[chosen] == 0)) if chosen.size else 0,
            "attack_rows": int(np.sum(labels[chosen] == 1)) if chosen.size else 0,
            "prevalence": prevalence,
            "target_prevalence": target_prevalence,
            "matched": matched,
            "reason": reason,
            "attacks_available": attack_available,
            "benign_available": benign_available,
        },
    )


def fold_specifications() -> List[Dict[str, object]]:
    """Frozen fold definitions. They do not depend on model scores."""
    return [
        {
            "name": "wednesday_late",
            "role": "ranking",
            "test_blocks": ["wednesday_late_dev"],
            "earlier_blocks": ["monday", "tuesday", "wednesday_early"],
        },
        {
            "name": "thursday_web",
            "role": "ranking",
            "test_blocks": ["thursday_web"],
            "earlier_blocks": [
                "monday",
                "tuesday",
                "wednesday_early",
                "wednesday_late_dev",
                "wednesday_validation_remainder",
            ],
        },
        {
            "name": "friday_pre_holdout",
            "role": "ranking",
            "test_blocks": ["friday_pre_holdout"],
            "earlier_blocks": [
                "monday",
                "tuesday",
                "wednesday_early",
                "wednesday_late_dev",
                "wednesday_validation_remainder",
                "thursday_web",
            ],
        },
        {
            "name": "port_mod4",
            "role": "port_holdout",
            "blocks": ["monday", "tuesday", "wednesday_early", "wednesday_late_dev"],
            "port_modulus": 4,
            "port_remainder": 0,
        },
    ]


def _indices_for_blocks(assigned_blocks: Sequence[str], blocks: Sequence[str]) -> np.ndarray:
    wanted = set(blocks)
    return np.asarray(
        [index for index, block in enumerate(assigned_blocks) if block in wanted],
        dtype=int,
    )


def _string_list(value: object) -> List[str]:
    if not isinstance(value, list):
        raise TypeError("fold specification is missing a block list")
    return [str(item) for item in value]


def build_fold(
    data: DevelopmentData,
    spec: Mapping[str, object],
    *,
    target_prevalence: float,
) -> Dict[str, object]:
    """Split one fold. Test rows are not an input to the calibration sample."""
    if spec["role"] == "port_holdout":
        pool = _indices_for_blocks(data.assigned_blocks, _string_list(spec["blocks"]))
        modulus = int(str(spec["port_modulus"]))
        remainder = int(str(spec["port_remainder"]))
        ports = data.ports[pool]
        finite = np.isfinite(ports)
        holdout = finite & (np.floor(ports).astype(np.int64) % modulus == remainder)
        test_idx = pool[holdout]
        earlier = pool[~holdout]
    else:
        test_idx = _indices_for_blocks(data.assigned_blocks, _string_list(spec["test_blocks"]))
        earlier = _indices_for_blocks(data.assigned_blocks, _string_list(spec["earlier_blocks"]))
    calibration, reserved, calibration_meta = stratified_calibration_indices(
        earlier,
        labels=data.labels,
        group_ids=data.group_ids,
        order_keys=data.order_keys,
        target_prevalence=target_prevalence,
    )
    reserved_set = set(int(index) for index in reserved.tolist())
    train_pool = np.asarray(
        [int(index) for index in earlier.tolist() if int(index) not in reserved_set],
        dtype=int,
    )
    train_idx = _systematic_row_sample(train_pool, data.order_keys, data.group_ids, FIT_ROW_CAP)
    test_groups = (
        set(int(item) for item in data.group_ids[test_idx].tolist()) if test_idx.size else set()
    )
    train_groups = (
        set(int(item) for item in data.group_ids[train_idx].tolist()) if train_idx.size else set()
    )
    calibration_groups = (
        set(int(item) for item in data.group_ids[calibration].tolist())
        if calibration.size
        else set()
    )
    if (
        train_groups & test_groups
        or calibration_groups & test_groups
        or train_groups & calibration_groups
    ):
        raise RuntimeError(f"fold {spec['name']} repeats a near-duplicate group across partitions")
    return {
        "name": spec["name"],
        "role": spec["role"],
        "train_indices": train_idx,
        "calibration_indices": calibration,
        "test_indices": test_idx,
        "calibration": calibration_meta,
        "train_rows": int(train_idx.size),
        "train_attacks": int(np.sum(data.labels[train_idx] == 1)) if train_idx.size else 0,
        "test_rows": int(test_idx.size),
        "test_attacks": int(np.sum(data.labels[test_idx] == 1)) if test_idx.size else 0,
        "group_overlap": False,
    }


def static_protocol() -> Dict[str, object]:
    """Machine-readable rules fixed before any development CSV is parsed."""
    train_end, val_end = published_quantile_bounds()
    return {
        "schema_version": SCHEMA_VERSION,
        "historical_validation_sha256": HISTORICAL_VALIDATION_SHA256,
        "forbidden": {
            "time_holdout": {
                "start_capture": HOLDOUT_START_FILENAME,
                "start_row_index_inclusive": HOLDOUT_START_ROW_INDEX,
                "exclusive_stop_iteration": (
                    "iter_bounded_csv_rows uses itertools.islice(reader, stop) so the "
                    "record at the exclusive index is never requested"
                ),
                "friday_morning_rows_at_or_after_stop": (
                    FRIDAY_MORNING_ROWS - HOLDOUT_START_ROW_INDEX
                ),
                "entire_files_not_opened": list(FORBIDDEN_ENTIRE_FILES),
                "row_count": HOLDOUT_ROW_COUNT,
            },
            "sealed_validation_sample": {
                "rows": SEALED_VALIDATION_ROWS,
                "id_sha256": PUBLISHED_SEALED_VALIDATION_ID_SHA256,
                "source": "systematic sample of the validation split",
            },
            "sealed_calibration_sample_excluded_from_development": {
                "rows": SEALED_CALIBRATION_ROWS,
                "id_sha256": PUBLISHED_SEALED_CALIBRATION_ID_SHA256,
                "reason": "historically reserved threshold slice",
            },
        },
        "published_geometry": {
            "eligible_rows": PUBLISHED_ELIGIBLE_ROWS,
            "train_end": train_end,
            "validation_end": val_end,
            "holdout_rows": PUBLISHED_ELIGIBLE_ROWS - val_end,
        },
        "development_population": (
            "Pre-holdout rows minus the sealed validation sample and the sealed "
            "calibration sample. Infiltration and PortScan are not included."
        ),
        "group_key": (
            "capture file, exact destination port, exact forward and backward "
            "packet counts, and half-nat buckets of forward bytes, backward bytes, "
            "flow duration, and flow inter-arrival mean. A group takes its earliest "
            "block and is not split across train, calibration, and test."
        ),
        "folds": fold_specifications(),
        "ranking_folds": list(RANKING_FOLDS),
        "fpr_targets": list(FPR_TARGETS),
        "precision_formula": (
            "precision(pi) = recall * pi / (recall * pi + fpr * (1 - pi)), "
            "using class-conditional recall and empirical test FPR at the frozen "
            "threshold. pi is a scenario weight. Rows are not resampled. "
            "Per-fold precision, the equal-fold mean, pooled precision, and "
            "prevalence-adjusted precision are different aggregates. Mean recall "
            "is not a selection rule."
        ),
        "prevalence_scenarios": [name for name, _value in DEPLOYMENT_PREVALENCES],
        "threshold_rule": (
            "On calibration benign scores only, choose the lowest threshold whose "
            "calibration FPR is at most the target. If the calibration benign count "
            "times the target is below 1, the target is not estimable and the "
            "minimum achievable FPR is 1 over that benign count."
        ),
        "fit_row_cap": FIT_ROW_CAP,
        "calibration_benign_target": CALIBRATION_BENIGN_TARGET,
        "prevalence_match_tolerance": PREVALENCE_MATCH_TOLERANCE,
        "port_demotion": {
            "recall_drop_limit": PORT_RECALL_DROP_LIMIT,
            "port_holdout_recall_ratio": PORT_HOLDOUT_RECALL_RATIO,
        },
        "repro_absolute_tolerance": dict(REPRO_ABSOLUTE_TOLERANCE),
        "environment_holdout_not_authorized": list(ENVIRONMENT_HOLDOUT_FILENAMES),
        "no_data_spec_authorizes_environment_holdout": True,
    }
