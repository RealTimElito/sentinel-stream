"""CIC-IDS2017 MachineLearningCSV adapter for defensive validation.

The local export has flow statistics and a label. It has no timestamp and no
endpoint addresses. Time order is the published capture calendar, then the
file row order. Two whole captures stay out of the trainer.

Current inventory and indexing do not open Friday DDoS, Infiltration, or
PortScan, and they do not request Friday morning index 78426. The historical
inventory pass did open Infiltration and PortScan to count labels. The older
calendar index did read Friday morning, including that index, and Friday DDoS
to place the split. Those reads happened. Feature extraction, training, and
scoring use the bounded loaders and do not repeat them.
"""

from __future__ import annotations

import csv
import hashlib
import math
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, Iterable, List, Mapping, Optional, Sequence, Tuple

from .baseline import BASELINE_FEATURE_NAMES
from .validation_measurement import quantile_bounds

# Filenames as published. Wednesday uses the archive's lowercase "workingHours".
CAPTURE_CALENDAR: Tuple[str, ...] = (
    "Monday-WorkingHours.pcap_ISCX.csv",
    "Tuesday-WorkingHours.pcap_ISCX.csv",
    "Wednesday-workingHours.pcap_ISCX.csv",
    "Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv",
    "Friday-WorkingHours-Morning.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
)

# Entire capture environments. The trainer must not open these files.
ENVIRONMENT_HOLDOUT_FILENAMES: Tuple[str, ...] = (
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
)

ORDER_STRIDE = 10**12

SOURCE_COLUMNS: Tuple[str, ...] = (
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow IAT Mean",
    "Packet Length Mean",
    "Packet Length Variance",
)

FEATURE_MAP_VERSION = "cicids2017.flow-export.v2"


class HoldoutCaptureError(ValueError):
    """The trainer was asked to open a capture that stays untouched."""


class UnexpectedCaptureError(ValueError):
    """A CSV in the raw directory is not part of this CIC-IDS2017 export."""


class IndexedFlow(tuple):
    """Lightweight row used to assign the split before features are loaded."""

    __slots__ = ()

    def __new__(
        cls,
        capture_id: str,
        row_index: int,
        order_key: float,
        label: int,
        category: str,
        row_id: str,
    ) -> "IndexedFlow":
        return tuple.__new__(cls, (capture_id, row_index, order_key, label, category, row_id))

    @property
    def capture_id(self) -> str:
        return str(self[0])

    @property
    def row_index(self) -> int:
        return int(self[1])

    @property
    def order_key(self) -> float:
        return float(self[2])

    @property
    def label(self) -> int:
        return int(self[3])

    @property
    def category(self) -> str:
        return str(self[4])

    @property
    def row_id(self) -> str:
        return str(self[5])


def capture_order_key(filename: str, row_index: int) -> float:
    """Monotonic key: published day order, then the row's place in that file."""
    if filename in ENVIRONMENT_HOLDOUT_FILENAMES:
        raise HoldoutCaptureError(filename)
    try:
        rank = CAPTURE_CALENDAR.index(filename)
    except ValueError as exc:
        raise UnexpectedCaptureError(filename) from exc
    if row_index < 0 or row_index >= ORDER_STRIDE:
        raise ValueError("row_index does not fit in the capture order key")
    return float(rank * ORDER_STRIDE + row_index)


def normalize_category(label: str) -> str:
    """Stabilize the replacement character this export uses in web-attack names."""
    text = label.strip().replace("\ufffd", "-")
    text = text.replace("–", "-").replace("—", "-")
    return " ".join(text.split())


def binary_label(label: str) -> Tuple[int, str]:
    category = normalize_category(label)
    if not category:
        raise ValueError("blank label")
    if category.upper() == "BENIGN":
        return 0, "BENIGN"
    return 1, category


def _log1p_magnitude(value: float) -> float:
    if value <= 0.0:
        return 0.0
    return math.log1p(value)


def packet_length_differential_entropy(variance: float) -> float:
    """Differential entropy, in nats, of a Gaussian with the row's length variance.

    The export has no payload bytes, so this is not payload entropy.
    """
    if variance <= 0.0:
        return 0.0
    return 0.5 * math.log(2.0 * math.pi * math.e * variance)


def features_from_values(values: Mapping[str, float]) -> Dict[str, float]:
    """Map one flow's own columns onto the baseline allowlist. Labels are not inputs."""
    packet_count = values["Total Fwd Packets"] + values["Total Backward Packets"]
    total_bytes = values["Total Length of Fwd Packets"] + values["Total Length of Bwd Packets"]
    # log1p is a fixed per-row transform. It is not fit on a split.
    features = {
        "packet_count": _log1p_magnitude(packet_count),
        "total_bytes": _log1p_magnitude(total_bytes),
        "duration": _log1p_magnitude(values["Flow Duration"]),
        "dst_port": float(values["Destination Port"]),
        "entropy": packet_length_differential_entropy(float(values["Packet Length Variance"])),
        "size_mean": _log1p_magnitude(values["Packet Length Mean"]),
        "inter_arrival_mean": _log1p_magnitude(values["Flow IAT Mean"]),
    }
    if list(features) != list(BASELINE_FEATURE_NAMES):
        raise RuntimeError("CIC-IDS feature map drifted from the baseline allowlist")
    return features


def file_sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(chunk)
    return digest.hexdigest()


def index_eligible_captures(raw_dir: Path) -> Tuple[List[IndexedFlow], Dict[str, Dict[str, int]]]:
    """Index development captures. Reserved captures are not opened.

    Friday morning is delegated to ``index_capture``, which stops before
    index 78426. Friday DDoS, Infiltration, and PortScan are skipped from the
    directory listing and are not opened. The older calendar index did read
    Friday morning and Friday DDoS; this function does not.
    """
    # development_folds imports this module. This function-level import is the
    # cycle break. Membership in FORBIDDEN_ENTIRE_FILES is not a second stop.
    from .development_folds import FORBIDDEN_ENTIRE_FILES

    raw_dir = Path(raw_dir)
    flows: List[IndexedFlow] = []
    stats: Dict[str, Dict[str, int]] = {}
    seen = set()
    for path in sorted(raw_dir.glob("*.csv")):
        if path.name in FORBIDDEN_ENTIRE_FILES:
            continue
        if path.name not in CAPTURE_CALENDAR:
            raise UnexpectedCaptureError(path.name)
        capture_flows, capture_stats = index_capture(path)
        flows.extend(capture_flows)
        stats[path.name] = capture_stats
        seen.add(path.name)
    required = [name for name in CAPTURE_CALENDAR if name not in FORBIDDEN_ENTIRE_FILES]
    missing = [name for name in required if name not in seen]
    if missing:
        raise FileNotFoundError("missing CIC-IDS2017 captures: " + ", ".join(missing))
    flows.sort(key=lambda item: (item.order_key, item.row_id))
    return flows, stats


def index_capture(path: Path) -> Tuple[List[IndexedFlow], Dict[str, int]]:
    """Index one capture below its exclusive stop. The file opens after the check.

    ``row_stop_exclusive`` raises before open for Friday DDoS, Infiltration,
    and PortScan. Friday morning passes that integer to ``iter_bounded_csv_rows``,
    which stops with ``itertools.islice`` before index 78426. The record at the
    stop is not fetched and then discarded.
    """
    # development_folds imports this module. This function-level import is the
    # cycle break. It is not a second boundary helper.
    from .development_folds import iter_bounded_csv_rows, row_stop_exclusive

    stop = row_stop_exclusive(path.name)
    flows: List[IndexedFlow] = []
    blank = 0
    bad_columns = 0
    data_rows = 0
    labels: Counter[str] = Counter()
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle)
        try:
            header = next(reader)
        except StopIteration as exc:
            raise ValueError(f"{path.name} has no header") from exc
        columns = _header_index(header)
        _require_columns(columns, path.name)
        _reject_timestamp_column(columns, path.name)
        label_index = columns["Label"]
        for row_index, record in iter_bounded_csv_rows(reader, stop):
            data_rows += 1
            if len(record) <= label_index:
                bad_columns += 1
                continue
            raw_label = record[label_index].strip()
            if not raw_label:
                blank += 1
                continue
            label, category = binary_label(raw_label)
            category = sys.intern(category)
            labels[category] += 1
            capture_id = sys.intern(path.name)
            flows.append(
                IndexedFlow(
                    capture_id,
                    row_index,
                    capture_order_key(capture_id, row_index),
                    label,
                    category,
                    f"{capture_id}:{row_index}",
                )
            )
    stats = {
        "data_rows": data_rows,
        "indexed_rows": len(flows),
        "blank_labels": blank,
        "bad_column_counts": bad_columns,
    }
    for name, count in labels.items():
        stats[f"label:{name}"] = count
    return flows, stats


def time_split_index(
    flows: Sequence[IndexedFlow],
    *,
    train_quantile: float,
    validation_quantile: float,
) -> Dict[str, List[IndexedFlow]]:
    """Split an already calendar-ordered index. Labels are not consulted."""
    ordered = sorted(flows, key=lambda item: (item.order_key, item.row_id))
    train_end, val_end = quantile_bounds(len(ordered), train_quantile, validation_quantile)
    return {
        "train": list(ordered[:train_end]),
        "validation": list(ordered[train_end:val_end]),
        "held_out_time": list(ordered[val_end:]),
    }


def composition(flows: Sequence[IndexedFlow]) -> Dict[str, int]:
    counts: Counter[str] = Counter(item.category for item in flows)
    return dict(sorted(counts.items()))


def exclusive_scan_stop(filename: str, indexes: Iterable[int]) -> int:
    """Exclusive CSV stop for one capture. Forbidden rows are not fetched.

    ``development_folds`` imports this module, so ``row_stop_exclusive`` is
    imported here. That function-level import is the cycle break. It is not a
    second boundary: the only stop is the merged helper, and callers pass the
    returned integer to ``iter_bounded_csv_rows``. Call this before opening
    the file. An index at or after the stop raises ``HoldoutCaptureError``
    without a read.
    """
    from .development_folds import row_stop_exclusive

    stop: Optional[int] = row_stop_exclusive(filename)
    wanted = [int(index) for index in indexes]
    if not wanted:
        raise ValueError(f"{filename} has no selected rows")
    if stop is not None:
        forbidden = [index for index in wanted if index >= stop]
        if forbidden:
            raise HoldoutCaptureError(f"{filename}:{min(forbidden)}")
        return min(stop, max(wanted) + 1)
    return max(wanted) + 1


def materialize_flows(raw_dir: Path, selected: Sequence[IndexedFlow]) -> List[Dict[str, object]]:
    """Load features for selected rows. Holdout captures and other rows are skipped."""
    wanted: Dict[str, Dict[int, IndexedFlow]] = {}
    for item in selected:
        if item.capture_id in ENVIRONMENT_HOLDOUT_FILENAMES:
            raise HoldoutCaptureError(item.capture_id)
        wanted.setdefault(item.capture_id, {})[item.row_index] = item
    for capture_id, rows in wanted.items():
        exclusive_scan_stop(capture_id, rows.keys())
    loaded: Dict[str, Dict[str, object]] = {}
    for capture_id, rows in wanted.items():
        path = Path(raw_dir) / capture_id
        loaded.update(_read_selected(path, rows))
    missing = [item.row_id for item in selected if item.row_id not in loaded]
    if missing:
        raise ValueError(f"failed to reload {len(missing)} selected flows")
    return [loaded[item.row_id] for item in selected]


def detection_row(
    item: IndexedFlow, features: Mapping[str, float], *, role: str
) -> Dict[str, object]:
    order_key = float(item.order_key)
    dst_port = int(features["dst_port"])
    if dst_port < 0 or dst_port > 65535:
        dst_port = min(max(dst_port, 0), 65535)
    return {
        "row_id": item.row_id,
        "timestamp": order_key,
        "timestamp_kind": "capture_calendar_and_row_order",
        "capture_id": item.capture_id,
        "label": int(item.label),
        "category": item.category,
        "src_ip": "endpoint-not-in-export",
        "dst_ip": "endpoint-not-in-export",
        "src_port": 0,
        "dst_port": dst_port,
        "protocol": 0,
        "packet_count": float(features["packet_count"]),
        "total_bytes": float(features["total_bytes"]),
        "duration": float(features["duration"]),
        "packet_size": int(max(float(features["size_mean"]), 0.0)),
        "features": dict(features),
        "feature_sources": {
            "max_timestamp_used": order_key,
            "capture_ids_used": [item.capture_id],
            "uses_label": False,
        },
        "endpoint_fields_present": False,
        "protocol_field_present": False,
        "split_role": role,
    }


def inventory_directory(raw_dir: Path) -> Dict[str, object]:
    """Count labels on development captures. This is provenance, not a model score.

    Reserved captures are listed and not opened. Friday morning is counted
    only through ``iter_bounded_csv_rows``. A full-file digest of that capture
    would read index 78426, so it is not computed. The historical inventory
    pass did open Infiltration and PortScan; this function does not.
    """
    # development_folds imports this module. This function-level import is the
    # cycle break. Membership in FORBIDDEN_ENTIRE_FILES is not a second stop.
    from .development_folds import FORBIDDEN_ENTIRE_FILES

    files: List[Dict[str, object]] = []
    for path in sorted(Path(raw_dir).glob("*.csv")):
        if path.name in FORBIDDEN_ENTIRE_FILES:
            files.append(_unopened_capture(path.name))
            continue
        if path.name not in CAPTURE_CALENDAR:
            raise UnexpectedCaptureError(path.name)
        files.append(_inventory_file(path))
    timestamp_present = any(bool(item["timestamp_column_present"]) for item in files)
    return {
        "files": files,
        "environment_holdout_filenames": list(ENVIRONMENT_HOLDOUT_FILENAMES),
        "eligible_calendar_filenames": list(CAPTURE_CALENDAR),
        "timestamp_column_present": timestamp_present,
        "endpoint_columns_present": any(bool(item["endpoint_columns_present"]) for item in files),
        "feature_map_version": FEATURE_MAP_VERSION,
        "time_axis": "capture_calendar_then_file_row_order",
        "final_holdout_can_be_left_unscored": True,
    }


def _unopened_capture(name: str) -> Dict[str, object]:
    """Directory listing for a reserved capture. The file is not opened."""
    return {
        "name": name,
        "opened": False,
        "bytes": None,
        "sha256": None,
        "data_rows": None,
        "blank_labels": None,
        "bad_column_counts": None,
        "nonfinite_numeric_cells": None,
        "labels": {},
        "environment_holdout": name in ENVIRONMENT_HOLDOUT_FILENAMES,
        "exclusive_row_stop": None,
        "records_requested": False,
        "timestamp_column_present": False,
        "endpoint_columns_present": False,
        "protocol_column_present": False,
    }


def _inventory_file(path: Path) -> Dict[str, object]:
    # development_folds imports this module. This function-level import is the
    # cycle break. The stop integer is passed only to iter_bounded_csv_rows.
    from .development_folds import iter_bounded_csv_rows, row_stop_exclusive

    stop = row_stop_exclusive(path.name)
    # A full-file digest reads every byte, including a forbidden row.
    digest = None if stop is not None else file_sha256(path)
    labels: Counter[str] = Counter()
    blank = 0
    bad_columns = 0
    nonfinite = 0
    data_rows = 0
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader)
        columns = _header_index(header)
        schema = _schema_flags(columns)
        if "Label" not in columns:
            raise ValueError(f"{path.name} has no Label column")
        label_index = columns["Label"]
        numeric_indexes = [index for name, index in columns.items() if name != "Label"]
        for _row_index, record in iter_bounded_csv_rows(reader, stop):
            data_rows += 1
            if len(record) != len(header):
                bad_columns += 1
            else:
                nonfinite += _nonfinite_cells(record, numeric_indexes)
            raw_label = record[label_index].strip() if label_index < len(record) else ""
            if not raw_label:
                blank += 1
                continue
            _label, category = binary_label(raw_label)
            labels[category] += 1
    return {
        "name": path.name,
        "opened": True,
        "bytes": path.stat().st_size,
        "sha256": digest,
        "data_rows": data_rows,
        "blank_labels": blank,
        "bad_column_counts": bad_columns,
        "nonfinite_numeric_cells": nonfinite,
        "labels": dict(sorted(labels.items())),
        "environment_holdout": path.name in ENVIRONMENT_HOLDOUT_FILENAMES,
        "exclusive_row_stop": stop,
        "records_requested": True,
        **schema,
    }


def _read_selected(path: Path, wanted: Mapping[int, IndexedFlow]) -> Dict[str, Dict[str, object]]:
    from .development_folds import iter_bounded_csv_rows

    scan_stop = exclusive_scan_stop(path.name, wanted.keys())
    found: Dict[str, Dict[str, object]] = {}
    with path.open("r", encoding="utf-8", newline="") as handle:
        reader = csv.reader(handle)
        header = next(reader)
        columns = _header_index(header)
        _require_columns(columns, path.name)
        _reject_timestamp_column(columns, path.name)
        indexes = [columns[name] for name in SOURCE_COLUMNS]
        label_index = columns["Label"]
        for row_index, record in iter_bounded_csv_rows(reader, scan_stop):
            item = wanted.get(row_index)
            if item is None:
                continue
            raw_label = record[label_index].strip() if label_index < len(record) else ""
            label, category = binary_label(raw_label)
            if label != item.label or category != item.category:
                raise ValueError(f"label changed for {item.row_id}")
            values, _replaced = _finite_values(record, indexes)
            found[item.row_id] = {"features": features_from_values(values), "item": item}
    return found


def load_selected_rows(
    raw_dir: Path,
    selected: Sequence[IndexedFlow],
    role: str,
) -> List[Dict[str, object]]:
    if role not in {"train", "calibration", "validation"}:
        raise ValueError(
            "only train and validation rows are loaded for measurement; "
            "calibration is accepted as a training-period threshold slice"
        )
    packed = materialize_flows(raw_dir, selected)
    rows = []
    for payload in packed:
        item = payload["item"]
        features = payload["features"]
        if not isinstance(item, IndexedFlow):
            raise TypeError("materialized flow is missing its index record")
        if not isinstance(features, dict):
            raise TypeError("materialized flow is missing features")
        if any(str(name).lower().startswith("label") for name in features):
            raise ValueError("label column leaked into features")
        row = detection_row(item, features, role=role)
        rows.append(row)
    return rows


def _finite_values(record: Sequence[str], indexes: Sequence[int]) -> Tuple[Dict[str, float], int]:
    values: Dict[str, float] = {}
    replaced = 0
    for name, index in zip(SOURCE_COLUMNS, indexes):
        if index >= len(record):
            values[name] = 0.0
            replaced += 1
            continue
        text = record[index].strip()
        if not text:
            values[name] = 0.0
            replaced += 1
            continue
        try:
            number = float(text)
        except ValueError:
            values[name] = 0.0
            replaced += 1
            continue
        if not math.isfinite(number):
            values[name] = 0.0
            replaced += 1
            continue
        values[name] = number
    return values, replaced


def _header_index(header: Iterable[str]) -> Dict[str, int]:
    index: Dict[str, int] = {}
    for position, name in enumerate(header):
        key = name.strip().lstrip("\ufeff")
        if key not in index:
            index[key] = position
    return index


def _require_columns(columns: Mapping[str, int], filename: str) -> None:
    required = list(SOURCE_COLUMNS) + ["Label"]
    missing = [name for name in required if name not in columns]
    if missing:
        raise ValueError(f"{filename} is missing columns: {', '.join(missing)}")


def assert_no_machine_paths(value: object) -> None:
    """Reject absolute paths so a committed summary cannot name this machine."""
    if isinstance(value, str):
        if value.startswith("/") or "/home/" in value or "/mnt/" in value:
            raise ValueError("portable record contains a machine path")
        return
    if isinstance(value, Mapping):
        for item in value.values():
            assert_no_machine_paths(item)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            assert_no_machine_paths(item)


def _schema_flags(columns: Mapping[str, int]) -> Dict[str, bool]:
    names = {name.lower() for name in columns}
    return {
        "timestamp_column_present": "timestamp" in names,
        "endpoint_columns_present": "source ip" in names or "destination ip" in names,
        "protocol_column_present": "protocol" in names,
    }


def _reject_timestamp_column(columns: Mapping[str, int], filename: str) -> None:
    if "Timestamp" in columns:
        raise ValueError(
            f"{filename} has a Timestamp column; refusing to replace it with calendar order"
        )


def _nonfinite_cells(record: Sequence[str], indexes: Sequence[int]) -> int:
    count = 0
    for index in indexes:
        if index >= len(record):
            continue
        text = record[index].strip()
        if not text:
            continue
        try:
            number = float(text)
        except ValueError:
            continue
        if not math.isfinite(number):
            count += 1
    return count
