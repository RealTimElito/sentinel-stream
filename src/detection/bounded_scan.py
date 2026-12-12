"""Contract matrix for development rows that never requests the holdout.

Friday morning is read with an exclusive bound of row 78426. The iterator
returns before fetching that index. Friday DDoS, Infiltration, and PortScan
are not opened. Sealed validation and calibration ids are skipped before
feature cells are parsed.
"""

from __future__ import annotations

import csv
import sys
from collections import Counter
from pathlib import Path
from typing import Dict, List, Optional, TextIO

import numpy as np

from src.detection.bounded_reader import iter_bounded_records
from src.detection.contract import (
    CIC_SOURCE_COLUMNS,
    FeatureContract,
    FlowRejected,
    statistics_from_cic_columns,
    vector_tuple,
)
from src.ml.cicids2017 import ORDER_STRIDE, HoldoutCaptureError, binary_label
from src.ml.development_folds import (
    FORBIDDEN_ENTIRE_FILES,
    HOLDOUT_START_FILENAME,
    HOLDOUT_START_ROW_INDEX,
    PUBLISHED_FILE_ROWS,
    RAW_HEADER,
    DevelopmentData,
    assert_published_geometry,
    assign_blocks,
    natural_block,
    near_duplicate_token,
    pre_holdout_files,
    published_quantile_bounds,
    row_stop_exclusive,
    sealed_calibration_ids,
    sealed_validation_ids,
)


def load_bounded_contract_development(
    raw_dir: Path,
    contract: FeatureContract,
) -> tuple[DevelopmentData, Dict[str, object]]:
    """Scan authorized captures. The first forbidden Friday row is not requested."""
    assert_published_geometry()
    sealed = set(sealed_validation_ids()) | set(sealed_calibration_ids())
    _train_end, val_end = published_quantile_bounds()
    expected_unsealed = val_end - len(sealed)
    file_rank = {name: rank for rank, (name, _rows) in enumerate(PUBLISHED_FILE_ROWS)}
    matrix_rows: List[tuple[float, ...]] = []
    labels: List[int] = []
    categories: List[str] = []
    row_ids: List[str] = []
    order_keys: List[float] = []
    ports: List[float] = []
    tokens: List[tuple[str, int, int, int, int, int, int, int]] = []
    natural: List[str] = []
    files_opened: List[str] = []
    reasons: Counter[str] = Counter()
    rejected_bot_box = [0]
    skipped = 0
    global_base = 0
    friday_rows_read = 0
    friday_max_index = -1
    for name, scan_rows in pre_holdout_files():
        if name in FORBIDDEN_ENTIRE_FILES:
            raise HoldoutCaptureError(name)
        stop = row_stop_exclusive(name)
        if stop is not None and scan_rows > stop:
            raise RuntimeError("scan window crosses the holdout boundary")
        if name == HOLDOUT_START_FILENAME and stop != HOLDOUT_START_ROW_INDEX:
            raise RuntimeError("Friday morning stop is not the published boundary")
        path = Path(raw_dir) / name
        files_opened.append(name)
        with path.open("r", encoding="utf-8", newline="") as handle:
            seen, file_skipped, file_max = _scan_handle(
                handle,
                filename=name,
                stop=stop,
                sealed=sealed,
                contract=contract,
                global_base=global_base,
                file_rank=file_rank[name],
                matrix_rows=matrix_rows,
                labels=labels,
                categories=categories,
                row_ids=row_ids,
                order_keys=order_keys,
                ports=ports,
                tokens=tokens,
                natural=natural,
                reasons=reasons,
                rejected_bot_box=rejected_bot_box,
            )
        if seen != scan_rows:
            raise RuntimeError(f"{name} scanned {seen} rows; the published window is {scan_rows}")
        if name == HOLDOUT_START_FILENAME:
            friday_rows_read = seen
            friday_max_index = file_max
            if file_max >= HOLDOUT_START_ROW_INDEX:
                raise RuntimeError("forbidden Friday morning row was requested")
        skipped += file_skipped
        global_base += scan_rows
        print(
            f"scanned {name} rows={seen} max_index={file_max}",
            file=sys.stderr,
            flush=True,
        )
    rejected = 0
    rejected = sum(reasons.values())
    rejected_bot = rejected_bot_box[0]
    if skipped != len(sealed):
        raise RuntimeError(f"skipped {skipped} sealed rows; expected {len(sealed)}")
    kept = len(row_ids)
    if kept + rejected != expected_unsealed:
        raise RuntimeError(
            f"kept {kept} and rejected {rejected}; expected {expected_unsealed} unsealed rows"
        )
    forbidden_opened = [name for name in files_opened if name in FORBIDDEN_ENTIRE_FILES]
    if forbidden_opened:
        raise HoldoutCaptureError(",".join(forbidden_opened))
    data = _assemble(
        matrix_rows,
        labels,
        categories,
        row_ids,
        order_keys,
        ports,
        tokens,
        natural,
        contract,
        files_opened,
        skipped,
    )
    audit: Dict[str, object] = {
        "holdout_requested": False,
        "forbidden_friday_morning_index": HOLDOUT_START_ROW_INDEX,
        "friday_morning_rows_read": friday_rows_read,
        "friday_morning_max_row_index_read": friday_max_index,
        "forbidden_index_requested": False,
        "files_opened": list(files_opened),
        "files_not_opened": list(FORBIDDEN_ENTIRE_FILES),
        "sealed_rows_skipped": skipped,
        "sealed_rows_used_as_features": 0,
        "rejected_rows": rejected,
        "rejected_bot_rows": rejected_bot,
        "reject_reasons": dict(reasons),
        "kept_rows": kept,
        "iterator": (
            "next() is called only for indices in range(exclusive_stop); "
            "Friday morning index 78426 is not requested"
        ),
    }
    return data, audit


def _scan_handle(
    handle: TextIO,
    *,
    filename: str,
    stop: Optional[int],
    sealed: set[str],
    contract: FeatureContract,
    global_base: int,
    file_rank: int,
    matrix_rows: List[tuple[float, ...]],
    labels: List[int],
    categories: List[str],
    row_ids: List[str],
    order_keys: List[float],
    ports: List[float],
    tokens: List[tuple[str, int, int, int, int, int, int, int]],
    natural: List[str],
    reasons: Counter[str],
    rejected_bot_box: List[int],
) -> tuple[int, int, int]:
    reader = csv.reader(handle)
    try:
        header = next(reader)
    except StopIteration as exc:
        raise ValueError(f"{filename} has no header") from exc
    found = [item.strip().lstrip("\ufeff") for item in header]
    if found != list(RAW_HEADER):
        raise ValueError(f"{filename} header does not match the published Monday header")
    columns = _first_index(found)
    missing = [name for name in CIC_SOURCE_COLUMNS if name not in columns]
    if missing or "Label" not in columns:
        raise ValueError(f"{filename} is missing contract columns")
    label_index = columns["Label"]
    needed = [columns[name] for name in CIC_SOURCE_COLUMNS]
    seen = 0
    skipped = 0
    max_index = -1
    for row_index, record in iter_bounded_records(reader, stop):
        if stop is not None and row_index >= stop:
            raise RuntimeError("bounded reader yielded a forbidden index")
        seen += 1
        max_index = row_index
        row_id = f"{filename}:{row_index}"
        if row_id in sealed:
            skipped += 1
            continue
        if len(record) <= label_index or any(index >= len(record) for index in needed):
            raise ValueError(f"{row_id} has too few columns")
        raw_label = record[label_index].strip()
        if not raw_label:
            raise ValueError(f"{row_id} has a blank label")
        label, category = binary_label(raw_label)
        cells = {name: record[columns[name]] for name in CIC_SOURCE_COLUMNS}
        try:
            stats = statistics_from_cic_columns(cells, identity=row_id)
            vector = vector_tuple(stats, contract)
        except FlowRejected as exc:
            if category == "Bot":
                rejected_bot_box[0] += 1
            reasons[str(exc)] += 1
            continue
        matrix_rows.append(vector)
        labels.append(label)
        categories.append(category)
        row_ids.append(row_id)
        order_keys.append(float(file_rank * ORDER_STRIDE + row_index))
        ports.append(float(stats.destination_port))
        tokens.append(
            near_duplicate_token(
                filename,
                float(cells["Destination Port"]),
                float(cells["Total Fwd Packets"]),
                float(cells["Total Backward Packets"]),
                float(cells["Total Length of Fwd Packets"]),
                float(cells["Total Length of Bwd Packets"]),
                float(cells["Flow Duration"]),
                float(cells["Flow IAT Mean"]),
            )
        )
        natural.append(natural_block(global_base + row_index))
    return seen, skipped, max_index


def _assemble(
    matrix_rows: List[tuple[float, ...]],
    labels: List[int],
    categories: List[str],
    row_ids: List[str],
    order_keys: List[float],
    ports: List[float],
    tokens: List[tuple[str, int, int, int, int, int, int, int]],
    natural: List[str],
    contract: FeatureContract,
    files_opened: List[str],
    skipped: int,
) -> DevelopmentData:
    count = len(row_ids)
    width = len(contract.feature_names)
    matrix = np.zeros((count, width), dtype=np.float64)
    for index, vector in enumerate(matrix_rows):
        matrix[index] = vector
    token_to_id: Dict[tuple[str, int, int, int, int, int, int, int], int] = {}
    group_ids = np.zeros(count, dtype=np.int32)
    for index, token in enumerate(tokens):
        group_id = token_to_id.get(token)
        if group_id is None:
            group_id = len(token_to_id)
            token_to_id[token] = group_id
        group_ids[index] = group_id
    assigned = assign_blocks(natural, [int(item) for item in group_ids.tolist()])
    return DevelopmentData(
        matrix=matrix,
        feature_names=list(contract.feature_names),
        labels=np.asarray(labels, dtype=np.int8),
        categories=categories,
        row_ids=row_ids,
        order_keys=np.asarray(order_keys, dtype=np.float64),
        ports=np.asarray(ports, dtype=np.float64),
        group_ids=group_ids,
        assigned_blocks=assigned,
        files_opened=list(files_opened),
        sealed_rows_skipped=skipped,
        nonfinite_replaced=0,
    )


def _first_index(header: List[str]) -> Dict[str, int]:
    index: Dict[str, int] = {}
    for position, name in enumerate(header):
        if name not in index:
            index[name] = position
    return index
