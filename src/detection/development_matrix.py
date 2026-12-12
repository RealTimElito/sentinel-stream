"""Load development rows into the shared feature contract.

The Friday time holdout and the sealed samples are excluded by the same
published geometry as the development-fold protocol. Forbidden captures are
rejected before they are opened. Invalid contract fields are rejected, not
filled. The exclusive stop row is never requested. Sealed rows are skipped
before their feature cells are parsed.
"""

from __future__ import annotations

import csv
from collections import Counter
from dataclasses import dataclass
from pathlib import Path
from typing import Dict, List, Optional, Sequence, TextIO

import numpy as np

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
    PUBLISHED_FILE_ROWS,
    RAW_HEADER,
    DevelopmentData,
    assert_published_geometry,
    assign_blocks,
    natural_block,
    near_duplicate_token,
    iter_bounded_csv_rows,
    open_development_capture,
    pre_holdout_files,
    published_quantile_bounds,
    row_stop_exclusive,
    sealed_calibration_ids,
    sealed_validation_ids,
)


@dataclass
class ContractDevelopment:
    """Development population expressed in one contract schema."""

    data: DevelopmentData
    rejected_rows: int
    reject_reasons: Dict[str, int]
    schema_id: str
    includes_destination_port: bool


@dataclass
class _Scan:
    matrix_rows: List[tuple[float, ...]]
    labels: List[int]
    categories: List[str]
    row_ids: List[str]
    order_keys: List[float]
    ports: List[float]
    tokens: List[tuple[str, int, int, int, int, int, int, int]]
    natural: List[str]
    rejected_rows: int
    reject_reasons: Counter[str]
    sealed_rows_skipped: int
    data_rows_seen: int


def load_contract_development(raw_dir: Path, contract: FeatureContract) -> ContractDevelopment:
    """Scan authorized captures and vectorize kept rows with ``contract``."""
    assert_published_geometry()
    sealed = set(sealed_validation_ids()) | set(sealed_calibration_ids())
    _train_end, val_end = published_quantile_bounds()
    expected_unsealed = val_end - len(sealed)
    file_rank = {name: rank for rank, (name, _rows) in enumerate(PUBLISHED_FILE_ROWS)}
    pieces: List[_Scan] = []
    files_opened: List[str] = []
    global_base = 0
    for name, scan_rows in pre_holdout_files():
        if name in FORBIDDEN_ENTIRE_FILES:
            raise HoldoutCaptureError(name)
        stop = row_stop_exclusive(name)
        if stop is not None and scan_rows > stop:
            raise RuntimeError("scan window crosses the holdout boundary")
        path = Path(raw_dir) / name
        files_opened.append(name)
        handle, stop = open_development_capture(path)
        with handle:
            scan = _scan_open_capture(
                handle,
                filename=name,
                stop=stop,
                sealed=sealed,
                contract=contract,
                global_base=global_base,
                file_rank=file_rank[name],
            )
        if scan.data_rows_seen != scan_rows:
            raise RuntimeError(
                f"{name} scanned {scan.data_rows_seen} rows; the published window is {scan_rows}"
            )
        pieces.append(scan)
        global_base += scan_rows
    skipped = sum(piece.sealed_rows_skipped for piece in pieces)
    rejected = sum(piece.rejected_rows for piece in pieces)
    kept = sum(len(piece.row_ids) for piece in pieces)
    if skipped != len(sealed):
        raise RuntimeError(f"skipped {skipped} sealed rows; expected {len(sealed)}")
    if kept + rejected != expected_unsealed:
        raise RuntimeError(
            f"kept {kept} and rejected {rejected}; expected {expected_unsealed} unsealed rows"
        )
    forbidden_opened = [name for name in files_opened if name in FORBIDDEN_ENTIRE_FILES]
    if forbidden_opened:
        raise HoldoutCaptureError(",".join(forbidden_opened))
    return _assemble(pieces, contract, files_opened, skipped)


def scan_contract_file(
    path: Path,
    contract: FeatureContract,
    *,
    stop: Optional[int],
    sealed: set[str],
    global_base: int = 0,
    file_rank: int = 0,
) -> _Scan:
    """Read one capture window. Tests use this without the published geometry."""
    if path.name in FORBIDDEN_ENTIRE_FILES:
        raise HoldoutCaptureError(path.name)
    handle = path.open("r", encoding="utf-8", newline="")
    with handle:
        return _scan_open_capture(
            handle,
            filename=path.name,
            stop=stop,
            sealed=sealed,
            contract=contract,
            global_base=global_base,
            file_rank=file_rank,
        )


def _scan_open_capture(
    handle: TextIO,
    *,
    filename: str,
    stop: Optional[int],
    sealed: set[str],
    contract: FeatureContract,
    global_base: int,
    file_rank: int,
) -> _Scan:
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
    scan = _Scan(
        matrix_rows=[],
        labels=[],
        categories=[],
        row_ids=[],
        order_keys=[],
        ports=[],
        tokens=[],
        natural=[],
        rejected_rows=0,
        reject_reasons=Counter(),
        sealed_rows_skipped=0,
        data_rows_seen=0,
    )
    for row_index, record in iter_bounded_csv_rows(reader, stop):
        scan.data_rows_seen += 1
        row_id = f"{filename}:{row_index}"
        if row_id in sealed:
            scan.sealed_rows_skipped += 1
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
            scan.rejected_rows += 1
            scan.reject_reasons[str(exc)] += 1
            continue
        scan.matrix_rows.append(vector)
        scan.labels.append(label)
        scan.categories.append(category)
        scan.row_ids.append(row_id)
        scan.order_keys.append(float(file_rank * ORDER_STRIDE + row_index))
        scan.ports.append(float(stats.destination_port))
        scan.tokens.append(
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
        scan.natural.append(natural_block(global_base + row_index))
    return scan


def _assemble(
    pieces: Sequence[_Scan],
    contract: FeatureContract,
    files_opened: Sequence[str],
    skipped: int,
) -> ContractDevelopment:
    row_ids = [row_id for piece in pieces for row_id in piece.row_ids]
    count = len(row_ids)
    width = len(contract.feature_names)
    matrix = np.zeros((count, width), dtype=np.float64)
    cursor = 0
    labels_list: List[int] = []
    categories: List[str] = []
    order_list: List[float] = []
    ports_list: List[float] = []
    tokens: List[tuple[str, int, int, int, int, int, int, int]] = []
    natural: List[str] = []
    reasons: Counter[str] = Counter()
    rejected = 0
    for piece in pieces:
        rejected += piece.rejected_rows
        reasons.update(piece.reject_reasons)
        labels_list.extend(piece.labels)
        categories.extend(piece.categories)
        order_list.extend(piece.order_keys)
        ports_list.extend(piece.ports)
        tokens.extend(piece.tokens)
        natural.extend(piece.natural)
        for vector in piece.matrix_rows:
            matrix[cursor] = vector
            cursor += 1
    token_to_id: Dict[tuple[str, int, int, int, int, int, int, int], int] = {}
    group_ids = np.zeros(count, dtype=np.int32)
    for index, token in enumerate(tokens):
        group_id = token_to_id.get(token)
        if group_id is None:
            group_id = len(token_to_id)
            token_to_id[token] = group_id
        group_ids[index] = group_id
    assigned = assign_blocks(natural, [int(item) for item in group_ids.tolist()])
    data = DevelopmentData(
        matrix=matrix,
        feature_names=list(contract.feature_names),
        labels=np.asarray(labels_list, dtype=np.int8),
        categories=categories,
        row_ids=row_ids,
        order_keys=np.asarray(order_list, dtype=np.float64),
        ports=np.asarray(ports_list, dtype=np.float64),
        group_ids=group_ids,
        assigned_blocks=assigned,
        files_opened=list(files_opened),
        sealed_rows_skipped=skipped,
        nonfinite_replaced=0,
    )
    return ContractDevelopment(
        data=data,
        rejected_rows=rejected,
        reject_reasons=dict(reasons),
        schema_id=contract.schema_id,
        includes_destination_port=contract.includes_destination_port,
    )


def _first_index(header: Sequence[str]) -> Dict[str, int]:
    index: Dict[str, int] = {}
    for position, name in enumerate(header):
        if name not in index:
            index[name] = position
    return index
