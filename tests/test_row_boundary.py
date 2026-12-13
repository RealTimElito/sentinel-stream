"""The exclusive CSV stop is never requested.

Development loaders used to fetch the row at the exclusive stop and then
discard it. ``iter_bounded_csv_rows`` stops with ``itertools.islice`` before
that index, so the record is not requested. These tests use a synthetic
iterator that raises if the first forbidden record is read. They do not open
the CIC-IDS2017 CSVs.

Friday morning's exclusive stop is row 78426. Friday DDoS, Infiltration, and
PortScan are refused before open. Sealed validation ids (digest prefix
``c74c0e83``) and sealed calibration ids (prefix ``61be6a0a``) are dropped
before feature cells are parsed. The production seal is not relaxed here.

The same bound is applied in ``development_matrix._scan_open_capture``,
``load_development_matrix``, ``development_folds.load_selected_rows``,
``cicids2017.load_selected_rows``, ``cicids2017.inventory_directory``,
``cicids2017.index_capture``, ``cicids2017.index_eligible_captures``, and
``compare_tabular_baselines.load_feature_matrix``.
``measure_cicids_validation.py`` inventories and indexes through those three
functions, then reloads features through ``cicids2017.load_selected_rows``.
A request for Friday morning index 78426 fails before that record is fetched.
A request for Friday DDoS, Infiltration, or PortScan fails before that capture
is opened. ``compare_deployable_contract`` uses the contract matrix loader.
There is no second boundary helper. The 112,607 count is geometry, not a
read log. The historical inventory pass did open Infiltration and PortScan.
The older calendar index did read Friday morning and Friday DDoS. Those
sentences describe past reads. These tests describe the current functions.
"""

from __future__ import annotations

import csv
import io
from pathlib import Path

import pytest

from scripts.compare_tabular_baselines import load_feature_matrix
from src.detection.contract import contract_with_destination_port
from src.detection.development_matrix import scan_contract_file
from src.ml.cicids2017 import (
    HoldoutCaptureError,
    IndexedFlow,
    load_selected_rows as load_legacy_selected_rows,
)
from src.ml.development_folds import (
    FORBIDDEN_ENTIRE_FILES,
    HOLDOUT_START_FILENAME,
    HOLDOUT_START_ROW_INDEX,
    PUBLISHED_SEALED_CALIBRATION_ID_SHA256,
    PUBLISHED_SEALED_VALIDATION_ID_SHA256,
    RAW_HEADER,
    iter_bounded_csv_rows,
    load_development_matrix,
    load_selected_rows,
    row_stop_exclusive,
    sealed_calibration_ids,
    sealed_validation_ids,
)
import src.ml.development_folds as folds

LIVE = contract_with_destination_port()


class _RaisingLines:
    """Line iterator that raises when the exclusive stop record is requested."""

    def __init__(self, lines: list[str], allow: int) -> None:
        self._lines = lines
        self._allow = allow
        self.requested = 0

    def __enter__(self) -> "_RaisingLines":
        return self

    def __exit__(self, *_exc: object) -> bool:
        return False

    def __iter__(self) -> "_RaisingLines":
        return self

    def __next__(self) -> str:
        if self.requested >= self._allow:
            raise RuntimeError("forbidden record requested")
        if self.requested >= len(self._lines):
            raise StopIteration
        line = self._lines[self.requested]
        self.requested += 1
        return line


def _benign_row() -> list[str]:
    return ["80", "10"] + ["1"] * (len(RAW_HEADER) - 3) + ["BENIGN"]


def _capture_lines(data_rows: list[list[str]]) -> list[str]:
    buffer = io.StringIO()
    writer = csv.writer(buffer, lineterminator="\n")
    writer.writerow(list(RAW_HEADER))
    writer.writerows(data_rows)
    return buffer.getvalue().splitlines(keepends=True)


def test_bounded_reader_does_not_request_row_78426() -> None:
    class _Guard:
        def __init__(self) -> None:
            self.requested = 0

        def __iter__(self) -> "_Guard":
            return self

        def __next__(self) -> list[str]:
            if self.requested >= HOLDOUT_START_ROW_INDEX:
                raise RuntimeError("forbidden record requested")
            self.requested += 1
            return ["0"]

    guard = _Guard()
    rows = list(iter_bounded_csv_rows(guard, HOLDOUT_START_ROW_INDEX))
    assert row_stop_exclusive(HOLDOUT_START_FILENAME) == HOLDOUT_START_ROW_INDEX
    assert len(rows) == HOLDOUT_START_ROW_INDEX
    assert rows[-1][0] == HOLDOUT_START_ROW_INDEX - 1
    assert guard.requested == HOLDOUT_START_ROW_INDEX


def test_contract_scan_does_not_request_the_exclusive_stop_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    name = "Monday-WorkingHours.pcap_ISCX.csv"
    path = tmp_path / name
    lines = _capture_lines([_benign_row(), ["FORBIDDEN"]])
    guard = _RaisingLines(lines, allow=2)

    def _open(self: Path, *_args: object, **_kwargs: object) -> _RaisingLines:
        if self.name != name:
            raise AssertionError(f"unexpected open {self.name}")
        return guard

    monkeypatch.setattr(Path, "open", _open)
    scan = scan_contract_file(path, LIVE, stop=1, sealed=set(), global_base=0, file_rank=0)
    assert scan.data_rows_seen == 1
    assert scan.row_ids == [f"{name}:0"]
    assert guard.requested == 2


def test_development_matrix_loader_does_not_request_the_exclusive_stop_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    assert row_stop_exclusive(HOLDOUT_START_FILENAME) == HOLDOUT_START_ROW_INDEX
    name = "Monday-WorkingHours.pcap_ISCX.csv"
    lines = _capture_lines([_benign_row(), ["FORBIDDEN"]])
    guard = _RaisingLines(lines, allow=2)

    def _open(self: Path, *_args: object, **_kwargs: object) -> _RaisingLines:
        if self.name != name:
            raise AssertionError(f"unexpected open {self.name}")
        return guard

    monkeypatch.setattr(Path, "open", _open)
    monkeypatch.setattr(
        folds,
        "assert_published_geometry",
        lambda: {"sealed_validation": PUBLISHED_SEALED_VALIDATION_ID_SHA256},
    )
    monkeypatch.setattr(folds, "published_quantile_bounds", lambda: (0, 1))
    monkeypatch.setattr(folds, "sealed_validation_ids", lambda: [])
    monkeypatch.setattr(folds, "sealed_calibration_ids", lambda: [])
    monkeypatch.setattr(folds, "pre_holdout_files", lambda: [(name, 1)])
    monkeypatch.setattr(folds, "row_stop_exclusive", lambda _filename: 1)
    loaded = load_development_matrix(tmp_path)
    assert int(loaded.labels.size) == 1
    assert loaded.row_ids == [f"{name}:0"]
    assert guard.requested == 2


def test_selected_development_rows_do_not_request_the_exclusive_stop_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines = _capture_lines([_benign_row(), ["FORBIDDEN"]])
    guard = _RaisingLines(lines, allow=2)

    def _open(self: Path, *_args: object, **_kwargs: object) -> _RaisingLines:
        if self.name != HOLDOUT_START_FILENAME:
            raise AssertionError(f"unexpected open {self.name}")
        return guard

    monkeypatch.setattr(Path, "open", _open)
    matrix, labels, categories, names = load_selected_rows(
        tmp_path, [f"{HOLDOUT_START_FILENAME}:0"]
    )
    assert matrix.shape[0] == 1
    assert int(labels[0]) == 0
    assert categories == ["BENIGN"]
    assert "Label" not in names
    assert guard.requested == 2


def test_friday_holdout_index_is_refused_before_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _open(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("holdout row was opened")

    monkeypatch.setattr(Path, "open", _open)
    row_id = f"{HOLDOUT_START_FILENAME}:{HOLDOUT_START_ROW_INDEX}"
    with pytest.raises(HoldoutCaptureError):
        load_selected_rows(tmp_path, [row_id])


def test_forbidden_captures_are_refused_before_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def _open(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("forbidden capture was opened")

    monkeypatch.setattr(Path, "open", _open)
    assert "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv" in FORBIDDEN_ENTIRE_FILES
    assert "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv" in FORBIDDEN_ENTIRE_FILES
    assert "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv" in FORBIDDEN_ENTIRE_FILES
    for name in FORBIDDEN_ENTIRE_FILES:
        with pytest.raises(HoldoutCaptureError):
            load_selected_rows(tmp_path, [f"{name}:0"])


def test_sealed_ids_are_dropped_before_feature_parsing(tmp_path: Path) -> None:
    validation = sealed_validation_ids()
    calibration = sealed_calibration_ids()
    assert PUBLISHED_SEALED_VALIDATION_ID_SHA256.startswith("c74c0e83")
    assert PUBLISHED_SEALED_CALIBRATION_ID_SHA256.startswith("61be6a0a")
    name = "Monday-WorkingHours.pcap_ISCX.csv"
    path = tmp_path / name
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(list(RAW_HEADER))
        writer.writerow(_benign_row())
        writer.writerow(["SEALED"])
    scan = scan_contract_file(
        path,
        LIVE,
        stop=2,
        sealed={f"{name}:1"},
        global_base=0,
        file_rank=0,
    )
    assert scan.sealed_rows_skipped == 1
    assert scan.rejected_rows == 0
    assert scan.data_rows_seen == 2
    assert validation
    assert calibration
    with pytest.raises(HoldoutCaptureError):
        load_selected_rows(tmp_path, [validation[0]])


def _indexed(filename: str, row_index: int) -> IndexedFlow:
    return IndexedFlow(
        filename, row_index, float(row_index), 0, "BENIGN", f"{filename}:{row_index}"
    )


def _refuse_open(*_args: object, **_kwargs: object) -> object:
    raise AssertionError("forbidden capture was opened")


def test_legacy_loader_does_not_request_the_exclusive_stop_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines = _capture_lines([_benign_row(), ["FORBIDDEN"]])
    guard = _RaisingLines(lines, allow=2)

    def _open(self: Path, *_args: object, **_kwargs: object) -> _RaisingLines:
        if self.name != HOLDOUT_START_FILENAME:
            raise AssertionError(f"unexpected open {self.name}")
        return guard

    monkeypatch.setattr(Path, "open", _open)
    loaded = load_legacy_selected_rows(tmp_path, [_indexed(HOLDOUT_START_FILENAME, 0)], "train")
    assert len(loaded) == 1
    assert loaded[0]["capture_id"] == HOLDOUT_START_FILENAME
    features = loaded[0]["features"]
    assert isinstance(features, dict)
    assert "Label" not in features
    assert guard.requested == 2


def test_legacy_loader_refuses_friday_morning_index_78426_before_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "open", _refuse_open)
    row = _indexed(HOLDOUT_START_FILENAME, HOLDOUT_START_ROW_INDEX)
    with pytest.raises(HoldoutCaptureError):
        load_legacy_selected_rows(tmp_path, [row], "validation")


def test_feature_matrix_does_not_request_the_exclusive_stop_row(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    lines = _capture_lines([_benign_row(), ["FORBIDDEN"]])
    guard = _RaisingLines(lines, allow=2)

    def _open(self: Path, *_args: object, **_kwargs: object) -> _RaisingLines:
        if self.name != HOLDOUT_START_FILENAME:
            raise AssertionError(f"unexpected open {self.name}")
        return guard

    monkeypatch.setattr(Path, "open", _open)
    header = list(RAW_HEADER)
    matrix, labels, categories, opened, _replaced = load_feature_matrix(
        tmp_path,
        [_indexed(HOLDOUT_START_FILENAME, 0)],
        ["Destination Port"],
        [header.index("Destination Port")],
        header,
    )
    assert matrix.shape == (1, 1)
    assert int(labels[0]) == 0
    assert categories == ["BENIGN"]
    assert opened == [HOLDOUT_START_FILENAME]
    assert guard.requested == 2


def test_feature_matrix_refuses_friday_morning_index_78426_before_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(Path, "open", _refuse_open)
    header = list(RAW_HEADER)
    with pytest.raises(HoldoutCaptureError):
        load_feature_matrix(
            tmp_path,
            [_indexed(HOLDOUT_START_FILENAME, HOLDOUT_START_ROW_INDEX)],
            ["Destination Port"],
            [0],
            header,
        )


@pytest.mark.parametrize("loader_name", ["legacy_rows", "feature_matrix"])
def test_legacy_loaders_refuse_sealed_captures_before_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, loader_name: str
) -> None:
    monkeypatch.setattr(Path, "open", _refuse_open)
    assert "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv" in FORBIDDEN_ENTIRE_FILES
    assert "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv" in FORBIDDEN_ENTIRE_FILES
    assert "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv" in FORBIDDEN_ENTIRE_FILES
    header = list(RAW_HEADER)
    for name in FORBIDDEN_ENTIRE_FILES:
        row = _indexed(name, 0)
        with pytest.raises(HoldoutCaptureError):
            if loader_name == "legacy_rows":
                load_legacy_selected_rows(tmp_path, [row], "train")
            elif loader_name == "feature_matrix":
                load_feature_matrix(tmp_path, [row], ["Destination Port"], [0], header)
            else:
                raise AssertionError(loader_name)
