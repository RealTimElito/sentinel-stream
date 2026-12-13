"""Inventory and indexing stop before the first reserved record.

These tests use synthetic iterators. They do not open the CIC-IDS2017 CSVs.
A forbidden capture must not be opened. Friday morning index 78426 must not
be requested. ``iter_bounded_csv_rows`` is the only row stop. The historical
inventory pass did open Infiltration and PortScan, and the older calendar
index did read Friday morning and Friday DDoS. These tests describe the
current functions.
"""

from __future__ import annotations

import csv
import sys
from pathlib import Path

import pytest

from scripts.compare_tabular_baselines import run_comparison
from scripts.measure_cicids_validation import main as measure_main
from src.ml.cicids2017 import (
    CAPTURE_CALENDAR,
    SOURCE_COLUMNS,
    HoldoutCaptureError,
    UnexpectedCaptureError,
    index_capture,
    index_eligible_captures,
    inventory_directory,
)
from src.ml.development_folds import (
    FORBIDDEN_ENTIRE_FILES,
    HOLDOUT_START_FILENAME,
    HOLDOUT_START_ROW_INDEX,
)

_HEADER_LINE = ",".join([*SOURCE_COLUMNS, "Label"]) + "\n"
_ROW_LINE = "80,10,2,1,100,40,1.5,60,12,BENIGN\n"
_LINE_ALLOWANCE = 1 + HOLDOUT_START_ROW_INDEX


class _BoundedLines:
    """Line iterator that raises when the exclusive stop record is requested."""

    def __init__(self, allow: int) -> None:
        self._allow = allow
        self.requested = 0

    def __enter__(self) -> "_BoundedLines":
        return self

    def __exit__(self, *_exc: object) -> bool:
        return False

    def __iter__(self) -> "_BoundedLines":
        return self

    def __next__(self) -> str:
        if self.requested >= self._allow:
            raise RuntimeError("forbidden record requested")
        self.requested += 1
        if self.requested == 1:
            return _HEADER_LINE
        return _ROW_LINE

    def read(self, *_args: object, **_kwargs: object) -> str:
        raise RuntimeError("full-file read requested")


def _write_allowed_capture(path: Path, rows: int = 2) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow([*SOURCE_COLUMNS, "Label"])
        for _index in range(rows):
            writer.writerow(["80", "10", "2", "1", "100", "40", "1.5", "60", "12", "BENIGN"])


def _prepare_directory(raw_dir: Path) -> None:
    raw_dir.mkdir(parents=True, exist_ok=True)
    for name in CAPTURE_CALENDAR:
        if name in FORBIDDEN_ENTIRE_FILES or name == HOLDOUT_START_FILENAME:
            continue
        _write_allowed_capture(raw_dir / name)
    (raw_dir / HOLDOUT_START_FILENAME).write_text("", encoding="utf-8")
    for name in FORBIDDEN_ENTIRE_FILES:
        (raw_dir / name).write_text("SHOULD_NOT_BE_READ\n", encoding="utf-8")


def _guard_open(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[list[_BoundedLines], list[str]]:
    guards: list[_BoundedLines] = []
    forbidden: list[str] = []
    real_open = Path.open

    def _open(self: Path, mode: str = "r", *args: object, **kwargs: object) -> object:
        if self.name in FORBIDDEN_ENTIRE_FILES:
            forbidden.append(self.name)
            raise AssertionError(f"forbidden capture opened: {self.name}")
        if self.name == HOLDOUT_START_FILENAME:
            if "b" in mode:
                raise AssertionError("friday morning full-file read")
            guard = _BoundedLines(_LINE_ALLOWANCE)
            guards.append(guard)
            return guard
        return real_open(self, mode, *args, **kwargs)

    monkeypatch.setattr(Path, "open", _open)
    return guards, forbidden


def test_index_capture_does_not_request_friday_morning_index_78426(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    guards, forbidden = _guard_open(monkeypatch)
    flows, stats = index_capture(tmp_path / HOLDOUT_START_FILENAME)
    assert forbidden == []
    assert len(guards) == 1
    assert guards[0].requested == _LINE_ALLOWANCE
    assert len(flows) == HOLDOUT_START_ROW_INDEX
    assert flows[-1].row_index == HOLDOUT_START_ROW_INDEX - 1
    assert stats["data_rows"] == HOLDOUT_START_ROW_INDEX
    assert stats["indexed_rows"] == HOLDOUT_START_ROW_INDEX


def test_index_capture_does_not_open_forbidden_captures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _guards, forbidden = _guard_open(monkeypatch)
    for name in FORBIDDEN_ENTIRE_FILES:
        with pytest.raises(HoldoutCaptureError):
            index_capture(tmp_path / name)
    assert forbidden == []


def test_index_eligible_captures_does_not_request_the_reserved_record(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw_dir = tmp_path / "raw"
    _prepare_directory(raw_dir)
    guards, forbidden = _guard_open(monkeypatch)
    flows, stats = index_eligible_captures(raw_dir)
    friday = [item for item in flows if item.capture_id == HOLDOUT_START_FILENAME]
    assert forbidden == []
    assert len(guards) == 1
    assert guards[0].requested == _LINE_ALLOWANCE
    assert len(friday) == HOLDOUT_START_ROW_INDEX
    assert friday[-1].row_index == HOLDOUT_START_ROW_INDEX - 1
    for name in FORBIDDEN_ENTIRE_FILES:
        assert name not in stats


def test_index_eligible_captures_does_not_open_forbidden_captures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in FORBIDDEN_ENTIRE_FILES:
        (tmp_path / name).write_text("SHOULD_NOT_BE_READ\n", encoding="utf-8")
    _guards, forbidden = _guard_open(monkeypatch)
    with pytest.raises(FileNotFoundError):
        index_eligible_captures(tmp_path)
    assert forbidden == []


def test_inventory_directory_does_not_request_friday_morning_index_78426(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    (raw_dir / HOLDOUT_START_FILENAME).write_text("", encoding="utf-8")
    for name in FORBIDDEN_ENTIRE_FILES:
        (raw_dir / name).write_text("SHOULD_NOT_BE_READ\n", encoding="utf-8")
    guards, forbidden = _guard_open(monkeypatch)
    inventory = inventory_directory(raw_dir)
    friday = next(item for item in inventory["files"] if item["name"] == HOLDOUT_START_FILENAME)
    assert forbidden == []
    assert len(guards) == 1
    assert guards[0].requested == _LINE_ALLOWANCE
    assert friday["opened"] is True
    assert friday["sha256"] is None
    assert friday["exclusive_row_stop"] == HOLDOUT_START_ROW_INDEX
    assert friday["data_rows"] == HOLDOUT_START_ROW_INDEX
    assert friday["records_requested"] is True
    unopened = [item for item in inventory["files"] if item["name"] in FORBIDDEN_ENTIRE_FILES]
    assert len(unopened) == len(FORBIDDEN_ENTIRE_FILES)
    assert all(item["opened"] is False for item in unopened)
    assert all(item["records_requested"] is False for item in unopened)
    assert all(item["data_rows"] is None for item in unopened)
    assert all(item["labels"] == {} for item in unopened)


def test_inventory_directory_does_not_open_forbidden_captures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    for name in FORBIDDEN_ENTIRE_FILES:
        (tmp_path / name).write_text("SHOULD_NOT_BE_READ\n", encoding="utf-8")
    _guards, forbidden = _guard_open(monkeypatch)
    inventory = inventory_directory(tmp_path)
    assert forbidden == []
    assert {str(item["name"]) for item in inventory["files"]} == set(FORBIDDEN_ENTIRE_FILES)
    assert all(item["opened"] is False for item in inventory["files"])


def test_inventory_directory_refuses_unexpected_csv_before_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    (tmp_path / "extra.csv").write_text("Label\nBENIGN\n", encoding="utf-8")
    _guards, forbidden = _guard_open(monkeypatch)
    with pytest.raises(UnexpectedCaptureError):
        inventory_directory(tmp_path)
    assert forbidden == []


def test_measure_cicids_validation_entry_does_not_request_reserved_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw_dir = tmp_path / "raw"
    _prepare_directory(raw_dir)
    guards, forbidden = _guard_open(monkeypatch)
    summary = tmp_path / "summary.json"
    monkeypatch.setattr(
        sys,
        "argv",
        [
            "measure_cicids_validation.py",
            "--raw-dir",
            str(raw_dir),
            "--summary",
            str(summary),
            "--checkpoint",
            str(tmp_path / "model.pt"),
        ],
    )
    with pytest.raises(HoldoutCaptureError, match="Historical inventory counts"):
        measure_main()
    assert forbidden == []
    assert len(guards) == 2
    assert [guard.requested for guard in guards] == [_LINE_ALLOWANCE, _LINE_ALLOWANCE]
    assert not summary.exists()


def test_compare_tabular_baselines_entry_does_not_request_reserved_records(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    raw_dir = tmp_path / "raw"
    _prepare_directory(raw_dir)
    guards, forbidden = _guard_open(monkeypatch)
    with pytest.raises(ValueError, match="338352"):
        run_comparison(raw_dir)
    assert forbidden == []
    assert len(guards) == 1
    assert guards[0].requested == _LINE_ALLOWANCE
