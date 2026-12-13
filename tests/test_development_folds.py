"""Seal and threshold tests for the development-fold protocol.

These tests do not read the CIC-IDS2017 holdout. The published row geometry is
checked from constants.
"""

from __future__ import annotations

import csv
import hashlib
import os
from pathlib import Path

import numpy as np
import pytest

from src.ingestion.provenance import FEATURE_NAMES
from src.ml.cicids2017 import (
    ENVIRONMENT_HOLDOUT_FILENAMES,
    HoldoutCaptureError,
    features_from_values,
)
from src.ml.development_folds import (
    FORBIDDEN_ENTIRE_FILES,
    FRIDAY_DDOS_FILENAME,
    HISTORICAL_VALIDATION_SHA256,
    HOLDOUT_START_FILENAME,
    HOLDOUT_START_ROW_INDEX,
    LIVE_EXTRACTED_FEATURES,
    RAW_HEADER,
    SEVEN_FEATURE_NAMES,
    DevelopmentData,
    assert_published_geometry,
    bayes_precision,
    build_fold,
    fpr_is_estimable,
    load_selected_rows,
    open_development_capture,
    row_stop_exclusive,
    sealed_calibration_ids,
    sealed_validation_ids,
    seven_feature_matrix,
    static_protocol,
    threshold_at_target_fpr,
)
from src.utils.feature_engineering import extract_flow_features

ROOT = Path(__file__).resolve().parents[1]


def test_published_geometry_matches_the_sealed_id_digests():
    digests = assert_published_geometry()
    assert digests["sealed_validation"].startswith("c74c0e83")
    assert digests["sealed_calibration"].startswith("61be6a0a")
    validation = sealed_validation_ids()
    calibration = sealed_calibration_ids()
    assert set(validation).isdisjoint(calibration)
    for row_id in validation + calibration:
        name, index_text = row_id.rsplit(":", 1)
        index = int(index_text)
        assert name != FRIDAY_DDOS_FILENAME
        assert name not in ENVIRONMENT_HOLDOUT_FILENAMES
        if name == HOLDOUT_START_FILENAME:
            assert index < HOLDOUT_START_ROW_INDEX


def test_historical_validation_file_bytes_stay_unchanged():
    path = ROOT / "eval" / "cicids2017_validation.json"
    digest = hashlib.sha256(path.read_bytes()).hexdigest()
    assert digest == HISTORICAL_VALIDATION_SHA256


def test_forbidden_capture_is_rejected_before_open(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    path = tmp_path / FRIDAY_DDOS_FILENAME
    path.write_text("SEALED\n", encoding="utf-8")

    def fail_open(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("sealed capture was opened")

    monkeypatch.setattr(Path, "open", fail_open)
    with pytest.raises(HoldoutCaptureError):
        open_development_capture(path)


def test_friday_morning_stop_is_the_published_boundary():
    assert row_stop_exclusive(HOLDOUT_START_FILENAME) == HOLDOUT_START_ROW_INDEX
    for name in FORBIDDEN_ENTIRE_FILES:
        with pytest.raises(HoldoutCaptureError):
            row_stop_exclusive(name)


def test_selected_loader_does_not_open_a_forbidden_file(tmp_path: Path):
    monday = tmp_path / "Monday-WorkingHours.pcap_ISCX.csv"
    with monday.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(list(RAW_HEADER))
        writer.writerow(["80", "10"] + ["1"] * (len(RAW_HEADER) - 3) + ["BENIGN"])
    for name in FORBIDDEN_ENTIRE_FILES:
        path = tmp_path / name
        path.write_text("SEALED\n", encoding="utf-8")
        os.chmod(path, 0)
    try:
        matrix, labels, categories, names = load_selected_rows(
            tmp_path,
            ["Monday-WorkingHours.pcap_ISCX.csv:0"],
        )
    finally:
        for name in FORBIDDEN_ENTIRE_FILES:
            os.chmod(tmp_path / name, 0o644)
    assert matrix.shape[0] == 1
    assert int(labels[0]) == 0
    assert categories == ["BENIGN"]
    assert "Label" not in names
    assert names.count("Fwd Header Length") == 1
    assert "Fwd Header Length [2]" in names


def test_threshold_uses_only_the_calibration_benign_count():
    scores = np.array([0.1, 0.2, 0.3, 0.4, 0.9])
    labels = np.array([0, 0, 0, 0, 1])
    chosen = threshold_at_target_fpr(scores, labels, 0.25)
    assert chosen["estimable"] is True
    assert chosen["test_rows_consulted"] is False
    assert chosen["threshold"] == pytest.approx(0.4)
    refused = threshold_at_target_fpr(scores, labels, 0.0001)
    assert refused["estimable"] is False
    assert refused["minimum_achievable_fpr"] == pytest.approx(0.25)
    assert fpr_is_estimable(10000, 0.0001) is True
    assert fpr_is_estimable(9999, 0.0001) is False


def test_bayes_precision_reweights_without_resampling():
    precision = bayes_precision(0.5, 0.01, 0.1)
    assert precision == pytest.approx(0.05 / 0.059)
    assert bayes_precision(0.5, 0.01, 0.0) is None


def test_seven_feature_transform_matches_the_fixed_allowlist():
    values = {
        "Destination Port": 80.0,
        "Flow Duration": 10.0,
        "Total Fwd Packets": 2.0,
        "Total Backward Packets": 1.0,
        "Total Length of Fwd Packets": 80.0,
        "Total Length of Bwd Packets": 40.0,
        "Flow IAT Mean": 1.0,
        "Packet Length Mean": 40.0,
        "Packet Length Variance": 4.0,
    }
    matrix = np.array([[values[name] for name in values]], dtype=float)
    transformed = seven_feature_matrix(matrix, list(values))
    expected = features_from_values(values)
    for column, name in enumerate(SEVEN_FEATURE_NAMES):
        assert transformed[0, column] == pytest.approx(expected[name])


def test_live_extractor_does_not_emit_the_csv_only_fields():
    assert FEATURE_NAMES == LIVE_EXTRACTED_FEATURES
    features = extract_flow_features(
        [
            {"timestamp": 0.0, "size": 10, "protocol": 6},
            {"timestamp": 1.0, "size": 30, "protocol": 6},
        ]
    )
    assert "dst_port" not in features
    assert "Packet Length Variance" not in features
    assert "entropy" in features
    protocol = static_protocol()
    assert protocol["forbidden"]["time_holdout"]["start_row_index_inclusive"] == 78426
    assert "precision(pi)" in str(protocol["precision_formula"])


def test_fold_groups_do_not_cross_partitions():
    size = 40
    labels = np.array([0] * 30 + [1] * 10, dtype=np.int8)
    blocks = ["monday"] * 20 + ["tuesday"] * 10 + ["wednesday_late_dev"] * 10
    group_ids = np.arange(size, dtype=np.int32)
    group_ids[:5] = 0
    order_keys = np.arange(size, dtype=float)
    data = DevelopmentData(
        matrix=np.zeros((size, 1)),
        feature_names=["Destination Port"],
        labels=labels,
        categories=["BENIGN"] * 30 + ["DoS Hulk"] * 10,
        row_ids=[f"row:{index}" for index in range(size)],
        order_keys=order_keys,
        ports=np.ones(size),
        group_ids=group_ids,
        assigned_blocks=blocks,
        files_opened=["Monday-WorkingHours.pcap_ISCX.csv"],
        sealed_rows_skipped=0,
        nonfinite_replaced=0,
    )
    fold = build_fold(
        data,
        {
            "name": "wednesday_late",
            "role": "ranking",
            "test_blocks": ["wednesday_late_dev"],
            "earlier_blocks": ["monday", "tuesday"],
        },
        target_prevalence=0.2,
    )
    train = set(int(index) for index in fold["train_indices"])
    calibration = set(int(index) for index in fold["calibration_indices"])
    test = set(int(index) for index in fold["test_indices"])
    assert train.isdisjoint(calibration)
    assert train.isdisjoint(test)
    assert calibration.isdisjoint(test)
    assert test == set(range(30, 40))
    group_zero = set(range(5))
    assert not (group_zero & train and group_zero & calibration)
    assert group_zero.isdisjoint(test)
