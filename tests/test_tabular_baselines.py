"""Row-rule and leakage tests for the tabular development fold.

The synthetic captures are not CIC-IDS2017. The published holdout is not scored.
"""

from __future__ import annotations

import csv
import os
from pathlib import Path

import numpy as np
import pytest

from scripts.compare_tabular_baselines import (
    ABSENT_FIELDS,
    HOLDOUT_ROW_COUNT,
    HOLDOUT_START_FILENAME,
    HOLDOUT_START_ROW_INDEX,
    PUBLISHED_CALIBRATION_SAMPLE_COMPOSITION,
    PUBLISHED_TIME_HOLDOUT_COMPOSITION,
    PUBLISHED_VALIDATION_SAMPLE_COMPOSITION,
    ROW_RULE,
    SEALED_CALIBRATION_FRACTION,
    SEALED_CALIBRATION_SAMPLE_ROWS,
    SEALED_TRAIN_QUANTILE,
    SEALED_VALIDATION_QUANTILE,
    SEALED_VALIDATION_SAMPLE_ROWS,
    assert_export_schema,
    assert_published_time_holdout,
    baseline_feature_matrix,
    carve_development_slices,
    column_policy,
    run_comparison,
    select_operational_threshold,
    wilson_interval,
    write_portable,
)
from src.ml.cicids2017 import (
    CAPTURE_CALENDAR,
    ENVIRONMENT_HOLDOUT_FILENAMES,
    SOURCE_COLUMNS,
    IndexedFlow,
    capture_order_key,
    features_from_values,
    time_split_index,
)
from src.ml.development_folds import FORBIDDEN_ENTIRE_FILES
from src.ml.validation_measurement import split_ordered_training_period, systematic_sample

ROOT = Path(__file__).resolve().parents[1]
HEADER = list(SOURCE_COLUMNS) + ["Label"]


def test_published_partition_sizes_match_the_sealed_report():
    assert sum(PUBLISHED_VALIDATION_SAMPLE_COMPOSITION.values()) == SEALED_VALIDATION_SAMPLE_ROWS
    assert sum(PUBLISHED_CALIBRATION_SAMPLE_COMPOSITION.values()) == SEALED_CALIBRATION_SAMPLE_ROWS
    assert sum(PUBLISHED_TIME_HOLDOUT_COMPOSITION.values()) == HOLDOUT_ROW_COUNT
    assert SEALED_VALIDATION_SAMPLE_ROWS == 4000
    assert SEALED_CALIBRATION_SAMPLE_ROWS == 2000
    assert HOLDOUT_START_ROW_INDEX == 78426
    assert HOLDOUT_START_FILENAME == "Friday-WorkingHours-Morning.pcap_ISCX.csv"


def test_row_rule_names_the_protected_partitions():
    assert "78426" in ROW_RULE
    assert "338352" in ROW_RULE
    assert "4000" in ROW_RULE
    assert "2000" in ROW_RULE
    assert HOLDOUT_START_FILENAME in ROW_RULE
    for name in ENVIRONMENT_HOLDOUT_FILENAMES:
        assert name in ROW_RULE
    assert "cicids2017_validation.json" not in (
        ROOT / "scripts" / "compare_tabular_baselines.py"
    ).read_text(encoding="utf-8")


def test_published_holdout_anchor_accepts_only_the_friday_morning_cut():
    class _Category:
        def __init__(self, category: str) -> None:
            self.category = category

    class _Holdout:
        def __len__(self) -> int:
            return HOLDOUT_ROW_COUNT

        def __getitem__(self, index: int) -> IndexedFlow:
            if index != 0:
                raise AssertionError("anchor check should only read the first row")
            return _flow(HOLDOUT_START_FILENAME, HOLDOUT_START_ROW_INDEX, 0, "BENIGN")

        def __iter__(self):
            for category, count in PUBLISHED_TIME_HOLDOUT_COMPOSITION.items():
                for _ in range(count):
                    yield _Category(category)

    assert_published_time_holdout(_Holdout())  # type: ignore[arg-type]
    with pytest.raises(ValueError, match="338352"):
        assert_published_time_holdout([_flow("Monday-WorkingHours.pcap_ISCX.csv", 0, 0, "BENIGN")])

    class _WrongStart:
        def __len__(self) -> int:
            return HOLDOUT_ROW_COUNT

        def __getitem__(self, index: int) -> IndexedFlow:
            return _flow(HOLDOUT_START_FILENAME, 1, 0, "BENIGN")

    with pytest.raises(ValueError, match="78426"):
        assert_published_time_holdout(_WrongStart())  # type: ignore[arg-type]


def test_development_fold_cannot_overlap_validation_or_holdout():
    flows = [
        _flow("Monday-WorkingHours.pcap_ISCX.csv", index, index % 10 == 0, "DoS Hulk")
        for index in range(20000)
    ]
    carved = carve_development_slices(flows, enforce_published_holdout=False)
    parts = time_split_index(
        flows,
        train_quantile=SEALED_TRAIN_QUANTILE,
        validation_quantile=SEALED_VALIDATION_QUANTILE,
    )
    fit_pool, calibration_pool = split_ordered_training_period(
        parts["train"], SEALED_CALIBRATION_FRACTION
    )
    sealed_calibration = {
        item.row_id for item in systematic_sample(calibration_pool, SEALED_CALIBRATION_SAMPLE_ROWS)
    }
    sealed_validation = {
        item.row_id
        for item in systematic_sample(parts["validation"], SEALED_VALIDATION_SAMPLE_ROWS)
    }
    validation_ids = {item.row_id for item in parts["validation"]}
    holdout_ids = {item.row_id for item in parts["held_out_time"]}
    used: set[str] = set()
    previous_end = None
    for name in ("fit", "development_calibration", "development_test"):
        rows = carved["slices"][name]
        ids = {item.row_id for item in rows}
        assert ids
        assert ids.isdisjoint(sealed_calibration)
        assert ids.isdisjoint(sealed_validation)
        assert ids.isdisjoint(validation_ids)
        assert ids.isdisjoint(holdout_ids)
        assert used.isdisjoint(ids)
        used |= ids
        start = min(item.order_key for item in rows)
        end = max(item.order_key for item in rows)
        if previous_end is not None:
            assert previous_end < start
        previous_end = end
        assert end < parts["held_out_time"][0].order_key
    assert sealed_calibration
    assert carved["protected_counts"]["sealed_calibration_sample"] == len(sealed_calibration)
    assert carved["pool_counts"]["development_test"] == len(calibration_pool) - len(
        sealed_calibration
    )


def test_identity_and_label_are_not_inference_features():
    policy = column_policy(["Destination Port", "Fwd Header Length", " Fwd Header Length", "Label"])
    assert policy["inference_features"] == [
        "Destination Port",
        "Fwd Header Length",
        "Fwd Header Length [2]",
    ]
    assert policy["label_excluded"] is True
    assert policy["host_identity_present"] is False
    assert policy["packet_timestamps_present"] is False
    assert policy["protocol_present"] is False
    assert policy["source_port_present"] is False
    assert policy["destination_port_present"] is True
    assert policy["fields_not_invented"] == list(ABSENT_FIELDS)
    with pytest.raises(RuntimeError, match="Source IP"):
        assert_export_schema(["Destination Port", "Source IP", "Label"])
    with pytest.raises(RuntimeError, match="Timestamp"):
        column_policy(["Timestamp", "Label"])


def test_operational_threshold_uses_only_the_arrays_it_is_given():
    scores = np.array([0.1, 0.4, 0.6, 0.9])
    labels = np.array([0, 1, 0, 1])
    chosen = select_operational_threshold(scores, labels)
    assert chosen["threshold"] == pytest.approx(0.9)
    assert chosen["rule"] == "max_recall_subject_to_precision_floor"
    assert chosen["development_test_rows_consulted"] is False
    assert chosen["selected_on"] == "development_calibration"
    fallback = select_operational_threshold(np.array([0.2, 0.8]), np.array([1, 0]))
    assert fallback["rule"] == "max_f1_when_precision_floor_is_unreachable"
    assert fallback["threshold"] == pytest.approx(0.2)
    repeated = select_operational_threshold(scores, labels)
    assert repeated["threshold"] == chosen["threshold"]


def test_wilson_interval_stays_inside_the_unit_interval():
    interval = wilson_interval(50, 100)
    assert interval is not None
    assert 0.0 <= interval[0] <= 0.5 <= interval[1] <= 1.0
    assert wilson_interval(0, 0) is None


def test_baseline_matrix_matches_the_fixed_allowlist_transform():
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
    matrix = np.array([[values[name] for name in SOURCE_COLUMNS]], dtype=float)
    transformed = baseline_feature_matrix(matrix, SOURCE_COLUMNS)
    expected = features_from_values(values)
    for column, name in enumerate(
        (
            "packet_count",
            "total_bytes",
            "duration",
            "dst_port",
            "entropy",
            "size_mean",
            "inter_arrival_mean",
        )
    ):
        assert transformed[0, column] == pytest.approx(expected[name])


def test_portable_writer_rejects_machine_paths(tmp_path: Path):
    with pytest.raises(ValueError, match="machine path"):
        write_portable(tmp_path / "out.json", {"raw_dir": "/home/tim/data"})
    assert not (tmp_path / "out.json").exists()


def test_synthetic_comparison_leaves_holdout_captures_unread(tmp_path: Path):
    raw_dir = tmp_path / "raw"
    raw_dir.mkdir()
    for name in CAPTURE_CALENDAR:
        if name in FORBIDDEN_ENTIRE_FILES:
            continue
        _write_capture(raw_dir / name, rows=40)
    for name in FORBIDDEN_ENTIRE_FILES:
        path = raw_dir / name
        path.write_text("SHOULD_NOT_BE_READ\n", encoding="utf-8")
        os.chmod(path, 0)
    report = run_comparison(
        raw_dir,
        enforce_published_holdout=False,
        sealed_validation_rows=8,
        sealed_calibration_rows=8,
        fit_cap=40,
        calibration_cap=20,
        development_test_cap=15,
        bootstrap_resamples=8,
        tiny=True,
    )
    assert report["holdout_scored"] is False
    assert report["final_holdout_evaluated"] is False
    assert report["this_is_not_the_final_holdout"] is True
    assert report["metrics_split"] == "development_test"
    assert report["tgn"]["retrained"] is False
    assert report["sealed_validation_sample_used"] is False
    assert report["sealed_calibration_sample_used"] is False
    opened = set(report["leakage_check"]["feature_files_opened"])
    assert opened.isdisjoint(ENVIRONMENT_HOLDOUT_FILENAMES)
    assert opened.isdisjoint(FORBIDDEN_ENTIRE_FILES)
    assert report["leakage_check"]["label_is_a_feature"] is False
    assert report["leakage_check"]["environment_holdout_files_opened"] == []
    assert report["features"]["host_identity_present"] is False
    assert report["features"]["packet_timestamps_present"] is False
    assert "Label" not in report["features"]["inference_features"]
    assert report["leakage_check"]["nonfinite_cells_replaced_with_zero"] >= 1
    logistic = report["supervised"]["logistic_regression"]
    assert logistic["metrics_split"] == "development_test"
    assert logistic["final_holdout"] is False
    assert logistic["threshold_selection"]["development_test_rows_consulted"] is False
    assert logistic["pr_auc"] is not None
    assert logistic["pr_auc"] > logistic["positive_prevalence"]
    isolation = report["unsupervised"]["isolation_forest"]
    assert isolation["model"]["trained_on_labels"] is False
    assert isolation["family"] == "unsupervised"
    assert set(report["supervised"]) == {
        "logistic_regression",
        "xgboost",
        "extra_trees",
        "hist_gradient_boosting",
    }
    assert report["ablation"]["development_test_rows_consulted_for_threshold"] is False
    write_portable(tmp_path / "metrics.json", report)
    text = (tmp_path / "metrics.json").read_text(encoding="utf-8")
    assert "/home/" not in text
    assert "/mnt/" not in text


def _flow(capture: str, index: int, attack: int, category: str) -> IndexedFlow:
    label = 1 if attack else 0
    name = category if label else "BENIGN"
    return IndexedFlow(
        capture,
        index,
        capture_order_key(capture, index),
        label,
        name,
        f"{capture}:{index}",
    )


def _write_capture(path: Path, rows: int) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(HEADER)
        for index in range(rows):
            attack = index % 2 == 1
            duration = "Infinity" if index == 0 else "10"
            if attack:
                record = ["444", duration, "100", "10", "5000", "100", "10", "50", "20", "DoS Hulk"]
            else:
                record = ["80", duration, "2", "1", "80", "40", "1", "40", "1", "BENIGN"]
            writer.writerow(record)
