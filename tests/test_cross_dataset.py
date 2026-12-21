"""Cross-dataset qualification gate. No real corpus is read."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from src.ml.cross_dataset import (
    CONTRACT_FIELDS,
    HISTORICAL_VALIDATION_SHA256,
    QUALIFICATION_RELATIVE,
    VALIDATION_RELATIVE,
    FlowRow,
    MeasurementPinError,
    QualificationError,
    captures_in_order,
    evaluate,
    evaluate_synthetic,
    half_nat_bucket,
    load_qualification,
    make_fold,
    scoring_blockers,
    synthetic_folds,
    synthetic_rows,
)
from src.ml.development_folds import threshold_at_target_fpr

ROOT = Path(__file__).resolve().parents[1]
REAL_DATASETS = ("ctu-13", "ctu-13-pcap", "cse-cic-ids2018", "unsw-nb15", "iot-23")
FUTURE_DUPLICATE_RULE = (
    "A later row that matches a training key stays in the test fold and is not "
    "moved into training or calibration."
)
ORDER_RULE = (
    "Calibration uses only observations earlier than the test fold, by capture "
    "order or by an explicit time key the dataset actually has, and a later "
    "capture must not calibrate an earlier one."
)
GROUP_RULE = (
    "Duplicate and near-duplicate group keys are fit on training rows only, "
    "and a key match must not move a future observation into training or calibration."
)


def _row(row_id: str, capture_id: str, order_key: float, fwd_packets: float) -> FlowRow:
    return FlowRow(
        row_id=row_id,
        capture_id=capture_id,
        order_key=order_key,
        label="BENIGN",
        fwd_packets=fwd_packets,
        bwd_packets=1.0,
        fwd_bytes=40.0,
        bwd_bytes=20.0,
        duration_seconds=0.2,
        inter_arrival_mean_seconds=0.01,
        packet_length_mean_bytes=60.0,
        packet_length_variance=1.0,
        destination_port=443,
    )


def _qualification() -> dict:
    return json.loads((ROOT / QUALIFICATION_RELATIVE).read_text(encoding="utf-8"))


def _eligible_record() -> dict:
    fields = {
        name: {"contract_emits": True, "status": "emitted", "note": "fixture"}
        for name in CONTRACT_FIELDS
    }
    return {
        "license": {
            "status": "verified",
            "permits_research_use": True,
            "noncommercial_only": False,
            "academic_use_only": False,
            "academic_request_only": False,
            "spdx": "CC-BY-4.0",
            "explicit_grant": "fixture grant",
            "source_url": "https://example.invalid/license",
        },
        "redistribution": {
            "status": "recorded",
            "terms": "fixture redistribution",
            "local_copy_permitted": True,
            "source_url": "https://example.invalid/redistribution",
        },
        "label_timing": {
            "status": "recorded",
            "assigned_by": "fixture author",
            "available_at_decision_time": False,
            "after_flow_ends": True,
            "timezone_offset_published": True,
            "split_ready": True,
            "source_url": "https://example.invalid/labels",
        },
        "feature_map": {"can_emit_contract": True, "fields": fields},
    }


def test_historical_validation_digest_is_unchanged() -> None:
    digest = hashlib.sha256((ROOT / VALIDATION_RELATIVE).read_bytes()).hexdigest()
    assert digest == HISTORICAL_VALIDATION_SHA256


def test_real_datasets_are_refused_without_a_fetch() -> None:
    qualification = _qualification()
    assert qualification["production_ready"] is False
    assert qualification["network_fetch"] is False
    for dataset_id in REAL_DATASETS:
        record = qualification["datasets"][dataset_id]
        assert record["fetch_performed"] is False
        assert record["fetch_blocked"] is True
        with pytest.raises(QualificationError, match="no dataset file was fetched") as caught:
            evaluate(dataset_id, qualification)
        message = str(caught.value)
        assert "feature map cannot emit the contract" in message
        assert "/home/" not in message
        assert "/mnt/" not in message


def test_license_outcomes_match_the_publisher_record() -> None:
    qualification = _qualification()
    ctu = qualification["datasets"]["ctu-13"]
    cse = qualification["datasets"]["cse-cic-ids2018"]
    unsw = qualification["datasets"]["unsw-nb15"]
    assert ctu["license"]["spdx"] == "CC-BY-2.0"
    assert ctu["license"]["permits_research_use"] is True
    assert "license status is" not in " ".join(scoring_blockers(ctu))
    assert cse["license"]["permits_research_use"] is True
    assert cse["license"]["spdx"] is None
    assert cse["redistribution"]["local_copy_permitted"] is True
    assert unsw["license"]["academic_use_only"] is True
    assert unsw["license"]["noncommercial_only"] is True
    unsw_blockers = " ".join(scoring_blockers(unsw))
    assert "license is academic-use only" in unsw_blockers
    assert "license is non-commercial only" in unsw_blockers
    for dataset_id in REAL_DATASETS:
        timing = qualification["datasets"][dataset_id]["label_timing"]
        assert timing["available_at_decision_time"] is False
        assert timing["after_flow_ends"] is True
        assert timing["timezone_offset_published"] is False


def test_incomplete_record_is_refused() -> None:
    record = _eligible_record()
    del record["feature_map"]
    blockers = scoring_blockers(record)
    assert blockers[0].startswith("qualification record is incomplete:")
    assert "feature_map" in blockers[0]


def test_complete_record_still_does_not_fetch() -> None:
    blockers = scoring_blockers(_eligible_record())
    assert blockers == []
    with pytest.raises(QualificationError, match="does not fetch") as caught:
        evaluate("fixture-eligible", {"datasets": {"fixture-eligible": _eligible_record()}})
    assert "no dataset file was fetched" not in str(caught.value)


def test_sealed_cicids2017_is_not_opened() -> None:
    with pytest.raises(QualificationError, match="sealed local corpus"):
        evaluate("cic-ids2017", _qualification())
    source = (ROOT / "src" / "ml" / "cross_dataset.py").read_text(encoding="utf-8")
    script = (ROOT / "scripts" / "evaluate_cross_dataset.py").read_text(encoding="utf-8")
    for text in (source, script):
        assert "Friday-WorkingHours" not in text
        assert "urlopen" not in text
        assert "requests" not in text


def test_later_capture_cannot_calibrate_an_earlier_one() -> None:
    train = [_row("train", "early", 1.0, 2.0)]
    earlier = [_row("test", "middle", 2.0, 3.0)]
    later = [_row("calibration", "late", 3.0, 4.0)]
    with pytest.raises(QualificationError, match="later capture must not calibrate"):
        make_fold("reversed", train, later, earlier)


def test_training_only_keys_do_not_pull_future_rows() -> None:
    train = [_row("train", "early", 1.0, 5.0)]
    calibration = [
        _row("calibration-drop", "middle", 2.0, 5.0),
        _row("calibration-keep", "middle", 2.5, 6.0),
    ]
    test = [
        _row("test-of-train", "late", 3.0, 5.0),
        _row("test-of-calibration", "late", 3.5, 6.0),
    ]
    fold = make_fold("late", train, calibration, test)
    assert [row.row_id for row in fold.train] == ["train"]
    assert [row.row_id for row in fold.calibration] == ["calibration-keep"]
    assert [row.row_id for row in fold.calibration_excluded] == ["calibration-drop"]
    assert [row.row_id for row in fold.test] == ["test-of-train", "test-of-calibration"]
    assert fold.test_rows_matching_training_keys == 1


def test_interleaved_captures_are_refused() -> None:
    rows = [
        _row("a1", "capture-a", 1.0, 2.0),
        _row("b1", "capture-b", 1.5, 3.0),
        _row("a2", "capture-a", 2.0, 4.0),
    ]
    with pytest.raises(QualificationError, match="interleave"):
        captures_in_order(rows)


def test_half_nat_bucket_matches_the_documented_rule() -> None:
    assert half_nat_bucket(0.0) == 0
    assert half_nat_bucket(-1.0) == 0
    assert half_nat_bucket(float("nan")) == 0
    assert half_nat_bucket(1.0) == 1


def test_synthetic_forward_chain_keeps_probes_in_the_test_fold() -> None:
    folds = synthetic_folds(synthetic_rows())
    assert [fold.name for fold in folds] == ["middle", "late"]
    middle, late = folds
    assert max(row.order_key for row in middle.calibration) < min(
        row.order_key for row in middle.test
    )
    assert max(row.order_key for row in late.calibration) < min(row.order_key for row in late.test)
    assert {row.capture_id for row in middle.calibration} == {"capture-early"}
    assert {row.capture_id for row in middle.test} == {"capture-middle"}
    assert {row.capture_id for row in late.calibration} == {"capture-middle"}
    assert {row.capture_id for row in late.test} == {"capture-late"}
    late_ids = {
        "train": {row.row_id for row in late.train},
        "calibration": {row.row_id for row in late.calibration},
        "test": {row.row_id for row in late.test},
    }
    for probe in ("probe-train-duplicate", "probe-calibration-duplicate"):
        assert probe in late_ids["test"]
        assert probe not in late_ids["train"]
        assert probe not in late_ids["calibration"]


def test_threshold_is_frozen_before_test_labels_are_an_argument() -> None:
    frozen = threshold_at_target_fpr(
        scores=[0.1, 0.2, 0.7],
        labels=[0, 0, 1],
        target_fpr=0.5,
    )
    assert frozen["test_rows_consulted"] is False
    assert frozen["estimable"] is True


def test_synthetic_report_stays_unselected_when_pins_match() -> None:
    try:
        report = evaluate_synthetic()
    except MeasurementPinError as exc:
        text = str(exc)
        assert "1.9.1" in text
        assert "3.4.1" in text
        return
    assert report["production_ready"] is False
    assert report["scorecard_gates_claimed"] is False
    assert report["model_selected_by_mean_recall"] is False
    assert report["mean_recall_computed"] is False
    assert report["bot_claim"] is False
    assert report["network_fetch"] is False
    assert report["pins"]["logistic_regression_C"] == 1.0
    assert report["pins"]["scikit_learn"] == "1.9.1"
    assert report["pins"]["xgboost"] == "3.4.1"
    assert report["order_rule"] == ORDER_RULE
    assert report["grouping_rule"] == GROUP_RULE
    bot = report["cicids2017_bot"]
    assert bot["development_rows"] == 122
    assert bot["test_rows"] == 122
    assert bot["recall_at_frozen_0_1pct"] == 0.0
    assert bot["recall_at_frozen_1pct"] == 0.0
    assert bot["claim"] is False
    with_port = report["schemas"]["with_port"]
    without_port = report["schemas"]["without_port"]
    assert with_port["schema_id"] == "sentinel.contract.c0fa614f6027ec613980"
    assert without_port["schema_id"] == "sentinel.contract.8d5a869048c0231fae69"
    assert "dst_port" in with_port["feature_names"]
    assert "dst_port" not in without_port["feature_names"]
    for schema in (with_port, without_port):
        for model in schema["models"].values():
            assert model["selected_by_mean_recall"] is False
            precision = model["precision"]
            assert set(precision) >= {
                "per_fold",
                "equal_fold_mean",
                "pooled",
                "prevalence_adjusted",
            }
            for fold in model["folds"]:
                assert fold["calibration_order_max"] < fold["test_order_min"]
                assert fold["future_rows_in_training"] == 0
                assert fold["future_rows_in_calibration"] == 0
                assert fold["training_keys_fit_on"] == "training_rows_only"
                frozen = fold["targets"]["1pct"]["threshold"]
                assert frozen["test_rows_consulted"] is False
                assert fold["targets"]["0.01pct"]["test_scored"] is False
    assert report["probe_placement"]["probe-train-duplicate"] == "test"
    assert report["probe_placement"]["probe-calibration-duplicate"] == "test"
    encoded = json.dumps(report)
    assert "/home/" not in encoded
    assert "/mnt/" not in encoded


def test_cli_refuses_an_unqualified_dataset_and_leaves_the_digest() -> None:
    before = hashlib.sha256((ROOT / VALIDATION_RELATIVE).read_bytes()).hexdigest()
    completed = subprocess.run(
        [sys.executable, "scripts/evaluate_cross_dataset.py", "--dataset", "unsw-nb15"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": "."},
    )
    after = hashlib.sha256((ROOT / VALIDATION_RELATIVE).read_bytes()).hexdigest()
    assert before == after == HISTORICAL_VALIDATION_SHA256
    assert completed.returncode == 2
    payload = json.loads(completed.stdout)
    assert payload["refused"] is True
    assert payload["fetched"] is False
    assert payload["production_ready"] is False
    assert "no dataset file was fetched" in payload["message"]
    assert "academic-use only" in payload["message"]


def test_packet_candidates_stay_unfetched() -> None:
    qualification = _qualification()
    iot = qualification["datasets"]["iot-23"]
    pcap = qualification["datasets"]["ctu-13-pcap"]
    assert iot["fetch_performed"] is False
    assert iot["fetch_blocked"] is True
    assert iot["license"]["status"] == "conflict"
    assert iot["license"]["spdx"] == "CC-BY-2.0"
    assert iot["redistribution"]["local_copy_permitted"] is False
    assert iot["feature_map"]["can_emit_contract"] is False
    assert iot["truncation"]["capinfos_opened"] is False
    assert pcap["fetch_performed"] is False
    assert pcap["truncation"]["tcp_prefix_bytes"] == 54
    assert pcap["truncation"]["udp_prefix_bytes"] == 42
    assert pcap["truncation"]["icmp_prefix_bytes"] == 66
    assert pcap["truncation"]["original_length_field_stated"] is False
    assert pcap["feature_map"]["can_emit_contract"] is False
    note = (ROOT / "docs" / "research" / "PACKET_DATASET_QUALIFICATION.md").read_text(
        encoding="utf-8"
    )
    assert FUTURE_DUPLICATE_RULE in note
    assert "sentinel.contract.c0fa614f6027ec613980" in note
    assert "sentinel.contract.8d5a869048c0231fae69" in note
    assert "/home/" not in note
    assert "/mnt/" not in note
    assert "password" not in note.lower()


def test_future_duplicate_stays_in_the_test_fold() -> None:
    """The protocol sentence and the fold must describe the same rule."""
    protocol = (
        ROOT / "coordination" / "evidence" / "DETECT" / "METADATA_DATASET_PROTOCOL.md"
    ).read_text(encoding="utf-8")
    qualification = (ROOT / "docs" / "research" / "DATASET_QUALIFICATION.md").read_text(
        encoding="utf-8"
    )
    assert FUTURE_DUPLICATE_RULE in protocol
    assert FUTURE_DUPLICATE_RULE in qualification
    assert "A group takes its earliest block" not in protocol
    train = [_row("train", "early", 1.0, 5.0)]
    calibration = [
        _row("calibration-drop", "middle", 2.0, 5.0),
        _row("calibration-keep", "middle", 2.5, 6.0),
    ]
    future = [
        _row("test-of-train", "late", 3.0, 5.0),
        _row("test-of-calibration", "late", 3.5, 6.0),
    ]
    fold = make_fold("late", train, calibration, future)
    assert [row.row_id for row in fold.train] == ["train"]
    assert [row.row_id for row in fold.calibration] == ["calibration-keep"]
    assert "calibration-drop" not in {row.row_id for row in fold.train}
    assert [row.row_id for row in fold.test] == ["test-of-train", "test-of-calibration"]
    assert max(row.order_key for row in fold.train) < min(row.order_key for row in fold.test)
    assert max(row.order_key for row in fold.calibration) < min(row.order_key for row in fold.test)


def test_cli_refuses_iot23_without_a_fetch() -> None:
    before = hashlib.sha256((ROOT / VALIDATION_RELATIVE).read_bytes()).hexdigest()
    completed = subprocess.run(
        [sys.executable, "scripts/evaluate_cross_dataset.py", "--dataset", "iot-23"],
        cwd=ROOT,
        check=False,
        capture_output=True,
        text=True,
        env={**os.environ, "PYTHONPATH": "."},
    )
    after = hashlib.sha256((ROOT / VALIDATION_RELATIVE).read_bytes()).hexdigest()
    assert before == after == HISTORICAL_VALIDATION_SHA256
    assert completed.returncode == 2
    payload = json.loads(completed.stdout)
    assert payload["dataset_id"] == "iot-23"
    assert payload["refused"] is True
    assert payload["fetched"] is False
    assert payload["production_ready"] is False
    assert "no dataset file was fetched" in payload["message"]
    assert "feature map cannot emit the contract" in payload["message"]


def test_protocol_sentences_are_in_the_notes() -> None:
    qualification = (ROOT / "docs" / "research" / "DATASET_QUALIFICATION.md").read_text(
        encoding="utf-8"
    )
    protocol = (
        ROOT / "coordination" / "evidence" / "DETECT" / "METADATA_DATASET_PROTOCOL.md"
    ).read_text(encoding="utf-8")
    reproducibility = (ROOT / "docs" / "research" / "REPRODUCIBILITY.md").read_text(
        encoding="utf-8"
    )
    for text in (qualification, protocol):
        assert ORDER_RULE in text
        assert GROUP_RULE in text
        assert "/home/" not in text
        assert "/mnt/" not in text
    assert "scripts/evaluate_cross_dataset.py --dataset synthetic" in reproducibility
    assert "scripts/evaluate_cross_dataset.py --dataset ctu-13" in reproducibility
    assert "scripts/evaluate_cross_dataset.py --dataset iot-23" in reproducibility
    assert FUTURE_DUPLICATE_RULE in qualification
    assert FUTURE_DUPLICATE_RULE in protocol
    record = (ROOT / QUALIFICATION_RELATIVE).read_text(encoding="utf-8")
    assert "/home/" not in record
    assert "/mnt/" not in record


def test_absolute_qualification_path_is_refused(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.chdir(ROOT)
    load_qualification(QUALIFICATION_RELATIVE)
    with pytest.raises(QualificationError, match="absolute paths"):
        load_qualification(ROOT / QUALIFICATION_RELATIVE)
