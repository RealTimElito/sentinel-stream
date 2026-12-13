"""The committed runtime-research record stays sanitized and holdout-closed."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
DETECT = ROOT / "coordination" / "evidence" / "DETECT"
RECORD = DETECT / "RUNTIME_FEATURE_RESEARCH.json"
HISTORICAL_SHA256 = {
    "eval/cicids2017_validation.json": (
        "0d4ce12f8de1bfca4dd403c3b7c0f8386f5dd39ecd1121a546d3de6fba194a0d"
    ),
    "eval/cicids2017_tabular_baselines.json": (
        "9d0ee44b8d8d93d0cd61850dba028ef9accc2d615db4970ab217b35c4b0f4209"
    ),
    "coordination/evidence/DETECT/DEPLOYABLE_COMPARISON.json": (
        "fc63b9a63355fbb6ae7cd80f6fda5a9547381cef2e345694868847743a966b3b"
    ),
}
FORBIDDEN = (
    "Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv",
    "Thursday-WorkingHours-Afternoon-Infilteration.pcap_ISCX.csv",
    "Friday-WorkingHours-Afternoon-PortScan.pcap_ISCX.csv",
)


def _assert_no_machine_paths(value: object) -> None:
    if isinstance(value, str):
        assert not value.startswith("/")
        assert "/home/" not in value
        assert "/mnt/" not in value
        return
    if isinstance(value, dict):
        for item in value.values():
            _assert_no_machine_paths(item)
        return
    if isinstance(value, list):
        for item in value:
            _assert_no_machine_paths(item)


def test_runtime_research_record_keeps_the_holdout_closed() -> None:
    payload = json.loads(RECORD.read_text(encoding="utf-8"))
    _assert_no_machine_paths(payload)
    assert payload["production_ready"] is False
    assert payload["model_selected"] is False
    assert payload["holdout_requested"] is False
    assert payload["forbidden_index_requested"] is False
    assert payload["friday_morning_max_row_index_read"] == 78425
    assert payload["sealed_rows_used_as_features"] == 0
    assert payload["cicflowmeter_78_column_models_fit"] is False
    for name in FORBIDDEN:
        assert name in payload["files_not_opened"]
        assert name not in payload["files_opened"]
    assert payload["independent_parity"]["match"] is True
    assert payload["independent_parity"]["reference_calls_production_math"] is False
    coverage = payload["bot_coverage"]
    assert coverage["friday_pre_holdout"]["train"] == 0
    assert coverage["friday_pre_holdout"]["test"] == coverage["kept_bot_rows"]
    for port_key in ("with_port", "without_port"):
        for operating in payload["models"]["friday_fold_models"][port_key].values():
            for target_name in ("0.1pct", "1pct"):
                assert operating[target_name]["bot_recall"] == 0.0
    definition = payload["precision_definition"]
    assert definition["assumed_prevalence"] == 0.001
    assert "per_capture" in definition
    assert "equal_capture_mean" in definition
    assert "pooled" in definition
    published = definition["published_xgboost_with_port_at_0_1pct"]
    assert published["equal_fold_mean"] == 0.0685
    assert published["wednesday"] == 0.1902
    assert published["thursday"] == 0.0152
    assert published["friday"] == 0.0
    assert published["not_the_overall_figure"] == "wednesday"
    transfer = payload["models"]["shared_early_model"]["with_port"]["thursday_web"]["xgboost"][
        "1pct"
    ]
    assert transfer["prevalence_adjusted_precision_at_0_1pct"] == 0.017160428367940447
    assert transfer["prevalence_adjusted_precision_at_0_1pct"] != published["thursday"]
    rarity = payload["feature_dependence"]["destination_port_rarity"]["operating_points"]["0.1pct"]
    assert rarity["bot_recall"] == 0.3442622950819672
    assert rarity["false_positive_rate"] == 0.10851330567510631
    assert rarity["separates_bot_at_frozen_fpr"] is False
    summary = payload["feature_dependence"]["summary"]
    assert summary["any_non_port_runtime_feature_separates_bot"] is False
    preserved = payload["preserved_results"]
    assert preserved["isolation_forest_and_duration_rules_meet_fpr_targets"] is False
    capacity = preserved["capacity_when_shown_earlier_87_bot_rows"]
    assert capacity["held_out_bot_rows"] == 35
    assert capacity["rerun_here"] is False
    for port_key in ("with_port", "without_port"):
        assert set(payload["models"]["friday_fold_models"][port_key]) == {
            "extra_trees",
            "hist_gradient_boosting",
            "logistic_regression",
            "xgboost",
        }


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _assert_text_has_no_machine_path(text: str) -> None:
    assert "/home/" not in text
    assert "/mnt/" not in text


def test_historical_measurement_files_are_unchanged() -> None:
    for relative, digest in HISTORICAL_SHA256.items():
        assert _sha256(ROOT / relative) == digest


def test_experiment_manifest_labels_aggregates_and_stays_sanitized() -> None:
    manifest = json.loads((DETECT / "EXPERIMENT_MANIFEST.json").read_text(encoding="utf-8"))
    _assert_no_machine_paths(manifest)
    assert manifest["production_ready"] is False
    assert manifest["holdout_requested"] is False
    assert manifest["friday_morning_index_78426_requested"] is False
    assert manifest["scorecard_gates_claimed"] is False
    assert manifest["model_selected_by_mean_recall"] is False
    assert manifest["thresholds_retuned_on_test_folds"] is False
    assert manifest["device"] == "cpu"
    assert manifest["libraries"]["scikit_learn"] == "1.9.1"
    assert manifest["libraries"]["xgboost"] == "3.4.1"
    assert manifest["logistic_regression_C"] == 1.0
    assert manifest["historical_files_not_rewritten"] == HISTORICAL_SHA256
    published = manifest["published_xgboost_prevalence_adjusted_at_0_1pct"]
    assert published["unit"] == "fraction"
    assert published["with_port"]["thursday"] == 0.0152
    assert published["with_port"]["pooled"] == 0.1174
    assert published["with_port"]["equal_fold_mean"] == 0.0685
    assert published["no_port"]["wednesday"] == 0.0441
    assert published["no_port"]["thursday"] == 0.000185
    assert published["no_port"]["equal_fold_mean"] == 0.0148
    assert published["no_port"]["pooled"] == 0.0823
    transfer = published["transfer_wednesday_model_to_thursday_with_port"]
    assert transfer["rounded"] == 0.0172
    assert transfer["does_not_replace_thursday_per_fold"] == 0.0152
    assert manifest["preserved_from_pull_requests"]["bot_gap_script_copied"] is False
    assert (
        manifest["preserved_from_pull_requests"]["runtime_research_duplicate_scanner_copied"]
        is False
    )
    for name in manifest["duplicate_boundary_modules_absent"]:
        assert not (ROOT / name).is_file()
    for relative in (
        "METADATA_DATASET_PROTOCOL.md",
        "RUNTIME_FEATURE_RESEARCH.md",
        "LABELED_AGGREGATES.md",
        "LIMITATIONS.md",
        "EXPERIMENT_MANIFEST.json",
    ):
        _assert_text_has_no_machine_path((DETECT / relative).read_text(encoding="utf-8"))
    protocol = (DETECT / "METADATA_DATASET_PROTOCOL.md").read_text(encoding="utf-8")
    assert "Provenance" in protocol
    assert "License" in protocol
    assert "sentinel.contract.c0fa614f6027ec613980" in protocol
    assert "sentinel.contract.8d5a869048c0231fae69" in protocol
    assert "sentinel.flow" in protocol
    parity = (ROOT / "tests" / "test_independent_contract_parity.py").read_text(encoding="utf-8")
    for name in (
        "log1p_nonnegative",
        "microseconds_to_seconds",
        "gaussian_differential_entropy_nats",
    ):
        assert name not in parity
    assert "sample_variance(" not in parity.replace("_sample_variance(", "")
