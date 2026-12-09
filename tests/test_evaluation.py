"""Fixture qualification for lineage, leakage, calibration, and held-out reports."""

import inspect
import json
from pathlib import Path

import pytest
import yaml

from src.ml.evaluation import (
    UnapprovedDataError,
    assert_path_not_unapproved_raw,
    checkpoint_digest,
    run_qualification,
)
from src.ml.graph_construction import (
    NetworkGraphBuilder,
    TemporalLeakageError,
    aggregate_flows_by_time_window,
    build_isolated_temporal_graph,
)
from src.ml.training import (
    TemporalGraphDataset,
    TGNTrainer,
    collate_temporal_batch,
    time_ordered_split_sizes,
)
from src.utils.feature_engineering import (
    FEATURE_VERSION,
    FeatureLeakageError,
    extract_flow_features,
)

FIXTURE = Path("tests/fixtures/evaluation/flows.json")
FUTURE_LEAK = Path("tests/fixtures/evaluation/leakage_future.json")
CROSS_LEAK = Path("tests/fixtures/evaluation/leakage_cross_environment.json")


@pytest.fixture(scope="module")
def qualification(tmp_path_factory):
    output = tmp_path_factory.mktemp("qualification")
    calls = []

    def on_fit(stage, rows):
        calls.append((stage, [row["row_id"] for row in rows]))

    result = run_qualification(FIXTURE, output_dir=output, on_fit=on_fit)
    result["fit_calls"] = calls
    result["output_dir"] = output
    return result


def test_lineage_records_seed_dependencies_features_and_split(qualification):
    lineage = qualification["report"]["lineage"]
    assert lineage["seed"] == 7
    assert lineage["seed_not_used_for"] == ["row_assignment"]
    assert lineage["feature_version"] == FEATURE_VERSION
    assert lineage["feature_processing"]["feature_version"] == FEATURE_VERSION
    versions = lineage["dependency_versions"]
    for name in ("torch", "torch_geometric", "numpy", "pandas", "pyyaml", "python"):
        assert versions[name] and versions[name] != "not_installed"
    sklearn_version = versions["scikit-learn"]
    assert sklearn_version == "not_installed" or "." in sklearn_version
    dataset = lineage["dataset"]
    assert dataset["dataset_id"] == "synthetic-evaluation-fixture-v1"
    assert dataset["input_class"] == "synthetic_fixture"
    assert dataset["approved_real_data"] is False
    assert len(dataset["content_sha256"]) == 64
    split = lineage["split_definition"]
    assert split["method"] == "time_and_capture_environment"
    assert split["applied_before_fit"] is True
    assert split["held_out_captures"] == ["lab-c"]
    assert split["train_end_timestamp"] < split["validation_end_timestamp"]
    assert split["validation_end_timestamp"] < split["time_holdout_start_timestamp"]


def test_future_leakage_fixture_is_rejected_before_fit():
    calls = []
    with pytest.raises(FeatureLeakageError, match="future"):
        run_qualification(FUTURE_LEAK, on_fit=lambda stage, rows: calls.append(stage))
    assert calls == []


def test_cross_environment_leakage_fixture_is_rejected_before_fit():
    calls = []
    with pytest.raises(FeatureLeakageError, match="another capture"):
        run_qualification(CROSS_LEAK, on_fit=lambda stage, rows: calls.append(stage))
    assert calls == []


def test_held_out_rows_are_unused_for_fit_and_calibration(qualification):
    usage = qualification["report"]["usage"]
    held_out = set(usage["held_out_row_ids"])
    assert held_out
    assert usage["held_out_used_for_fit"] is False
    assert usage["held_out_used_for_calibration"] is False
    assert held_out.isdisjoint(usage["fit_row_ids"])
    assert held_out.isdisjoint(usage["calibration_row_ids"])
    for row_ids in usage["fit_stages"].values():
        assert held_out.isdisjoint(row_ids)
    for row_ids in usage["calibration_stages"].values():
        assert held_out.isdisjoint(row_ids)
    for _stage, row_ids in qualification["fit_calls"]:
        assert held_out.isdisjoint(row_ids)


def test_thresholds_are_frozen_before_held_out_report(qualification):
    report = qualification["report"]
    freeze_at = [item["sequence"] for item in report["audit"] if item["step"] == "freeze_threshold"]
    held_out_at = next(
        item["sequence"] for item in report["audit"] if item["step"] == "held_out_report"
    )
    assert freeze_at
    assert max(freeze_at) < held_out_at
    for model_name in ("tgn", "logistic_flow_baseline"):
        frozen = report["frozen_thresholds"][model_name]
        assert frozen["frozen_before_held_out"] is True
        assert frozen["threshold_approval"] == "test"
        assert frozen["selected_on"] == "validation"
        assert frozen["held_out_rows_consulted"] is False
        assert frozen["config_default_0_5_is_release_approved"] is False
        cited = report["comparison"]["held_out_fixture"][model_name]["decision_threshold"]
        assert cited == frozen["decision_threshold"]


def test_report_compares_tgn_with_baseline_on_the_same_split(qualification):
    comparison = qualification["report"]["comparison"]
    assert comparison["same_split"] is True
    assert comparison["models"] == ["tgn", "logistic_flow_baseline"]
    for split_name in ("validation", "held_out_fixture"):
        assert "tgn" in comparison[split_name]
        assert "logistic_flow_baseline" in comparison[split_name]
        assert comparison[split_name]["tgn"]["count"] > 0
        assert comparison[split_name]["logistic_flow_baseline"]["release_measurement"] is False


def test_fixture_artifact_is_demo_only_with_test_approval(qualification):
    checkpoint = qualification["checkpoint"]
    manifest = checkpoint["manifest"]
    assert checkpoint["format"] == "sentinel.checkpoint.v1"
    assert "model_state_dict" in checkpoint
    assert manifest["provenance"]["demo_only"] is True
    assert manifest["provenance"]["trusted"] is False
    assert manifest["provenance"]["input_class"] == "synthetic_fixture"
    assert manifest["threshold_approval"] == "test"
    assert manifest["feature_version"] == FEATURE_VERSION
    assert manifest["evaluation_ref"]
    assert checkpoint_digest(checkpoint) == manifest["digest"]
    artifact = qualification["report"]["artifact"]
    assert artifact["manifest"]["provenance"]["demo_only"] is True
    assert artifact["manifest"]["threshold_approval"] == "test"
    assert "model_state_dict" in artifact["missing_fields"]
    written = json.loads((qualification["output_dir"] / "fixture_artifact.json").read_text())
    assert written["manifest"]["provenance"]["demo_only"] is True
    assert written["manifest"]["threshold_approval"] == "test"


def test_scorecard_rows_stay_open(qualification):
    report = qualification["report"]
    assert report["release_metrics_claimed"] is False
    assert report["download_executed"] is False
    assert report["scorecard"]["status"] == "open"
    assert report["scorecard"]["measured"] is False
    claims = {
        "recall_ge_95_percent": "recall >= 95%",
        "precision_ge_90_percent": "precision >= 90%",
        "false_positives_le_1_percent": "false positives <= 1%",
    }
    for key, claim in claims.items():
        row = report["scorecard"]["rows"][key]
        assert row["status"] == "open"
        assert row["measured"] is False
        assert row["claim"] == claim


def test_split_holds_out_later_time_and_other_environment(qualification):
    report = qualification["report"]
    rows = {row["row_id"]: row for row in json.loads(FIXTURE.read_text(encoding="utf-8"))["rows"]}
    split = report["split"]
    train_ts = [rows[row_id]["timestamp"] for row_id in split["train_row_ids"]]
    validation_ts = [rows[row_id]["timestamp"] for row_id in split["validation_row_ids"]]
    time_ts = [rows[row_id]["timestamp"] for row_id in split["held_out_time_row_ids"]]
    assert max(train_ts) < min(validation_ts)
    assert max(validation_ts) < min(time_ts)
    environment_ids = split["held_out_environment_row_ids"]
    assert environment_ids
    assert all(rows[row_id]["capture_id"] == "lab-c" for row_id in environment_ids)
    assert min(rows[row_id]["timestamp"] for row_id in environment_ids) < max(train_ts)
    assert set(environment_ids).isdisjoint(split["train_row_ids"])
    assert set(environment_ids).isdisjoint(split["validation_row_ids"])


def test_mixed_capture_or_future_state_is_not_one_graph():
    first = _flow("lab-a")
    second = _flow("lab-c")
    with pytest.raises(TemporalLeakageError, match="capture"):
        build_isolated_temporal_graph([first, second])
    leaked = _flow("lab-a", future=True)
    with pytest.raises(TemporalLeakageError, match="future"):
        build_isolated_temporal_graph([leaked])
    mixed_roles = [_flow("lab-a", role="train"), _flow("lab-a", role="held_out")]
    with pytest.raises(TemporalLeakageError, match="split"):
        build_isolated_temporal_graph(mixed_roles)


def test_time_ordered_split_keeps_the_tail_for_validation():
    train_size, val_size = time_ordered_split_sizes(10, 0.2)
    assert (train_size, val_size) == (8, 2)


def test_data_raw_is_not_approved_held_out():
    with pytest.raises(UnapprovedDataError):
        assert_path_not_unapproved_raw("/tmp/sentinel/data/raw/cic.csv")
    assert_path_not_unapproved_raw("/tmp/sentinel/data/processed/cic.csv")


def test_config_matches_fixture_qualification_policy():
    config = yaml.safe_load(Path("configs/tgn_config.yaml").read_text(encoding="utf-8"))
    assert config["evaluation"]["seed"] == 7
    assert config["evaluation"]["feature_version"] == FEATURE_VERSION
    assert config["evaluation"]["demo_only"] is True
    assert config["evaluation"]["threshold_approval"] == "test"
    assert config["model"]["node_dim"] == 64
    assert config["model"]["edge_dim"] == 32


def test_caller_signatures_used_by_demo_and_api_are_unchanged():
    assert list(inspect.signature(extract_flow_features).parameters) == ["packets", "time_window"]
    assert list(inspect.signature(aggregate_flows_by_time_window).parameters) == [
        "packets",
        "time_window",
    ]
    assert list(inspect.signature(NetworkGraphBuilder.__init__).parameters) == [
        "self",
        "time_window",
        "min_flow_duration",
        "max_flow_duration",
    ]
    assert list(inspect.signature(NetworkGraphBuilder.build_temporal_graph).parameters) == [
        "self",
        "flows",
        "node_features",
    ]
    assert list(inspect.signature(TemporalGraphDataset.__init__).parameters) == [
        "self",
        "graphs",
        "labels",
    ]
    assert list(inspect.signature(collate_temporal_batch).parameters) == ["batch"]
    assert list(inspect.signature(TGNTrainer.__init__).parameters) == [
        "self",
        "model",
        "device",
        "learning_rate",
        "weight_decay",
    ]
    assert list(inspect.signature(TGNTrainer.save_model).parameters) == ["self", "path"]


def _flow(capture, role=None, future=False):
    return {
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 1111,
        "dst_port": 80,
        "protocol": 6,
        "timestamp": 1.0,
        "packet_count": 1,
        "total_bytes": 64,
        "duration": 0.1,
        "features": {"inter_arrival_mean": 0.1, "entropy": 0.0},
        "capture_id": capture,
        "split_role": role,
        "feature_sources": {
            "max_timestamp_used": 9.0 if future else 1.0,
            "capture_ids_used": [capture],
            "uses_label": False,
        },
    }
