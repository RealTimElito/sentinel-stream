"""Hypothesis rules for the Bot-recall analysis. These tests do not read CIC rows."""

from __future__ import annotations

from pathlib import Path

import numpy as np
import pytest

from scripts.analyze_bot_recall import (
    classify_column,
    dataset_required,
    development_capture_names,
    fpr_at_recall,
    rare_port_scores,
    slow_flow_scores,
    summarize_hypotheses,
    write_json,
)
from src.ml.cicids2017 import HoldoutCaptureError
from src.ml.development_folds import (
    FORBIDDEN_ENTIRE_FILES,
    HOLDOUT_START_FILENAME,
    HOLDOUT_START_ROW_INDEX,
    inference_feature_names,
    RAW_HEADER,
    row_stop_exclusive,
)


def _evidence(**overrides: object) -> dict:
    base = {
        "bot_development_rows": 122,
        "bot_normalized_categories": ["Bot"],
        "bot_binary_label_not_attack": 0,
        "bot_strings_normalized_to_benign": 0,
        "raw_rows_whose_text_contains_bot": 122,
        "bot_in_train": 0,
        "bot_in_friday_test": 122,
        "best_csv_separation": 0.95,
        "within_modal_port_best_separation": 0.90,
        "port_set_false_positive_rate": 0.20,
        "high_separation_features": [
            {
                "feature": "Flow Duration",
                "live_status": "pooled_packet_proxy",
                "separation": 0.95,
            }
        ],
        "seven_feature_l2_to_friday_benign": 3.0,
        "seven_feature_l2_to_nearest_training_attack": 4.0,
        "models_without_bot": [
            {
                "name": "hgb7",
                "recall_at_1pct": 0.0,
                "roc_auc": 0.55,
                "fpr_for_recall_0_5": 0.40,
            }
        ],
        "capacity_held_out_estimable": True,
        "bot_versus_benign_recall_at_1pct": 0.80,
        "descriptive_best_column_recall_at_1pct": 0.90,
    }
    base.update(overrides)
    return base


def test_missing_bot_in_train_is_coverage_when_a_rule_can_separate():
    summary = summarize_hypotheses(_evidence())
    assert summary["primary_cause"] == "training_coverage"
    assert summary["hypotheses"]["training_coverage"]["explains_published_zero_recall"] is True
    assert summary["hypotheses"]["labeling"]["supported"] is False
    assert summary["hypotheses"]["feature_availability"]["supported"] is False
    assert summary["hypotheses"]["model_capacity"]["supported"] is False


def test_corrupt_bot_label_is_the_primary_cause():
    summary = summarize_hypotheses(_evidence(bot_normalized_categories=["Bot-"]))
    assert summary["primary_cause"] == "labeling"
    assert summary["hypotheses"]["labeling"]["supported"] is True


def test_no_separating_column_explains_zero_recall():
    summary = summarize_hypotheses(
        _evidence(
            best_csv_separation=0.55,
            high_separation_features=[],
            descriptive_best_column_recall_at_1pct=0.0,
            bot_versus_benign_recall_at_1pct=0.0,
        )
    )
    assert summary["primary_cause"] == "feature_availability"
    assert summary["hypotheses"]["feature_availability"]["explains_csv_model_zero_recall"] is True
    assert summary["hypotheses"]["training_coverage"]["explains_published_zero_recall"] is False


def test_port_only_separation_does_not_override_coverage_when_a_rule_works():
    summary = summarize_hypotheses(
        _evidence(
            port_set_false_positive_rate=0.001,
            within_modal_port_best_separation=0.40,
            high_separation_features=[],
        )
    )
    assert summary["hypotheses"]["feature_availability"]["differs_only_on_destination_port"] is True
    assert summary["primary_cause"] == "training_coverage"
    assert summary["hypotheses"]["feature_availability"]["explains_published_zero_recall"] is False


def test_ranked_scores_below_a_modest_fpr_are_a_threshold_finding():
    summary = summarize_hypotheses(
        _evidence(
            bot_in_train=5,
            bot_in_friday_test=117,
            capacity_held_out_estimable=False,
            bot_versus_benign_recall_at_1pct=None,
            descriptive_best_column_recall_at_1pct=0.20,
            models_without_bot=[
                {
                    "name": "hgb_full",
                    "recall_at_1pct": 0.0,
                    "roc_auc": 0.72,
                    "fpr_for_recall_0_5": 0.04,
                }
            ],
        )
    )
    assert summary["primary_cause"] == "calibration_threshold"
    assert summary["hypotheses"]["calibration_threshold"]["supported"] is True


def test_failed_held_out_model_and_rule_are_capacity():
    summary = summarize_hypotheses(
        _evidence(
            best_csv_separation=0.70,
            high_separation_features=[],
            bot_versus_benign_recall_at_1pct=0.0,
            descriptive_best_column_recall_at_1pct=0.0,
            models_without_bot=[
                {
                    "name": "hgb_full",
                    "recall_at_1pct": 0.0,
                    "roc_auc": 0.52,
                    "fpr_for_recall_0_5": 0.80,
                }
            ],
        )
    )
    assert summary["primary_cause"] == "model_capacity"
    assert summary["hypotheses"]["model_capacity"]["supported"] is True


def test_development_captures_stop_before_the_friday_holdout():
    names = development_capture_names()
    assert HOLDOUT_START_FILENAME in names
    for forbidden in FORBIDDEN_ENTIRE_FILES:
        assert forbidden not in names
    assert row_stop_exclusive(HOLDOUT_START_FILENAME) == HOLDOUT_START_ROW_INDEX
    with pytest.raises(HoldoutCaptureError):
        row_stop_exclusive(FORBIDDEN_ENTIRE_FILES[0])


def test_every_csv_feature_has_one_live_status():
    seen = {classify_column(name) for name in inference_feature_names(RAW_HEADER)}
    assert "event_field" in seen
    assert "pooled_packet_proxy" in seen
    assert classify_column("Destination Port") == "event_field"
    assert classify_column("Packet Length Variance") == "absent_from_live_inference"
    assert classify_column("Flow IAT Mean") == "pooled_packet_proxy"
    assert classify_column("Total Fwd Packets") == "direction_specific"


def test_rare_port_score_ignores_labels_and_ranks_unseen_ports_higher():
    calibration = np.array([80, 80, 80, 443], dtype=np.int64)
    scores = rare_port_scores(np.array([80, 443, 8080], dtype=np.int64), calibration)
    assert scores[2] > scores[1] > scores[0]


def test_slow_flow_score_ranks_a_long_sparse_flow_above_a_short_busy_one():
    duration = np.array([1_000_000.0, 10.0])
    packets = np.array([2.0, 400.0])
    scores = slow_flow_scores(duration, packets)
    assert scores[0] > scores[1]


def test_separated_scores_need_almost_no_false_positives_for_half_recall():
    attack = np.array([0.9, 0.95, 0.99, 0.93])
    benign = np.array([0.1, 0.2, 0.05, 0.15])
    result = fpr_at_recall(attack, benign, 0.5)
    assert result is not None
    assert result["false_positive_rate"] == 0.0
    assert result["recall"] >= 0.5


def test_write_json_rejects_a_machine_path(tmp_path: Path):
    with pytest.raises(ValueError, match="machine path"):
        write_json(tmp_path / "out.json", {"note": "/home/tim/data"})


def test_dataset_is_required_when_the_export_has_no_flow_identity():
    summary = summarize_hypotheses(_evidence())
    assert dataset_required(summary, 4, identity_present=False) is True


def test_dataset_spec_is_sanitized_and_does_not_authorize_collection():
    path = (
        Path(__file__).resolve().parents[1]
        / "coordination"
        / "evidence"
        / "DETECT"
        / "DATASET_SPEC.md"
    )
    text = path.read_text(encoding="utf-8")
    assert "/home/" not in text
    assert "/mnt/" not in text
    lowered = text.lower()
    for heading in (
        "required records",
        "label timing",
        "what not to buy or collect yet",
        "why cic-ids2017 cannot answer it",
    ):
        assert heading in lowered
    assert "do not purchase" in lowered
    assert "do not start a capture" in lowered
