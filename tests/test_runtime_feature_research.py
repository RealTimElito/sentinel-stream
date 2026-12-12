"""The committed runtime-research record stays sanitized and holdout-closed."""

from __future__ import annotations

import json
from pathlib import Path

RECORD = (
    Path(__file__).resolve().parents[1]
    / "coordination"
    / "evidence"
    / "DETECT"
    / "RUNTIME_FEATURE_RESEARCH.json"
)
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
    assert published["not_the_overall_figure"] == "wednesday"
