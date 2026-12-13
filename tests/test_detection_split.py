"""Split and leakage tests for validation-only detection. The fixture is synthetic."""

from pathlib import Path

import numpy as np
import pytest

from src.ml.baseline import NumpyLogistic
from src.ml.cicids2017 import (
    CAPTURE_CALENDAR,
    ENVIRONMENT_HOLDOUT_FILENAMES,
    HoldoutCaptureError,
    UnexpectedCaptureError,
    assert_no_machine_paths,
    binary_label,
    capture_order_key,
    index_capture,
    index_eligible_captures,
    load_selected_rows,
    normalize_category,
    time_split_index,
)
from src.ml.development_folds import FORBIDDEN_ENTIRE_FILES
from src.ml.evaluation import BETA_MODEL_CONFIG, split_rows
from src.ml.graph_construction import TemporalLeakageError, build_isolated_temporal_graph
from src.ml.tgn_model import TemporalGraphNetwork
from src.ml.training import TGNTrainer
from src.ml.validation_measurement import (
    _assert_assigned_time,
    _score_isolated,
    assert_one_flow_graph,
    average_precision,
    class_capped_training_sample,
    flow_from_row,
    isolated_graphs,
    measure_assigned_splits,
    positive_class_weight,
    quantile_bounds,
    run_detection_validation,
    split_ordered_training_period,
    systematic_sample,
)
from src.utils.feature_engineering import FeatureLeakageError

HEADER = (
    "Destination Port,Flow Duration,Total Fwd Packets,Total Backward Packets,"
    "Total Length of Fwd Packets,Total Length of Bwd Packets,Flow IAT Mean,"
    "Packet Length Mean,Packet Length Variance,Label"
)


@pytest.fixture(scope="module")
def detection_report():
    calls = []

    def on_fit(stage, rows):
        calls.append((stage, [row["row_id"] for row in rows]))

    report = run_detection_validation(
        _fixture_rows(),
        held_out_captures=["lab-c"],
        train_quantile=0.5,
        validation_quantile=0.75,
        epochs=1,
        device="cpu",
        on_fit=on_fit,
    )
    report["fit_calls"] = calls
    return report


def test_holdout_is_withheld_from_fit_and_validation_metrics(detection_report):
    report = detection_report
    assert report["metrics_split"] == "validation"
    assert report["holdout_evaluated"] is False
    assert report["final_holdout_evaluated"] is False
    assert report["release_metrics_claimed"] is False
    assert report["validation_labels_used_during_fit"] is False
    assert "held_out" not in report["comparison"]
    assert "held_out_fixture" not in report["comparison"]
    usage = report["usage"]
    held_out = set(usage["held_out_row_ids"])
    assert held_out
    assert usage["held_out_used_for_fit"] is False
    assert usage["held_out_used_for_calibration"] is False
    assert usage["held_out_scored"] is False
    assert held_out.isdisjoint(usage["fit_row_ids"])
    assert held_out.isdisjoint(usage["scored_row_ids"])
    assert held_out.isdisjoint(usage["calibration_row_ids"])
    for _stage, row_ids in report["fit_calls"]:
        assert held_out.isdisjoint(row_ids)
    steps = [item["step"] for item in report["audit"]]
    assert "held_out_report" not in steps
    assert "score_held_out" not in steps
    withheld = next(item for item in report["audit"] if item["step"] == "holdout_withheld")
    fitted = next(item for item in report["audit"] if item["step"] == "fit_normalizer")
    calibrated = next(item for item in report["audit"] if item["step"] == "score_calibration")
    scored = next(item for item in report["audit"] if item["step"] == "score_validation")
    frozen = [item for item in report["audit"] if item["step"] == "freeze_threshold"]
    assert withheld["scored"] is False
    assert withheld["sequence"] < fitted["sequence"]
    assert calibrated["sequence"] < min(item["sequence"] for item in frozen) < scored["sequence"]
    rows = {row["row_id"]: row for row in _fixture_rows()}
    train_ids = report["split"]["train"]["row_ids"]
    validation_ids = report["split"]["validation"]["row_ids"]
    time_ids = report["split"]["held_out_time"]["row_ids"]
    fit_ids = report["usage"]["fit_row_ids"]
    calibration_ids = report["usage"]["calibration_row_ids"]
    assert fit_ids and calibration_ids
    assert set(fit_ids).isdisjoint(calibration_ids)
    assert set(calibration_ids).isdisjoint(report["usage"]["scored_row_ids"])
    assert set(fit_ids).isdisjoint(report["usage"]["scored_row_ids"])
    assert max(rows[row_id]["timestamp"] for row_id in fit_ids) < min(
        rows[row_id]["timestamp"] for row_id in calibration_ids
    )
    assert max(rows[row_id]["timestamp"] for row_id in calibration_ids) < min(
        rows[row_id]["timestamp"] for row_id in validation_ids
    )
    assert max(rows[row_id]["timestamp"] for row_id in train_ids) < min(
        rows[row_id]["timestamp"] for row_id in validation_ids
    )
    for _stage, row_ids in report["fit_calls"]:
        assert set(calibration_ids).isdisjoint(row_ids)
        assert set(validation_ids).isdisjoint(row_ids)
    assert max(rows[row_id]["timestamp"] for row_id in validation_ids) < min(
        rows[row_id]["timestamp"] for row_id in time_ids
    )
    environment_ids = report["split"]["held_out_environment"]["row_ids"]
    assert environment_ids
    assert all(rows[row_id]["capture_id"] == "lab-c" for row_id in environment_ids)


def test_validation_metrics_are_labeled_and_cover_categories(detection_report):
    validation = detection_report["comparison"]["validation"]
    assert set(validation) == {"tgn", "logistic_flow_baseline"}
    scored = detection_report["usage"]["scored_row_count"]
    for metrics in validation.values():
        assert metrics["metrics_split"] == "validation"
        assert metrics["final_holdout"] is False
        assert metrics["release_measurement"] is False
        assert 0.0 <= metrics["precision"] <= 1.0
        assert 0.0 <= metrics["recall"] <= 1.0
        assert 0.0 <= metrics["false_positive_rate"] <= 1.0
        assert metrics["pr_auc_defined"] is True
        assert metrics["pr_auc_method"] == "corrected_average_precision"
        assert 0.0 <= metrics["pr_auc"] <= 1.0
        assert metrics["roc_auc_method"] == "sklearn.metrics.roc_auc_score"
        assert metrics["roc_auc_defined"] is True
        assert 0.0 <= metrics["roc_auc"] <= 1.0
        assert metrics["uncertainty"]["method"] == "wilson"
        for interval_name in ("precision", "recall"):
            interval = metrics["uncertainty"][interval_name]
            if interval is not None:
                assert interval["low"] <= interval["point"] <= interval["high"]
        category_rows = sum(bucket["rows"] for bucket in metrics["per_category"].values())
        assert category_rows == scored == metrics["count"]
        assert metrics["evaluation_row_ids"]
    population = detection_report["comparison"]["evaluation_row_ids"]
    assert detection_report["comparison"]["same_evaluation_population"] is True
    assert population == detection_report["usage"]["scored_row_ids"]
    for metrics in validation.values():
        assert metrics["evaluation_row_ids"] == population
    for claim in detection_report["comparison"]["ranking"].values():
        assert claim["ranking_metric"] == "roc_auc"
        assert "mean_score_labeled_positive" not in claim
        assert "attacks_rank_above_benign" not in claim
    assert detection_report["frozen_thresholds"]["tgn"]["selected_on"] == (
        "training_period_calibration"
    )
    assert detection_report["frozen_thresholds"]["tgn"]["held_out_rows_consulted"] is False
    assert detection_report["frozen_thresholds"]["tgn"]["validation_rows_consulted"] is False
    assert detection_report["threshold_and_metrics_share_validation_rows"] is False
    assert detection_report["validation_labels_used_for_threshold"] is False
    assert detection_report["graphs_use_label_as_feature"] is False
    assert set(detection_report["usage"]["calibration_row_ids"]).isdisjoint(
        detection_report["usage"]["scored_row_ids"]
    )


def test_future_and_cross_capture_rows_fail_before_fit():
    calls = []

    def on_fit(stage, _rows):
        calls.append(stage)

    future = _fixture_rows()
    future[0]["feature_sources"]["max_timestamp_used"] = 999
    with pytest.raises(FeatureLeakageError, match="future"):
        run_detection_validation(future, held_out_captures=["lab-c"], on_fit=on_fit, epochs=1)
    crossed = _fixture_rows()
    leaked = next(row for row in crossed if row["capture_id"] == "lab-a")
    leaked["feature_sources"]["capture_ids_used"] = ["lab-c"]
    with pytest.raises(FeatureLeakageError, match="another capture"):
        run_detection_validation(crossed, held_out_captures=["lab-c"], on_fit=on_fit, epochs=1)
    assert calls == []


def test_fit_does_not_receive_a_validation_loader(monkeypatch):
    seen = {}
    original = TGNTrainer.train

    def wrapped(self, train_loader, val_loader=None, **kwargs):
        seen["val_loader"] = val_loader
        return original(self, train_loader, val_loader=val_loader, **kwargs)

    monkeypatch.setattr(TGNTrainer, "train", wrapped)
    run_detection_validation(_fixture_rows(), held_out_captures=["lab-c"], epochs=1, device="cpu")
    assert seen["val_loader"] is None


def test_holdout_capture_is_rejected_before_fit():
    calls = []
    train = [_row("hold-0", 1, ENVIRONMENT_HOLDOUT_FILENAMES[0], 0, "BENIGN", "train")]
    validation = [
        _row("val-0", 2, "Monday-WorkingHours.pcap_ISCX.csv", 1, "DoS Hulk", "validation")
    ]
    with pytest.raises(FeatureLeakageError, match="held-out capture"):
        measure_assigned_splits(
            train,
            validation,
            held_out_captures=ENVIRONMENT_HOLDOUT_FILENAMES,
            held_out_time_start=3,
            held_out_time_count=1,
            held_out_environment_count=1,
            epochs=1,
            on_fit=lambda stage, _rows: calls.append(stage),
        )
    assert calls == []


def test_validation_past_the_time_holdout_is_rejected():
    train = [_row("train-0", 1, "lab-a", 0, "BENIGN", "train")]
    validation = [_row("val-0", 5, "lab-a", 1, "DoS Hulk", "validation")]
    with pytest.raises(TemporalLeakageError, match="time split"):
        _assert_assigned_time(train, validation, 4)


def test_detection_graphs_are_one_flow_and_memory_resets():
    first = flow_from_row(_row("a", 1, "lab-a", 0, "BENIGN", "train"))
    second = flow_from_row(_row("b", 2, "lab-a", 1, "DoS Hulk", "train"))
    mixed = build_isolated_temporal_graph([first, second])
    with pytest.raises(TemporalLeakageError, match="one flow"):
        assert_one_flow_graph(mixed)
    model = TemporalGraphNetwork(**BETA_MODEL_CONFIG)
    graph = build_isolated_temporal_graph([first])
    assert_one_flow_graph(graph)
    calls = []
    original_reset = model.memory.reset

    def _reset(num_nodes, device):
        calls.append(int(num_nodes))
        return original_reset(num_nodes, device)

    model.memory.reset = _reset
    model(graph)
    assert calls == [int(graph.x.shape[0])]


def test_quantile_bounds_match_split_rows_and_sampling_keeps_endpoints():
    rows = [_row(f"r{index}", index, "lab-a", index % 2, "BENIGN", None) for index in range(20)]
    parts = split_rows(rows, held_out_captures=[], train_quantile=0.7, validation_quantile=0.85)
    train_end, val_end = quantile_bounds(20, 0.7, 0.85)
    assert len(parts["train"]) == train_end
    assert len(parts["validation"]) == val_end - train_end
    assert len(parts["held_out_time"]) == 20 - val_end
    chosen = systematic_sample(list(range(100)), 5)
    assert chosen[0] == 0
    assert chosen[-1] == 99
    assert chosen == sorted(chosen)


def test_class_cap_and_calibration_cut_are_deterministic():
    benign = [{"category": "BENIGN", "row_id": f"b{index}"} for index in range(10)]
    attacks = [{"category": "DoS Hulk", "row_id": f"d{index}"} for index in range(3)]
    chosen = class_capped_training_sample(benign + attacks, 4, lambda row: str(row["category"]))
    assert [row["row_id"] for row in chosen if row["category"] == "BENIGN"] == [
        row["row_id"] for row in systematic_sample(benign, 3)
    ]
    assert [row["row_id"] for row in chosen if row["category"] == "DoS Hulk"] == [
        "d0",
        "d1",
        "d2",
    ]
    assert chosen[0]["category"] == "BENIGN"
    fit, calibration = split_ordered_training_period(list(range(10)), 0.2)
    assert fit == list(range(8))
    assert calibration == [8, 9]
    short_fit, short_calibration = split_ordered_training_period(list(range(6)), 0.2)
    assert short_fit == list(range(5))
    assert short_calibration == [5]


def test_calendar_order_key_is_not_a_graph_time_feature():
    calendar = _row("cal", 4_000_000_000_010.0, "lab-a", 0, "BENIGN", "train")
    calendar["timestamp_kind"] = "capture_calendar_and_row_order"
    calendar["feature_sources"]["max_timestamp_used"] = calendar["timestamp"]
    graphs, _labels = isolated_graphs([calendar])
    assert float(graphs[0].t.reshape(-1)[0]) == 0.0
    measured = _row("real", 12.0, "lab-a", 1, "DoS Hulk", "train")
    timed, _ignored = isolated_graphs([measured])
    assert float(timed[0].t.reshape(-1)[0]) == 12.0
    flow = flow_from_row(measured)
    assert "label" not in flow
    assert all(not str(key).lower().startswith("label") for key in flow["features"])


def test_scoring_withholds_calendar_order_key_from_the_time_encoder():
    """Calibration and validation scoring must not hand the split clock to the encoder."""
    order_key = 4_000_000_078_426.0
    collapsed = float(np.float32(order_key))
    model = TemporalGraphNetwork(**BETA_MODEL_CONFIG)
    seen: list[list[float]] = []

    def _record(_module, inputs):
        tensor = inputs[0].detach().reshape(-1).cpu()
        seen.append([float(value) for value in tensor])

    model.time_encoder.register_forward_pre_hook(_record)
    for role in ("calibration", "validation"):
        seen.clear()
        row = _row(f"clock-{role}", order_key, "lab-a", 1, "DoS Hulk", role)
        row["timestamp_kind"] = "capture_calendar_and_row_order"
        row["feature_sources"]["max_timestamp_used"] = order_key
        _score_isolated(model, [row], "cpu", role)
        assert seen, f"{role} scoring did not call the time encoder"
        assert seen[0] == [0.0]
        assert order_key not in seen[0]
        assert collapsed not in seen[0]

    seen.clear()
    measured = _row("measured-clock", 12.0, "lab-a", 0, "BENIGN", "validation")
    _score_isolated(model, [measured], "cpu", "validation")
    assert seen == [[12.0]]


def test_average_precision_and_unweighted_baseline_are_stable():
    labels = np.asarray([1, 0, 1], dtype=int)
    scores = np.asarray([0.2, 0.9, 0.8], dtype=float)
    assert average_precision(labels, scores) == pytest.approx((0.5 + 2.0 / 3.0) / 2.0)
    assert average_precision(np.asarray([0, 0]), np.asarray([0.2, 0.4])) is None
    features = np.asarray([[0.0], [1.0], [2.0], [3.0]])
    targets = np.asarray([0.0, 0.0, 1.0, 1.0])
    plain = NumpyLogistic(seed=1, steps=30, learning_rate=0.1)
    weighted = NumpyLogistic(seed=1, steps=30, learning_rate=0.1)
    plain.fit(features, targets)
    weighted.fit(features, targets, positive_weight=1.0)
    assert np.allclose(plain.predict_proba(features), weighted.predict_proba(features))
    assert positive_class_weight([0, 0, 0, 1]) == 3.0
    assert positive_class_weight([0, 0]) == 1.0


def test_calendar_split_holds_later_captures_and_skips_holdout_files(tmp_path):
    for name in CAPTURE_CALENDAR:
        if name in FORBIDDEN_ENTIRE_FILES:
            continue
        _write_csv(tmp_path / name, ["BENIGN"] * 10)
    sealed = []
    for name in FORBIDDEN_ENTIRE_FILES:
        holdout = tmp_path / name
        holdout.write_text("do-not-read\n", encoding="utf-8")
        holdout.chmod(0)
        sealed.append(holdout)
    try:
        flows, stats = index_eligible_captures(tmp_path)
    finally:
        for holdout in sealed:
            holdout.chmod(0o644)
    for name in FORBIDDEN_ENTIRE_FILES:
        assert name not in stats
    parts = time_split_index(flows, train_quantile=0.5, validation_quantile=0.75)
    assert {item.capture_id for item in parts["train"]} <= set(CAPTURE_CALENDAR[:3])
    assert parts["held_out_time"][-1].capture_id == "Friday-WorkingHours-Morning.pcap_ISCX.csv"
    assert max(item.order_key for item in parts["train"]) < min(
        item.order_key for item in parts["validation"]
    )
    assert max(item.order_key for item in parts["validation"]) < min(
        item.order_key for item in parts["held_out_time"]
    )
    assert capture_order_key(CAPTURE_CALENDAR[0], 5) < capture_order_key(CAPTURE_CALENDAR[1], 0)
    with pytest.raises(HoldoutCaptureError):
        capture_order_key(ENVIRONMENT_HOLDOUT_FILENAMES[1], 0)


def test_cicids_features_do_not_include_the_label(tmp_path):
    path = tmp_path / CAPTURE_CALENDAR[0]
    _write_csv(path, ["", "BENIGN", "Web Attack \ufffd XSS", "inf-row"])
    flows, stats = index_capture(path)
    assert stats["blank_labels"] == 1
    assert [item.category for item in flows] == ["BENIGN", "Web Attack - XSS", "DoS Hulk"]
    assert normalize_category("Web Attack \ufffd XSS") == "Web Attack - XSS"
    assert binary_label("BENIGN") == (0, "BENIGN")
    assert binary_label("DoS Hulk") == (1, "DoS Hulk")
    dos = next(item for item in flows if item.category == "DoS Hulk")
    loaded = load_selected_rows(tmp_path, [dos], "train")
    features = loaded[0]["features"]
    assert "Label" not in features
    assert all(not str(key).lower().startswith("label") for key in features)
    assert loaded[0]["feature_sources"]["uses_label"] is False
    assert loaded[0]["endpoint_fields_present"] is False
    assert features["entropy"] == 0.0
    with pytest.raises(ValueError, match="train and validation"):
        load_selected_rows(tmp_path, flows[:1], "held_out")


def test_extra_csv_and_machine_paths_are_rejected(tmp_path):
    for name in CAPTURE_CALENDAR:
        _write_csv(tmp_path / name, ["BENIGN"])
    (tmp_path / "extra.csv").write_text("Label\nBENIGN\n", encoding="utf-8")
    with pytest.raises(UnexpectedCaptureError):
        index_eligible_captures(tmp_path)
    with pytest.raises(ValueError, match="machine path"):
        assert_no_machine_paths({"checkpoint": "/tmp/models/cicids.pt"})
    assert_no_machine_paths({"metrics_split": "validation", "pr_auc": 0.5})


def _write_csv(path: Path, labels: list[str]) -> None:
    lines = [HEADER]
    for index, label in enumerate(labels):
        if label == "inf-row":
            lines.append(f"{80 + index},10,2,1,100,40,1.5,60,inf,DoS Hulk")
            continue
        lines.append(f"{80 + index},10,2,1,100,40,1.5,60,12,{label}")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


def _fixture_rows():
    rows = [
        _row("c0", 0, "lab-c", 1, "PortScan", None),
        _row("c1", 50, "lab-c", 1, "PortScan", None),
    ]
    train_labels = [0, 0, 1, 0, 1, 0]
    for index, label in enumerate(train_labels):
        category = "BENIGN" if label == 0 else "FTP-Patator"
        rows.append(_row(f"a{index}", 10 + index, "lab-a", label, category, None))
    validation_labels = [1, 0, 1, 0, 1, 0]
    for index, label in enumerate(validation_labels):
        category = "BENIGN" if label == 0 else "DoS Hulk"
        rows.append(_row(f"b{index}", 20 + index, "lab-b", label, category, None))
    return rows


def _row(row_id, timestamp, capture, label, category, role):
    row = {
        "row_id": row_id,
        "timestamp": float(timestamp),
        "capture_id": capture,
        "label": label,
        "category": category,
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 4000,
        "dst_port": 80,
        "protocol": 6,
        "packet_count": 2,
        "total_bytes": 100 + label,
        "duration": 0.2,
        "features": {
            "packet_count": 2.0,
            "total_bytes": 100.0 + label,
            "duration": 0.2,
            "dst_port": 80.0,
            "entropy": 0.1 + label,
            "size_mean": 40.0 + label,
            "inter_arrival_mean": 0.05,
        },
        "feature_sources": {
            "max_timestamp_used": float(timestamp),
            "capture_ids_used": [capture],
            "uses_label": False,
        },
    }
    if role is not None:
        row["split_role"] = role
    return row
