"""Incompatible checkpoints are refused at load and at predict, with no score."""

from __future__ import annotations

import csv
from pathlib import Path
from typing import Callable, Mapping

import numpy as np
import pytest

from src.detection.contract import (
    HISTOGRAM_ENTROPY_KIND,
    FlowStatistics,
    cicflowmeter_research_schema,
    contract_variant,
    contract_with_destination_port,
    contract_without_destination_port,
    statistics_from_packets,
    LivePacket,
)
from src.detection.engine import (
    CalibrationReference,
    EngineCheckpoint,
    EngineRegistry,
    FeatureSchema,
    FeatureSchemaMismatch,
    FrozenThreshold,
    Provenance,
    SwappableEngine,
)
from src.detection.estimators import make_estimator
from src.detection.replay import rejection_record, run_contract_scored_replay
from src.detection.runtime import ContractScorer, bind_contract_engine
from src.ml.cicids2017 import HoldoutCaptureError
from src.ml.development_folds import (
    FORBIDDEN_ENTIRE_FILES,
    FRIDAY_DDOS_FILENAME,
    RAW_HEADER,
)
from src.detection.development_matrix import load_contract_development, scan_contract_file

LIVE = contract_with_destination_port()


def _calls() -> tuple[Callable[[Mapping[str, float]], float], dict[str, int]]:
    seen = {"n": 0}

    def score(_features: Mapping[str, float]) -> float:
        seen["n"] += 1
        return 0.25

    return score, seen


def _engine(schema: FeatureSchema, score: Callable[[Mapping[str, float]], float]):
    checkpoint = EngineCheckpoint(
        provenance=Provenance(
            name="candidate",
            version=schema.version,
            family="fixture",
            data_hash="fixture-hash",
            split_id="fixture-split",
        ),
        feature_schema=schema,
        threshold=FrozenThreshold(value=0.5, version="fixture-threshold"),
        calibration=CalibrationReference(
            reference_id="fixture-calibration", split_id="fixture-split"
        ),
        fixture_validation_score=0.0,
    )
    return SwappableEngine(checkpoint, score)


def _stats() -> FlowStatistics:
    packet = LivePacket(0.0, 40, "10.0.0.1", "10.0.0.2", 9, 80, 6)
    return statistics_from_packets([packet], LIVE)[0]


def test_load_and_predict_refuse_a_different_schema_without_scoring() -> None:
    score, seen = _calls()
    other = contract_without_destination_port().to_feature_schema()
    engine = _engine(other, score)
    with pytest.raises(FeatureSchemaMismatch):
        ContractScorer(engine, LIVE)
    assert seen["n"] == 0
    record = rejection_record(engine, LIVE)
    assert record["rejected_before_score"] is True
    assert record["production_ready"] is False
    assert seen["n"] == 0

    good_score, good_seen = _calls()
    good = bind_contract_engine(
        contract=LIVE,
        score_fn=good_score,
        threshold=0.5,
        threshold_version="fixture-threshold",
        family="fixture",
        split_id="fixture-split",
        data_hash="fixture-hash",
        fixture_validation_score=0.0,
        name="fixture_contract",
    )
    scorer = ContractScorer(good, LIVE)
    bad_score, bad_seen = _calls()
    scorer.engine = _engine(other, bad_score)
    with pytest.raises(FeatureSchemaMismatch):
        scorer.predict_statistics(_stats())
    assert bad_seen["n"] == 0
    assert good.checkpoint.production_ready is False
    assert good.checkpoint.holdout_result is False

    registry = EngineRegistry(LIVE.to_feature_schema())
    registry.activate(good)
    registry._primary = _engine(other, bad_score)
    with pytest.raises(FeatureSchemaMismatch):
        registry.decide({name: 0.0 for name in other.feature_names})
    assert bad_seen["n"] == 0


def test_cicflowmeter_and_histogram_checkpoints_are_rejected() -> None:
    score, seen = _calls()
    wide = cicflowmeter_research_schema(RAW_HEADER)
    assert len(wide.feature_names) >= 78
    wide_engine = _engine(wide, score)
    with pytest.raises(FeatureSchemaMismatch):
        ContractScorer(wide_engine, LIVE)
    assert seen["n"] == 0
    histogram = contract_variant(include_port=True, entropy_kind=HISTOGRAM_ENTROPY_KIND)
    histogram_engine = _engine(histogram.to_feature_schema(), score)
    with pytest.raises(FeatureSchemaMismatch):
        ContractScorer(histogram_engine, LIVE)
    assert seen["n"] == 0
    refused = rejection_record(wide_engine, LIVE)
    assert "cicflowmeter.research" in refused["error"]


def test_replay_rejects_the_wide_schema_before_publish() -> None:
    score, seen = _calls()
    engine = _engine(cicflowmeter_research_schema(RAW_HEADER), score)

    class _Boom:
        def normalize(self, _path: Path) -> dict[str, object]:
            raise AssertionError("replay started")

    with pytest.raises(FeatureSchemaMismatch):
        run_contract_scored_replay(_Boom(), Path("unused"), engine, LIVE)  # type: ignore[arg-type]
    assert seen["n"] == 0


def test_logistic_estimator_uses_c_not_a_custom_alpha() -> None:
    model = make_estimator("logistic_regression", np.array([0, 1, 0, 1]), tiny=True)
    assert model.C == 1.0
    assert model.get_params()["C"] == 1.0


def _row(port: str = "80", variance: str = "4", label: str = "BENIGN") -> list[str]:
    header = list(RAW_HEADER)
    values = ["0"] * (len(header) - 1) + [label]
    updates = {
        "Destination Port": port,
        "Flow Duration": "1000",
        "Total Fwd Packets": "2",
        "Total Backward Packets": "1",
        "Total Length of Fwd Packets": "80",
        "Total Length of Bwd Packets": "40",
        "Flow IAT Mean": "500",
        "Packet Length Mean": "40",
        "Packet Length Variance": variance,
    }
    for name, value in updates.items():
        values[header.index(name)] = value
    return values


def _write_capture(path: Path, rows: list[list[str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(list(RAW_HEADER))
        writer.writerows(rows)


def test_scan_skips_sealed_cells_and_stops_at_the_boundary(tmp_path: Path) -> None:
    name = "Monday-WorkingHours.pcap_ISCX.csv"
    path = tmp_path / name
    _write_capture(path, [_row(), _row(variance="NOT_A_NUMBER"), ["SEALED"]])
    sealed = scan_contract_file(
        path, LIVE, stop=2, sealed={f"{name}:1"}, global_base=0, file_rank=0
    )
    assert sealed.sealed_rows_skipped == 1
    assert sealed.rejected_rows == 0
    assert sealed.data_rows_seen == 2
    assert len(sealed.row_ids) == 1
    stopped = scan_contract_file(path, LIVE, stop=1, sealed=set(), global_base=0, file_rank=0)
    assert stopped.data_rows_seen == 1
    assert len(stopped.row_ids) == 1


def test_scan_rejects_invalid_rows_instead_of_filling(tmp_path: Path) -> None:
    path = tmp_path / "Monday-WorkingHours.pcap_ISCX.csv"
    _write_capture(path, [_row(variance="nan")])
    scan = scan_contract_file(path, LIVE, stop=None, sealed=set(), global_base=0, file_rank=0)
    assert scan.rejected_rows == 1
    assert scan.row_ids == []
    assert scan.reject_reasons


def test_loader_refuses_a_forbidden_capture_before_open(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    path = tmp_path / FRIDAY_DDOS_FILENAME
    path.write_text("SEALED\n", encoding="utf-8")

    def fail_open(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("sealed capture was opened")

    monkeypatch.setattr(Path, "open", fail_open)
    monkeypatch.setattr(
        "src.detection.development_matrix.pre_holdout_files",
        lambda: [(FRIDAY_DDOS_FILENAME, 1)],
    )
    assert FRIDAY_DDOS_FILENAME in FORBIDDEN_ENTIRE_FILES
    with pytest.raises(HoldoutCaptureError):
        load_contract_development(tmp_path, LIVE)
