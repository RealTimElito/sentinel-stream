"""Tiny contract comparison that does not read CIC-IDS captures."""

from __future__ import annotations

import numpy as np

from src.detection.contract import (
    FlowStatistics,
    contract_with_destination_port,
    contract_without_destination_port,
    vector_tuple,
)
from src.detection.estimators import apply_scaler, fit_scaler, make_estimator
from src.detection.runtime import ContractScorer, bind_contract_engine, probability_score_fn

LIVE = contract_with_destination_port()
NAMES = (
    "logistic_regression",
    "hist_gradient_boosting",
    "xgboost",
    "extra_trees",
)


def _stats(index: int, attack: bool) -> FlowStatistics:
    packets = 4.0 if attack else 1.0
    return FlowStatistics(
        fwd_packets=packets,
        bwd_packets=1.0,
        fwd_bytes=200.0 if attack else 40.0,
        bwd_bytes=20.0,
        duration_seconds=0.2 + index * 0.001,
        inter_arrival_mean_seconds=0.05,
        packet_length_mean_bytes=80.0 if attack else 40.0,
        packet_length_variance=12.0 if attack else 0.0,
        destination_port=80 if attack else 443,
        identity=f"synthetic:{index}",
        identity_kind="capture_row",
    )


def test_tiny_models_score_contract_features_and_stay_unready() -> None:
    rows = [_stats(index, index % 4 == 0) for index in range(40)]
    labels = np.array([1 if index % 4 == 0 else 0 for index in range(40)], dtype=int)
    matrix = np.array([vector_tuple(row, LIVE) for row in rows], dtype=float)
    assert matrix.shape[1] == len(LIVE.feature_names)
    without = contract_without_destination_port()
    narrow = matrix[:, :-1]
    assert narrow.shape[1] == len(without.feature_names)
    mean, std = fit_scaler(matrix)
    scaled = apply_scaler(matrix, mean, std)
    for name in NAMES:
        model = make_estimator(name, labels, tiny=True)
        fitted_on = scaled if name == "logistic_regression" else matrix
        model.fit(fitted_on, labels)
        scaler = (mean, std) if name == "logistic_regression" else None
        engine = bind_contract_engine(
            contract=LIVE,
            score_fn=probability_score_fn(model, LIVE, scaler),
            threshold=0.5,
            threshold_version="synthetic-threshold",
            family=name,
            split_id="synthetic",
            data_hash="synthetic-hash",
            fixture_validation_score=0.0,
            name=f"synthetic_{name}",
        )
        scorer = ContractScorer(engine, LIVE)
        decision = scorer.predict_statistics(rows[0])
        assert decision.feature_schema.schema_id == LIVE.schema_id
        assert np.isfinite(decision.score)
        assert decision.production_ready is False
        assert decision.holdout_result is False
        assert scorer.checkpoint.production_ready is False
