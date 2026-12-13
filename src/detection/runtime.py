"""Bind a contract checkpoint to the shared detection registry.

Load and predict both refuse a schema that differs in order, names, transforms,
entropy kind, or destination-port inclusion. No score is produced for a refusal.
``production_ready`` stays false.
"""

from __future__ import annotations

from typing import Callable, Mapping, Sequence

import numpy as np

from src.detection.contract import (
    FeatureContract,
    FlowStatistics,
    LivePacket,
    statistics_from_packets,
    vector_from_statistics,
)
from src.detection.engine import (
    CalibrationReference,
    DetectionDecision,
    DetectionEngine,
    EngineCheckpoint,
    EngineRegistry,
    FeatureSchema,
    FeatureSchemaMismatch,
    FrozenThreshold,
    Provenance,
    SwappableEngine,
)

ScoreFn = Callable[[Mapping[str, float]], float]


def assert_runtime_schema(engine: DetectionEngine, schema: FeatureSchema) -> None:
    """Raise before a score when the checkpoint schema is not the runtime schema."""
    checkpoint = engine.checkpoint
    if checkpoint.feature_schema.compatible_with(schema):
        return
    found = checkpoint.feature_schema
    raise FeatureSchemaMismatch(
        f"{checkpoint.provenance.name} uses {found.name} {found.version} "
        f"schema {found.schema_id or 'unspecified'}; "
        f"runtime requires {schema.name} {schema.version} "
        f"schema {schema.schema_id or 'unspecified'}"
    )


def bind_contract_engine(
    *,
    contract: FeatureContract,
    score_fn: ScoreFn,
    threshold: float,
    threshold_version: str,
    family: str,
    split_id: str,
    data_hash: str,
    fixture_validation_score: float,
    name: str,
) -> SwappableEngine:
    """Wrap a score function. The checkpoint cannot be marked production-ready."""
    checkpoint = EngineCheckpoint(
        provenance=Provenance(
            name=name,
            version=contract.version,
            family=family,
            data_hash=data_hash,
            split_id=split_id,
        ),
        feature_schema=contract.to_feature_schema(),
        threshold=FrozenThreshold(value=threshold, version=threshold_version),
        calibration=CalibrationReference(
            reference_id=f"calibration:{split_id}",
            split_id=split_id,
        ),
        fixture_validation_score=fixture_validation_score,
    )
    engine = SwappableEngine(checkpoint, score_fn)
    if engine.checkpoint.production_ready or engine.checkpoint.holdout_result:
        raise RuntimeError("contract checkpoints stay unready and are not a holdout result")
    return engine


def probability_score_fn(
    model: object,
    contract: FeatureContract,
    scaler: tuple[np.ndarray, np.ndarray] | None = None,
) -> ScoreFn:
    """Runtime score: contract order, optional frozen scaler, then predict_proba."""
    names = contract.feature_names
    mean: np.ndarray | None = None
    std: np.ndarray | None = None
    if scaler is not None:
        mean, std = scaler
    predict_proba = getattr(model, "predict_proba")

    def score(features: Mapping[str, float]) -> float:
        row = np.array([[float(features[name]) for name in names]], dtype=np.float64)
        if mean is not None and std is not None:
            row = (row - mean) / std
        probabilities = predict_proba(row)
        return float(probabilities[0, 1])

    return score


class ContractScorer:
    """Score closed flows through the registry. Schema is checked on every call."""

    def __init__(self, engine: DetectionEngine, contract: FeatureContract) -> None:
        self.engine = engine
        self.contract = contract
        self.schema = contract.to_feature_schema()
        assert_runtime_schema(engine, self.schema)
        if engine.checkpoint.production_ready:
            raise RuntimeError("contract runtime refuses a production-ready checkpoint")
        self.registry = EngineRegistry(self.schema)
        self.registry.activate(engine)
        self.score_calls = 0

    @property
    def checkpoint(self) -> EngineCheckpoint:
        return self.engine.checkpoint

    def predict_statistics(self, stats: FlowStatistics) -> DetectionDecision:
        """Check the schema, build the contract vector, then score. Mismatch: no score."""
        assert_runtime_schema(self.engine, self.schema)
        if self.engine.checkpoint.production_ready:
            raise RuntimeError("contract runtime refuses a production-ready checkpoint")
        features = vector_from_statistics(stats, self.contract)
        decision = self.registry.decide(features)
        self.score_calls += 1
        return decision

    def predict_packets(self, packets: Sequence[LivePacket]) -> list[DetectionDecision]:
        flows = statistics_from_packets(packets, self.contract)
        return [self.predict_statistics(flow) for flow in flows]
