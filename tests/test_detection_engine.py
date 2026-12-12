"""Fixture checks for the model-independent detection registry.

The scores in this file are synthetic selection keys. They are not a holdout
result, and no checkpoint is production-ready.
"""

from __future__ import annotations

from dataclasses import FrozenInstanceError
from typing import Callable, Mapping

import pytest

from src.detection.engine import (
    CalibrationReference,
    EngineCheckpoint,
    EngineRegistry,
    FeatureSchema,
    FeatureSchemaMismatch,
    FrozenThreshold,
    NoEngineRegistered,
    Provenance,
    SwappableEngine,
)

FLOW_SCHEMA = FeatureSchema(
    name="flow",
    version="fixture.v1",
    feature_names=(
        "packet_count",
        "total_bytes",
        "duration",
        "dst_port",
        "entropy",
        "size_mean",
        "inter_arrival_mean",
    ),
)


def _constant_score(_features: Mapping[str, float]) -> float:
    return 0.0


def _engine(
    family: str,
    score: float,
    *,
    schema: FeatureSchema = FLOW_SCHEMA,
    threshold: float = 0.5,
    data_hash: str | None = None,
    split_id: str | None = None,
    score_fn: Callable[[Mapping[str, float]], float] | None = None,
) -> SwappableEngine:
    if data_hash is None and split_id is None:
        data_hash = f"fixture-hash-{family}"
        split_id = f"fixture-split-{family}"
    checkpoint = EngineCheckpoint(
        provenance=Provenance(
            name=f"{family}_flow",
            version="fixture.1",
            family=family,
            data_hash=data_hash,
            split_id=split_id,
        ),
        feature_schema=schema,
        threshold=FrozenThreshold(value=threshold, version=f"fixture-threshold-{family}"),
        calibration=CalibrationReference(
            reference_id=f"fixture-calibration-{family}",
            split_id=f"fixture-calibration-split-{family}",
        ),
        fixture_validation_score=score,
    )
    return SwappableEngine(checkpoint, score_fn or _constant_score)


def test_stronger_validated_engine_can_be_primary_without_being_the_tgn() -> None:
    registry = EngineRegistry(FLOW_SCHEMA)
    tgn = _engine("tgn", 0.25)
    tree = _engine("tree", 0.5)
    logistic = _engine("logistic", 0.75)
    chosen = registry.select_primary((tgn, tree, logistic))

    assert chosen is logistic
    assert registry.primary is logistic
    assert chosen.checkpoint.provenance.family == "logistic"
    assert chosen.checkpoint.provenance.name == "logistic_flow"
    assert chosen.checkpoint.provenance.version == "fixture.1"
    assert chosen.checkpoint.provenance.data_hash == "fixture-hash-logistic"
    assert chosen.checkpoint.provenance.split_id == "fixture-split-logistic"
    assert chosen.checkpoint.fixture_validation_score == 0.75
    assert chosen.checkpoint.production_ready is False
    assert chosen.checkpoint.holdout_result is False
    assert tgn.checkpoint.production_ready is False
    assert tree.checkpoint.production_ready is False


def test_equal_fixture_scores_do_not_prefer_the_tgn() -> None:
    registry = EngineRegistry(FLOW_SCHEMA)
    tgn = _engine("tgn", 0.5)
    logistic = _engine("logistic", 0.5)
    chosen = registry.select_primary((tgn, logistic))

    assert chosen is logistic
    assert chosen.checkpoint.provenance.family == "logistic"


def test_incompatible_feature_schema_is_refused() -> None:
    registry = EngineRegistry(FLOW_SCHEMA)
    current = _engine("logistic", 0.4)
    registry.activate(current)
    foreign = FeatureSchema(
        name="flow",
        version="fixture.v2",
        feature_names=FLOW_SCHEMA.feature_names + ("protocol",),
    )
    intruder = _engine("tree", 0.9, schema=foreign)

    with pytest.raises(FeatureSchemaMismatch):
        registry.select_primary((intruder,))
    with pytest.raises(FeatureSchemaMismatch):
        registry.activate(intruder)

    assert registry.primary is current
    assert registry.primary.checkpoint.provenance.family == "logistic"


def test_rollback_restores_the_previous_engine() -> None:
    registry = EngineRegistry(FLOW_SCHEMA)
    first = _engine(
        "tgn",
        0.2,
        threshold=0.2,
        data_hash="fixture-hash-tgn",
        split_id="fixture-split-tgn",
    )
    second = _engine(
        "logistic",
        0.8,
        threshold=0.7,
        data_hash="fixture-hash-logistic",
        split_id="fixture-split-logistic",
    )
    registry.activate(first)
    with pytest.raises(NoEngineRegistered):
        registry.rollback()
    assert registry.primary is first

    registry.activate(second)
    restored = registry.rollback()

    assert restored is first
    assert registry.primary is first
    assert registry.previous is second
    provenance = restored.checkpoint.provenance
    assert provenance.name == "tgn_flow"
    assert provenance.version == "fixture.1"
    assert provenance.data_hash == "fixture-hash-tgn"
    assert provenance.split_id == "fixture-split-tgn"
    assert restored.checkpoint.threshold.value == 0.2
    assert restored.checkpoint.threshold.version == "fixture-threshold-tgn"
    assert restored.checkpoint.calibration.reference_id == "fixture-calibration-tgn"
    assert restored.checkpoint.calibration.split_id == "fixture-calibration-split-tgn"
    assert restored.checkpoint.calibration.claims_holdout is False
    assert restored.checkpoint.production_ready is False
    assert restored.checkpoint.holdout_result is False


def test_decision_uses_the_frozen_threshold_and_stays_unready() -> None:
    seen: dict[str, float] = {}

    def _dst_port(features: Mapping[str, float]) -> float:
        seen.clear()
        seen.update(features)
        return float(features["dst_port"])

    registry = EngineRegistry(FLOW_SCHEMA)
    logistic = _engine("logistic", 0.2, threshold=0.5, score_fn=_dst_port)
    tree = _engine("tree", 0.9, threshold=0.5, score_fn=_dst_port)
    registry.activate(logistic)
    registry.activate(tree)
    record = {name: 0.0 for name in FLOW_SCHEMA.feature_names}
    record["dst_port"] = 0.5
    record["protocol"] = 6.0

    on_threshold = registry.decide(record)
    record["dst_port"] = 0.49
    below = registry.decide(record)

    assert registry.primary is tree
    assert on_threshold.anomaly is True
    assert below.anomaly is False
    assert on_threshold.threshold is tree.checkpoint.threshold
    assert on_threshold.provenance is tree.checkpoint.provenance
    assert on_threshold.calibration is tree.checkpoint.calibration
    assert on_threshold.feature_schema is FLOW_SCHEMA
    assert on_threshold.production_ready is False
    assert on_threshold.holdout_result is False
    assert below.production_ready is False
    assert seen.keys() == set(FLOW_SCHEMA.feature_names)
    assert "protocol" not in seen
    with pytest.raises(FrozenInstanceError):
        tree.checkpoint.threshold.value = 0.1  # type: ignore[misc]
    with pytest.raises(FeatureSchemaMismatch):
        registry.decide({"dst_port": 0.5})


def test_provenance_requires_a_data_hash_or_split_id() -> None:
    with pytest.raises(ValueError, match="data hash or a split id"):
        Provenance(name="logistic_flow", version="fixture.1", family="logistic")

    hash_only = Provenance(
        name="logistic_flow",
        version="fixture.1",
        family="logistic",
        data_hash="fixture-hash-logistic",
    )
    split_only = Provenance(
        name="tree_flow",
        version="fixture.1",
        family="tree",
        split_id="fixture-split-tree",
    )
    assert hash_only.data_hash == "fixture-hash-logistic"
    assert hash_only.split_id is None
    assert split_only.split_id == "fixture-split-tree"
    assert split_only.data_hash is None


def test_calibration_reference_cannot_claim_a_holdout() -> None:
    with pytest.raises(ValueError, match="holdout"):
        CalibrationReference(
            reference_id="fixture-calibration",
            split_id="fixture-calibration-split",
            claims_holdout=True,
        )


def test_non_finite_engine_score_is_refused() -> None:
    registry = EngineRegistry(FLOW_SCHEMA)
    registry.activate(_engine("logistic", 0.2, score_fn=lambda _features: float("nan")))
    record = {name: 0.0 for name in FLOW_SCHEMA.feature_names}
    with pytest.raises(ValueError, match="finite"):
        registry.decide(record)
