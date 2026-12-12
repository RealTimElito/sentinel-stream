"""Swap detection engines without binding the caller to one model family.

Logistic regression, a tree, and the temporal graph network all pass through
the same checkpoint, score, and rollback path. Selection uses the fixture
validation score and the feature schema. The engine family is recorded on the
provenance and is not a selection key.

Checkpoints built here are fixtures. ``production_ready`` stays false, and
``holdout_result`` stays false. The fixture validation score orders candidates.
It is not a measured holdout.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Callable, Mapping, Protocol, Sequence

__all__ = [
    "CalibrationReference",
    "DetectionDecision",
    "DetectionEngine",
    "EngineCheckpoint",
    "EngineRegistry",
    "FeatureSchema",
    "FeatureSchemaMismatch",
    "FrozenThreshold",
    "NoEngineRegistered",
    "Provenance",
    "SwappableEngine",
]


class FeatureSchemaMismatch(ValueError):
    """The engine schema or the record does not match the active feature schema."""


class NoEngineRegistered(RuntimeError):
    """The registry has no engine for this operation."""


@dataclass(frozen=True)
class FeatureSchema:
    """Ordered feature contract an engine and a caller must share.

    ``schema_id`` is empty for fixture schemas that predate the versioned
    contract. A non-empty id also checks entropy kind, per-feature transforms,
    destination-port inclusion, and the missing-value policy. Reordering names,
    renaming a feature, changing log1p, or dropping ``dst_port`` changes the
    schema and is not compatible.
    """

    name: str
    version: str
    feature_names: tuple[str, ...]
    schema_id: str = ""
    entropy_kind: str = ""
    transforms: tuple[str, ...] = ()
    includes_destination_port: bool = False
    missing_value_policy: str = ""

    def __post_init__(self) -> None:
        if not self.name or not self.version:
            raise ValueError("feature schema needs a name and a version")
        if not self.feature_names:
            raise ValueError("feature schema needs at least one feature")
        if any(not name for name in self.feature_names):
            raise ValueError("feature names must be non-empty")
        if len(set(self.feature_names)) != len(self.feature_names):
            raise ValueError("feature names must be unique")
        if self.transforms and len(self.transforms) != len(self.feature_names):
            raise ValueError("transforms must align with feature names")
        if any(item not in {"log1p", "identity"} for item in self.transforms):
            raise ValueError("transforms must be log1p or identity")
        if not self.schema_id:
            return
        if not self.entropy_kind or not self.missing_value_policy:
            raise ValueError("a schema id requires an entropy kind and a missing-value policy")
        if len(self.transforms) != len(self.feature_names):
            raise ValueError("a schema id requires one transform per feature")
        port_present = "dst_port" in self.feature_names
        if self.includes_destination_port != port_present:
            raise ValueError("destination port flag does not match the feature list")

    def compatible_with(self, other: FeatureSchema) -> bool:
        """True when identity, order, transforms, entropy, and port policy match."""
        return (
            self.name == other.name
            and self.version == other.version
            and self.feature_names == other.feature_names
            and self.schema_id == other.schema_id
            and self.entropy_kind == other.entropy_kind
            and self.transforms == other.transforms
            and self.includes_destination_port == other.includes_destination_port
            and self.missing_value_policy == other.missing_value_policy
        )


@dataclass(frozen=True)
class Provenance:
    """Identity of an engine build and the data it was fit against.

    ``family`` records logistic, tree, tgn, or another label for audit.
    Callers do not branch on it. A data hash or a split id is required so
    the build can be traced. Both may be present.
    """

    name: str
    version: str
    family: str
    data_hash: str | None = None
    split_id: str | None = None

    def __post_init__(self) -> None:
        if not self.name or not self.version or not self.family:
            raise ValueError("provenance needs a name, version, and family")
        if not self.data_hash and not self.split_id:
            raise ValueError("provenance needs a data hash or a split id")


@dataclass(frozen=True)
class FrozenThreshold:
    """Decision cutoff fixed when the checkpoint was built."""

    value: float
    version: str

    def __post_init__(self) -> None:
        if not self.version:
            raise ValueError("threshold version is required")
        if not math.isfinite(self.value) or not 0.0 <= self.value <= 1.0:
            raise ValueError("threshold must be finite and inside [0, 1]")


@dataclass(frozen=True)
class CalibrationReference:
    """Pointer to the fixture split that froze the threshold.

    ``claims_holdout`` must stay false. This reference does not record a
    real holdout result.
    """

    reference_id: str
    split_id: str
    claims_holdout: bool = False

    def __post_init__(self) -> None:
        if not self.reference_id or not self.split_id:
            raise ValueError("calibration reference needs an id and a split id")
        if self.claims_holdout:
            raise ValueError("a calibration reference must not claim a holdout result")


@dataclass(frozen=True)
class EngineCheckpoint:
    """Fixture checkpoint. Production readiness is not stored and stays false."""

    provenance: Provenance
    feature_schema: FeatureSchema
    threshold: FrozenThreshold
    calibration: CalibrationReference
    fixture_validation_score: float

    def __post_init__(self) -> None:
        if not math.isfinite(self.fixture_validation_score):
            raise ValueError("fixture validation score must be finite")

    @property
    def production_ready(self) -> bool:
        """Fixtures stay unready. The flag is not stored, so it cannot be set."""
        return False

    @property
    def holdout_result(self) -> bool:
        """The fixture validation score is a selection key, not a holdout."""
        return False


@dataclass(frozen=True)
class DetectionDecision:
    """One decision from whichever engine is primary."""

    anomaly: bool
    score: float
    threshold: FrozenThreshold
    provenance: Provenance
    calibration: CalibrationReference
    feature_schema: FeatureSchema

    @property
    def production_ready(self) -> bool:
        return False

    @property
    def holdout_result(self) -> bool:
        return False


class DetectionEngine(Protocol):
    """Scoring surface shared by every engine family."""

    @property
    def checkpoint(self) -> EngineCheckpoint:
        """Fixture checkpoint bound to this engine."""
        ...

    def anomaly_score(self, features: Mapping[str, float]) -> float:
        """Return a finite score on the same scale as the frozen threshold."""
        ...


class SwappableEngine:
    """Wrap any score callable with one fixture checkpoint.

    The registry calls ``checkpoint`` and ``anomaly_score`` only. It does not
    inspect the callable, so a logistic model, a tree, and the TGN share this
    wrapper.
    """

    def __init__(
        self,
        checkpoint: EngineCheckpoint,
        score_fn: Callable[[Mapping[str, float]], float],
    ) -> None:
        self._checkpoint = checkpoint
        self._score_fn = score_fn

    @property
    def checkpoint(self) -> EngineCheckpoint:
        return self._checkpoint

    def anomaly_score(self, features: Mapping[str, float]) -> float:
        return float(self._score_fn(features))


def _selection_key(engine: DetectionEngine) -> tuple[float, str, str]:
    """Higher fixture score first. Family is omitted from the key."""
    provenance = engine.checkpoint.provenance
    return (
        -engine.checkpoint.fixture_validation_score,
        provenance.name,
        provenance.version,
    )


class EngineRegistry:
    """Active engine, the previous engine, and the schema both must match.

    ``select_primary`` ranks compatible candidates by fixture validation
    score, then by provenance name, then by provenance version. A stronger
    fixture score becomes primary whether or not its family is the TGN.
    An engine whose feature schema differs is refused, including when its
    fixture score is higher. ``rollback`` exchanges primary and previous and
    leaves each checkpoint's provenance, threshold, and calibration in place.
    """

    def __init__(self, required_schema: FeatureSchema) -> None:
        self.required_schema = required_schema
        self._primary: DetectionEngine | None = None
        self._previous: DetectionEngine | None = None

    @property
    def primary(self) -> DetectionEngine | None:
        return self._primary

    @property
    def previous(self) -> DetectionEngine | None:
        return self._previous

    def activate(self, engine: DetectionEngine) -> None:
        """Make ``engine`` primary and keep the displaced engine for rollback."""
        self._require_compatible(engine)
        self._previous = self._primary
        self._primary = engine

    def select_primary(self, candidates: Sequence[DetectionEngine]) -> DetectionEngine:
        """Choose the strongest compatible fixture engine and activate it.

        Every candidate is checked before the primary changes. One
        incompatible schema refuses the whole selection.
        """
        if not candidates:
            raise NoEngineRegistered("no candidate engines")
        for engine in candidates:
            self._require_compatible(engine)
        chosen = min(candidates, key=_selection_key)
        self.activate(chosen)
        return chosen

    def rollback(self) -> DetectionEngine:
        """Restore the previous engine. The displaced primary becomes previous."""
        if self._primary is None:
            raise NoEngineRegistered("no active engine")
        if self._previous is None:
            raise NoEngineRegistered("no previous engine")
        restored = self._previous
        self._previous = self._primary
        self._primary = restored
        return restored

    def decide(self, features: Mapping[str, float]) -> DetectionDecision:
        """Score with the primary engine and apply its frozen threshold.

        The engine receives only the schema fields, in schema order. A missing
        schema field is refused. Fields outside the schema are dropped.
        A score greater than or equal to the frozen threshold is an anomaly.
        """
        if self._primary is None:
            raise NoEngineRegistered("no active engine")
        checkpoint = self._primary.checkpoint
        if not checkpoint.feature_schema.compatible_with(self.required_schema):
            schema = checkpoint.feature_schema
            required = self.required_schema
            raise FeatureSchemaMismatch(
                f"{checkpoint.provenance.name} uses {schema.name} {schema.version} "
                f"schema {schema.schema_id or 'unspecified'}; "
                f"registry requires {required.name} {required.version} "
                f"schema {required.schema_id or 'unspecified'}"
            )
        ordered = _schema_values(checkpoint.feature_schema, features)
        score = float(self._primary.anomaly_score(ordered))
        if not math.isfinite(score):
            raise ValueError("engine score must be finite")
        return DetectionDecision(
            anomaly=score >= checkpoint.threshold.value,
            score=score,
            threshold=checkpoint.threshold,
            provenance=checkpoint.provenance,
            calibration=checkpoint.calibration,
            feature_schema=checkpoint.feature_schema,
        )

    def _require_compatible(self, engine: DetectionEngine) -> None:
        schema = engine.checkpoint.feature_schema
        if schema.compatible_with(self.required_schema):
            return
        name = engine.checkpoint.provenance.name
        required = self.required_schema
        raise FeatureSchemaMismatch(
            f"{name} uses {schema.name} {schema.version}; "
            f"registry requires {required.name} {required.version}"
        )


def _schema_values(
    schema: FeatureSchema,
    features: Mapping[str, float],
) -> dict[str, float]:
    missing = [name for name in schema.feature_names if name not in features]
    if missing:
        joined = ", ".join(missing)
        raise FeatureSchemaMismatch(f"record is missing features: {joined}")
    return {name: float(features[name]) for name in schema.feature_names}
