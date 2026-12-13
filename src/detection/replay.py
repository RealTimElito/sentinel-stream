"""Score a contract engine inside the durable replay commit.

The path is the existing one: normalize a synthetic fixture, publish to Redis,
score inside the first PostgreSQL insert, then ACK. A schema mismatch is
raised before that publish and before any score. The checkpoint stays unready.
"""

from __future__ import annotations

import time
from pathlib import Path
from typing import Any, Mapping, Sequence, cast

from src.detection.contract import FeatureContract, LivePacket
from src.detection.engine import DetectionEngine, FeatureSchemaMismatch
from src.detection.runtime import ContractScorer
from src.ml.cicids2017 import assert_no_machine_paths
from src.pipeline.orchestrator import ReleaseOrchestrator
from src.pipeline.scored_path import flows_from_durable_stream
from src.processing.persist import ResultStore


def run_contract_scored_replay(
    orchestrator: ReleaseOrchestrator,
    fixture_path: Path,
    engine: DetectionEngine,
    contract: FeatureContract,
) -> dict[str, Any]:
    """Publish, score inside commit, and return path counts. Mismatch: no score."""
    scorer = ContractScorer(engine, contract)
    if scorer.checkpoint.production_ready:
        raise RuntimeError("contract replay refuses a production-ready checkpoint")
    path_started = time.perf_counter()
    snapshot = orchestrator.normalize(fixture_path)
    normalize_done = time.perf_counter()
    events = list(snapshot["events"])
    if not events:
        raise RuntimeError("fixture normalized to zero events")
    orchestrator.record_upstream(snapshot)
    message_ids = list(orchestrator.publish_events(events))
    published = time.perf_counter()
    flows = flows_from_durable_stream(orchestrator)
    if len(flows) != len(message_ids):
        raise RuntimeError(
            f"redis returned {len(flows)} event bodies for {len(message_ids)} writes"
        )
    gate = _ContractBeforeCommit(orchestrator.store, scorer, flows)
    orchestrator.store = cast(ResultStore, gate)
    try:
        outcomes = orchestrator.consume(count=len(message_ids))
    finally:
        orchestrator.store = gate.inner
    finished = time.perf_counter()
    if not gate.scored:
        raise RuntimeError("durable commit completed without a contract score")
    counters = _single_counter(snapshot)
    alerts = sum(1 for decision in gate.decisions if decision.anomaly)
    result = {
        "fixture": True,
        "production_ready": False,
        "detection_quality_result": False,
        "score_class": "development_contract",
        "schema_id": scorer.schema.schema_id,
        "feature_names": list(scorer.schema.feature_names),
        "entropy_kind": scorer.schema.entropy_kind,
        "includes_destination_port": scorer.schema.includes_destination_port,
        "family": scorer.checkpoint.provenance.family,
        "threshold": scorer.checkpoint.threshold.value,
        "threshold_version": scorer.checkpoint.threshold.version,
        "calibration_split_id": scorer.checkpoint.calibration.split_id,
        "events_in": int(counters["source_records_seen"]),
        "scores_out": [float(decision.score) for decision in gate.decisions],
        "alerts": alerts,
        "closed_flows": len(gate.decisions),
        "rejected_flows": gate.rejected_flows,
        "score_calls": scorer.score_calls,
        "inference_seconds": gate.inference_seconds,
        "scored_before_insert": bool(gate.scored and gate.rows_before_inference == 0),
        "rows_before_inference": gate.rows_before_inference,
        "drops": int(counters["drops"]),
        "rejected_events": int(counters["rejects"]),
        "redis_messages": len(message_ids),
        "postgresql_rows": orchestrator.event_count(),
        "acked": sum(1 for item in outcomes if item.acked),
        "pending": orchestrator.pending_count(),
        "timings": {
            "normalize_seconds": normalize_done - path_started,
            "publish_seconds": published - normalize_done,
            "queue_lag_seconds": finished - published,
            "full_path_seconds": finished - path_started,
        },
    }
    assert_no_machine_paths(result)
    return result


def rejection_record(engine: DetectionEngine, contract: FeatureContract) -> dict[str, Any]:
    """Load-time refusal. The score function is not called."""
    try:
        ContractScorer(engine, contract)
    except FeatureSchemaMismatch as exc:
        return {
            "rejected_before_score": True,
            "production_ready": False,
            "error": str(exc),
            "schema_id": engine.checkpoint.feature_schema.schema_id,
            "runtime_schema_id": contract.schema_id,
        }
    raise RuntimeError("incompatible checkpoint was accepted")


class _ContractBeforeCommit:
    """Score closed flows on the first insert, then delegate the commit."""

    def __init__(
        self,
        inner: ResultStore,
        scorer: ContractScorer,
        flows: Sequence[Mapping[str, Any]],
    ) -> None:
        self.inner = inner
        self._scorer = scorer
        self._flows = list(flows)
        self.decisions: list[Any] = []
        self.rejected_flows = 0
        self.scored = False
        self.rows_before_inference: int | None = None
        self.inference_seconds: float | None = None

    def commit(self, parsed: Any, stream_id: str) -> bool:
        self._score_once()
        return self.inner.commit(parsed, stream_id)

    def _score_once(self) -> None:
        if self.scored:
            return
        if self._scorer.checkpoint.production_ready:
            raise RuntimeError("contract replay refuses a production-ready checkpoint")
        self.rows_before_inference = self.inner.count_table("durable_events")
        started = time.perf_counter()
        packets = [_packet(flow) for flow in self._flows]
        decisions = self._scorer.predict_packets(packets)
        self.inference_seconds = time.perf_counter() - started
        if not decisions:
            raise RuntimeError("contract replay closed zero flows")
        self.decisions = decisions
        self.scored = True

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


def _packet(flow: Mapping[str, Any]) -> LivePacket:
    return LivePacket(
        timestamp_seconds=float(flow["timestamp"]),
        size_bytes=float(flow["size"]),
        src_ip=str(flow["src_ip"]),
        dst_ip=str(flow["dst_ip"]),
        src_port=int(flow["src_port"]),
        dst_port=int(flow["dst_port"]),
        protocol=int(flow["protocol"]),
    )


def _single_counter(snapshot: Mapping[str, Any]) -> Mapping[str, Any]:
    counters = snapshot.get("counters")
    if not isinstance(counters, Mapping) or len(counters) != 1:
        raise RuntimeError("fixture snapshot must carry one sensor counter")
    row = next(iter(counters.values()))
    if not isinstance(row, Mapping):
        raise RuntimeError("fixture counter is not an object")
    return row
