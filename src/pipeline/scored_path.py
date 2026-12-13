"""Replay one fixture through Redis, model inference, commit, and ACK.

At ``141253a481b09b12025499ff2ff98fef8489e2e2`` this connection is missing.

``ReleaseOrchestrator.consume`` in ``src/pipeline/orchestrator.py`` builds
``DurableConsumer`` and calls ``DurableConsumer.poll``. ``DurableConsumer.handle``
in ``src/processing/consumer.py`` calls ``ResultStore.commit`` and then
``RedisBuffer.acknowledge_result``. That method has no call to
``InferenceService.predict``. Its only hook is ``after_commit``, and that hook
runs after the PostgreSQL insert.

``InferenceService.process_redis_stream`` in ``src/inference/api.py`` reads
Redis fields ``src_ip``, ``dst_ip``, ``src_port``, ``dst_port``, ``protocol``,
``timestamp``, and ``packet_size``. ``ReleaseOrchestrator.publish_events``
writes ``event_json`` only. Those packet fields are not on the durable
message. ``process_redis_stream`` also acknowledges without
``ResultStore.commit``. Nothing maps durable ``event_timestamp`` onto the
``timestamp`` field ``InferenceService.predict`` requires and then calls
``predict`` before ``ResultStore.commit``.

This module is that connection. It is a fixture path. A production-ready
checkpoint is refused. The score is not a detection-quality result.

The production-profile worker in ``src.pipeline.worker`` uses the same
order (predict, PostgreSQL commit, Redis ACK). It refuses this fixture
checkpoint before ``predict``. ``production_ready`` stays false here.
"""

from __future__ import annotations

import json
import time
from decimal import Decimal
from pathlib import Path
from typing import Any, Callable, Mapping, cast

from src.inference.api import InferenceService
from src.ml.graph_construction import aggregate_flows_by_time_window
from src.pipeline.orchestrator import ReleaseOrchestrator
from src.processing.persist import ResultStore

FIXTURE_LABEL = "fixture"
SCORE_CLASS = "demo"
CANDIDATE_SHA = "141253a481b09b12025499ff2ff98fef8489e2e2"


class PathInterrupt(Exception):
    """Stop after the durable insert and before Redis ACK.

    An ``after_commit`` hook raises this. ``partial`` is attached by
    ``run_scored_replay`` before the exception leaves that function.
    """

    def __init__(self, message: str = "stopped after commit and before ack") -> None:
        super().__init__(message)
        self.partial: dict[str, Any] | None = None


def write_fixture_inference_config(directory: Path, model_path: Path) -> Path:
    """Write a CPU config with Redis disabled.

    The file is a fixture configuration. It does not mark the checkpoint
    production-ready.
    """
    directory.mkdir(parents=True, exist_ok=True)
    config_path = directory / "inference_config.yaml"
    quoted = str(model_path).replace('"', "")
    config_path.write_text(
        "\n".join(
            [
                "server:",
                '  host: "127.0.0.1"',
                "  port: 18080",
                '  log_level: "warning"',
                "redis:",
                "  enabled: false",
                '  host: "127.0.0.1"',
                "  port: 16379",
                '  stream_name: "network_flows"',
                '  consumer_group: "inference_workers"',
                "  batch_size: 10",
                "  block_time: 100",
                "model:",
                f'  path: "{quoted}"',
                '  device: "cpu"',
                "  threshold: 0.5",
                "explainability:",
                "  enable_shap: false",
                "",
            ]
        ),
        encoding="utf-8",
    )
    return config_path


def load_fixture_service(config_path: Path) -> InferenceService:
    """Load a CPU service. Redis inside the service stays off.

    The durable path uses the orchestrator client. This loader refuses a
    service that opened its own Redis client or selected a non-CPU device.
    """
    service = InferenceService(config_path=str(config_path))
    if service.redis_buffer is not None:
        raise RuntimeError("fixture inference service refused its own Redis client")
    if str(service.device) != "cpu":
        raise RuntimeError(f"fixture inference device is {service.device}, expected cpu")
    return service


def write_distinct_flow_fixture(
    source: Path,
    destination: Path,
    *,
    copies_of_primary: int = 2,
    include_distinct_flow: bool = True,
    include_publisher_duplicate: bool = True,
    sensor_id: str = "sensor-w08-path",
) -> dict[str, Any]:
    """Write a synthetic JSONL derived from the one data row in ``source``.

    The written file is a fixture. It is not a capture and not a holdout.
    """
    if copies_of_primary < 1:
        raise ValueError("copies_of_primary must be at least 1")
    header, base = _source_record(source)
    if header.get("input_class") != "synthetic_fixture":
        raise ValueError("source fixture input_class must be synthetic_fixture")
    written_header = dict(header)
    written_header["fixture_id"] = "w08-path-fix-distinct-flows"
    written_header["sensor_id"] = sensor_id
    written_header["input_class"] = "synthetic_fixture"
    origin = Decimal(str(base["event_timestamp"]))
    primary_port = int(base["dst_port"])
    records: list[dict[str, Any]] = []
    for index in range(copies_of_primary):
        records.append(
            _copy_record(
                base,
                record_id=f"w08-path-a-{index + 1}",
                event_timestamp=_offset_timestamp(origin, index),
                dst_port=primary_port,
            )
        )
    distinct_flows = 1
    if include_distinct_flow:
        other_port = primary_port + 1 if primary_port < 65535 else primary_port - 1
        records.append(
            _copy_record(
                base,
                record_id="w08-path-b-1",
                event_timestamp=_offset_timestamp(origin, 0),
                dst_port=other_port,
            )
        )
        distinct_flows = 2
    publisher_duplicate_lines = 0
    if include_publisher_duplicate:
        records.append(dict(records[0]))
        publisher_duplicate_lines = 1
    lines = [json.dumps(written_header, separators=(",", ":"))]
    lines.extend(json.dumps(record, separators=(",", ":"), sort_keys=True) for record in records)
    destination.parent.mkdir(parents=True, exist_ok=True)
    destination.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return {
        "fixture": True,
        "checkpoint_label": FIXTURE_LABEL,
        "production_ready": False,
        "input_class": "synthetic_fixture",
        "sensor_id": sensor_id,
        "source_data_records": len(records),
        "primary_copies": copies_of_primary,
        "distinct_flows_written": distinct_flows,
        "publisher_duplicate_lines": publisher_duplicate_lines,
        "path": str(destination),
    }


def run_scored_replay(
    orchestrator: ReleaseOrchestrator,
    fixture_path: Path,
    service: InferenceService,
    *,
    republish_first: bool = False,
    after_commit: Callable[[Mapping[str, Any]], None] | None = None,
) -> dict[str, Any]:
    """Normalize, publish, score the Redis batch, commit, then ACK.

    ``InferenceService.predict`` runs inside the first ``ResultStore.commit``
    of the batch, before that insert. A later row in the same batch does not
    call the model again. ``republish_first`` writes the first normalized
    event to Redis a second time so the durable identity dedup is visible.
    """
    if service.production_ready:
        raise RuntimeError("fixture path refuses a production-ready checkpoint")
    if str(service.device) != "cpu":
        raise RuntimeError(f"fixture path refuses device {service.device}")
    path_started = time.perf_counter()
    snapshot = orchestrator.normalize(fixture_path)
    normalize_done = time.perf_counter()
    events = list(snapshot["events"])
    if not events:
        raise RuntimeError("fixture normalized to zero events")
    orchestrator.record_upstream(snapshot)
    message_ids = list(orchestrator.publish_events(events))
    if republish_first:
        message_ids.extend(orchestrator.publish_events([events[0]]))
    published = time.perf_counter()
    flows = _flows_from_redis(orchestrator)
    if len(flows) != len(message_ids):
        raise RuntimeError(
            f"redis returned {len(flows)} event bodies for {len(message_ids)} writes"
        )
    gate = _InferBeforeCommit(orchestrator.store, service, flows)
    hook = service.model.register_forward_hook(gate.count_forward)
    orchestrator.store = cast(ResultStore, gate)
    interrupted: PathInterrupt | None = None
    outcomes: list[Any] = []
    try:
        try:
            outcomes = orchestrator.consume(after_commit=after_commit, count=len(message_ids))
        except PathInterrupt as exc:
            interrupted = exc
    finally:
        hook.remove()
        orchestrator.store = gate.inner
    finished = time.perf_counter()
    result = _result(
        orchestrator=orchestrator,
        snapshot=snapshot,
        service=service,
        flows=flows,
        gate=gate,
        outcomes=outcomes,
        redis_messages=len(message_ids),
        republish_first=republish_first,
        timings={
            "normalize_seconds": normalize_done - path_started,
            "publish_seconds": published - normalize_done,
            "queue_lag_seconds": finished - published,
            "full_path_seconds": finished - path_started,
        },
    )
    if interrupted is not None:
        interrupted.partial = result
        raise interrupted
    if not gate.scored:
        raise RuntimeError("durable commit completed without InferenceService.predict")
    return result


def resume_scored_pending(
    orchestrator: ReleaseOrchestrator,
    service: InferenceService,
) -> dict[str, Any]:
    """Score any not-yet-committed Redis entries, then commit and ACK them.

    Entries that already have a durable row are acknowledged as duplicates
    and do not call the model. The next new row calls ``predict`` before its
    insert. This does not publish and does not open a capture.
    """
    if service.production_ready:
        raise RuntimeError("fixture resume refuses a production-ready checkpoint")
    flows = _flows_from_redis(orchestrator)
    if not flows:
        raise RuntimeError("resume found an empty durable stream")
    gate = _InferBeforeCommit(orchestrator.store, service, flows)
    hook = service.model.register_forward_hook(gate.count_forward)
    orchestrator.store = cast(ResultStore, gate)
    try:
        outcomes = orchestrator.consume(count=len(flows))
    finally:
        hook.remove()
        orchestrator.store = gate.inner
    return {
        "fixture": True,
        "checkpoint_label": FIXTURE_LABEL,
        "production_ready": False,
        "score_class": SCORE_CLASS,
        "detection_quality_result": False,
        "model_calls": gate.model_calls,
        "predict_calls": gate.predict_calls,
        "scored_before_insert": gate.scored and gate.rows_before_inference is not None,
        "rows_before_inference": gate.rows_before_inference,
        "postgresql_rows": orchestrator.event_count(),
        "pending": orchestrator.pending_count(),
        "outcomes": [_outcome_row(item) for item in outcomes],
        "acked": sum(1 for item in outcomes if item.acked),
        "durable_deduplicated": sum(1 for item in outcomes if item.disposition == "duplicate"),
        "committed_outcomes": sum(1 for item in outcomes if item.disposition == "committed"),
    }


class _InferBeforeCommit:
    """Delegate to ResultStore, and score the Redis batch on the first insert."""

    def __init__(
        self,
        inner: ResultStore,
        service: InferenceService,
        flows: list[dict[str, Any]],
    ) -> None:
        self.inner = inner
        self._service = service
        self._flows = flows
        self.model_calls = 0
        self.predict_calls = 0
        self.aggregated_flows = 0
        self.scored = False
        self.rows_before_inference: int | None = None
        self.inference_seconds: float | None = None

    def count_forward(self, _module: Any, _inputs: Any, _output: Any) -> None:
        self.model_calls += 1

    def commit(self, parsed: Any, stream_id: str) -> bool:
        self._score_once()
        return self.inner.commit(parsed, stream_id)

    def _score_once(self) -> None:
        if self.scored:
            return
        if self._service.production_ready:
            raise RuntimeError("fixture path refuses a production-ready checkpoint")
        aggregated = aggregate_flows_by_time_window(self._flows)
        self.aggregated_flows = len(aggregated)
        self.rows_before_inference = self.inner.count_table("durable_events")
        started = time.perf_counter()
        prediction = self._service.predict(self._flows)
        self.inference_seconds = time.perf_counter() - started
        self.predict_calls += 1
        if self.model_calls < 1:
            raise RuntimeError("InferenceService.predict did not call the model")
        score = prediction.get("anomaly_score")
        if isinstance(score, bool) or not isinstance(score, float):
            raise RuntimeError("predict did not return a float anomaly_score")
        if not 0.0 <= score <= 1.0:
            raise RuntimeError("anomaly_score is outside 0..1")
        self.scored = True

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


def _result(
    *,
    orchestrator: ReleaseOrchestrator,
    snapshot: Mapping[str, Any],
    service: InferenceService,
    flows: list[dict[str, Any]],
    gate: _InferBeforeCommit,
    outcomes: list[Any],
    redis_messages: int,
    republish_first: bool,
    timings: Mapping[str, float],
) -> dict[str, Any]:
    counters = _single_counter(snapshot)
    identities = {_flow_identity(flow) for flow in flows}
    committed = sum(1 for item in outcomes if item.disposition == "committed")
    duplicated = sum(1 for item in outcomes if item.disposition == "duplicate")
    acked = sum(1 for item in outcomes if item.acked)
    rows = orchestrator.event_count()
    pending = orchestrator.pending_count()
    return {
        "fixture": True,
        "checkpoint_label": FIXTURE_LABEL,
        "candidate_sha_without_this_path": CANDIDATE_SHA,
        "production_ready": bool(service.production_ready),
        "readiness_reason": service.readiness_reason,
        "score_class": SCORE_CLASS,
        "detection_quality_result": False,
        "score_recorded_as_release": False,
        "device": str(service.device),
        "republish_first": republish_first,
        "timings": dict(timings),
        "model_calls": gate.model_calls,
        "predict_calls": gate.predict_calls,
        "inference_seconds": gate.inference_seconds,
        "rows_before_inference": gate.rows_before_inference,
        "scored_before_insert": bool(gate.scored and gate.rows_before_inference == 0),
        "counts": {
            "source_records_seen": int(counters["source_records_seen"]),
            "accepted": int(counters["accepts"]),
            "rejected": int(counters["rejects"]),
            "publisher_deduplicated": int(counters["duplicates_collapsed"]),
            "dropped": int(counters["drops"]),
            "backpressure": int(counters["backpressure"]),
            "normalized_events": len(snapshot["events"]),
            "redis_messages": redis_messages,
            "inference_input_records": len(flows),
            "distinct_flow_identities": len(identities),
            "aggregated_flows": gate.aggregated_flows,
            "model_calls": gate.model_calls,
            "predict_calls": gate.predict_calls,
            "postgresql_rows": rows,
            "durable_deduplicated": duplicated,
            "committed_outcomes": committed,
            "acked": acked,
            "pending": pending,
        },
        "stages": _stages(
            source=int(counters["source_records_seen"]),
            accepted=int(counters["accepts"]),
            publisher_deduplicated=int(counters["duplicates_collapsed"]),
            rejected=int(counters["rejects"]),
            dropped=int(counters["drops"]),
            redis_messages=redis_messages,
            inference_input=len(flows),
            aggregated=gate.aggregated_flows,
            model_calls=gate.model_calls,
            rows=rows,
            acked=acked,
            pending=pending,
            durable_deduplicated=duplicated,
        ),
        "outcomes": [_outcome_row(item) for item in outcomes],
        "aggregated_flow_identities": sorted(
            _aggregated_identity(flow) for flow in aggregate_flows_by_time_window(flows)
        ),
    }


def _stages(**values: int) -> list[dict[str, Any]]:
    order = (
        ("replay_source", "source", "records"),
        ("normalization_accepted", "accepted", "records"),
        ("publisher_deduplicated", "publisher_deduplicated", "records"),
        ("normalization_rejected", "rejected", "records"),
        ("normalization_dropped", "dropped", "records"),
        ("redis_xadd", "redis_messages", "records"),
        ("inference_input", "inference_input", "records"),
        ("aggregated_flows", "aggregated", "flows"),
        ("model_forward", "model_calls", "calls"),
        ("postgresql_rows", "rows", "rows"),
        ("durable_deduplicated", "durable_deduplicated", "records"),
        ("redis_ack", "acked", "records"),
        ("pending", "pending", "records"),
    )
    return [{"stage": name, "count": values[key], "unit": unit} for name, key, unit in order]


def _outcome_row(item: Any) -> dict[str, Any]:
    return {
        "stream_id": item.stream_id,
        "disposition": item.disposition,
        "identity_id": item.identity_id,
        "acked": item.acked,
    }


def _single_counter(snapshot: Mapping[str, Any]) -> Mapping[str, Any]:
    counters = snapshot.get("counters")
    if not isinstance(counters, Mapping) or len(counters) != 1:
        raise RuntimeError("fixture snapshot must carry one sensor counter")
    row = next(iter(counters.values()))
    if not isinstance(row, Mapping):
        raise RuntimeError("fixture counter is not an object")
    return row


def flows_from_durable_stream(orchestrator: ReleaseOrchestrator) -> list[dict[str, Any]]:
    """Read durable ``event_json`` bodies as the dicts the scorer accepts."""
    return _flows_from_redis(orchestrator)


def _flows_from_redis(orchestrator: ReleaseOrchestrator) -> list[dict[str, Any]]:
    client = orchestrator.buffer.redis_client
    if client is None:
        raise RuntimeError("redis client is not connected")
    rows: Any = client.xrange(orchestrator.buffer.stream_name, "-", "+")
    flows: list[dict[str, Any]] = []
    for _stream_id, fields in rows:
        decoded = {_decode(key): _decode(value) for key, value in dict(fields).items()}
        raw = decoded.get("event_json")
        if not isinstance(raw, str):
            raise RuntimeError("durable stream entry is missing event_json")
        event = json.loads(raw)
        if not isinstance(event, dict):
            raise RuntimeError("event_json is not an object")
        flows.append(_event_to_flow(event))
    return flows


def _event_to_flow(event: Mapping[str, Any]) -> dict[str, Any]:
    """Map a durable event onto the dict ``InferenceService.predict`` accepts.

    The durable body has ``event_timestamp``. ``predict`` and
    ``aggregate_flows_by_time_window`` require ``timestamp`` and ``size``.
    """
    raw_size = event.get("packet_size")
    size = int(raw_size) if raw_size is not None else 0
    return {
        "src_ip": str(event["src_ip"]),
        "dst_ip": str(event["dst_ip"]),
        "src_port": int(event["src_port"]),
        "dst_port": int(event["dst_port"]),
        "protocol": int(event["protocol"]),
        "timestamp": float(event["event_timestamp"]),
        "packet_size": size,
        "size": size,
        "event_id": str(event["event_id"]),
    }


def _flow_identity(flow: Mapping[str, Any]) -> tuple[str, str, int, int, int]:
    return (
        str(flow["src_ip"]),
        str(flow["dst_ip"]),
        int(flow["src_port"]),
        int(flow["dst_port"]),
        int(flow["protocol"]),
    )


def _aggregated_identity(flow: Mapping[str, Any]) -> str:
    identity = _flow_identity(flow)
    return "|".join(str(part) for part in identity)


def _decode(value: Any) -> Any:
    if isinstance(value, bytes):
        return value.decode()
    return value


def _source_record(source: Path) -> tuple[dict[str, Any], dict[str, Any]]:
    header: dict[str, Any] | None = None
    base: dict[str, Any] | None = None
    for raw in source.read_text(encoding="utf-8").splitlines():
        if not raw.strip():
            continue
        row = json.loads(raw)
        if not isinstance(row, dict):
            raise ValueError("fixture line is not an object")
        if header is None:
            header = row
            continue
        if "src_ip" in row and base is None:
            base = row
    if header is None or base is None:
        raise ValueError(f"{source} has no header and data record")
    return header, base


def _copy_record(
    base: Mapping[str, Any],
    *,
    record_id: str,
    event_timestamp: str,
    dst_port: int,
) -> dict[str, Any]:
    record = dict(base)
    record["record_id"] = record_id
    record["event_timestamp"] = event_timestamp
    record["dst_port"] = dst_port
    return record


def _offset_timestamp(origin: Decimal, index: int) -> str:
    stamped = origin + (Decimal(index) * Decimal("0.05"))
    text = format(stamped, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text
