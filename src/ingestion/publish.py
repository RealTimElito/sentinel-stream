"""In-process publisher for sentinel.event.v1.

The v1 event stays in this bounded queue. ``RedisBuffer.add_packet`` can be
called as an optional beta mirror when the caller passes a buffer, because
that existing function cannot store schema, identity, provenance, or evidence
fields. This module does not open Redis and does not modify redis_buffer.py.
"""

from __future__ import annotations

import logging
from dataclasses import asdict, dataclass
from typing import Any, Optional

from .capture import PacketMetadata
from .provenance import (
    ALLOWED_EVENT_KEYS,
    ALLOWED_INPUT_CLASSES,
    FEATURE_NAMES,
    IngestReject,
    SCHEMA_VERSION,
    compute_event_id,
)

logger = logging.getLogger(__name__)

_REQUIRED_FIELDS = (
    "schema_version",
    "event_id",
    "source_id",
    "sensor_id",
    "event_timestamp",
    "ingest_timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "provenance",
    "evidence_ref",
    "adapter_record_id",
)


@dataclass
class SensorCounters:
    """Per-sensor accounting. Durable commits and quarantine belong to W04."""

    source_records_seen: int = 0
    accepts: int = 0
    rejects: int = 0
    queue_accepts: int = 0
    drops: int = 0
    backpressure: int = 0
    duplicates_collapsed: int = 0
    durable_commits: int = 0
    quarantine: int = 0
    beta_mirror_writes: int = 0
    beta_mirror_skipped: int = 0
    beta_mirror_failures: int = 0

    def unexplained_loss(self) -> int:
        accounted = self.accepts + self.rejects + self.duplicates_collapsed
        return self.source_records_seen - accounted


class Publisher:
    """Bounded replay queue with per-sensor counters.

    ``accounting="live"`` rejects every record and does not open an interface.
    Fixture ingest uses ``accounting="replay"``. The two ledgers are separate.
    """

    def __init__(
        self,
        max_queue_size: int = 1000,
        accounting: str = "replay",
        beta_buffer: Any = None,
    ):
        if accounting not in {"replay", "live"}:
            raise ValueError("accounting must be 'replay' or 'live'")
        if max_queue_size < 0:
            raise ValueError("max_queue_size must be >= 0")
        self.max_queue_size = max_queue_size
        self.accounting = accounting
        self.beta_buffer = beta_buffer
        self._queue: list[dict[str, Any]] = []
        self._replay_counters: dict[str, SensorCounters] = {}
        self._live_counters: dict[str, SensorCounters] = {}
        self._seen_ids: dict[str, set[str]] = {}
        self._reject_reasons: list[dict[str, str]] = []

    def observe_reject(self, sensor_id: Optional[str], reason: str) -> None:
        key = sensor_id if isinstance(sensor_id, str) and sensor_id else "_unattributed"
        counters = self._counters_for(key)
        counters.source_records_seen += 1
        counters.rejects += 1
        self._reject_reasons.append({"sensor_id": key, "reason": reason})

    def submit(self, event: dict[str, Any]) -> bool:
        """Queue one event, or count a reject, duplicate, or capacity drop."""
        if self.accounting == "live":
            sensor = event.get("sensor_id") if isinstance(event, dict) else None
            self.observe_reject(
                sensor if isinstance(sensor, str) else None,
                "live_capture_not_authorized",
            )
            return False
        try:
            self._validate(event)
        except IngestReject as exc:
            sensor = event.get("sensor_id") if isinstance(event, dict) else None
            self.observe_reject(
                exc.sensor_id or (sensor if isinstance(sensor, str) else None), exc.reason
            )
            return False

        sensor_id = event["sensor_id"]
        counters = self._counters_for(sensor_id)
        counters.source_records_seen += 1
        event_id = event["event_id"]
        seen = self._seen_ids.setdefault(sensor_id, set())
        if event_id in seen:
            counters.duplicates_collapsed += 1
            return False
        seen.add(event_id)
        if len(self._queue) >= self.max_queue_size:
            counters.accepts += 1
            counters.drops += 1
            counters.backpressure += 1
            return False
        self._queue.append(event)
        counters.accepts += 1
        counters.queue_accepts += 1
        self._mirror_beta(event, counters)
        return True

    def snapshot(self) -> dict[str, Any]:
        bucket = self._active_counters()
        return {
            "accounting": self.accounting,
            "max_queue_size": self.max_queue_size,
            "events": list(self._queue),
            "counters": {sensor_id: asdict(counter) for sensor_id, counter in bucket.items()},
            "unexplained_loss": {
                sensor_id: counter.unexplained_loss() for sensor_id, counter in bucket.items()
            },
            "reject_reasons": list(self._reject_reasons),
            "replay_sensor_ids": sorted(self._replay_counters),
            "live_sensor_ids": sorted(self._live_counters),
        }

    def assert_invariants(self) -> None:
        for sensor_id, counter in self._active_counters().items():
            if counter.unexplained_loss() != 0:
                raise AssertionError(
                    f"unexplained loss for {sensor_id}: {counter.unexplained_loss()}"
                )
            if counter.accepts != counter.queue_accepts + counter.drops:
                raise AssertionError(f"queue accounting mismatch for {sensor_id}")
            if counter.drops != counter.backpressure:
                raise AssertionError(f"backpressure was not counted for every drop on {sensor_id}")
            if counter.durable_commits != 0 or counter.quarantine != 0:
                raise AssertionError("durable commits and quarantine are outside this publisher")

    def _active_counters(self) -> dict[str, SensorCounters]:
        if self.accounting == "replay":
            return self._replay_counters
        return self._live_counters

    def _counters_for(self, sensor_id: str) -> SensorCounters:
        bucket = self._active_counters()
        if sensor_id not in bucket:
            bucket[sensor_id] = SensorCounters()
        return bucket[sensor_id]

    def _validate(self, event: dict[str, Any]) -> None:
        if not isinstance(event, dict):
            raise IngestReject("record_not_object")
        self._reject_forbidden(event)
        missing = [name for name in _REQUIRED_FIELDS if name not in event]
        if missing:
            raise IngestReject("missing_" + missing[0])
        unexpected = set(event) - ALLOWED_EVENT_KEYS
        if unexpected:
            raise IngestReject("unexpected_event_field")
        if event["schema_version"] != SCHEMA_VERSION:
            raise IngestReject("unexpected_schema_version")
        sensor_id = event["sensor_id"]
        if not isinstance(sensor_id, str) or sensor_id.strip() == "":
            raise IngestReject("invalid_sensor_id")
        for name in (
            "source_id",
            "evidence_ref",
            "adapter_record_id",
            "event_timestamp",
            "ingest_timestamp",
        ):
            value = event[name]
            if (
                not isinstance(value, str)
                or value.strip() == ""
                or any(ch in value for ch in "\n\r\x00")
            ):
                raise IngestReject("invalid_" + name)
        for name in ("src_port", "dst_port", "protocol"):
            value = event[name]
            if isinstance(value, bool) or not isinstance(value, int):
                raise IngestReject("invalid_" + name)
        if "packet_size" in event and (
            isinstance(event["packet_size"], bool) or not isinstance(event["packet_size"], int)
        ):
            raise IngestReject("invalid_packet_size")
        if "tcp_flags" in event and (
            isinstance(event["tcp_flags"], bool) or not isinstance(event["tcp_flags"], int)
        ):
            raise IngestReject("invalid_tcp_flags")
        provenance = event["provenance"]
        if not isinstance(provenance, dict):
            raise IngestReject("invalid_provenance")
        if set(provenance) != {"adapter_name", "adapter_version", "input_class", "timestamp_basis"}:
            raise IngestReject("invalid_provenance")
        if provenance["input_class"] not in ALLOWED_INPUT_CLASSES:
            raise IngestReject("rejected_input_class")
        features = event.get("features")
        if features is not None:
            if not isinstance(features, dict):
                raise IngestReject("invalid_feature_type")
            if "feature_version" not in features:
                raise IngestReject("missing_feature_version")
            extra = set(features) - FEATURE_NAMES - {"feature_version"}
            if extra:
                raise IngestReject("unexpected_feature")
        expected = compute_event_id(
            sensor_id=sensor_id,
            source_id=event["source_id"],
            event_timestamp=event["event_timestamp"],
            src_ip=event["src_ip"],
            dst_ip=event["dst_ip"],
            src_port=event["src_port"],
            dst_port=event["dst_port"],
            protocol=event["protocol"],
            adapter_record_id=event["adapter_record_id"],
        )
        if event["event_id"] != expected:
            raise IngestReject("event_id_mismatch")

    def _reject_forbidden(self, value: Any) -> None:
        if isinstance(value, (bytes, bytearray)):
            raise IngestReject("payload_not_allowed")
        if isinstance(value, dict):
            for key, item in value.items():
                if key in {"payload", "packet", "raw_packet", "frame", "packet_bytes"}:
                    raise IngestReject("payload_not_allowed")
                self._reject_forbidden(item)
        elif isinstance(value, list):
            for item in value:
                self._reject_forbidden(item)

    def _mirror_beta(self, event: dict[str, Any], counters: SensorCounters) -> None:
        """Best-effort call to RedisBuffer.add_packet. Never opens a client."""
        if self.beta_buffer is None:
            return
        if "packet_size" not in event:
            counters.beta_mirror_skipped += 1
            return
        metadata = PacketMetadata(
            timestamp=float(event["event_timestamp"]),
            src_ip=event["src_ip"],
            dst_ip=event["dst_ip"],
            src_port=event["src_port"],
            dst_port=event["dst_port"],
            protocol=event["protocol"],
            packet_size=event["packet_size"],
            tcp_flags=event.get("tcp_flags"),
            sensor_id=event["sensor_id"],
            source_id=event["source_id"],
            schema_version=event["schema_version"],
            event_id=event["event_id"],
            ingest_timestamp=event["ingest_timestamp"],
            adapter_record_id=event["adapter_record_id"],
            evidence_ref=event["evidence_ref"],
            features=event.get("features"),
            provenance=event.get("provenance"),
        )
        try:
            message_id = self.beta_buffer.add_packet(metadata)
        except Exception as exc:
            logger.error("Beta mirror failed: %s", type(exc).__name__)
            counters.beta_mirror_failures += 1
            return
        if message_id is None:
            counters.beta_mirror_failures += 1
            return
        counters.beta_mirror_writes += 1
