"""Suricata EVE adapter. Flow records only; payload-bearing types are rejects."""

from __future__ import annotations

from typing import Any

from ..provenance import IngestReject, parse_source_timestamp
from .base import PassiveAdapter
from .common import (
    RecordContext,
    build_event,
    observed_features,
    optional_non_negative_float,
    optional_non_negative_int,
    parse_ip,
    parse_port,
    parse_protocol,
    record_id_or_hash,
    sum_optional_ints,
)


class SuricataEveAdapter(PassiveAdapter):
    source_id = "suricata_eve"
    adapter_name = "suricata_eve"
    timestamp_basis = "suricata_timestamp_utc"

    def build_event(
        self,
        record: dict[str, Any],
        raw: bytes,
        context: RecordContext,
        sensor_id: str,
    ) -> dict[str, Any]:
        if record.get("event_type") != "flow":
            raise IngestReject("unsupported_event_type")
        if "timestamp" not in record or record.get("timestamp") in {None, "", "-", "(empty)"}:
            raise IngestReject("missing_timestamp")
        event_timestamp = parse_source_timestamp(record["timestamp"], allow_zoned=True)
        src_ip = _required_ip(record.get("src_ip"), "missing_src_ip")
        dst_ip = _required_ip(record.get("dest_ip"), "missing_dst_ip")
        src_port = _required_port(record.get("src_port"), "missing_src_port")
        dst_port = _required_port(record.get("dest_port"), "missing_dst_port")
        if "proto" not in record or record.get("proto") in {None, "", "-", "(empty)"}:
            raise IngestReject("missing_protocol")
        protocol = parse_protocol(record["proto"])
        flow = record.get("flow") or {}
        if not isinstance(flow, dict):
            raise IngestReject("invalid_flow")
        if any(key in flow for key in ("payload", "packet", "raw_packet", "packet_bytes")):
            raise IngestReject("payload_not_allowed")
        features = observed_features(
            duration=optional_non_negative_float(flow.get("age")),
            total_bytes=sum_optional_ints(
                optional_non_negative_int(flow.get("bytes_toserver")),
                optional_non_negative_int(flow.get("bytes_toclient")),
            ),
            packet_count=sum_optional_ints(
                optional_non_negative_int(flow.get("pkts_toserver")),
                optional_non_negative_int(flow.get("pkts_toclient")),
            ),
        )
        return build_event(
            context=context,
            sensor_id=sensor_id,
            event_timestamp=event_timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=protocol,
            adapter_record_id=record_id_or_hash(raw, record.get("flow_id")),
            features=features,
        )


def _required_ip(value: Any, missing_reason: str) -> str:
    if value is None:
        raise IngestReject(missing_reason)
    return parse_ip(value, "invalid_ip")


def _required_port(value: Any, missing_reason: str) -> int:
    if value is None:
        raise IngestReject(missing_reason)
    return parse_port(value, "invalid_port")
