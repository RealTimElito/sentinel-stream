"""Zeek conn.log adapter. Versioned passive ingest of synthetic fixtures."""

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
    zeek_value,
)


class ZeekConnAdapter(PassiveAdapter):
    source_id = "zeek_conn"
    adapter_name = "zeek_conn"
    timestamp_basis = "zeek_ts_unix"

    def build_event(
        self,
        record: dict[str, Any],
        raw: bytes,
        context: RecordContext,
        sensor_id: str,
    ) -> dict[str, Any]:
        if zeek_value(record, "ts") is None:
            raise IngestReject("missing_timestamp")
        event_timestamp = parse_source_timestamp(zeek_value(record, "ts"), allow_zoned=False)
        src_ip = _ip(zeek_value(record, "id.orig_h"), "missing_src_ip")
        dst_ip = _ip(zeek_value(record, "id.resp_h"), "missing_dst_ip")
        src_port = _port(zeek_value(record, "id.orig_p"), "missing_src_port")
        dst_port = _port(zeek_value(record, "id.resp_p"), "missing_dst_port")
        protocol_value = zeek_value(record, "proto")
        if protocol_value is None:
            raise IngestReject("missing_protocol")
        protocol = parse_protocol(protocol_value)
        duration = optional_non_negative_float(zeek_value(record, "duration"))
        total_bytes = sum_optional_ints(
            optional_non_negative_int(zeek_value(record, "orig_bytes")),
            optional_non_negative_int(zeek_value(record, "resp_bytes")),
        )
        packet_count = sum_optional_ints(
            optional_non_negative_int(zeek_value(record, "orig_pkts")),
            optional_non_negative_int(zeek_value(record, "resp_pkts")),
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
            adapter_record_id=record_id_or_hash(raw, zeek_value(record, "uid")),
            features=observed_features(
                duration=duration,
                total_bytes=total_bytes,
                packet_count=packet_count,
            ),
        )


def _ip(value: Any, missing_reason: str) -> str:
    if value is None:
        raise IngestReject(missing_reason)
    return parse_ip(value, "invalid_ip")


def _port(value: Any, missing_reason: str) -> int:
    if value is None:
        raise IngestReject(missing_reason)
    return parse_port(value, "invalid_port")
