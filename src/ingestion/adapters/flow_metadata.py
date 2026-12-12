"""Flow-metadata adapter. Missing tuple fields are rejects, not beta defaults."""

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
    parse_optional_packet_size,
    parse_optional_tcp_flags,
    parse_port,
    parse_protocol,
    record_id_or_hash,
)


class FlowMetadataAdapter(PassiveAdapter):
    source_id = "flow_metadata"
    adapter_name = "flow_metadata"
    timestamp_basis = "flow_metadata_unix"

    def build_event(
        self,
        record: dict[str, Any],
        raw: bytes,
        context: RecordContext,
        sensor_id: str,
    ) -> dict[str, Any]:
        # The beta HTTP alias "timestamp" is not accepted on the adapter path.
        if "event_timestamp" not in record or record.get("event_timestamp") in {None, "", "-"}:
            raise IngestReject("missing_timestamp")
        event_timestamp = parse_source_timestamp(record["event_timestamp"], allow_zoned=False)
        src_ip = _required_ip(record.get("src_ip"), "missing_src_ip")
        dst_ip = _required_ip(record.get("dst_ip"), "missing_dst_ip")
        src_port = _required_port(record.get("src_port"), "missing_src_port")
        dst_port = _required_port(record.get("dst_port"), "missing_dst_port")
        if "protocol" not in record or record.get("protocol") is None:
            raise IngestReject("missing_protocol")
        return build_event(
            context=context,
            sensor_id=sensor_id,
            event_timestamp=event_timestamp,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            protocol=parse_protocol(record["protocol"]),
            adapter_record_id=record_id_or_hash(raw, record.get("record_id")),
            packet_size=parse_optional_packet_size(record),
            tcp_flags=(
                parse_optional_tcp_flags(record.get("tcp_flags")) if "tcp_flags" in record else None
            ),
            features=observed_features(
                duration=optional_non_negative_float(record.get("duration")),
                total_bytes=optional_non_negative_int(record.get("total_bytes")),
                packet_count=optional_non_negative_int(record.get("packet_count")),
            ),
        )


def _required_ip(value: Any, missing_reason: str) -> str:
    if value is None:
        raise IngestReject(missing_reason)
    return parse_ip(value, "invalid_ip")


def _required_port(value: Any, missing_reason: str) -> int:
    if value is None:
        raise IngestReject(missing_reason)
    return parse_port(value, "invalid_port")
