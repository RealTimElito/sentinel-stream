"""Offline packet records for the two sentinel.flow schemas.

A truncated record keeps original length and captured length as different
fields. The contract length is the original length. Captured length is never
written into the feature vector. When the two lengths differ, the row still
uses the original length. A record that omits the original length is rejected,
including a record that only has a captured length.

Timestamps on this path are seconds. A microsecond capture clock converts
once through ``microseconds_to_seconds`` before the packet is built. This
module does not convert units itself. The live flow key, the first-packet
forward direction, and the 120 second idle and 5 second active limits are the
packet builder in ``src.detection.contract``.
"""

from __future__ import annotations

import math
from dataclasses import dataclass
from typing import Mapping, Sequence

from src.detection.contract import (
    FlowRejected,
    LivePacket,
    contract_with_destination_port,
    contract_without_destination_port,
    microseconds_to_seconds,
    require_port,
    statistics_from_packets,
    vector_from_statistics,
)

LENGTH_SOURCE = "original_length_bytes"


@dataclass(frozen=True)
class OfflinePacket:
    """One captured packet. The two length fields stay distinct."""

    timestamp_seconds: float
    original_length_bytes: float
    captured_length_bytes: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int

    def __post_init__(self) -> None:
        validate_offline_packet(self)


def validate_offline_packet(packet: OfflinePacket) -> None:
    """Reject a length that is missing, non-finite, negative, or inconsistent."""
    if not packet.src_ip or not packet.dst_ip:
        raise FlowRejected("packet is missing an address")
    _finite_timestamp(packet.timestamp_seconds)
    original = _finite_length(packet.original_length_bytes, "original packet length")
    captured = _finite_length(packet.captured_length_bytes, "captured packet length")
    if captured > original:
        raise FlowRejected("captured length exceeds original packet length")
    require_port(packet.src_port)
    require_port(packet.dst_port)
    if not isinstance(packet.protocol, int) or isinstance(packet.protocol, bool):
        raise FlowRejected("packet protocol is missing or invalid")
    if packet.protocol < 0 or packet.protocol > 255:
        raise FlowRejected("packet protocol is missing or invalid")


def offline_packet_from_mapping(record: Mapping[str, object]) -> OfflinePacket:
    """Build one packet. A captured-length alias is not read as original length."""
    if "original_length_bytes" not in record:
        raise FlowRejected("original packet length is missing")
    if "captured_length_bytes" not in record:
        raise FlowRejected("captured packet length is missing")
    return OfflinePacket(
        timestamp_seconds=_timestamp_seconds(record),
        original_length_bytes=_finite_length(
            record["original_length_bytes"], "original packet length"
        ),
        captured_length_bytes=_finite_length(
            record["captured_length_bytes"], "captured packet length"
        ),
        src_ip=_text(record.get("src_ip"), "packet is missing an address"),
        dst_ip=_text(record.get("dst_ip"), "packet is missing an address"),
        src_port=require_port(_number(record.get("src_port"), "source port")),
        dst_port=require_port(_number(record.get("dst_port"), "destination port")),
        protocol=_protocol(record.get("protocol")),
    )


def live_packet_from_offline(packet: OfflinePacket) -> LivePacket:
    """Copy the original length into the contract size. Leave captured length out."""
    validate_offline_packet(packet)
    return LivePacket(
        timestamp_seconds=packet.timestamp_seconds,
        size_bytes=packet.original_length_bytes,
        src_ip=packet.src_ip,
        dst_ip=packet.dst_ip,
        src_port=packet.src_port,
        dst_port=packet.dst_port,
        protocol=packet.protocol,
    )


def features_from_offline_packets(packets: Sequence[OfflinePacket]) -> dict[str, object]:
    """Emit both schemas from synthetic or offline packets, including truncated ones."""
    if not packets:
        raise FlowRejected("packet list is empty")
    live_packets = []
    truncated = 0
    for packet in packets:
        converted = live_packet_from_offline(packet)
        if converted.size_bytes != packet.original_length_bytes:
            raise FlowRejected("contract length did not use the original packet length")
        if packet.captured_length_bytes != packet.original_length_bytes:
            truncated += 1
            if converted.size_bytes == packet.captured_length_bytes:
                raise FlowRejected("captured length was substituted for original packet length")
        live_packets.append(converted)
    statistics = statistics_from_packets(live_packets)
    with_port = contract_with_destination_port()
    without_port = contract_without_destination_port()
    return {
        "length_source": LENGTH_SOURCE,
        "captured_length_used_as_contract_length": False,
        "truncated_packet_count": truncated,
        "with_port": {
            "schema_id": with_port.schema_id,
            "feature_names": list(with_port.feature_names),
            "vectors": [vector_from_statistics(item, with_port) for item in statistics],
        },
        "without_port": {
            "schema_id": without_port.schema_id,
            "feature_names": list(without_port.feature_names),
            "vectors": [vector_from_statistics(item, without_port) for item in statistics],
        },
    }


def _timestamp_seconds(record: Mapping[str, object]) -> float:
    """Seconds, or one conversion from microseconds. The two clocks must agree."""
    has_seconds = "timestamp_seconds" in record
    has_microseconds = "timestamp_microseconds" in record
    if not has_seconds and not has_microseconds:
        raise FlowRejected("packet timestamp is missing or invalid")
    seconds = _finite_timestamp(record["timestamp_seconds"]) if has_seconds else None
    converted = (
        microseconds_to_seconds(_finite_timestamp(record["timestamp_microseconds"]))
        if has_microseconds
        else None
    )
    if seconds is not None and converted is not None and seconds != converted:
        raise FlowRejected("packet timestamp units disagree")
    if seconds is not None:
        return seconds
    if converted is None:
        raise FlowRejected("packet timestamp is missing or invalid")
    return converted


def _finite_timestamp(value: object) -> float:
    number = _number(value, "packet timestamp")
    if not math.isfinite(number):
        raise FlowRejected("packet timestamp is missing or invalid")
    return number


def _finite_length(value: object, label: str) -> float:
    number = _number(value, label)
    if not math.isfinite(number) or number < 0.0:
        raise FlowRejected(f"{label} is missing or invalid")
    return number


def _number(value: object, label: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FlowRejected(f"{label} is missing or invalid")
    return float(value)


def _text(value: object, message: str) -> str:
    if not isinstance(value, str) or not value:
        raise FlowRejected(message)
    return value


def _protocol(value: object) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise FlowRejected("packet protocol is missing or invalid")
    if value < 0 or value > 255:
        raise FlowRejected("packet protocol is missing or invalid")
    return value
