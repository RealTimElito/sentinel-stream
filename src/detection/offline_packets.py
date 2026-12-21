"""Offline packet records for the two sentinel.flow schemas.

A truncated PCAP record is eligible for both live schemas when its per-packet
header stores original length independently of captured length and the
captured prefix still contains the headers the contract reads. Captured
length may be shorter than original length. The contract length is the
original length. Captured length is never written into the feature vector.

Those headers are an untagged Ethernet IPv4 header, the full IPv4 header
given by IHL, and the TCP or UDP source and destination ports. A prefix that
stops before those fields is rejected, including when IP options push the
ports past the stored bytes. A record whose original length cannot be read
is rejected. Captured length greater than original length is rejected, as
are two names for the same length that disagree.

Timestamps on this path are seconds. A microsecond value converts once
through ``microseconds_to_seconds``. On a classic PCAP record the seconds
field is kept and only the microsecond fraction is converted, then added.
The live flow key, the first-packet forward direction, and the 120 second
idle and 5 second active limits are the packet builder in
``src.detection.contract``.
"""

from __future__ import annotations

import math
import socket
import struct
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
PCAP_HEADER_BYTES = 24
PCAP_RECORD_HEADER_BYTES = 16
ETHERNET_HEADER_BYTES = 14
IPV4_FIXED_HEADER_BYTES = 20
PORT_HEADER_BYTES = 4
LINKTYPE_ETHERNET = 1
ETHERTYPE_IPV4 = 0x0800
IPPROTO_TCP = 6
IPPROTO_UDP = 17
_PCAP_MAGIC_BE = b"\xa1\xb2\xc3\xd4"
_PCAP_MAGIC_LE = b"\xd4\xc3\xb2\xa1"
_ORIGINAL_LENGTH_ALIASES: tuple[str, ...] = ("orig_len", "original_length")
_CAPTURED_LENGTH_ALIASES: tuple[str, ...] = ("caplen", "incl_len", "captured_length")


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
    original = _finite_length(record["original_length_bytes"], "original packet length")
    captured = _finite_length(record["captured_length_bytes"], "captured packet length")
    _reject_disagreeing_aliases(
        record, _ORIGINAL_LENGTH_ALIASES, original, "original packet length"
    )
    _reject_disagreeing_aliases(
        record, _CAPTURED_LENGTH_ALIASES, captured, "captured packet length"
    )
    return OfflinePacket(
        timestamp_seconds=_timestamp_seconds(record),
        original_length_bytes=original,
        captured_length_bytes=captured,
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


def offline_packets_from_pcap(data: bytes) -> list[OfflinePacket]:
    """Read classic microsecond PCAP bytes. This does not open a path.

    Eligible records store original length, keep captured length at or below
    that value, and include the contract headers in the stored prefix. The
    packet size copied forward is the original length.
    """
    if not isinstance(data, bytes) or len(data) < PCAP_HEADER_BYTES:
        raise FlowRejected("pcap header is incomplete")
    endian = _pcap_endian(data[:4])
    try:
        header = struct.unpack(endian + "IHHIIII", data[:PCAP_HEADER_BYTES])
    except struct.error as exc:
        raise FlowRejected("pcap header is incomplete") from exc
    if header[6] != LINKTYPE_ETHERNET:
        raise FlowRejected("captured headers are incomplete")
    offset = PCAP_HEADER_BYTES
    packets: list[OfflinePacket] = []
    while offset < len(data):
        remaining = len(data) - offset
        if remaining < PCAP_RECORD_HEADER_BYTES:
            raise FlowRejected("original packet length is missing")
        try:
            ts_sec, ts_usec, incl_len, orig_len = struct.unpack(
                endian + "IIII", data[offset : offset + PCAP_RECORD_HEADER_BYTES]
            )
        except struct.error as exc:
            raise FlowRejected("original packet length is missing") from exc
        offset += PCAP_RECORD_HEADER_BYTES
        if offset + incl_len > len(data):
            raise FlowRejected("captured packet length is missing or invalid")
        frame = data[offset : offset + incl_len]
        offset += incl_len
        packets.append(_packet_from_pcap_record(ts_sec, ts_usec, incl_len, orig_len, frame))
    if not packets:
        raise FlowRejected("packet list is empty")
    return packets


def features_from_pcap(data: bytes) -> dict[str, object]:
    """Emit both live schemas from PCAP bytes, using original length."""
    return features_from_offline_packets(offline_packets_from_pcap(data))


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


def _reject_disagreeing_aliases(
    record: Mapping[str, object],
    names: tuple[str, ...],
    canonical: float,
    label: str,
) -> None:
    """Same length under two names must be one number. Neither name fills a gap."""
    disagreed = "original" if label.startswith("original") else "captured"
    for name in names:
        if name not in record:
            continue
        other = _finite_length(record[name], label)
        if other != canonical:
            raise FlowRejected(f"{disagreed} length fields disagree")


def _pcap_endian(magic: bytes) -> str:
    if magic == _PCAP_MAGIC_BE:
        return ">"
    if magic == _PCAP_MAGIC_LE:
        return "<"
    raise FlowRejected("pcap header is not a classic microsecond pcap")


def _packet_from_pcap_record(
    ts_sec: int,
    ts_usec: int,
    incl_len: int,
    orig_len: int,
    frame: bytes,
) -> OfflinePacket:
    if incl_len > orig_len:
        raise FlowRejected("captured length exceeds original packet length")
    fraction = microseconds_to_seconds(float(ts_usec))
    if fraction < 0.0 or fraction >= 1.0:
        raise FlowRejected("packet timestamp is missing or invalid")
    src_ip, dst_ip, src_port, dst_port, protocol = _headers_for_contract(frame)
    return OfflinePacket(
        timestamp_seconds=float(ts_sec) + fraction,
        original_length_bytes=float(orig_len),
        captured_length_bytes=float(incl_len),
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
    )


def _headers_for_contract(frame: bytes) -> tuple[str, str, int, int, int]:
    """Read the 5-tuple. Do not read IP total length or the captured prefix length."""
    if len(frame) < ETHERNET_HEADER_BYTES + IPV4_FIXED_HEADER_BYTES:
        raise FlowRejected("captured headers are incomplete")
    ethertype = struct.unpack("!H", frame[12:14])[0]
    if ethertype != ETHERTYPE_IPV4:
        raise FlowRejected("captured headers are incomplete")
    version_ihl = frame[14]
    version = version_ihl >> 4
    ihl = (version_ihl & 0x0F) * 4
    if version != 4 or ihl < IPV4_FIXED_HEADER_BYTES or ihl > 15 * 4:
        raise FlowRejected("captured headers are incomplete")
    if len(frame) < ETHERNET_HEADER_BYTES + ihl + PORT_HEADER_BYTES:
        raise FlowRejected("captured headers are incomplete")
    protocol = frame[23]
    if protocol not in (IPPROTO_TCP, IPPROTO_UDP):
        raise FlowRejected("captured headers are incomplete")
    src_ip = socket.inet_ntoa(frame[26:30])
    dst_ip = socket.inet_ntoa(frame[30:34])
    transport_at = ETHERNET_HEADER_BYTES + ihl
    src_port, dst_port = struct.unpack(
        "!HH", frame[transport_at : transport_at + PORT_HEADER_BYTES]
    )
    return src_ip, dst_ip, src_port, dst_port, protocol
