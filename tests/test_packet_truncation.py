"""Synthetic truncated-PCAP regressions. No capture file is read.

Expected feature values are computed here. The production log1p, variance,
entropy, and microsecond helpers are not called. Original length and captured
length stay distinct.
"""

from __future__ import annotations

import math
import socket
import struct
from pathlib import Path

import pytest

from src.detection.contract import (
    FlowRejected,
    contract_with_destination_port,
    contract_without_destination_port,
)
from src.detection.offline_packets import (
    features_from_pcap,
    live_packet_from_offline,
    offline_packet_from_mapping,
    offline_packets_from_pcap,
)
from src.ingestion.adapters.pcap_replay import ethernet_ipv4_frame

ROOT = Path(__file__).resolve().parents[1]
WITH_PORT = "sentinel.contract.c0fa614f6027ec613980"
WITHOUT_PORT = "sentinel.contract.8d5a869048c0231fae69"
ABSOLUTE_TOLERANCE = 1e-12


def _log1p(value: float) -> float:
    return math.log1p(value)


def _sample_variance(sizes: list[float]) -> float:
    count = len(sizes)
    if count < 2:
        return 0.0
    mean = sum(sizes) / float(count)
    return sum((item - mean) ** 2 for item in sizes) / float(count - 1)


def _gaussian_entropy_nats(variance: float) -> float:
    if variance == 0.0:
        return 0.0
    return 0.5 * math.log(2.0 * math.pi * math.e * variance)


def _vector(
    *,
    lengths: list[float],
    timestamps: list[float],
    forward: list[bool],
    destination_port: int,
    include_port: bool,
) -> dict[str, float]:
    fwd_packets = sum(1 for item in forward if item)
    bwd_packets = sum(1 for item in forward if not item)
    fwd_bytes = sum(length for length, is_forward in zip(lengths, forward) if is_forward)
    bwd_bytes = sum(length for length, is_forward in zip(lengths, forward) if not is_forward)
    gaps = [timestamps[index] - timestamps[index - 1] for index in range(1, len(timestamps))]
    inter_arrival = 0.0 if not gaps else sum(gaps) / float(len(gaps))
    total = sum(lengths)
    values = {
        "packet_count_log1p": _log1p(float(len(lengths))),
        "total_bytes_log1p": _log1p(total),
        "fwd_packets_log1p": _log1p(float(fwd_packets)),
        "bwd_packets_log1p": _log1p(float(bwd_packets)),
        "fwd_bytes_log1p": _log1p(fwd_bytes),
        "bwd_bytes_log1p": _log1p(bwd_bytes),
        "fwd_packet_ratio": float(fwd_packets) / float(len(lengths)),
        "fwd_byte_ratio": 0.0 if total == 0.0 else fwd_bytes / total,
        "duration_seconds_log1p": _log1p(timestamps[-1] - timestamps[0]),
        "inter_arrival_mean_seconds_log1p": _log1p(inter_arrival),
        "packet_length_mean_log1p": _log1p(total / float(len(lengths))),
        "packet_length_gaussian_differential_entropy_nats": _gaussian_entropy_nats(
            _sample_variance(lengths)
        ),
    }
    if include_port:
        values["dst_port"] = float(destination_port)
    return values


def _assert_close(expected: dict[str, float], produced: dict[str, float]) -> None:
    assert list(expected) == list(produced)
    for name in expected:
        assert produced[name] == pytest.approx(expected[name], abs=ABSOLUTE_TOLERANCE)


def _differs(left: dict[str, float], right: dict[str, float], name: str) -> None:
    assert left[name] != pytest.approx(right[name], abs=1e-6)


def _pcap(
    records: list[tuple[int, int, int, int, bytes]],
    *,
    little: bool = False,
) -> bytes:
    """Classic microsecond PCAP built in memory. incl_len and orig_len are separate."""
    endian = "<" if little else ">"
    chunks = [struct.pack(endian + "IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)]
    for ts_sec, ts_usec, incl_len, orig_len, frame in records:
        if len(frame) != incl_len:
            raise AssertionError("captured bytes must equal incl_len")
        chunks.append(struct.pack(endian + "IIII", ts_sec, ts_usec, incl_len, orig_len))
        chunks.append(frame)
    return b"".join(chunks)


def _mapping(**overrides: object) -> dict[str, object]:
    record: dict[str, object] = {
        "timestamp_seconds": 0.0,
        "original_length_bytes": 80,
        "captured_length_bytes": 54,
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 40000,
        "dst_port": 80,
        "protocol": 6,
    }
    record.update(overrides)
    return record


def _tcp_frame_with_ihl(ihl_words: int) -> bytes:
    """IPv4 TCP header whose total-length field is not the original frame length."""
    ihl_bytes = ihl_words * 4
    ethernet = struct.pack("!6s6sH", b"\x00" * 6, b"\x11" * 6, 0x0800)
    ip_header = struct.pack(
        "!BBHHHBBH4s4s",
        (4 << 4) | ihl_words,
        0,
        40,
        0,
        0,
        64,
        6,
        0,
        socket.inet_aton("10.0.0.1"),
        socket.inet_aton("10.0.0.2"),
    )
    options = b"\x01" * (ihl_bytes - 20)
    tcp = struct.pack("!HHLLBBHHH", 40000, 80, 1, 0, 5 << 4, 0x02, 65535, 0, 0)
    return ethernet + ip_header + options + tcp


def _flow_vector(produced: dict[str, object], schema: str) -> dict[str, float]:
    block = produced[schema]
    assert isinstance(block, dict)
    vectors = block["vectors"]
    assert isinstance(vectors, list)
    assert len(vectors) == 1
    vector = vectors[0]
    assert isinstance(vector, dict)
    return vector


def _histogram_shannon_bits(sizes: list[float]) -> float:
    low = min(sizes)
    high = max(sizes)
    if high == low:
        return 0.0
    width = (high - low) / 10.0
    counts = [0 for _index in range(10)]
    for size in sizes:
        bucket = min(9, int((size - low) / width))
        counts[bucket] += 1
    total = float(sum(counts))
    entropy = 0.0
    for count in counts:
        if count:
            probability = count / total
            entropy -= probability * math.log2(probability)
    return entropy


def test_truncated_packets_keep_original_length_in_both_schemas() -> None:
    forward = ethernet_ipv4_frame("10.0.0.1", "10.0.0.2", 40000, 80, 6)
    reverse = ethernet_ipv4_frame("10.0.0.2", "10.0.0.1", 80, 40000, 6)
    assert len(forward) == 54
    assert len(reverse) == 54
    original_lengths = [80.0, 120.0, 160.0, 240.0]
    captured_lengths = [54, 50, 42, 54]
    frames = [forward, forward, forward, reverse]
    records = [
        (index, 0, captured, int(original), frame[:captured])
        for index, (original, captured, frame) in enumerate(
            zip(original_lengths, captured_lengths, frames)
        )
    ]
    packets = offline_packets_from_pcap(_pcap(records))
    for packet, original, captured in zip(packets, original_lengths, captured_lengths):
        assert packet.original_length_bytes == original
        assert packet.captured_length_bytes == captured
        assert live_packet_from_offline(packet).size_bytes == original
        assert live_packet_from_offline(packet).size_bytes != captured
    little = offline_packets_from_pcap(_pcap([(0, 0, 54, 80, forward)], little=True))
    assert little[0].original_length_bytes == 80.0
    assert little[0].captured_length_bytes == 54.0
    agreed = offline_packet_from_mapping(
        _mapping(orig_len=80, original_length=80, caplen=54, incl_len=54, captured_length=54)
    )
    assert agreed.original_length_bytes == 80.0
    assert agreed.captured_length_bytes == 54.0
    options = _tcp_frame_with_ihl(10)
    assert struct.unpack("!H", options[16:18])[0] == 40
    option_packet = offline_packets_from_pcap(_pcap([(0, 0, 58, 400, options[:58])]))[0]
    assert option_packet.original_length_bytes == 400.0
    assert option_packet.captured_length_bytes == 58.0
    assert option_packet.src_port == 40000
    assert option_packet.dst_port == 80
    assert live_packet_from_offline(option_packet).size_bytes == 400.0
    udp = ethernet_ipv4_frame("10.0.0.1", "10.0.0.2", 40000, 53, 17)
    assert len(udp) == 42
    udp_packet = offline_packets_from_pcap(_pcap([(0, 0, 42, 100, udp)]))[0]
    assert udp_packet.original_length_bytes == 100.0
    assert udp_packet.captured_length_bytes == 42.0
    assert udp_packet.protocol == 17
    assert udp_packet.dst_port == 53
    produced = features_from_pcap(_pcap(records))
    assert produced["length_source"] == "original_length_bytes"
    assert produced["captured_length_used_as_contract_length"] is False
    assert produced["truncated_packet_count"] == 4
    with_contract = contract_with_destination_port()
    without_contract = contract_without_destination_port()
    assert with_contract.schema_id == WITH_PORT
    assert without_contract.schema_id == WITHOUT_PORT
    with_port = produced["with_port"]
    without_port = produced["without_port"]
    assert isinstance(with_port, dict)
    assert isinstance(without_port, dict)
    assert with_port["schema_id"] == WITH_PORT
    assert without_port["schema_id"] == WITHOUT_PORT
    assert with_port["feature_names"] == list(with_contract.feature_names)
    assert without_port["feature_names"] == list(without_contract.feature_names)
    timestamps = [0.0, 1.0, 2.0, 3.0]
    direction = [True, True, True, False]
    with_vector = _flow_vector(produced, "with_port")
    without_vector = _flow_vector(produced, "without_port")
    expected_with = _vector(
        lengths=original_lengths,
        timestamps=timestamps,
        forward=direction,
        destination_port=80,
        include_port=True,
    )
    expected_without = _vector(
        lengths=original_lengths,
        timestamps=timestamps,
        forward=direction,
        destination_port=80,
        include_port=False,
    )
    captured_with = _vector(
        lengths=[float(item) for item in captured_lengths],
        timestamps=timestamps,
        forward=direction,
        destination_port=80,
        include_port=True,
    )
    ip_total_with = _vector(
        lengths=[40.0, 40.0, 40.0, 40.0],
        timestamps=timestamps,
        forward=direction,
        destination_port=80,
        include_port=True,
    )
    _assert_close(expected_with, with_vector)
    _assert_close(expected_without, without_vector)
    for name in (
        "total_bytes_log1p",
        "packet_length_mean_log1p",
        "packet_length_gaussian_differential_entropy_nats",
        "fwd_bytes_log1p",
        "bwd_bytes_log1p",
    ):
        _differs(with_vector, captured_with, name)
        _differs(with_vector, ip_total_with, name)
    variance = _sample_variance(original_lengths)
    assert variance != 0.0
    assert with_vector["packet_length_gaussian_differential_entropy_nats"] == pytest.approx(
        0.5 * math.log(2.0 * math.pi * math.e * variance),
        abs=ABSOLUTE_TOLERANCE,
    )
    assert with_vector["packet_length_gaussian_differential_entropy_nats"] != pytest.approx(
        _histogram_shannon_bits(original_lengths),
        abs=1e-6,
    )
    assert with_vector["dst_port"] == 80.0
    assert "dst_port" not in without_vector


def test_missing_original_length_is_rejected() -> None:
    record = _mapping(caplen=54, incl_len=54)
    del record["original_length_bytes"]
    with pytest.raises(FlowRejected, match="original packet length is missing"):
        offline_packet_from_mapping(record)
    header = struct.pack(">IHHIIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    partial_record = struct.pack(">III", 1, 0, 54)
    with pytest.raises(FlowRejected, match="original packet length is missing"):
        offline_packets_from_pcap(header + partial_record)


def test_incomplete_captured_headers_are_rejected() -> None:
    forward = ethernet_ipv4_frame("10.0.0.1", "10.0.0.2", 40000, 80, 6)
    short_cases = (
        forward[:20],
        forward[:34],
        _tcp_frame_with_ihl(10)[:54],
    )
    for prefix in short_cases:
        original = 400
        with pytest.raises(FlowRejected, match="captured headers are incomplete"):
            offline_packets_from_pcap(_pcap([(0, 0, len(prefix), original, prefix)]))
    icmp = bytearray(forward)
    assert icmp[23] == 6
    icmp[23] = 1
    icmp_prefix = bytes(icmp) + b"\x00" * 12
    assert len(icmp_prefix) == 66
    with pytest.raises(FlowRejected, match="captured headers are incomplete"):
        offline_packets_from_pcap(_pcap([(0, 0, 66, 300, icmp_prefix)]))
    raw_link = bytearray(_pcap([(0, 0, 54, 80, forward)]))
    raw_link[20:24] = struct.pack(">I", 101)
    with pytest.raises(FlowRejected, match="captured headers are incomplete"):
        offline_packets_from_pcap(bytes(raw_link))
    good = (0, 0, 54, 80, forward)
    bad = (1, 0, 20, 200, forward[:20])
    with pytest.raises(FlowRejected, match="captured headers are incomplete"):
        features_from_pcap(_pcap([good, bad]))
    for key, match in (
        ("src_ip", "address"),
        ("dst_ip", "address"),
        ("src_port", "source port"),
        ("dst_port", "destination port"),
        ("protocol", "protocol"),
    ):
        record = _mapping()
        del record[key]
        with pytest.raises(FlowRejected, match=match):
            offline_packet_from_mapping(record)


def test_timestamp_precision_converts_microseconds_once() -> None:
    seconds_only = offline_packet_from_mapping(_mapping(timestamp_seconds=1.5))
    assert seconds_only.timestamp_seconds == 1.5
    microseconds_only = _mapping(timestamp_microseconds=1_500_000)
    del microseconds_only["timestamp_seconds"]
    assert offline_packet_from_mapping(microseconds_only).timestamp_seconds == 1.5
    both = offline_packet_from_mapping(
        _mapping(timestamp_seconds=1.5, timestamp_microseconds=1_500_000)
    )
    assert both.timestamp_seconds == 1.5
    with pytest.raises(FlowRejected, match="units disagree"):
        offline_packet_from_mapping(
            _mapping(timestamp_seconds=1.5, timestamp_microseconds=2_000_000)
        )
    forward = ethernet_ipv4_frame("10.0.0.1", "10.0.0.2", 40000, 80, 6)
    produced = features_from_pcap(
        _pcap(
            [
                (0, 0, 54, 80, forward),
                (1, 500_000, 54, 80, forward),
            ]
        )
    )
    vector = _flow_vector(produced, "with_port")
    without = _flow_vector(produced, "without_port")
    assert vector["duration_seconds_log1p"] == pytest.approx(_log1p(1.5), abs=ABSOLUTE_TOLERANCE)
    assert vector["duration_seconds_log1p"] != pytest.approx(_log1p(1.5 / 1_000_000), abs=1e-9)
    assert vector["duration_seconds_log1p"] != pytest.approx(_log1p(500_000), abs=1e-6)
    assert vector["packet_length_gaussian_differential_entropy_nats"] == 0.0
    assert without["packet_length_gaussian_differential_entropy_nats"] == 0.0
    assert vector["total_bytes_log1p"] == pytest.approx(_log1p(160.0), abs=ABSOLUTE_TOLERANCE)
    assert vector["total_bytes_log1p"] != pytest.approx(_log1p(108.0), abs=1e-6)
    assert "dst_port" not in without
    nanoseconds = bytearray(_pcap([(0, 0, 54, 80, forward)]))
    nanoseconds[:4] = b"\xa1\xb2\x3c\x4d"
    with pytest.raises(FlowRejected, match="not a classic microsecond pcap"):
        offline_packets_from_pcap(bytes(nanoseconds))
    source = (ROOT / "src" / "detection" / "offline_packets.py").read_text(encoding="utf-8")
    assert "microseconds_to_seconds" in source
    assert "1_000_000" not in source
    assert "1000000" not in source
    assert "1e6" not in source
    assert "/home/" not in source
    assert "/mnt/" not in source


def test_inconsistent_length_fields_are_rejected() -> None:
    forward = ethernet_ipv4_frame("10.0.0.1", "10.0.0.2", 40000, 80, 6)
    with pytest.raises(FlowRejected, match="exceeds original"):
        offline_packets_from_pcap(_pcap([(0, 0, 54, 40, forward)]))
    with pytest.raises(FlowRejected, match="exceeds original"):
        offline_packet_from_mapping(_mapping(original_length_bytes=40, captured_length_bytes=54))
    with pytest.raises(FlowRejected, match="original length fields disagree"):
        offline_packet_from_mapping(_mapping(orig_len=40))
    with pytest.raises(FlowRejected, match="original length fields disagree"):
        offline_packet_from_mapping(_mapping(original_length=40))
    with pytest.raises(FlowRejected, match="captured length fields disagree"):
        offline_packet_from_mapping(_mapping(caplen=40))
    with pytest.raises(FlowRejected, match="captured length fields disagree"):
        offline_packet_from_mapping(_mapping(incl_len=40))
    with pytest.raises(FlowRejected, match="captured length fields disagree"):
        offline_packet_from_mapping(_mapping(captured_length=40))
