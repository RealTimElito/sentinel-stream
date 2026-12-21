"""Independent formulas for offline packets, including truncated lengths.

Expected values are computed in this file. The production log1p, variance,
entropy, and microsecond helpers are not called. Original length and captured
length stay distinct. A difference uses the original length.
"""

from __future__ import annotations

import math
from pathlib import Path

import pytest

from src.detection.contract import FlowRejected
from src.detection.offline_packets import (
    OfflinePacket,
    features_from_offline_packets,
    live_packet_from_offline,
    offline_packet_from_mapping,
)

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
    variance = _sample_variance(lengths)
    values = {
        "packet_count_log1p": _log1p(float(len(lengths))),
        "total_bytes_log1p": _log1p(sum(lengths)),
        "fwd_packets_log1p": _log1p(float(fwd_packets)),
        "bwd_packets_log1p": _log1p(float(bwd_packets)),
        "fwd_bytes_log1p": _log1p(fwd_bytes),
        "bwd_bytes_log1p": _log1p(bwd_bytes),
        "fwd_packet_ratio": float(fwd_packets) / float(len(lengths)),
        "fwd_byte_ratio": 0.0 if sum(lengths) == 0.0 else fwd_bytes / sum(lengths),
        "duration_seconds_log1p": _log1p(timestamps[-1] - timestamps[0]),
        "inter_arrival_mean_seconds_log1p": _log1p(inter_arrival),
        "packet_length_mean_log1p": _log1p(sum(lengths) / float(len(lengths))),
        "packet_length_gaussian_differential_entropy_nats": _gaussian_entropy_nats(variance),
    }
    if include_port:
        values["dst_port"] = float(destination_port)
    return values


def _packets(
    lengths: list[tuple[float, float]],
    timestamps: list[float],
) -> list[OfflinePacket]:
    """lengths are (original, captured). The last packet is the reverse direction."""
    rows = []
    for index, ((original, captured), timestamp) in enumerate(zip(lengths, timestamps)):
        reverse = index == len(lengths) - 1 and len(lengths) > 1
        rows.append(
            OfflinePacket(
                timestamp_seconds=timestamp,
                original_length_bytes=original,
                captured_length_bytes=captured,
                src_ip="10.0.0.2" if reverse else "10.0.0.1",
                dst_ip="10.0.0.1" if reverse else "10.0.0.2",
                src_port=80 if reverse else 40000,
                dst_port=40000 if reverse else 80,
                protocol=6,
            )
        )
    return rows


def _assert_close(expected: dict[str, float], produced: dict[str, float]) -> None:
    assert list(expected) == list(produced)
    for name in expected:
        assert produced[name] == pytest.approx(expected[name], abs=ABSOLUTE_TOLERANCE)


def test_equal_lengths_match_the_independent_formulas() -> None:
    lengths = [(50.0, 50.0), (100.0, 100.0), (150.0, 150.0), (200.0, 200.0)]
    timestamps = [0.0, 0.5, 1.0, 1.5]
    assert all(original == captured for original, captured in lengths)
    produced = features_from_offline_packets(_packets(lengths, timestamps))
    original_lengths = [original for original, _captured in lengths]
    forward = [True, True, True, False]
    with_port = produced["with_port"]
    without_port = produced["without_port"]
    assert isinstance(with_port, dict)
    assert isinstance(without_port, dict)
    assert with_port["schema_id"] == WITH_PORT
    assert without_port["schema_id"] == WITHOUT_PORT
    assert produced["length_source"] == "original_length_bytes"
    assert produced["captured_length_used_as_contract_length"] is False
    assert produced["truncated_packet_count"] == 0
    with_vectors = with_port["vectors"]
    without_vectors = without_port["vectors"]
    assert isinstance(with_vectors, list)
    assert isinstance(without_vectors, list)
    assert with_vectors[0]["dst_port"] == 80.0
    assert "dst_port" not in without_vectors[0]
    _assert_close(
        _vector(
            lengths=original_lengths,
            timestamps=timestamps,
            forward=forward,
            destination_port=80,
            include_port=True,
        ),
        with_vectors[0],
    )
    _assert_close(
        _vector(
            lengths=original_lengths,
            timestamps=timestamps,
            forward=forward,
            destination_port=80,
            include_port=False,
        ),
        without_vectors[0],
    )
    entropy = with_vectors[0]["packet_length_gaussian_differential_entropy_nats"]
    histogram = _histogram_shannon_bits(original_lengths)
    assert entropy != pytest.approx(histogram, abs=1e-6)


def test_truncated_records_use_original_length() -> None:
    original_lengths = [80.0, 120.0, 160.0, 240.0]
    captured_lengths = [54.0, 54.0, 42.0, 54.0]
    timestamps = [0.0, 0.4, 0.8, 1.2]
    packets = _packets(list(zip(original_lengths, captured_lengths)), timestamps)
    for packet in packets:
        converted = live_packet_from_offline(packet)
        assert converted.size_bytes == packet.original_length_bytes
        assert converted.size_bytes != packet.captured_length_bytes
    produced = features_from_offline_packets(packets)
    assert produced["truncated_packet_count"] == 4
    assert produced["captured_length_used_as_contract_length"] is False
    with_port = produced["with_port"]
    without_port = produced["without_port"]
    assert isinstance(with_port, dict)
    assert isinstance(without_port, dict)
    with_vectors = with_port["vectors"]
    without_vectors = without_port["vectors"]
    assert isinstance(with_vectors, list)
    assert isinstance(without_vectors, list)
    forward = [True, True, True, False]
    expected_with = _vector(
        lengths=original_lengths,
        timestamps=timestamps,
        forward=forward,
        destination_port=80,
        include_port=True,
    )
    expected_without = _vector(
        lengths=original_lengths,
        timestamps=timestamps,
        forward=forward,
        destination_port=80,
        include_port=False,
    )
    captured_with = _vector(
        lengths=captured_lengths,
        timestamps=timestamps,
        forward=forward,
        destination_port=80,
        include_port=True,
    )
    _assert_close(expected_with, with_vectors[0])
    _assert_close(expected_without, without_vectors[0])
    assert with_vectors[0]["packet_length_mean_log1p"] != pytest.approx(
        captured_with["packet_length_mean_log1p"], abs=1e-6
    )
    assert with_vectors[0]["total_bytes_log1p"] != pytest.approx(
        captured_with["total_bytes_log1p"], abs=1e-6
    )
    assert with_vectors[0]["dst_port"] == 80.0
    assert "dst_port" not in without_vectors[0]


def test_zero_variance_entropy_is_zero_and_microseconds_convert_once() -> None:
    """1_500_000 microseconds is 1.5 seconds by dividing by 1000000 in this test."""
    start = offline_packet_from_mapping(
        {
            "timestamp_microseconds": 0,
            "original_length_bytes": 40,
            "captured_length_bytes": 40,
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 40000,
            "dst_port": 443,
            "protocol": 6,
        }
    )
    end = offline_packet_from_mapping(
        {
            "timestamp_microseconds": 1_500_000,
            "original_length_bytes": 40,
            "captured_length_bytes": 40,
            "src_ip": "10.0.0.1",
            "dst_ip": "10.0.0.2",
            "src_port": 40000,
            "dst_port": 443,
            "protocol": 6,
        }
    )
    assert end.timestamp_seconds == 1_500_000 / 1_000_000
    produced = features_from_offline_packets([start, end])
    with_port = produced["with_port"]
    without_port = produced["without_port"]
    assert isinstance(with_port, dict)
    assert isinstance(without_port, dict)
    with_vectors = with_port["vectors"]
    without_vectors = without_port["vectors"]
    assert isinstance(with_vectors, list)
    assert isinstance(without_vectors, list)
    assert with_vectors[0]["duration_seconds_log1p"] == pytest.approx(
        _log1p(1_500_000 / 1_000_000), abs=ABSOLUTE_TOLERANCE
    )
    assert with_vectors[0]["packet_length_gaussian_differential_entropy_nats"] == 0.0
    assert with_vectors[0]["dst_port"] == 443.0
    assert "dst_port" not in without_vectors[0]
    source = (ROOT / "src" / "detection" / "offline_packets.py").read_text(encoding="utf-8")
    assert "microseconds_to_seconds" in source
    assert "1_000_000" not in source
    assert "1000000" not in source
    assert "1e6" not in source


def test_missing_original_length_is_rejected_without_using_caplen() -> None:
    with pytest.raises(FlowRejected, match="original packet length is missing"):
        offline_packet_from_mapping(
            {
                "timestamp_seconds": 0.0,
                "caplen": 54,
                "captured_length_bytes": 54,
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "src_port": 40000,
                "dst_port": 80,
                "protocol": 6,
            }
        )


@pytest.mark.parametrize(
    ("original", "captured", "match"),
    [
        (-1.0, 0.0, "original packet length"),
        (float("nan"), 10.0, "original packet length"),
        (40.0, -5.0, "captured packet length"),
        (40.0, 80.0, "exceeds original"),
    ],
)
def test_invalid_lengths_are_rejected(original: float, captured: float, match: str) -> None:
    with pytest.raises(FlowRejected, match=match):
        OfflinePacket(
            timestamp_seconds=0.0,
            original_length_bytes=original,
            captured_length_bytes=captured,
            src_ip="10.0.0.1",
            dst_ip="10.0.0.2",
            src_port=40000,
            dst_port=80,
            protocol=6,
        )


def test_empty_packet_list_is_rejected() -> None:
    with pytest.raises(FlowRejected, match="packet list is empty"):
        features_from_offline_packets([])


def _histogram_shannon_bits(sizes: list[float]) -> float:
    """A different quantity, computed here so the Gaussian feature cannot alias it."""
    if len(sizes) < 2:
        return 0.0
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
