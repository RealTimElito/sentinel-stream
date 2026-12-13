"""Independent feature reference for the shared contract.

The expected vector is computed in this file from the stated definitions:
log1p, microseconds / 1e6, direction ratios, unbiased sample variance, and
Gaussian differential entropy ``0.5 * ln(2 * pi * e * sigma^2)``. Variance 0
is the stated degenerate case and contributes 0. Destination port is included
only for the with-port schema.

This module does not call the production log1p, variance, entropy, or
microsecond helpers. Those production functions are the system under test.
"""

from __future__ import annotations

import math
from typing import Sequence

from src.detection.contract import (
    GAUSSIAN_ENTROPY_FEATURE,
    LivePacket,
    contract_with_destination_port,
    contract_without_destination_port,
    statistics_from_cic_columns,
    statistics_from_packets,
    vector_from_statistics,
)

ABSOLUTE_TOLERANCE = 1e-12
IDLE_TIMEOUT_SECONDS = 120.0
ACTIVE_TIMEOUT_SECONDS = 5.0
MICROS_PER_SECOND = 1_000_000.0

# Fixed synthetic packets. Forward is the first packet's direction.
_FORWARD = (
    (0.0, 50.0, "10.0.0.1", "10.0.0.2", 40000, 80, 6),
    (0.5, 100.0, "10.0.0.1", "10.0.0.2", 40000, 80, 6),
    (1.0, 150.0, "10.0.0.1", "10.0.0.2", 40000, 80, 6),
    (1.5, 200.0, "10.0.0.2", "10.0.0.1", 80, 40000, 6),
)


def _packets(rows: Sequence[tuple[float, float, str, str, int, int, int]]) -> list[LivePacket]:
    return [LivePacket(*row) for row in rows]


def _sample_variance(sizes: Sequence[float]) -> float:
    count = len(sizes)
    if count < 2:
        return 0.0
    mean = sum(sizes) / float(count)
    return sum((item - mean) ** 2 for item in sizes) / float(count - 1)


def _gaussian_entropy_nats(variance: float) -> float:
    if variance == 0.0:
        return 0.0
    return 0.5 * math.log(2.0 * math.pi * math.e * variance)


def _log1p(value: float) -> float:
    return math.log1p(value)


def _reference_from_magnitudes(
    *,
    fwd_packets: float,
    bwd_packets: float,
    fwd_bytes: float,
    bwd_bytes: float,
    duration_seconds: float,
    inter_arrival_mean_seconds: float,
    packet_length_mean_bytes: float,
    packet_length_variance: float,
    destination_port: int,
    include_port: bool,
) -> dict[str, float]:
    packet_count = fwd_packets + bwd_packets
    total_bytes = fwd_bytes + bwd_bytes
    values = {
        "packet_count_log1p": _log1p(packet_count),
        "total_bytes_log1p": _log1p(total_bytes),
        "fwd_packets_log1p": _log1p(fwd_packets),
        "bwd_packets_log1p": _log1p(bwd_packets),
        "fwd_bytes_log1p": _log1p(fwd_bytes),
        "bwd_bytes_log1p": _log1p(bwd_bytes),
        "fwd_packet_ratio": fwd_packets / packet_count,
        "fwd_byte_ratio": 0.0 if total_bytes == 0.0 else fwd_bytes / total_bytes,
        "duration_seconds_log1p": _log1p(duration_seconds),
        "inter_arrival_mean_seconds_log1p": _log1p(inter_arrival_mean_seconds),
        "packet_length_mean_log1p": _log1p(packet_length_mean_bytes),
        GAUSSIAN_ENTROPY_FEATURE: _gaussian_entropy_nats(packet_length_variance),
    }
    if include_port:
        values["dst_port"] = float(destination_port)
    return values


def _segment(rows: Sequence[tuple[float, float, str, str, int, int, int]]) -> list[list[tuple]]:
    """Split one bidirectional flow on the stated 120s idle and 5s active limits."""
    ordered = sorted(rows, key=lambda item: (item[0], item[2], item[4], item[5]))
    segments: list[list[tuple]] = [[ordered[0]]]
    for packet in ordered[1:]:
        current = segments[-1]
        idle = packet[0] - current[-1][0]
        active = packet[0] - current[0][0]
        if idle > IDLE_TIMEOUT_SECONDS or active > ACTIVE_TIMEOUT_SECONDS:
            segments.append([packet])
        else:
            current.append(packet)
    return segments


def _magnitudes(segment: Sequence[tuple]) -> dict[str, float]:
    first = segment[0]
    forward_src = (first[2], first[4])
    forward_dst = (first[3], first[5])
    fwd_packets = 0
    bwd_packets = 0
    fwd_bytes = 0.0
    bwd_bytes = 0.0
    sizes: list[float] = []
    for packet in segment:
        sizes.append(float(packet[1]))
        source = (packet[2], packet[4])
        destination = (packet[3], packet[5])
        if source == forward_src and destination == forward_dst:
            fwd_packets += 1
            fwd_bytes += float(packet[1])
        elif source == forward_dst and destination == forward_src:
            bwd_packets += 1
            bwd_bytes += float(packet[1])
        else:
            raise AssertionError("synthetic packet is outside the bidirectional flow")
    if len(segment) == 1:
        inter_arrival = 0.0
    else:
        gaps = [segment[index][0] - segment[index - 1][0] for index in range(1, len(segment))]
        inter_arrival = sum(gaps) / float(len(gaps))
    return {
        "fwd_packets": float(fwd_packets),
        "bwd_packets": float(bwd_packets),
        "fwd_bytes": fwd_bytes,
        "bwd_bytes": bwd_bytes,
        "duration_seconds": float(segment[-1][0] - segment[0][0]),
        "inter_arrival_mean_seconds": inter_arrival,
        "packet_length_mean_bytes": sum(sizes) / float(len(sizes)),
        "packet_length_variance": _sample_variance(sizes),
        "destination_port": int(first[5]),
    }


def independent_vectors(
    rows: Sequence[tuple[float, float, str, str, int, int, int]],
    *,
    include_port: bool,
) -> list[dict[str, float]]:
    """Reference vectors for one flow's segments. Production math is not used."""
    vectors = []
    for segment in _segment(rows):
        magnitudes = _magnitudes(segment)
        vectors.append(
            _reference_from_magnitudes(
                fwd_packets=magnitudes["fwd_packets"],
                bwd_packets=magnitudes["bwd_packets"],
                fwd_bytes=magnitudes["fwd_bytes"],
                bwd_bytes=magnitudes["bwd_bytes"],
                duration_seconds=magnitudes["duration_seconds"],
                inter_arrival_mean_seconds=magnitudes["inter_arrival_mean_seconds"],
                packet_length_mean_bytes=magnitudes["packet_length_mean_bytes"],
                packet_length_variance=magnitudes["packet_length_variance"],
                destination_port=int(magnitudes["destination_port"]),
                include_port=include_port,
            )
        )
    return vectors


def _max_abs_diff(expected: dict[str, float], produced: dict[str, float]) -> float:
    assert list(expected) == list(produced)
    diffs = [abs(expected[name] - produced[name]) for name in expected]
    return max(diffs) if diffs else 0.0


def _worst_abs(expected: Sequence[dict[str, float]], produced: Sequence[dict[str, float]]) -> float:
    if len(expected) != len(produced):
        return math.inf
    worst = 0.0
    for left, right in zip(expected, produced):
        if list(left) != list(right):
            return math.inf
        worst = max(worst, _max_abs_diff(left, right))
    return worst


def measured_max_abs_difference() -> float:
    """Worst gap between the independent reference and the production builders.

    A mismatch is returned as a number. This function does not rewrite the
    reference from the production helpers.
    """
    worst = 0.0
    packets = _packets(_FORWARD)
    for contract, include_port in (
        (contract_with_destination_port(), True),
        (contract_without_destination_port(), False),
    ):
        expected = independent_vectors(_FORWARD, include_port=include_port)
        produced = [
            vector_from_statistics(stats, contract)
            for stats in statistics_from_packets(packets, contract)
        ]
        worst = max(worst, _worst_abs(expected, produced))
    single = ((0.0, 40.0, "10.0.0.1", "10.0.0.2", 40000, 443, 6),)
    produced_single = [
        vector_from_statistics(stats, contract_with_destination_port())
        for stats in statistics_from_packets(_packets(single), contract_with_destination_port())
    ]
    worst = max(worst, _worst_abs(independent_vectors(single, include_port=True), produced_single))
    duration_seconds = 1.5
    inter_arrival_seconds = 0.5
    sizes = (50.0, 100.0, 150.0, 200.0)
    variance = _sample_variance(sizes)
    columns = {
        "Destination Port": 80,
        "Flow Duration": duration_seconds * MICROS_PER_SECOND,
        "Total Fwd Packets": 3,
        "Total Backward Packets": 1,
        "Total Length of Fwd Packets": 300,
        "Total Length of Bwd Packets": 200,
        "Flow IAT Mean": inter_arrival_seconds * MICROS_PER_SECOND,
        "Packet Length Mean": sum(sizes) / float(len(sizes)),
        "Packet Length Variance": variance,
    }
    expected_csv = _reference_from_magnitudes(
        fwd_packets=3,
        bwd_packets=1,
        fwd_bytes=300,
        bwd_bytes=200,
        duration_seconds=columns["Flow Duration"] / MICROS_PER_SECOND,
        inter_arrival_mean_seconds=columns["Flow IAT Mean"] / MICROS_PER_SECOND,
        packet_length_mean_bytes=float(columns["Packet Length Mean"]),
        packet_length_variance=variance,
        destination_port=80,
        include_port=True,
    )
    produced_csv = vector_from_statistics(
        statistics_from_cic_columns(columns, identity="synthetic:0"),
        contract_with_destination_port(),
    )
    worst = max(worst, _worst_abs([expected_csv], [produced_csv]))
    contract = contract_without_destination_port()
    for rows in (
        (
            (0.0, 60.0, "10.0.0.8", "10.0.0.9", 12345, 53, 17),
            (121.0, 60.0, "10.0.0.8", "10.0.0.9", 12345, 53, 17),
        ),
        (
            (0.0, 10.0, "10.1.0.1", "10.1.0.2", 41000, 443, 6),
            (2.0, 20.0, "10.1.0.1", "10.1.0.2", 41000, 443, 6),
            (6.1, 30.0, "10.1.0.1", "10.1.0.2", 41000, 443, 6),
        ),
    ):
        produced_split = [
            vector_from_statistics(stats, contract)
            for stats in statistics_from_packets(_packets(rows), contract)
        ]
        worst = max(
            worst,
            _worst_abs(independent_vectors(rows, include_port=False), produced_split),
        )
    return worst


def test_packet_builder_matches_the_independent_reference() -> None:
    rows = _FORWARD
    packets = _packets(rows)
    worst = 0.0
    for contract, include_port in (
        (contract_with_destination_port(), True),
        (contract_without_destination_port(), False),
    ):
        expected = independent_vectors(rows, include_port=include_port)
        produced = [
            vector_from_statistics(stats, contract)
            for stats in statistics_from_packets(packets, contract)
        ]
        worst = max(worst, _worst_abs(expected, produced))
        assert ("dst_port" in expected[0]) is include_port
    assert worst <= ABSOLUTE_TOLERANCE
    variance = _sample_variance([50.0, 100.0, 150.0, 200.0])
    assert variance == (12500.0 / 3.0)
    entropy = expected_entropy = _gaussian_entropy_nats(variance)
    assert entropy == 0.5 * math.log(2.0 * math.pi * math.e * variance)
    assert (
        independent_vectors(rows, include_port=True)[0][GAUSSIAN_ENTROPY_FEATURE]
        == expected_entropy
    )


def test_csv_builder_converts_microseconds_independently() -> None:
    """Duration and inter-arrival enter as microseconds and become seconds / 1e6."""
    duration_seconds = 1.5
    inter_arrival_seconds = 0.5
    sizes = (50.0, 100.0, 150.0, 200.0)
    variance = _sample_variance(sizes)
    mean = sum(sizes) / float(len(sizes))
    columns = {
        "Destination Port": 80,
        "Flow Duration": duration_seconds * MICROS_PER_SECOND,
        "Total Fwd Packets": 3,
        "Total Backward Packets": 1,
        "Total Length of Fwd Packets": 300,
        "Total Length of Bwd Packets": 200,
        "Flow IAT Mean": inter_arrival_seconds * MICROS_PER_SECOND,
        "Packet Length Mean": mean,
        "Packet Length Variance": variance,
    }
    assert columns["Flow Duration"] / MICROS_PER_SECOND == duration_seconds
    assert columns["Flow IAT Mean"] / MICROS_PER_SECOND == inter_arrival_seconds
    expected = _reference_from_magnitudes(
        fwd_packets=3,
        bwd_packets=1,
        fwd_bytes=300,
        bwd_bytes=200,
        duration_seconds=columns["Flow Duration"] / MICROS_PER_SECOND,
        inter_arrival_mean_seconds=columns["Flow IAT Mean"] / MICROS_PER_SECOND,
        packet_length_mean_bytes=mean,
        packet_length_variance=variance,
        destination_port=80,
        include_port=True,
    )
    contract = contract_with_destination_port()
    produced = vector_from_statistics(
        statistics_from_cic_columns(columns, identity="synthetic:0"),
        contract,
    )
    diff = _max_abs_diff(expected, produced)
    assert diff <= ABSOLUTE_TOLERANCE
    assert expected["duration_seconds_log1p"] == math.log1p(1.5)
    assert expected["inter_arrival_mean_seconds_log1p"] == math.log1p(0.5)


def test_zero_variance_entropy_is_the_degenerate_zero() -> None:
    rows = ((0.0, 40.0, "10.0.0.1", "10.0.0.2", 40000, 443, 6),)
    expected = independent_vectors(rows, include_port=True)[0]
    assert expected[GAUSSIAN_ENTROPY_FEATURE] == 0.0
    assert expected["duration_seconds_log1p"] == math.log1p(0.0)
    assert expected["fwd_packet_ratio"] == 1.0
    assert expected["dst_port"] == 443.0
    produced = vector_from_statistics(
        statistics_from_packets(_packets(rows), contract_with_destination_port())[0],
        contract_with_destination_port(),
    )
    assert _max_abs_diff(expected, produced) <= ABSOLUTE_TOLERANCE


def test_idle_and_active_timeouts_split_segments() -> None:
    idle_rows = (
        (0.0, 60.0, "10.0.0.8", "10.0.0.9", 12345, 53, 17),
        (121.0, 60.0, "10.0.0.8", "10.0.0.9", 12345, 53, 17),
    )
    active_rows = (
        (0.0, 10.0, "10.1.0.1", "10.1.0.2", 41000, 443, 6),
        (2.0, 20.0, "10.1.0.1", "10.1.0.2", 41000, 443, 6),
        (6.1, 30.0, "10.1.0.1", "10.1.0.2", 41000, 443, 6),
    )
    contract = contract_without_destination_port()
    for rows in (idle_rows, active_rows):
        expected = independent_vectors(rows, include_port=False)
        assert len(expected) == 2
        produced = [
            vector_from_statistics(stats, contract)
            for stats in statistics_from_packets(_packets(rows), contract)
        ]
        assert _worst_abs(expected, produced) <= ABSOLUTE_TOLERANCE
        assert "dst_port" not in expected[0]
