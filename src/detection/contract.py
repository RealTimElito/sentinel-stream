"""Versioned flow-feature contract shared by training and inference.

CSV rows from the CIC-IDS2017 export are already closed flows. They have no
source address, destination address, source port, protocol, or timestamp.
The training builder reads only the columns named below. The live builder
aggregates packets the capture path actually has (timestamp in seconds, size,
and the 5-tuple from scapy) and then calls the same vector function.

Gaussian differential entropy of packet-length variance is the entropy this
contract emits. Histogram Shannon entropy is a different quantity. The legacy
extractor in ``calculate_flow_entropy`` computes the histogram. This module
does not store that value under the Gaussian feature name.

Duration and inter-arrival time are seconds after one conversion. CICFlowMeter
writes those two columns in microseconds. Live packet timestamps are seconds.
"""

from __future__ import annotations

import hashlib
import json
import math
from dataclasses import dataclass
from typing import Mapping, Sequence

import numpy as np

from src.detection.engine import FeatureSchema

GAUSSIAN_ENTROPY_KIND = "gaussian_differential_nats"
HISTOGRAM_ENTROPY_KIND = "histogram_shannon_bits"
GAUSSIAN_ENTROPY_FEATURE = "packet_length_gaussian_differential_entropy_nats"
MISSING_VALUE_POLICY = "reject_row"
MICROS_PER_SECOND = 1_000_000.0
FLOW_IDLE_TIMEOUT_SECONDS = 120.0
FLOW_ACTIVE_TIMEOUT_SECONDS = 5.0
GOLDEN_ABSOLUTE_TOLERANCE = 1e-12
SCHEMA_ID_PREFIX = "sentinel.contract."

BASE_FEATURE_NAMES: tuple[str, ...] = (
    "packet_count_log1p",
    "total_bytes_log1p",
    "fwd_packets_log1p",
    "bwd_packets_log1p",
    "fwd_bytes_log1p",
    "bwd_bytes_log1p",
    "fwd_packet_ratio",
    "fwd_byte_ratio",
    "duration_seconds_log1p",
    "inter_arrival_mean_seconds_log1p",
    "packet_length_mean_log1p",
    GAUSSIAN_ENTROPY_FEATURE,
)
BASE_TRANSFORMS: tuple[str, ...] = (
    "log1p",
    "log1p",
    "log1p",
    "log1p",
    "log1p",
    "log1p",
    "identity",
    "identity",
    "log1p",
    "log1p",
    "log1p",
    "identity",
)
PORT_FEATURE = "dst_port"

CIC_SOURCE_COLUMNS: tuple[str, ...] = (
    "Destination Port",
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow IAT Mean",
    "Packet Length Mean",
    "Packet Length Variance",
)

_COUNT_FIELDS = ("fwd_packets", "bwd_packets")
_MAGNITUDE_FIELDS = (
    "fwd_bytes",
    "bwd_bytes",
    "duration_seconds",
    "inter_arrival_mean_seconds",
    "packet_length_mean_bytes",
    "packet_length_variance",
)


class FlowRejected(ValueError):
    """The row is missing a required value or the value is not usable.

    Training and inference both raise this and neither fills a substitute.
    """


@dataclass(frozen=True)
class FeatureContract:
    """One frozen feature schema. The id is the hash of this descriptor."""

    name: str
    version: str
    feature_names: tuple[str, ...]
    transforms: tuple[str, ...]
    entropy_feature: str
    entropy_kind: str
    includes_destination_port: bool
    missing_value_policy: str
    duration_output_unit: str
    inter_arrival_output_unit: str
    cic_duration_input_unit: str
    cic_inter_arrival_input_unit: str
    live_timestamp_unit: str
    packet_length_unit: str
    variance_estimator: str
    flow_identity_csv: str
    flow_identity_live: str
    idle_timeout_seconds: float
    active_timeout_seconds: float
    schema_id: str

    def __post_init__(self) -> None:
        if self.schema_id != schema_id_for(self.descriptor()):
            raise ValueError("schema id does not match the contract descriptor")
        if len(self.feature_names) != len(self.transforms):
            raise ValueError("transforms must align with feature names")
        if self.entropy_feature not in self.feature_names:
            raise ValueError("entropy feature is not in the feature list")
        port_present = PORT_FEATURE in self.feature_names
        if self.includes_destination_port != port_present:
            raise ValueError("destination port flag does not match the feature list")

    def descriptor(self) -> dict[str, object]:
        """Canonical fields that participate in the schema id."""
        return _descriptor_from_fields(
            {
                "active_timeout_seconds": self.active_timeout_seconds,
                "cic_duration_input_unit": self.cic_duration_input_unit,
                "cic_inter_arrival_input_unit": self.cic_inter_arrival_input_unit,
                "duration_output_unit": self.duration_output_unit,
                "entropy_feature": self.entropy_feature,
                "entropy_kind": self.entropy_kind,
                "feature_names": self.feature_names,
                "flow_identity_csv": self.flow_identity_csv,
                "flow_identity_live": self.flow_identity_live,
                "idle_timeout_seconds": self.idle_timeout_seconds,
                "includes_destination_port": self.includes_destination_port,
                "inter_arrival_output_unit": self.inter_arrival_output_unit,
                "live_timestamp_unit": self.live_timestamp_unit,
                "missing_value_policy": self.missing_value_policy,
                "name": self.name,
                "packet_length_unit": self.packet_length_unit,
                "transforms": self.transforms,
                "variance_estimator": self.variance_estimator,
                "version": self.version,
            }
        )

    def to_feature_schema(self) -> FeatureSchema:
        return FeatureSchema(
            name=self.name,
            version=self.version,
            feature_names=self.feature_names,
            schema_id=self.schema_id,
            entropy_kind=self.entropy_kind,
            transforms=self.transforms,
            includes_destination_port=self.includes_destination_port,
            missing_value_policy=self.missing_value_policy,
        )


@dataclass(frozen=True)
class FlowStatistics:
    """Closed-flow magnitudes in contract units. Identity is not a feature."""

    fwd_packets: float
    bwd_packets: float
    fwd_bytes: float
    bwd_bytes: float
    duration_seconds: float
    inter_arrival_mean_seconds: float
    packet_length_mean_bytes: float
    packet_length_variance: float
    destination_port: int
    identity: str
    identity_kind: str


@dataclass(frozen=True)
class LivePacket:
    """One packet the live capture path can actually observe."""

    timestamp_seconds: float
    size_bytes: float
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    protocol: int


def schema_id_for(descriptor: Mapping[str, object]) -> str:
    payload = json.dumps(descriptor, sort_keys=True, separators=(",", ":")).encode("utf-8")
    digest = hashlib.sha256(payload).hexdigest()[:20]
    return SCHEMA_ID_PREFIX + digest


def microseconds_to_seconds(microseconds: float) -> float:
    """Convert a CICFlowMeter microsecond column to seconds. One place only."""
    if isinstance(microseconds, bool) or not isinstance(microseconds, (int, float)):
        raise FlowRejected("microsecond value is missing or invalid")
    if not math.isfinite(float(microseconds)):
        raise FlowRejected("microsecond value is missing or invalid")
    return float(microseconds) / MICROS_PER_SECOND


def seconds_to_microseconds(seconds: float) -> float:
    """Inverse of ``microseconds_to_seconds``, used by the golden fixture only."""
    if not math.isfinite(seconds):
        raise FlowRejected("second value is missing or invalid")
    return float(seconds) * MICROS_PER_SECOND


def log1p_nonnegative(value: float) -> float:
    """Shared log1p. Negative and non-finite inputs are rejected, not clipped."""
    if not math.isfinite(value) or value < 0.0:
        raise FlowRejected("log1p input is missing or negative")
    return math.log1p(value)


def sample_variance(values: Sequence[float]) -> float:
    """Unbiased sample variance. Fewer than two values has variance 0."""
    count = len(values)
    if count < 2:
        return 0.0
    mean = sum(values) / float(count)
    total = sum((item - mean) ** 2 for item in values)
    return total / float(count - 1)


def gaussian_differential_entropy_nats(variance: float) -> float:
    """Differential entropy, in nats, of a Gaussian with this variance.

    Variance of 0 is the documented degenerate case and returns 0. This is
    not histogram Shannon entropy and it is not a fill for a missing column.
    """
    if not math.isfinite(variance) or variance < 0.0:
        raise FlowRejected("packet length variance is invalid")
    if variance == 0.0:
        return 0.0
    return 0.5 * math.log(2.0 * math.pi * math.e * variance)


def histogram_shannon_entropy_bits(sizes: Sequence[float], num_bins: int = 10) -> float:
    """Histogram Shannon entropy in bits. Not a contract feature."""
    if len(sizes) < 2:
        return 0.0
    array = np.asarray(list(sizes), dtype=float)
    if not np.all(np.isfinite(array)):
        raise FlowRejected("packet size is missing or invalid")
    hist, _edges = np.histogram(array, bins=num_bins)
    total = float(hist.sum())
    if total <= 0.0:
        return 0.0
    probability = hist.astype(float) / total
    probability = probability[probability > 0.0]
    return float(-np.sum(probability * np.log2(probability)))


def _whole_count(value: float, label: str) -> float:
    if not math.isfinite(value) or value < 0.0 or value != math.floor(value):
        raise FlowRejected(f"{label} is missing or invalid")
    return float(value)


def _nonnegative(value: float, label: str) -> float:
    if not math.isfinite(value) or value < 0.0:
        raise FlowRejected(f"{label} is missing or invalid")
    return float(value)


def require_port(value: float) -> int:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FlowRejected("destination port is missing or invalid")
    if not math.isfinite(float(value)) or value < 0.0 or value > 65535.0:
        raise FlowRejected("destination port is outside 0..65535")
    if float(value) != math.floor(float(value)):
        raise FlowRejected("destination port is not an integer")
    return int(value)


def _finite_float(value: object, label: str) -> float:
    if isinstance(value, bool) or value is None:
        raise FlowRejected(f"{label} is missing or invalid")
    if isinstance(value, (int, float)):
        number = float(value)
    elif isinstance(value, str):
        text = value.strip()
        if not text:
            raise FlowRejected(f"{label} is missing or invalid")
        try:
            number = float(text)
        except ValueError as exc:
            raise FlowRejected(f"{label} is missing or invalid") from exc
    else:
        raise FlowRejected(f"{label} is missing or invalid")
    if not math.isfinite(number):
        raise FlowRejected(f"{label} is missing or invalid")
    return number


def fwd_packet_ratio(fwd_packets: float, bwd_packets: float) -> float:
    total = fwd_packets + bwd_packets
    if total <= 0.0:
        raise FlowRejected("packet count is zero")
    return fwd_packets / total


def fwd_byte_ratio(fwd_bytes: float, bwd_bytes: float) -> float:
    total = fwd_bytes + bwd_bytes
    if total < 0.0:
        raise FlowRejected("byte count is negative")
    if total == 0.0:
        return 0.0
    return fwd_bytes / total


def _contract(
    *,
    include_port: bool,
    feature_names: Sequence[str] | None = None,
    transforms: Sequence[str] | None = None,
    entropy_kind: str = GAUSSIAN_ENTROPY_KIND,
    entropy_feature: str = GAUSSIAN_ENTROPY_FEATURE,
    version: str | None = None,
) -> FeatureContract:
    names = tuple(feature_names) if feature_names is not None else _default_names(include_port)
    used_transforms = (
        tuple(transforms) if transforms is not None else _default_transforms(include_port)
    )
    if len(names) != len(used_transforms):
        raise ValueError("transforms must align with feature names")
    resolved_version = version
    if resolved_version is None:
        resolved_version = "v1" if include_port else "v1.noport"
    draft = {
        "name": "sentinel.flow",
        "version": resolved_version,
        "feature_names": names,
        "transforms": used_transforms,
        "entropy_feature": entropy_feature,
        "entropy_kind": entropy_kind,
        "includes_destination_port": include_port,
        "missing_value_policy": MISSING_VALUE_POLICY,
        "duration_output_unit": "seconds",
        "inter_arrival_output_unit": "seconds",
        "cic_duration_input_unit": "microseconds",
        "cic_inter_arrival_input_unit": "microseconds",
        "live_timestamp_unit": "seconds",
        "packet_length_unit": "bytes",
        "variance_estimator": "sample_unbiased_n_minus_1",
        "flow_identity_csv": "capture_filename_and_row_index",
        "flow_identity_live": "bidirectional_5tuple_first_packet_forward",
        "idle_timeout_seconds": FLOW_IDLE_TIMEOUT_SECONDS,
        "active_timeout_seconds": FLOW_ACTIVE_TIMEOUT_SECONDS,
    }
    return FeatureContract(
        name="sentinel.flow",
        version=resolved_version,
        feature_names=names,
        transforms=used_transforms,
        entropy_feature=entropy_feature,
        entropy_kind=entropy_kind,
        includes_destination_port=include_port,
        missing_value_policy=MISSING_VALUE_POLICY,
        duration_output_unit="seconds",
        inter_arrival_output_unit="seconds",
        cic_duration_input_unit="microseconds",
        cic_inter_arrival_input_unit="microseconds",
        live_timestamp_unit="seconds",
        packet_length_unit="bytes",
        variance_estimator="sample_unbiased_n_minus_1",
        flow_identity_csv="capture_filename_and_row_index",
        flow_identity_live="bidirectional_5tuple_first_packet_forward",
        idle_timeout_seconds=FLOW_IDLE_TIMEOUT_SECONDS,
        active_timeout_seconds=FLOW_ACTIVE_TIMEOUT_SECONDS,
        schema_id=schema_id_for(_descriptor_from_fields(draft)),
    )


def _string_list(value: object) -> list[str]:
    if isinstance(value, (tuple, list)) and all(isinstance(item, str) for item in value):
        return [str(item) for item in value]
    raise TypeError("contract descriptor expected a list of strings")


def _descriptor_from_fields(fields: Mapping[str, object]) -> dict[str, object]:
    """Same keys as ``FeatureContract.descriptor``, without constructing one."""
    return {
        "active_timeout_seconds": fields["active_timeout_seconds"],
        "cic_duration_input_unit": fields["cic_duration_input_unit"],
        "cic_inter_arrival_input_unit": fields["cic_inter_arrival_input_unit"],
        "duration_output_unit": fields["duration_output_unit"],
        "entropy_feature": fields["entropy_feature"],
        "entropy_kind": fields["entropy_kind"],
        "feature_names": _string_list(fields["feature_names"]),
        "flow_close_policy": "idle_timeout_or_active_timeout",
        "flow_identity_csv": fields["flow_identity_csv"],
        "flow_identity_live": fields["flow_identity_live"],
        "histogram_shannon_is_a_contract_feature": False,
        "idle_timeout_seconds": fields["idle_timeout_seconds"],
        "includes_destination_port": fields["includes_destination_port"],
        "inter_arrival_output_unit": fields["inter_arrival_output_unit"],
        "live_timestamp_unit": fields["live_timestamp_unit"],
        "missing_value_policy": fields["missing_value_policy"],
        "name": fields["name"],
        "packet_length_unit": fields["packet_length_unit"],
        "transforms": _string_list(fields["transforms"]),
        "variance_estimator": fields["variance_estimator"],
        "version": fields["version"],
        "zero_byte_forward_ratio": 0.0,
        "zero_packet_flow": "reject",
        "zero_variance_entropy_nats": 0.0,
    }


def _default_names(include_port: bool) -> tuple[str, ...]:
    if include_port:
        return BASE_FEATURE_NAMES + (PORT_FEATURE,)
    return BASE_FEATURE_NAMES


def _default_transforms(include_port: bool) -> tuple[str, ...]:
    if include_port:
        return BASE_TRANSFORMS + ("identity",)
    return BASE_TRANSFORMS


def contract_with_destination_port() -> FeatureContract:
    """Live contract that copies destination port into the feature vector."""
    return _contract(include_port=True)


def contract_without_destination_port() -> FeatureContract:
    """Same contract with destination port omitted from the vector."""
    return _contract(include_port=False)


def contract_variant(
    *,
    include_port: bool,
    feature_names: Sequence[str] | None = None,
    transforms: Sequence[str] | None = None,
    entropy_kind: str = GAUSSIAN_ENTROPY_KIND,
    entropy_feature: str = GAUSSIAN_ENTROPY_FEATURE,
    version: str | None = None,
) -> FeatureContract:
    """Build a schema that tests use to prove incompatibility."""
    return _contract(
        include_port=include_port,
        feature_names=feature_names,
        transforms=transforms,
        entropy_kind=entropy_kind,
        entropy_feature=entropy_feature,
        version=version,
    )


def _validate_statistics(stats: FlowStatistics, contract: FeatureContract) -> None:
    if contract.entropy_kind != GAUSSIAN_ENTROPY_KIND:
        raise FlowRejected(
            f"the live and training builders compute {GAUSSIAN_ENTROPY_KIND}, "
            f"not {contract.entropy_kind}"
        )
    if contract.entropy_feature != GAUSSIAN_ENTROPY_FEATURE:
        raise FlowRejected("entropy feature name is not the Gaussian differential entropy")
    if contract.missing_value_policy != MISSING_VALUE_POLICY:
        raise FlowRejected("missing-value policy is not reject_row")
    _whole_count(stats.fwd_packets, "forward packet count")
    _whole_count(stats.bwd_packets, "backward packet count")
    for label in _MAGNITUDE_FIELDS:
        _nonnegative(float(getattr(stats, label)), label.replace("_", " "))
    if stats.fwd_packets + stats.bwd_packets <= 0.0:
        raise FlowRejected("packet count is zero")
    require_port(stats.destination_port)
    if stats.identity_kind not in {"capture_row", "bidirectional_5tuple"}:
        raise FlowRejected("flow identity kind is not one of the contract kinds")
    if not stats.identity:
        raise FlowRejected("flow identity is missing")


def vector_from_statistics(stats: FlowStatistics, contract: FeatureContract) -> dict[str, float]:
    """Map one closed flow onto the contract. Train and inference both call this."""
    _validate_statistics(stats, contract)
    packet_count = stats.fwd_packets + stats.bwd_packets
    total_bytes = stats.fwd_bytes + stats.bwd_bytes
    values = {
        "packet_count_log1p": log1p_nonnegative(packet_count),
        "total_bytes_log1p": log1p_nonnegative(total_bytes),
        "fwd_packets_log1p": log1p_nonnegative(stats.fwd_packets),
        "bwd_packets_log1p": log1p_nonnegative(stats.bwd_packets),
        "fwd_bytes_log1p": log1p_nonnegative(stats.fwd_bytes),
        "bwd_bytes_log1p": log1p_nonnegative(stats.bwd_bytes),
        "fwd_packet_ratio": fwd_packet_ratio(stats.fwd_packets, stats.bwd_packets),
        "fwd_byte_ratio": fwd_byte_ratio(stats.fwd_bytes, stats.bwd_bytes),
        "duration_seconds_log1p": log1p_nonnegative(stats.duration_seconds),
        "inter_arrival_mean_seconds_log1p": log1p_nonnegative(stats.inter_arrival_mean_seconds),
        "packet_length_mean_log1p": log1p_nonnegative(stats.packet_length_mean_bytes),
        GAUSSIAN_ENTROPY_FEATURE: gaussian_differential_entropy_nats(stats.packet_length_variance),
        PORT_FEATURE: float(stats.destination_port),
    }
    missing = [name for name in contract.feature_names if name not in values]
    if missing:
        raise FlowRejected("contract feature is not produced: " + ", ".join(missing))
    return {name: float(values[name]) for name in contract.feature_names}


def vector_tuple(stats: FlowStatistics, contract: FeatureContract) -> tuple[float, ...]:
    ordered = vector_from_statistics(stats, contract)
    return tuple(ordered[name] for name in contract.feature_names)


def statistics_from_cic_columns(values: Mapping[str, object], *, identity: str) -> FlowStatistics:
    """Training builder. Does not read addresses, timestamps, protocol, or source port."""
    missing = [name for name in CIC_SOURCE_COLUMNS if name not in values]
    if missing:
        raise FlowRejected("missing columns: " + ", ".join(missing))
    parsed = {name: _finite_float(values[name], name) for name in CIC_SOURCE_COLUMNS}
    for name in (
        "Total Fwd Packets",
        "Total Backward Packets",
        "Total Length of Fwd Packets",
        "Total Length of Bwd Packets",
        "Flow Duration",
        "Flow IAT Mean",
        "Packet Length Mean",
        "Packet Length Variance",
    ):
        if parsed[name] < 0.0:
            raise FlowRejected(f"{name} is missing or invalid")
    return FlowStatistics(
        fwd_packets=parsed["Total Fwd Packets"],
        bwd_packets=parsed["Total Backward Packets"],
        fwd_bytes=parsed["Total Length of Fwd Packets"],
        bwd_bytes=parsed["Total Length of Bwd Packets"],
        duration_seconds=microseconds_to_seconds(parsed["Flow Duration"]),
        inter_arrival_mean_seconds=microseconds_to_seconds(parsed["Flow IAT Mean"]),
        packet_length_mean_bytes=parsed["Packet Length Mean"],
        packet_length_variance=parsed["Packet Length Variance"],
        destination_port=require_port(parsed["Destination Port"]),
        identity=identity,
        identity_kind="capture_row",
    )


def cic_columns_from_statistics(stats: FlowStatistics) -> dict[str, float]:
    """Golden-fixture inverse. Real training rows are not built this way."""
    return {
        "Destination Port": float(stats.destination_port),
        "Flow Duration": seconds_to_microseconds(stats.duration_seconds),
        "Total Fwd Packets": stats.fwd_packets,
        "Total Backward Packets": stats.bwd_packets,
        "Total Length of Fwd Packets": stats.fwd_bytes,
        "Total Length of Bwd Packets": stats.bwd_bytes,
        "Flow IAT Mean": seconds_to_microseconds(stats.inter_arrival_mean_seconds),
        "Packet Length Mean": stats.packet_length_mean_bytes,
        "Packet Length Variance": stats.packet_length_variance,
    }


def _canonical_key(packet: LivePacket) -> tuple[tuple[str, int], tuple[str, int], int]:
    left = (packet.src_ip, packet.src_port)
    right = (packet.dst_ip, packet.dst_port)
    if left <= right:
        return (left, right, packet.protocol)
    return (right, left, packet.protocol)


def _require_packet(packet: LivePacket) -> None:
    if not packet.src_ip or not packet.dst_ip:
        raise FlowRejected("packet is missing an address")
    if not math.isfinite(packet.timestamp_seconds):
        raise FlowRejected("packet timestamp is missing or invalid")
    _nonnegative(packet.size_bytes, "packet size")
    require_port(packet.src_port)
    require_port(packet.dst_port)
    if not isinstance(packet.protocol, int) or isinstance(packet.protocol, bool):
        raise FlowRejected("packet protocol is missing or invalid")
    if packet.protocol < 0 or packet.protocol > 255:
        raise FlowRejected("packet protocol is missing or invalid")


def _segment_packets(
    packets: Sequence[LivePacket], contract: FeatureContract
) -> list[list[LivePacket]]:
    ordered = sorted(
        packets,
        key=lambda item: (item.timestamp_seconds, item.src_ip, item.src_port, item.dst_port),
    )
    segments: list[list[LivePacket]] = []
    current: list[LivePacket] = [ordered[0]]
    for packet in ordered[1:]:
        idle = packet.timestamp_seconds - current[-1].timestamp_seconds
        active = packet.timestamp_seconds - current[0].timestamp_seconds
        if idle > contract.idle_timeout_seconds or active > contract.active_timeout_seconds:
            segments.append(current)
            current = [packet]
        else:
            current.append(packet)
    segments.append(current)
    return segments


def _statistics_from_segment(segment: Sequence[LivePacket], *, identity: str) -> FlowStatistics:
    first = segment[0]
    forward_src = (first.src_ip, first.src_port)
    forward_dst = (first.dst_ip, first.dst_port)
    fwd_packets = 0
    bwd_packets = 0
    fwd_bytes = 0.0
    bwd_bytes = 0.0
    sizes: list[float] = []
    for packet in segment:
        sizes.append(float(packet.size_bytes))
        source = (packet.src_ip, packet.src_port)
        destination = (packet.dst_ip, packet.dst_port)
        if source == forward_src and destination == forward_dst:
            fwd_packets += 1
            fwd_bytes += float(packet.size_bytes)
        elif source == forward_dst and destination == forward_src:
            bwd_packets += 1
            bwd_bytes += float(packet.size_bytes)
        else:
            raise FlowRejected("packet does not belong to the flow direction")
    if len(segment) == 1:
        inter_arrival = 0.0
    else:
        gaps = [
            segment[index].timestamp_seconds - segment[index - 1].timestamp_seconds
            for index in range(1, len(segment))
        ]
        inter_arrival = sum(gaps) / float(len(gaps))
    duration = segment[-1].timestamp_seconds - segment[0].timestamp_seconds
    return FlowStatistics(
        fwd_packets=float(fwd_packets),
        bwd_packets=float(bwd_packets),
        fwd_bytes=fwd_bytes,
        bwd_bytes=bwd_bytes,
        duration_seconds=duration,
        inter_arrival_mean_seconds=inter_arrival,
        packet_length_mean_bytes=sum(sizes) / float(len(sizes)),
        packet_length_variance=sample_variance(sizes),
        destination_port=first.dst_port,
        identity=identity,
        identity_kind="bidirectional_5tuple",
    )


def statistics_from_packets(
    packets: Sequence[LivePacket],
    contract: FeatureContract | None = None,
) -> list[FlowStatistics]:
    """Live builder. CSV rows do not use this; they are already flows.

    The flow key is the bidirectional 5-tuple. Forward is the direction of
    the first packet in the segment. A segment closes when the idle gap is
    greater than 120 seconds or the active span is greater than 5 seconds.
    Those timeouts are the CICFlowMeter defaults, expressed in seconds.
    They are not applied to CSV rows.
    """
    if not packets:
        raise FlowRejected("packet list is empty")
    chosen = contract or contract_with_destination_port()
    for packet in packets:
        _require_packet(packet)
    grouped: dict[tuple[tuple[str, int], tuple[str, int], int], list[LivePacket]] = {}
    for packet in packets:
        grouped.setdefault(_canonical_key(packet), []).append(packet)
    flows: list[FlowStatistics] = []
    for key in sorted(
        grouped, key=lambda item: (item[2], item[0][0], item[0][1], item[1][0], item[1][1])
    ):
        segments = _segment_packets(grouped[key], chosen)
        for index, segment in enumerate(segments):
            identity = f"{key[2]}|{key[0][0]}:{key[0][1]}|{key[1][0]}:{key[1][1]}|{index}"
            flows.append(_statistics_from_segment(segment, identity=identity))
    return flows


def cicflowmeter_research_schema(feature_names: Sequence[str]) -> FeatureSchema:
    """78-column research reference. The live contract refuses this schema."""
    names = _unique_names(feature_names)
    if "Label" in names:
        raise ValueError("label is not a feature")
    if len(names) < 70:
        raise ValueError("research schema expects the wide CICFlowMeter list")
    descriptor = {
        "entropy_kind": "not_emitted_by_the_live_contract",
        "feature_names": list(names),
        "live_scoring": False,
        "name": "cicflowmeter.research",
        "version": "78",
    }
    return FeatureSchema(
        name="cicflowmeter.research",
        version="78",
        feature_names=names,
        schema_id=schema_id_for(descriptor),
        entropy_kind="not_emitted_by_the_live_contract",
        transforms=tuple("identity" for _name in names),
        includes_destination_port=False,
        missing_value_policy="research_reference_not_live",
    )


def _unique_names(feature_names: Sequence[str]) -> tuple[str, ...]:
    seen: dict[str, int] = {}
    names: list[str] = []
    for name in feature_names:
        if name == "Label":
            continue
        seen[name] = seen.get(name, 0) + 1
        names.append(name if seen[name] == 1 else f"{name} [{seen[name]}]")
    return tuple(names)


def golden_agreement(contract: FeatureContract) -> tuple[dict[str, float], dict[str, float]]:
    """Packet builder and CSV builder on the fixed golden flow."""
    packets = (
        LivePacket(0.0, 50, "10.0.0.1", "10.0.0.2", 40000, 80, 6),
        LivePacket(0.5, 100, "10.0.0.1", "10.0.0.2", 40000, 80, 6),
        LivePacket(1.0, 150, "10.0.0.1", "10.0.0.2", 40000, 80, 6),
        LivePacket(1.5, 200, "10.0.0.2", "10.0.0.1", 80, 40000, 6),
    )
    live = statistics_from_packets(packets, contract)[0]
    trained = statistics_from_cic_columns(
        cic_columns_from_statistics(live),
        identity="golden:0",
    )
    return vector_from_statistics(live, contract), vector_from_statistics(trained, contract)


def contract_document(contract: FeatureContract) -> dict[str, object]:
    """Sanitized description of one contract. No filesystem paths."""
    return {
        "schema_id": contract.schema_id,
        "name": contract.name,
        "version": contract.version,
        "feature_names": list(contract.feature_names),
        "transforms": list(contract.transforms),
        "entropy": {
            "feature": contract.entropy_feature,
            "kind": contract.entropy_kind,
            "unit": "nats",
            "formula": "0.5 * ln(2 * pi * e * sample_variance)",
            "zero_variance": 0.0,
            "histogram_shannon_feature": None,
            "histogram_shannon_kind": HISTOGRAM_ENTROPY_KIND,
            "live_path_computes": GAUSSIAN_ENTROPY_KIND,
            "legacy_extract_flow_features_computes": HISTOGRAM_ENTROPY_KIND,
            "aliased": False,
        },
        "destination_port": {
            "included": contract.includes_destination_port,
            "transform": "identity" if contract.includes_destination_port else "omitted",
            "source_csv": "Destination Port",
            "source_live": "first packet destination port in the forward direction",
        },
        "units": {
            "duration_output": contract.duration_output_unit,
            "inter_arrival_output": contract.inter_arrival_output_unit,
            "cic_duration_input": contract.cic_duration_input_unit,
            "cic_inter_arrival_input": contract.cic_inter_arrival_input_unit,
            "live_timestamp": contract.live_timestamp_unit,
            "conversion": "microseconds_to_seconds = value / 1000000",
            "packet_length": contract.packet_length_unit,
            "variance_estimator": contract.variance_estimator,
        },
        "missing_value_policy": contract.missing_value_policy,
        "invalid_value_policy": "reject_row",
        "zero_packet_flow": "reject",
        "zero_byte_forward_ratio": 0.0,
        "flow_identity": {
            "csv": contract.flow_identity_csv,
            "csv_is_already_a_flow": True,
            "csv_has_5tuple": False,
            "live": contract.flow_identity_live,
            "live_idle_timeout_seconds": contract.idle_timeout_seconds,
            "live_active_timeout_seconds": contract.active_timeout_seconds,
            "timeouts_applied_to_csv_rows": False,
        },
        "production_ready": False,
        "cicflowmeter_78_scores_on_live_path": False,
        "golden_absolute_tolerance": GOLDEN_ABSOLUTE_TOLERANCE,
    }
