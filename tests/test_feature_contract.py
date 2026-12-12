"""Golden fixtures for the shared feature contract.

Equivalent packet and CSV inputs must share a schema id and a feature vector.
Reorder, rename, log1p, entropy kind, and destination port each change the id.
"""

from __future__ import annotations

import json

import numpy as np
import pytest

from src.detection.contract import (
    GAUSSIAN_ENTROPY_FEATURE,
    GAUSSIAN_ENTROPY_KIND,
    GOLDEN_ABSOLUTE_TOLERANCE,
    HISTOGRAM_ENTROPY_KIND,
    FlowRejected,
    cic_columns_from_statistics,
    contract_variant,
    contract_with_destination_port,
    contract_without_destination_port,
    gaussian_differential_entropy_nats,
    histogram_shannon_entropy_bits,
    log1p_nonnegative,
    microseconds_to_seconds,
    sample_variance,
    statistics_from_cic_columns,
    statistics_from_packets,
    vector_from_statistics,
    LivePacket,
)
from src.utils.feature_engineering import calculate_flow_entropy, extract_flow_features

WITH_PORT = contract_with_destination_port()
WITHOUT_PORT = contract_without_destination_port()


def _packets() -> list[LivePacket]:
    return [
        LivePacket(0.0, 50, "10.0.0.1", "10.0.0.2", 40000, 80, 6),
        LivePacket(0.5, 100, "10.0.0.1", "10.0.0.2", 40000, 80, 6),
        LivePacket(1.0, 150, "10.0.0.1", "10.0.0.2", 40000, 80, 6),
        LivePacket(1.5, 200, "10.0.0.2", "10.0.0.1", 80, 40000, 6),
    ]


def test_training_and_inference_builders_match_on_the_golden_flow() -> None:
    contract = WITH_PORT
    live = statistics_from_packets(_packets(), contract)
    assert len(live) == 1
    trained = statistics_from_cic_columns(
        cic_columns_from_statistics(live[0]),
        identity="Monday-WorkingHours.pcap_ISCX.csv:0",
    )
    assert trained.identity_kind == "capture_row"
    assert live[0].identity_kind == "bidirectional_5tuple"
    left = vector_from_statistics(live[0], contract)
    right = vector_from_statistics(trained, contract)
    assert list(left) == list(contract.feature_names)
    assert json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)
    np.testing.assert_allclose(
        list(left.values()),
        list(right.values()),
        rtol=0.0,
        atol=GOLDEN_ABSOLUTE_TOLERANCE,
    )
    assert contract.schema_id == WITH_PORT.schema_id
    assert left[GAUSSIAN_ENTROPY_FEATURE] == pytest.approx(
        gaussian_differential_entropy_nats(sample_variance([50, 100, 150, 200]))
    )
    assert left["duration_seconds_log1p"] == pytest.approx(log1p_nonnegative(1.5))
    assert left["dst_port"] == 80.0
    assert microseconds_to_seconds(1_500_000) == pytest.approx(1.5)


def test_portless_schema_matches_and_omits_destination_port() -> None:
    live = statistics_from_packets(_packets(), WITHOUT_PORT)[0]
    trained = statistics_from_cic_columns(
        cic_columns_from_statistics(live),
        identity="capture:1",
    )
    left = vector_from_statistics(live, WITHOUT_PORT)
    right = vector_from_statistics(trained, WITHOUT_PORT)
    assert json.dumps(left, sort_keys=True) == json.dumps(right, sort_keys=True)
    assert "dst_port" not in left
    assert WITHOUT_PORT.feature_names == WITH_PORT.feature_names[:-1]
    assert WITHOUT_PORT.schema_id != WITH_PORT.schema_id


def test_histogram_shannon_is_not_the_gaussian_feature() -> None:
    sizes = [50, 100, 150, 200]
    shannon = histogram_shannon_entropy_bits(sizes)
    legacy = calculate_flow_entropy(sizes)
    gaussian = gaussian_differential_entropy_nats(sample_variance([float(size) for size in sizes]))
    assert shannon == pytest.approx(legacy)
    assert gaussian != pytest.approx(shannon)
    live = statistics_from_packets(_packets(), WITH_PORT)[0]
    vector = vector_from_statistics(live, WITH_PORT)
    assert vector[GAUSSIAN_ENTROPY_FEATURE] == pytest.approx(gaussian)
    assert vector[GAUSSIAN_ENTROPY_FEATURE] != pytest.approx(shannon)
    legacy_features = extract_flow_features(
        [{"timestamp": 0.0, "size": 50}, {"timestamp": 1.5, "size": 200}]
    )
    assert "entropy" in legacy_features
    assert GAUSSIAN_ENTROPY_FEATURE not in legacy_features
    assert WITH_PORT.entropy_kind == GAUSSIAN_ENTROPY_KIND


def test_csv_builder_does_not_require_addresses_or_source_ports() -> None:
    columns = {
        "Destination Port": 80,
        "Flow Duration": 1_500_000,
        "Total Fwd Packets": 3,
        "Total Backward Packets": 1,
        "Total Length of Fwd Packets": 300,
        "Total Length of Bwd Packets": 200,
        "Flow IAT Mean": 500_000,
        "Packet Length Mean": 125,
        "Packet Length Variance": sample_variance([50, 100, 150, 200]),
    }
    stats = statistics_from_cic_columns(columns, identity="Monday-WorkingHours.pcap_ISCX.csv:4")
    with_extra = dict(columns)
    with_extra["src_ip"] = "203.0.113.5"
    with_extra["timestamp"] = 1_700_000_000
    with_extra["protocol"] = 6
    with_extra["src_port"] = 9999
    other = statistics_from_cic_columns(with_extra, identity=stats.identity)
    assert vector_from_statistics(stats, WITH_PORT) == vector_from_statistics(other, WITH_PORT)
    assert stats.identity_kind == "capture_row"


def test_missing_and_invalid_values_are_rejected() -> None:
    columns = {
        "Destination Port": 80,
        "Flow Duration": 10,
        "Total Fwd Packets": 1,
        "Total Backward Packets": 0,
        "Total Length of Fwd Packets": 40,
        "Total Length of Bwd Packets": 0,
        "Flow IAT Mean": 0,
        "Packet Length Mean": 40,
        "Packet Length Variance": 0,
    }
    statistics_from_cic_columns(columns, identity="row:0")
    incomplete = dict(columns)
    del incomplete["Flow Duration"]
    with pytest.raises(FlowRejected, match="missing columns"):
        statistics_from_cic_columns(incomplete, identity="row:1")
    blank = dict(columns)
    blank["Packet Length Mean"] = ""
    with pytest.raises(FlowRejected):
        statistics_from_cic_columns(blank, identity="row:2")
    poisoned = dict(columns)
    poisoned["Flow Duration"] = "nan"
    with pytest.raises(FlowRejected):
        statistics_from_cic_columns(poisoned, identity="row:3")
    negative = dict(columns)
    negative["Total Fwd Packets"] = -1
    with pytest.raises(FlowRejected):
        statistics_from_cic_columns(negative, identity="row:4")
    with pytest.raises(FlowRejected, match="empty"):
        statistics_from_packets([], WITH_PORT)


def test_live_flow_closes_on_idle_and_active_timeouts() -> None:
    same = dict(src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=1, dst_port=80, protocol=6)
    short = [
        LivePacket(0.0, 40, **same),
        LivePacket(1.0, 40, **same),
        LivePacket(4.0, 40, **same),
    ]
    assert len(statistics_from_packets(short, WITH_PORT)) == 1
    active = [LivePacket(0.0, 40, **same), LivePacket(6.0, 40, **same)]
    assert len(statistics_from_packets(active, WITH_PORT)) == 2
    idle = [LivePacket(0.0, 40, **same), LivePacket(121.0, 40, **same)]
    assert len(statistics_from_packets(idle, WITH_PORT)) == 2


def test_schema_id_changes_for_reorder_rename_log1p_entropy_and_port() -> None:
    base = WITH_PORT
    reordered = contract_variant(
        include_port=True,
        feature_names=tuple(reversed(base.feature_names)),
        transforms=tuple(reversed(base.transforms)),
    )
    renamed_names = tuple(
        "packet_count" if name == "packet_count_log1p" else name for name in base.feature_names
    )
    renamed = contract_variant(include_port=True, feature_names=renamed_names)
    transforms = tuple(
        "identity" if name == "duration_seconds_log1p" else transform
        for name, transform in zip(base.feature_names, base.transforms)
    )
    log_mismatch = contract_variant(include_port=True, transforms=transforms)
    entropy = contract_variant(include_port=True, entropy_kind=HISTOGRAM_ENTROPY_KIND)
    identities = {
        base.schema_id,
        reordered.schema_id,
        renamed.schema_id,
        log_mismatch.schema_id,
        entropy.schema_id,
        WITHOUT_PORT.schema_id,
    }
    assert len(identities) == 6
    assert not base.to_feature_schema().compatible_with(reordered.to_feature_schema())
    assert not base.to_feature_schema().compatible_with(renamed.to_feature_schema())
    assert not base.to_feature_schema().compatible_with(log_mismatch.to_feature_schema())
    assert not base.to_feature_schema().compatible_with(entropy.to_feature_schema())
    assert not base.to_feature_schema().compatible_with(WITHOUT_PORT.to_feature_schema())
    with pytest.raises(FlowRejected, match="gaussian_differential_nats"):
        vector_from_statistics(statistics_from_packets(_packets(), base)[0], entropy)
