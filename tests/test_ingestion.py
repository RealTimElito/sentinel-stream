"""Acceptance tests for passive ingestion on synthetic fixtures.

These tests do not execute scripts/capture_live.py and do not open an interface.
"""

import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

from src.ingestion.adapters import ingest_fixture
from src.ingestion.adapters.pcap_replay import assemble_pcap, ethernet_ipv4_frame
from src.ingestion.capture import PacketCapture, PacketMetadata
from src.ingestion.provenance import (
    FEATURE_VERSION_UNASSIGNED,
    SCHEMA_VERSION,
    compute_event_id,
    parse_zoned_timestamp,
)
from src.ingestion.publish import Publisher

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "ingestion"
VENV_PYTHON = os.environ.get("SENTINEL_PYTHON", sys.executable)
PAYLOAD_MARKER = b"SYNTHETIC-PAYLOAD-MARKER"

HAPPY = {
    "zeek_conn": FIXTURES / "zeek_conn.jsonl",
    "suricata_eve": FIXTURES / "suricata_eve.jsonl",
    "pcap_replay": FIXTURES / "pcap_replay.jsonl",
    "flow_metadata": FIXTURES / "flow_metadata.jsonl",
}


@pytest.fixture(autouse=True)
def forbid_live_capture(monkeypatch):
    def fail_start(self):
        raise AssertionError("live capture started")

    def fail_scapy(*_args, **_kwargs):
        raise AssertionError("scapy capture started")

    monkeypatch.setattr(PacketCapture, "start", fail_start)
    monkeypatch.setattr("src.ingestion.capture.capture_with_scapy_fallback", fail_scapy)
    assert "scripts.capture_live" not in sys.modules


def replay(path, max_queue_size=1000, buffer=None, accounting="replay"):
    publisher = Publisher(
        max_queue_size=max_queue_size,
        accounting=accounting,
        beta_buffer=buffer,
    )
    ingest_fixture(path, publisher)
    if accounting == "replay":
        publisher.assert_invariants()
    return publisher


def without_ingest(events):
    copied = []
    for event in events:
        item = dict(event)
        item.pop("ingest_timestamp", None)
        if "features" in item:
            item["features"] = dict(item["features"])
        if "provenance" in item:
            item["provenance"] = dict(item["provenance"])
        copied.append(item)
    return copied


def assert_event_shape(event, source_id):
    assert event["schema_version"] == SCHEMA_VERSION
    assert event["source_id"] == source_id
    assert isinstance(event["sensor_id"], str) and event["sensor_id"]
    assert isinstance(event["evidence_ref"], str) and event["evidence_ref"]
    provenance = event["provenance"]
    assert provenance["adapter_name"] == source_id
    assert provenance["adapter_version"]
    assert provenance["input_class"] == "synthetic_fixture"
    assert provenance["timestamp_basis"]
    assert "beta_schema_default" not in provenance
    assert event["event_id"] == compute_event_id(
        sensor_id=event["sensor_id"],
        source_id=event["source_id"],
        event_timestamp=event["event_timestamp"],
        src_ip=event["src_ip"],
        dst_ip=event["dst_ip"],
        src_port=event["src_port"],
        dst_port=event["dst_port"],
        protocol=event["protocol"],
        adapter_record_id=event["adapter_record_id"],
    )
    encoded = json.dumps(event)
    assert PAYLOAD_MARKER.decode() not in encoded
    assert "payload" not in event
    for value in event.values():
        assert not isinstance(value, (bytes, bytearray))


@pytest.mark.parametrize(
    "source_id",
    ["zeek_conn", "suricata_eve", "pcap_replay", "flow_metadata"],
)
def test_adapters_emit_sentinel_event_v1(source_id):
    snapshot = replay(HAPPY[source_id]).snapshot()
    assert snapshot["events"]
    assert snapshot["accounting"] == "replay"
    assert snapshot["live_sensor_ids"] == []
    for event in snapshot["events"]:
        assert_event_shape(event, source_id)


def test_replay_is_deterministic():
    for path in HAPPY.values():
        first = replay(path).snapshot()
        second = replay(path).snapshot()
        assert [event["event_id"] for event in first["events"]] == [
            event["event_id"] for event in second["events"]
        ]
        assert without_ingest(first["events"]) == without_ingest(second["events"])
        assert first["counters"] == second["counters"]


def test_zeek_features_omit_unobserved_keys():
    event = replay(HAPPY["zeek_conn"]).snapshot()["events"][0]
    features = event["features"]
    assert features["duration"] == 0.25
    assert features["total_bytes"] == 600
    assert isinstance(features["total_bytes"], int)
    assert features["feature_version"] == FEATURE_VERSION_UNASSIGNED
    assert "inter_arrival_mean" not in features
    assert "packet_size" not in event
    assert "tcp_flags" not in event
    assert "conn_state" not in event
    assert "SF" not in json.dumps(event)


def test_suricata_uses_source_timezone_and_typed_features():
    event = replay(HAPPY["suricata_eve"]).snapshot()["events"][0]
    assert event["event_timestamp"] == parse_zoned_timestamp("2023-11-14T22:13:20.000000+0000")
    assert "T" not in event["event_timestamp"]
    features = event["features"]
    assert features["duration"] == 1.0
    assert features["total_bytes"] == 300
    assert features["packet_count"] == 4
    assert isinstance(features["packet_count"], int)
    assert isinstance(features["total_bytes"], int)
    assert "size_mean" not in features


def test_pcap_fixture_is_metadata_only():
    events = replay(HAPPY["pcap_replay"]).snapshot()["events"]
    assert len(events) == 2
    tcp_event, udp_event = events
    assert tcp_event["protocol"] == 6
    assert tcp_event["src_port"] == 12345
    assert tcp_event["dst_port"] == 80
    assert tcp_event["tcp_flags"] == 2
    assert tcp_event["packet_size"] == 54
    assert tcp_event["event_timestamp"] == "1700000300.25"
    assert udp_event["protocol"] == 17
    assert udp_event["src_port"] == 53
    assert udp_event["packet_size"] == 42
    assert "tcp_flags" not in udp_event
    assert "features" not in tcp_event
    assert PAYLOAD_MARKER not in (FIXTURES / "pcap_replay.pcap").read_bytes()


def test_payload_bytes_are_absent_from_the_event(tmp_path):
    frame = ethernet_ipv4_frame(
        "10.9.0.1",
        "10.9.0.2",
        12345,
        80,
        6,
        payload=PAYLOAD_MARKER,
    )
    (tmp_path / "payload.pcap").write_bytes(assemble_pcap([(1700000400, 0, frame)]))
    sidecar = tmp_path / "payload.jsonl"
    sidecar.write_text(
        json.dumps(
            {
                "fixture_id": "pcap-payload",
                "input_class": "synthetic_fixture",
                "source_id": "pcap_replay",
                "sensor_id": "sensor-pcap-payload",
                "pcap_file": "payload.pcap",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    snapshot = replay(sidecar).snapshot()
    encoded = json.dumps(snapshot)
    assert PAYLOAD_MARKER.decode() not in encoded
    assert snapshot["events"][0]["packet_size"] == 54 + len(PAYLOAD_MARKER)
    assert snapshot["counters"]["sensor-pcap-payload"]["accepts"] == 1
    assert snapshot["counters"]["sensor-pcap-payload"]["rejects"] == 0


def test_suricata_payload_is_rejected_and_not_copied(tmp_path):
    marker = "SURICATA-PAYLOAD-MARKER"
    path = tmp_path / "alert.jsonl"
    path.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "fixture_id": "suricata-alert",
                        "input_class": "synthetic_fixture",
                        "source_id": "suricata_eve",
                        "sensor_id": "sensor-suricata-alert",
                    }
                ),
                json.dumps(
                    {
                        "timestamp": "2023-11-14T22:13:20.000000+0000",
                        "event_type": "alert",
                        "flow_id": 9,
                        "src_ip": "10.2.0.1",
                        "src_port": 1,
                        "dest_ip": "10.2.0.2",
                        "dest_port": 2,
                        "proto": "TCP",
                        "payload": marker,
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    snapshot = replay(path).snapshot()
    assert snapshot["events"] == []
    assert snapshot["reject_reasons"] == [
        {"sensor_id": "sensor-suricata-alert", "reason": "payload_not_allowed"}
    ]
    assert marker not in json.dumps(snapshot)


def test_malformed_records_increment_rejects_and_are_not_emitted():
    snapshot = replay(FIXTURES / "malformed_zeek.jsonl").snapshot()
    assert len(snapshot["events"]) == 1
    event = snapshot["events"][0]
    assert event["adapter_record_id"] == "Cgood"
    assert event["src_port"] == 1111
    assert event["dst_port"] == 2222
    reasons = [item["reason"] for item in snapshot["reject_reasons"]]
    assert reasons == [
        "malformed_json",
        "missing_src_port",
        "timestamp_not_unix",
        "missing_timestamp",
    ]
    counters = snapshot["counters"]["sensor-zeek-bad"]
    assert counters["accepts"] == 1
    assert counters["rejects"] == 4
    assert snapshot["unexplained_loss"]["sensor-zeek-bad"] == 0
    emitted = json.dumps(snapshot["events"])
    assert "Cmissing" not in emitted
    assert "Cdefault" not in emitted
    assert "not-a-time" not in emitted


def test_naive_suricata_timestamp_is_rejected():
    snapshot = replay(FIXTURES / "naive_suricata.jsonl").snapshot()
    assert snapshot["events"] == []
    assert snapshot["reject_reasons"] == [
        {"sensor_id": "sensor-suricata-naive", "reason": "timestamp_missing_timezone"}
    ]


def test_unauthorized_input_class_is_rejected():
    snapshot = replay(FIXTURES / "rejected_input_class.jsonl").snapshot()
    assert snapshot["events"] == []
    assert snapshot["counters"]["sensor-live"]["rejects"] == 1
    assert snapshot["counters"]["sensor-live"]["accepts"] == 0
    assert snapshot["reject_reasons"][0]["reason"] == "rejected_input_class"


def test_beta_timestamp_alias_is_not_accepted_on_flow_metadata(tmp_path):
    path = tmp_path / "alias.jsonl"
    path.write_text(
        "\n".join(
            [
                json.dumps(
                    {
                        "fixture_id": "alias",
                        "input_class": "synthetic_fixture",
                        "source_id": "flow_metadata",
                        "sensor_id": "sensor-alias",
                    }
                ),
                json.dumps(
                    {
                        "record_id": "alias-1",
                        "timestamp": "1700000100",
                        "src_ip": "10.3.0.1",
                        "dst_ip": "10.3.0.2",
                        "src_port": 1,
                        "dst_port": 2,
                        "protocol": 6,
                        "packet_size": 40,
                    }
                ),
            ]
        )
        + "\n",
        encoding="utf-8",
    )
    snapshot = replay(path).snapshot()
    assert snapshot["events"] == []
    assert snapshot["reject_reasons"][0]["reason"] == "missing_timestamp"


def test_two_sensors_keep_separate_counters():
    snapshot = replay(FIXTURES / "two_sensors.jsonl").snapshot()
    assert "sensor-unused" not in snapshot["counters"]
    sensor_a = snapshot["counters"]["sensor-a"]
    sensor_b = snapshot["counters"]["sensor-b"]
    assert sensor_a["accepts"] == 1
    assert sensor_a["rejects"] == 1
    assert sensor_b["accepts"] == 1
    assert sensor_b["rejects"] == 0
    assert {event["sensor_id"] for event in snapshot["events"]} == {"sensor-a", "sensor-b"}
    assert "not-an-ip" not in json.dumps(snapshot["events"])


def test_duplicate_event_id_collapses_inside_one_replay():
    snapshot = replay(FIXTURES / "duplicate_flow.jsonl").snapshot()
    counters = snapshot["counters"]["sensor-dup"]
    assert len(snapshot["events"]) == 1
    assert counters["source_records_seen"] == 2
    assert counters["accepts"] == 1
    assert counters["duplicates_collapsed"] == 1
    assert counters["rejects"] == 0


def test_bounded_queue_counts_drops_and_backpressure(tmp_path):
    lines = [
        json.dumps(
            {
                "fixture_id": "overflow",
                "input_class": "synthetic_fixture",
                "source_id": "flow_metadata",
                "sensor_id": "sensor-q",
            }
        )
    ]
    for index in range(3):
        lines.append(
            json.dumps(
                {
                    "record_id": f"q{index}",
                    "event_timestamp": str(1700001000 + index),
                    "src_ip": "10.9.1.1",
                    "dst_ip": "10.9.1.2",
                    "src_port": 1000 + index,
                    "dst_port": 80,
                    "protocol": 6,
                    "packet_size": 50 + index,
                }
            )
        )
    path = tmp_path / "overflow.jsonl"
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    snapshot = replay(path, max_queue_size=1).snapshot()
    counters = snapshot["counters"]["sensor-q"]
    assert counters["queue_accepts"] == 1
    assert counters["drops"] == 2
    assert counters["backpressure"] == 2
    assert counters["accepts"] == 3
    assert len(snapshot["events"]) == 1
    assert snapshot["unexplained_loss"]["sensor-q"] == 0


def test_drop_counters_stay_with_the_sensor_that_was_refused(tmp_path):
    header = {
        "fixture_id": "split-queue",
        "input_class": "synthetic_fixture",
        "source_id": "flow_metadata",
        "sensor_id": "sensor-unused",
    }
    records = [
        {
            "record_id": "first",
            "sensor_id": "sensor-a",
            "event_timestamp": "1700002000",
            "src_ip": "10.4.0.1",
            "dst_ip": "10.4.0.2",
            "src_port": 10,
            "dst_port": 20,
            "protocol": 6,
            "packet_size": 40,
        },
        {
            "record_id": "second",
            "sensor_id": "sensor-b",
            "event_timestamp": "1700002001",
            "src_ip": "10.5.0.1",
            "dst_ip": "10.5.0.2",
            "src_port": 11,
            "dst_port": 21,
            "protocol": 17,
            "packet_size": 41,
        },
    ]
    path = tmp_path / "split.jsonl"
    path.write_text(
        "\n".join([json.dumps(header), json.dumps(records[0]), json.dumps(records[1])]) + "\n",
        encoding="utf-8",
    )
    snapshot = replay(path, max_queue_size=1).snapshot()
    assert snapshot["counters"]["sensor-a"]["drops"] == 0
    assert snapshot["counters"]["sensor-a"]["queue_accepts"] == 1
    assert snapshot["counters"]["sensor-b"]["drops"] == 1
    assert snapshot["counters"]["sensor-b"]["backpressure"] == 1
    assert snapshot["counters"]["sensor-b"]["queue_accepts"] == 0


def test_beta_mirror_calls_add_packet_and_does_not_invent_packet_size():
    class FakeBuffer:
        def __init__(self):
            self.calls = []

        def add_packet(self, metadata):
            self.calls.append(metadata)
            return "1-0"

    buffer = FakeBuffer()
    queued = replay(HAPPY["flow_metadata"], buffer=buffer).snapshot()
    assert len(buffer.calls) == 1
    assert isinstance(buffer.calls[0], PacketMetadata)
    assert buffer.calls[0].packet_size == 96
    assert buffer.calls[0].sensor_id == "sensor-flow-1"
    assert queued["events"][0]["schema_version"] == SCHEMA_VERSION
    assert queued["events"][0]["provenance"]["adapter_name"] == "flow_metadata"

    skipped_buffer = FakeBuffer()
    zeek = replay(HAPPY["zeek_conn"], buffer=skipped_buffer).snapshot()
    assert skipped_buffer.calls == []
    assert zeek["counters"]["sensor-zeek-1"]["beta_mirror_skipped"] == 2
    assert "packet_size" not in zeek["events"][0]


def test_packet_metadata_optional_fields_keep_existing_callers_working():
    metadata = PacketMetadata(
        timestamp=1.5,
        src_ip="10.0.0.1",
        dst_ip="10.0.0.2",
        src_port=1,
        dst_port=2,
        protocol=6,
        packet_size=64,
    )
    assert metadata.tcp_flags is None
    assert metadata.sensor_id is None
    assert metadata.source_id is None
    assert metadata.event_id is None
    assert metadata.features is None
    assert metadata.provenance is None
    assert metadata.evidence_ref is None


def test_live_accounting_rejects_without_starting_capture():
    event = replay(HAPPY["flow_metadata"]).snapshot()["events"][0]
    live = Publisher(accounting="live")
    assert live.submit(dict(event)) is False
    snapshot = live.snapshot()
    assert snapshot["events"] == []
    assert snapshot["replay_sensor_ids"] == []
    assert snapshot["counters"]["sensor-flow-1"]["rejects"] == 1
    assert snapshot["reject_reasons"][0]["reason"] == "live_capture_not_authorized"


def test_capture_live_script_is_not_executed():
    source = (ROOT / "scripts" / "capture_live.py").read_text(encoding="utf-8")
    guard = source.index("SENTINEL_ALLOW_LIVE_CAPTURE")
    assert guard < source.index("RedisBuffer(")
    assert guard < source.index("PacketCapture(")
    assert "scripts.capture_live" not in sys.modules
    replay_source = (ROOT / "scripts" / "replay_fixtures.py").read_text(encoding="utf-8")
    assert "PacketCapture(" not in replay_source
    assert "scapy" not in replay_source


def test_replay_script_is_deterministic_and_refuses_unapproved_input():
    fixtures = [str(path.relative_to(ROOT)) for path in HAPPY.values()]
    command = [VENV_PYTHON, "scripts/replay_fixtures.py", *fixtures]
    assert all("capture_live.py" not in part for part in command)
    env = os.environ.copy()
    env["PYTHONPATH"] = "."
    env["TORCH_DEVICE"] = "cpu"
    env.pop("SENTINEL_ALLOW_LIVE_CAPTURE", None)
    first = subprocess.run(
        command,
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    second = subprocess.run(
        command,
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert first.returncode == 0, first.stderr
    assert second.returncode == 0, second.stderr
    loaded_first = json.loads(first.stdout)
    loaded_second = json.loads(second.stdout)
    assert loaded_first["live_capture"] is False
    assert loaded_first["input_class"] == "synthetic_fixture"
    for left, right in zip(loaded_first["fixtures"], loaded_second["fixtures"]):
        assert left["event_ids"] == right["event_ids"]
        assert left["event_ids"]
        assert left["counters"] == right["counters"]
        assert PAYLOAD_MARKER.decode() not in json.dumps(left["events"])
    refused = subprocess.run(
        [VENV_PYTHON, "scripts/replay_fixtures.py", "data/raw/unapproved.jsonl"],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert refused.returncode == 2
    assert "scripts.capture_live" not in sys.modules
