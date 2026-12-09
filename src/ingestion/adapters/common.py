"""Shared parsing for passive fixture adapters."""

from __future__ import annotations

import ipaddress
import json
import time
from dataclasses import dataclass
from decimal import Decimal
from pathlib import Path
from typing import Any, Optional

from ..provenance import (
    IngestReject,
    SCHEMA_VERSION,
    build_provenance,
    canonical_decimal_seconds,
    compute_event_id,
    require_input_class,
    sha256_hex,
    typed_features,
)

_PROTOCOL_NAMES = {"tcp": 6, "udp": 17, "icmp": 1}


@dataclass
class FixtureHeader:
    fixture_id: str
    input_class: str
    source_id: str
    sensor_id: str
    pcap_file: Optional[str]
    path: Path


@dataclass
class RecordContext:
    sensor_id: str
    source_id: str
    input_class: str
    evidence_ref: str
    adapter_name: str
    adapter_version: str
    timestamp_basis: str


def decode_json_object(raw: bytes) -> dict[str, Any]:
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise IngestReject("undecodable_record") from exc
    try:
        value = json.loads(text)
    except json.JSONDecodeError as exc:
        raise IngestReject("malformed_json") from exc
    if not isinstance(value, dict):
        raise IngestReject("record_not_object")
    if any(key in value for key in ("payload", "packet", "raw_packet", "packet_bytes")):
        raise IngestReject("payload_not_allowed")
    return value


def load_jsonl_fixture(path: Path) -> tuple[FixtureHeader, list[bytes]]:
    try:
        data = path.read_bytes()
    except OSError as exc:
        raise IngestReject("fixture_unreadable") from exc
    records: list[bytes] = []
    header_line: Optional[bytes] = None
    for line in data.splitlines():
        if line.strip() == b"":
            continue
        if header_line is None:
            header_line = line
        else:
            records.append(line)
    if header_line is None:
        raise IngestReject("empty_fixture")
    header_obj = decode_json_object(header_line)
    try:
        fixture_id = _token(header_obj["fixture_id"], "invalid_fixture_id")
        input_class = _token(header_obj["input_class"], "rejected_input_class")
        source_id = _token(header_obj["source_id"], "unknown_source")
        sensor_id = _token(header_obj["sensor_id"], "invalid_sensor_id")
    except KeyError as exc:
        raise IngestReject("missing_" + str(exc.args[0])) from exc
    try:
        require_input_class(input_class)
    except IngestReject as exc:
        raise IngestReject(exc.reason, sensor_id=sensor_id) from exc
    pcap_file = header_obj.get("pcap_file")
    if pcap_file is not None and not isinstance(pcap_file, str):
        raise IngestReject("refused_pcap_path")
    return (
        FixtureHeader(
            fixture_id=fixture_id,
            input_class=input_class,
            source_id=source_id,
            sensor_id=sensor_id,
            pcap_file=pcap_file,
            path=path,
        ),
        records,
    )


def resolve_sensor_id(record: dict[str, Any], context: RecordContext) -> str:
    if "sensor_id" not in record or record["sensor_id"] is None:
        return context.sensor_id
    return _token(record["sensor_id"], "invalid_sensor_id")


def parse_ip(value: Any, reason: str) -> str:
    if not isinstance(value, str):
        raise IngestReject(reason)
    try:
        return str(ipaddress.ip_address(value.strip()))
    except ValueError as exc:
        raise IngestReject(reason) from exc


def parse_port(value: Any, reason: str) -> int:
    if isinstance(value, bool) or value is None:
        raise IngestReject(reason)
    if isinstance(value, str):
        text = value.strip()
        if not text.isdigit():
            raise IngestReject(reason)
        value = int(text)
    if not isinstance(value, int) or value < 0 or value > 65535:
        raise IngestReject(reason)
    return value


def parse_protocol(value: Any) -> int:
    if isinstance(value, bool) or value is None:
        raise IngestReject("missing_protocol" if value is None else "invalid_protocol")
    if isinstance(value, int):
        if value < 0 or value > 255:
            raise IngestReject("invalid_protocol")
        return value
    if isinstance(value, str):
        text = value.strip().lower()
        if text in {"", "-", "(empty)"}:
            raise IngestReject("missing_protocol")
        if text in _PROTOCOL_NAMES:
            return _PROTOCOL_NAMES[text]
        if text.isdigit():
            return parse_protocol(int(text))
    raise IngestReject("invalid_protocol")


def parse_optional_packet_size(record: dict[str, Any]) -> Optional[int]:
    if "packet_size" not in record or record["packet_size"] is None:
        return None
    value = record["packet_size"]
    if isinstance(value, bool):
        raise IngestReject("invalid_packet_size")
    if isinstance(value, str):
        text = value.strip()
        if text in {"", "-", "(empty)"}:
            return None
        if not text.isdigit():
            raise IngestReject("invalid_packet_size")
        value = int(text)
    if not isinstance(value, int) or value < 0:
        raise IngestReject("invalid_packet_size")
    return value


def parse_optional_tcp_flags(value: Any) -> Optional[int]:
    if value is None:
        return None
    if isinstance(value, bool) or not isinstance(value, int) or value < 0 or value > 255:
        raise IngestReject("invalid_tcp_flags")
    return value


def optional_non_negative_int(value: Any) -> Optional[int]:
    if value is None or value in {"", "-", "(empty)"}:
        return None
    if isinstance(value, bool):
        raise IngestReject("invalid_feature")
    if isinstance(value, str):
        text = value.strip()
        if text in {"", "-", "(empty)"}:
            return None
        try:
            number = Decimal(text)
        except Exception as exc:
            raise IngestReject("invalid_feature") from exc
    elif isinstance(value, int):
        number = Decimal(value)
    else:
        raise IngestReject("invalid_feature")
    if not number.is_finite() or number < 0 or number != number.to_integral_value():
        raise IngestReject("invalid_feature")
    return int(number)


def optional_non_negative_float(value: Any) -> Optional[float]:
    if value is None or value in {"", "-", "(empty)"}:
        return None
    if isinstance(value, bool):
        raise IngestReject("invalid_feature")
    if isinstance(value, str):
        text = value.strip()
        if text in {"", "-", "(empty)"}:
            return None
        try:
            number = Decimal(text)
        except Exception as exc:
            raise IngestReject("invalid_feature") from exc
    elif isinstance(value, (int, float)):
        number = Decimal(str(value))
    elif isinstance(value, Decimal):
        number = value
    else:
        raise IngestReject("invalid_feature")
    if not number.is_finite() or number < 0:
        raise IngestReject("invalid_feature")
    return float(canonical_decimal_seconds(number))


def observed_features(
    *,
    duration: Optional[float] = None,
    total_bytes: Optional[int] = None,
    packet_count: Optional[int] = None,
) -> Optional[dict[str, Any]]:
    observed: dict[str, Any] = {}
    if duration is not None:
        observed["duration"] = duration
    if total_bytes is not None:
        observed["total_bytes"] = total_bytes
    if packet_count is not None:
        observed["packet_count"] = packet_count
    return typed_features(observed)


def sum_optional_ints(left: Optional[int], right: Optional[int]) -> Optional[int]:
    if left is None or right is None:
        return None
    return left + right


def zeek_value(record: dict[str, Any], key: str) -> Any:
    if key not in record:
        return None
    value = record[key]
    if value in {"-", "(empty)", ""}:
        return None
    return value


def record_id_or_hash(raw: bytes, explicit: Any) -> str:
    if isinstance(explicit, str) and explicit.strip() not in {"", "-", "(empty)"}:
        return explicit.strip()
    if isinstance(explicit, int) and not isinstance(explicit, bool):
        return str(explicit)
    return sha256_hex(raw)


def build_event(
    *,
    context: RecordContext,
    sensor_id: str,
    event_timestamp: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    protocol: int,
    adapter_record_id: str,
    packet_size: Optional[int] = None,
    tcp_flags: Optional[int] = None,
    features: Optional[dict[str, Any]] = None,
) -> dict[str, Any]:
    ingest_timestamp = canonical_decimal_seconds(Decimal(str(time.time())))
    event_id = compute_event_id(
        sensor_id=sensor_id,
        source_id=context.source_id,
        event_timestamp=event_timestamp,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        protocol=protocol,
        adapter_record_id=adapter_record_id,
    )
    event: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "event_id": event_id,
        "source_id": context.source_id,
        "sensor_id": sensor_id,
        "event_timestamp": event_timestamp,
        "ingest_timestamp": ingest_timestamp,
        "src_ip": src_ip,
        "dst_ip": dst_ip,
        "src_port": src_port,
        "dst_port": dst_port,
        "protocol": protocol,
        "provenance": build_provenance(
            context.adapter_name,
            context.adapter_version,
            context.input_class,
            context.timestamp_basis,
        ),
        "evidence_ref": context.evidence_ref,
        "adapter_record_id": adapter_record_id,
    }
    if packet_size is not None:
        event["packet_size"] = packet_size
    if tcp_flags is not None:
        event["tcp_flags"] = tcp_flags
    if features:
        event["features"] = features
    return event


def safe_pcap_path(directory: Path, name: str) -> Path:
    candidate = Path(name)
    if candidate.is_absolute() or ".." in candidate.parts or candidate.suffix != ".pcap":
        raise IngestReject("refused_pcap_path")
    root = directory.resolve()
    resolved = (directory / candidate).resolve()
    if resolved != root and root not in resolved.parents:
        raise IngestReject("refused_pcap_path")
    return resolved


def _token(value: Any, reason: str) -> str:
    if not isinstance(value, str) or value.strip() == "" or any(ch in value for ch in "\n\r\x00"):
        raise IngestReject(reason)
    return value.strip()
