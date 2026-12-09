"""Validate sentinel.event.v1 and sentinel.alert.v1 stream records."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from typing import Any, Mapping

from .accounting import ALERT_SENSOR_ID
from .errors import SchemaReject
from .retention import AUTHORIZED_INPUT_CLASSES

EVENT_SCHEMA = "sentinel.event.v1"
ALERT_SCHEMA = "sentinel.alert.v1"
KIND_EVENT = "event"
KIND_ALERT = "alert"

EVENT_REQUIRED = (
    "schema_version",
    "event_id",
    "source_id",
    "sensor_id",
    "event_timestamp",
    "ingest_timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "adapter_record_id",
    "provenance",
    "evidence_ref",
)
EVENT_OPTIONAL = ("packet_size", "tcp_flags", "features")
EVENT_CANONICAL = (
    "schema_version",
    "sensor_id",
    "source_id",
    "event_timestamp",
    "src_ip",
    "dst_ip",
    "src_port",
    "dst_port",
    "protocol",
    "adapter_record_id",
)
PROVENANCE_REQUIRED = ("adapter", "adapter_version", "input_class", "timestamp_basis")
PROVENANCE_OPTIONAL = ("beta_schema_default",)

FEATURE_NAMES = frozenset(
    {
        "inter_arrival_mean",
        "inter_arrival_std",
        "inter_arrival_min",
        "inter_arrival_max",
        "size_mean",
        "size_std",
        "size_min",
        "size_max",
        "size_median",
        "size_p25",
        "size_p75",
        "entropy",
        "packet_count",
        "total_bytes",
        "duration",
        "unique_protocols",
        "protocol_diversity",
        "feature_version",
    }
)

ALERT_REQUIRED = (
    "schema_version",
    "alert_id",
    "evidence",
    "engine",
    "engine_version",
    "model_version",
    "threshold_version",
    "severity",
    "source",
    "destination",
    "first_observed",
    "last_observed",
    "anomaly_score",
    "status",
    "audit_history",
)
ALERT_OPTIONAL = ("calibrated_confidence",)
ALERT_STATUSES = frozenset({"created", "resolved"})
ALERT_ACTIONS = frozenset({"created", "resolved", "false_positive_feedback", "suppressed"})

FORBIDDEN_FIELD_NAMES = frozenset(
    {
        "password",
        "secret",
        "api_key",
        "apikey",
        "token",
        "credential",
        "packet_payload",
        "payload_bytes",
        "raw_packet",
        "pcap_bytes",
    }
)

_DECIMAL_TIME = re.compile(r"^[0-9]+(\.[0-9]+)?$")
_PLAIN_INT = re.compile(r"^(0|[1-9][0-9]*)$")
QUARANTINE_RAW_MAX_BYTES = 65536


@dataclass(frozen=True)
class ParsedRecord:
    """A validated event or alert ready for an idempotent write."""

    kind: str
    identity_id: str
    sensor_id: str
    body: dict[str, Any]


def canonical_event_id(event: Mapping[str, Any]) -> str:
    """Return the hex SHA-256 of the canonical event identity string."""
    parts: list[str] = []
    for name in EVENT_CANONICAL:
        if name not in event:
            raise SchemaReject(f"missing {name}")
        if name in ("src_port", "dst_port", "protocol"):
            text = str(_canonical_int(event[name], name))
        elif name == "event_timestamp":
            text = _decimal_time(event[name], name)
        else:
            text = _identity_text(event[name], name)
        if "|" in text:
            raise SchemaReject(f"canonical field {name} contains a pipe")
        parts.append(text)
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def canonical_alert_id(alert: Mapping[str, Any]) -> str:
    """Return the hex SHA-256 of the canonical alert identity string."""
    evidence = alert.get("evidence")
    if not isinstance(evidence, list) or not evidence:
        raise SchemaReject("evidence must list one or more events")
    event_ids: list[str] = []
    for item in evidence:
        if not isinstance(item, Mapping) or "event_id" not in item:
            raise SchemaReject("evidence entry is missing event_id")
        event_ids.append(_identity_text(item["event_id"], "event_id"))
    parts = [
        _identity_text(alert.get("engine"), "engine"),
        _identity_text(alert.get("engine_version"), "engine_version"),
        _identity_text(alert.get("model_version"), "model_version"),
        _identity_text(alert.get("threshold_version"), "threshold_version"),
        *sorted(event_ids),
    ]
    for part in parts:
        if "|" in part:
            raise SchemaReject("alert id component contains a pipe")
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def parse_stream_fields(fields: Mapping[str, Any]) -> ParsedRecord:
    """Parse one Redis field map into an event or an alert."""
    if "event_json" in fields and "alert_json" in fields:
        raise SchemaReject("event_json and alert_json are mutually exclusive")
    if "alert_json" in fields:
        return _parse_json_body(fields["alert_json"], kind=KIND_ALERT)
    if "event_json" in fields:
        return _parse_json_body(fields["event_json"], kind=KIND_EVENT)
    schema_version = fields.get("schema_version")
    if schema_version == EVENT_SCHEMA:
        return _parse_event_object(_nested_json_fields(dict(fields)))
    if schema_version == ALERT_SCHEMA:
        return _parse_alert_object(_nested_json_fields(dict(fields)))
    raise SchemaReject("missing sentinel.event.v1 body")


def raw_fields_are_storable(fields: Mapping[str, Any]) -> bool:
    """Return whether a quarantine row may keep this field map.

    Secret keys and packet payload keys are not stored. Oversized maps are
    not stored. That cap is not a retention duration.
    """
    try:
        encoded = json.dumps(fields, sort_keys=True, default=str).encode("utf-8")
    except (TypeError, ValueError):
        return False
    if len(encoded) > QUARANTINE_RAW_MAX_BYTES:
        return False
    return not _contains_forbidden_key(fields)


def _parse_json_body(raw: Any, *, kind: str) -> ParsedRecord:
    label = "event_json" if kind == KIND_EVENT else "alert_json"
    if not isinstance(raw, str):
        raise SchemaReject(f"undecodable {label}")
    try:
        body = json.loads(raw)
    except json.JSONDecodeError as exc:
        raise SchemaReject(f"undecodable {label}") from exc
    if not isinstance(body, dict):
        raise SchemaReject(f"{label} is not an object")
    if kind == KIND_EVENT:
        return _parse_event_object(body)
    return _parse_alert_object(body)


def _parse_event_object(body: Mapping[str, Any]) -> ParsedRecord:
    sensor_hint = body.get("sensor_id") if isinstance(body.get("sensor_id"), str) else None
    identity_hint = body.get("event_id") if isinstance(body.get("event_id"), str) else None
    try:
        _reject_forbidden(body)
        _reject_unknown(body, set(EVENT_REQUIRED) | set(EVENT_OPTIONAL), "event")
        for name in EVENT_REQUIRED:
            if name not in body:
                raise SchemaReject(f"missing {name}")
        if body.get("schema_version") != EVENT_SCHEMA:
            raise SchemaReject("schema_version is not sentinel.event.v1")
        _identity_text(body["sensor_id"], "sensor_id")
        _identity_text(body["source_id"], "source_id")
        _identity_text(body["src_ip"], "src_ip")
        _identity_text(body["dst_ip"], "dst_ip")
        _identity_text(body["adapter_record_id"], "adapter_record_id")
        _identity_text(body["evidence_ref"], "evidence_ref")
        _decimal_time(body["event_timestamp"], "event_timestamp")
        _decimal_time(body["ingest_timestamp"], "ingest_timestamp")
        for port_name in ("src_port", "dst_port"):
            port = _canonical_int(body[port_name], port_name)
            if port < 0 or port > 65535:
                raise SchemaReject(f"{port_name} is outside 0..65535")
        protocol = _canonical_int(body["protocol"], "protocol")
        if protocol < 0 or protocol > 255:
            raise SchemaReject("protocol is outside 0..255")
        if "packet_size" in body and body["packet_size"] is not None:
            size = _canonical_int(body["packet_size"], "packet_size")
            if size < 0:
                raise SchemaReject("packet_size is negative")
        if "tcp_flags" in body and body["tcp_flags"] is not None:
            flags = _canonical_int(body["tcp_flags"], "tcp_flags")
            if flags < 0:
                raise SchemaReject("tcp_flags is negative")
        _validate_features(body.get("features"))
        _validate_provenance(body["provenance"])
        expected = canonical_event_id(body)
        if body.get("event_id") != expected:
            raise SchemaReject("event_id does not match canonical identity")
    except SchemaReject as exc:
        if exc.sensor_id is None:
            exc.sensor_id = sensor_hint
        if exc.identity_id is None:
            exc.identity_id = identity_hint
        raise
    return ParsedRecord(
        kind=KIND_EVENT,
        identity_id=str(body["event_id"]),
        sensor_id=str(body["sensor_id"]),
        body=dict(body),
    )


def _parse_alert_object(body: Mapping[str, Any]) -> ParsedRecord:
    identity_hint = body.get("alert_id") if isinstance(body.get("alert_id"), str) else None
    try:
        _reject_forbidden(body)
        _reject_unknown(body, set(ALERT_REQUIRED) | set(ALERT_OPTIONAL), "alert")
        for name in ALERT_REQUIRED:
            if name not in body:
                raise SchemaReject(f"missing {name}")
        if body.get("schema_version") != ALERT_SCHEMA:
            raise SchemaReject("schema_version is not sentinel.alert.v1")
        if body.get("engine") != "tgn":
            raise SchemaReject("engine is not tgn")
        _identity_text(body["engine_version"], "engine_version")
        _identity_text(body["model_version"], "model_version")
        _identity_text(body["threshold_version"], "threshold_version")
        severity = body.get("severity")
        if not isinstance(severity, str) or not severity.strip():
            raise SchemaReject("severity is missing")
        if body.get("status") not in ALERT_STATUSES:
            raise SchemaReject("status is not an allowed value")
        _decimal_time(body["first_observed"], "first_observed")
        _decimal_time(body["last_observed"], "last_observed")
        _number(body.get("anomaly_score"), "anomaly_score")
        if "calibrated_confidence" in body:
            _number(body.get("calibrated_confidence"), "calibrated_confidence")
        _validate_endpoint(body.get("source"), "source", "src_ip", "src_port")
        _validate_endpoint(body.get("destination"), "destination", "dst_ip", "dst_port")
        _validate_evidence(body.get("evidence"))
        _validate_audit(body.get("audit_history"))
        expected = canonical_alert_id(body)
        if body.get("alert_id") != expected:
            raise SchemaReject("alert_id does not match canonical identity")
    except SchemaReject as exc:
        if exc.identity_id is None:
            exc.identity_id = identity_hint
        if exc.sensor_id is None:
            exc.sensor_id = ALERT_SENSOR_ID
        raise
    return ParsedRecord(
        kind=KIND_ALERT,
        identity_id=str(body["alert_id"]),
        sensor_id=ALERT_SENSOR_ID,
        body=dict(body),
    )


def _validate_provenance(value: Any) -> None:
    if not isinstance(value, Mapping):
        raise SchemaReject("provenance must be an object")
    _reject_unknown(value, set(PROVENANCE_REQUIRED) | set(PROVENANCE_OPTIONAL), "provenance")
    for name in PROVENANCE_REQUIRED:
        if name not in value:
            raise SchemaReject(f"missing provenance.{name}")
        _identity_text(value[name], f"provenance.{name}")
    input_class = value.get("input_class")
    if input_class not in AUTHORIZED_INPUT_CLASSES:
        raise SchemaReject("input_class is not authorized")
    defaulted = value.get("beta_schema_default")
    if "beta_schema_default" in value and not isinstance(defaulted, (dict, list)):
        raise SchemaReject("provenance.beta_schema_default must be an object or list")


def _validate_features(value: Any) -> None:
    if value is None:
        return
    if not isinstance(value, Mapping):
        raise SchemaReject("features must be an object")
    for key, item in value.items():
        if key not in FEATURE_NAMES:
            raise SchemaReject(f"feature {key} is not a known feature name")
        if key == "feature_version":
            if not isinstance(item, str) or not item:
                raise SchemaReject("feature_version must be a string")
            continue
        _number(item, f"features.{key}")


def _validate_evidence(value: Any) -> None:
    if not isinstance(value, list) or not value:
        raise SchemaReject("evidence must list one or more events")
    for item in value:
        if not isinstance(item, Mapping):
            raise SchemaReject("evidence entry must be an object")
        _reject_unknown(item, {"event_id", "evidence_ref"}, "evidence")
        _identity_text(item.get("event_id"), "event_id")
        _identity_text(item.get("evidence_ref"), "evidence_ref")


def _validate_audit(value: Any) -> None:
    if not isinstance(value, list):
        raise SchemaReject("audit_history must be a list")
    for item in value:
        if not isinstance(item, Mapping):
            raise SchemaReject("audit entry must be an object")
        _reject_unknown(item, {"at", "actor", "action", "evidence_ref"}, "audit")
        for name in ("at", "actor", "action"):
            if name not in item:
                raise SchemaReject(f"missing audit.{name}")
        _decimal_time(item["at"], "audit.at")
        _identity_text(item["actor"], "audit.actor")
        if item["action"] not in ALERT_ACTIONS:
            raise SchemaReject("audit action is not an allowed value")
        if "evidence_ref" in item:
            _identity_text(item["evidence_ref"], "audit.evidence_ref")


def _validate_endpoint(value: Any, label: str, ip_name: str, port_name: str) -> None:
    if not isinstance(value, Mapping):
        raise SchemaReject(f"{label} must be an object")
    _reject_unknown(value, {ip_name, port_name}, label)
    _identity_text(value.get(ip_name), ip_name)
    port = _canonical_int(value.get(port_name), port_name)
    if port < 0 or port > 65535:
        raise SchemaReject(f"{port_name} is outside 0..65535")


def _nested_json_fields(fields: dict[str, Any]) -> dict[str, Any]:
    for key in ("provenance", "features", "evidence", "source", "destination", "audit_history"):
        if key in fields:
            fields[key] = _maybe_json(fields[key])
    return fields


def _maybe_json(value: Any) -> Any:
    if isinstance(value, str) and value[:1] in "{[":
        try:
            return json.loads(value)
        except json.JSONDecodeError:
            return value
    return value


def _reject_unknown(body: Mapping[str, Any], allowed: set[str], label: str) -> None:
    unknown = [str(key) for key in body.keys() if key not in allowed]
    if unknown:
        raise SchemaReject(f"{label} contains unknown field {unknown[0]}")


def _reject_forbidden(value: Any) -> None:
    if _contains_forbidden_key(value):
        raise SchemaReject("record contains a secret or packet payload")


def _contains_forbidden_key(value: Any) -> bool:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if str(key).lower() in FORBIDDEN_FIELD_NAMES or _contains_forbidden_key(item):
                return True
        return False
    if isinstance(value, list):
        return any(_contains_forbidden_key(item) for item in value)
    if isinstance(value, str):
        stripped = value.strip()
        if stripped[:1] in "{[":
            try:
                parsed = json.loads(value)
            except json.JSONDecodeError:
                return False
            return _contains_forbidden_key(parsed)
    return False


def _identity_text(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise SchemaReject(f"{field} must be a non-empty string")
    if "|" in value or "\n" in value or "\x00" in value:
        raise SchemaReject(f"{field} contains a forbidden character")
    return value


def _decimal_time(value: Any, field: str) -> str:
    if not isinstance(value, str) or _DECIMAL_TIME.fullmatch(value) is None:
        raise SchemaReject(f"{field} must be a decimal UTC Unix seconds string")
    return value


def _canonical_int(value: Any, field: str) -> int:
    if isinstance(value, bool):
        raise SchemaReject(f"{field} is not an integer")
    if isinstance(value, int):
        return value
    if isinstance(value, str) and _PLAIN_INT.fullmatch(value):
        return int(value)
    raise SchemaReject(f"{field} is not an integer")


def _number(value: Any, field: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise SchemaReject(f"{field} must be a number")
    return float(value)
