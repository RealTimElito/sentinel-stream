"""Identity, timestamps, and provenance for sentinel.event.v1."""

from __future__ import annotations

import hashlib
import re
from datetime import datetime, timezone
from decimal import Decimal, ROUND_HALF_EVEN
from typing import Any, Mapping, Optional

SCHEMA_VERSION = "sentinel.event.v1"
ADAPTER_VERSION = "1.0.0"

ALLOWED_INPUT_CLASSES = frozenset({"synthetic_fixture", "approved_passive_replay"})

# Names produced by extract_flow_features. feature_version is not a measurement.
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
    }
)

INTEGER_FEATURES = frozenset({"packet_count", "total_bytes", "unique_protocols"})

# W02 assigns the production feature_version. This marker records that the
# ingest path has not been given that value. It is not a measured version.
FEATURE_VERSION_UNASSIGNED = "unassigned"

ALLOWED_EVENT_KEYS = frozenset(
    {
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
        "packet_size",
        "tcp_flags",
        "features",
        "provenance",
        "evidence_ref",
        "adapter_record_id",
    }
)

PROVENANCE_KEYS = frozenset({"adapter_name", "adapter_version", "input_class", "timestamp_basis"})

_MICROSECOND = Decimal("0.000001")
_UNIX_TEXT = re.compile(r"-?\d+(?:\.\d+)?")
_OFFSET_SUFFIX = re.compile(r"([+-]\d{2})(\d{2})$")


class IngestReject(Exception):
    """A source record that must not be emitted as an event."""

    def __init__(self, reason: str, sensor_id: Optional[str] = None):
        super().__init__(reason)
        self.reason = reason
        self.sensor_id = sensor_id


def require_input_class(input_class: str) -> str:
    if input_class not in ALLOWED_INPUT_CLASSES:
        raise IngestReject("rejected_input_class")
    return input_class


def build_provenance(
    adapter_name: str,
    adapter_version: str,
    input_class: str,
    timestamp_basis: str,
) -> dict[str, str]:
    require_input_class(input_class)
    provenance = {
        "adapter_name": adapter_name,
        "adapter_version": adapter_version,
        "input_class": input_class,
        "timestamp_basis": timestamp_basis,
    }
    if set(provenance) != PROVENANCE_KEYS:
        raise IngestReject("invalid_provenance")
    return provenance


def canonical_decimal_seconds(seconds: Decimal) -> str:
    """Fixed-point UTC Unix seconds without an exponent or trailing zeros."""
    if not isinstance(seconds, Decimal) or not seconds.is_finite():
        raise IngestReject("invalid_timestamp")
    quantized = seconds.quantize(_MICROSECOND, rounding=ROUND_HALF_EVEN)
    text = format(quantized, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    if text in {"", "-0"}:
        return "0"
    return text


def _decimal_from_number(value: Any) -> Decimal:
    if isinstance(value, bool) or value is None:
        raise IngestReject("invalid_timestamp")
    if isinstance(value, Decimal):
        number = value
    elif isinstance(value, int):
        number = Decimal(value)
    elif isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise IngestReject("invalid_timestamp")
        number = Decimal(str(value))
    elif isinstance(value, str):
        text = value.strip()
        if not _UNIX_TEXT.fullmatch(text):
            raise IngestReject("timestamp_not_unix")
        try:
            number = Decimal(text)
        except Exception as exc:
            raise IngestReject("invalid_timestamp") from exc
    else:
        raise IngestReject("invalid_timestamp")
    if not number.is_finite():
        raise IngestReject("invalid_timestamp")
    return number


def parse_unix_timestamp(value: Any) -> str:
    """Parse a timestamp that is already Unix time. Does not invent a timezone."""
    return canonical_decimal_seconds(_decimal_from_number(value))


def parse_zoned_timestamp(value: str) -> str:
    """Convert an explicit civil time to Unix seconds.

    A value with no timezone is rejected. The adapter does not assume one.
    """
    if not isinstance(value, str):
        raise IngestReject("invalid_timestamp")
    text = value.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    text = _OFFSET_SUFFIX.sub(r"\1:\2", text)
    if re.fullmatch(r".*[+-]\d{2}:\d{2}$", text) is None:
        raise IngestReject("timestamp_missing_timezone")
    try:
        parsed = datetime.fromisoformat(text)
    except ValueError as exc:
        raise IngestReject("invalid_timestamp") from exc
    if parsed.tzinfo is None:
        raise IngestReject("timestamp_missing_timezone")
    utc = parsed.astimezone(timezone.utc)
    epoch = datetime(1970, 1, 1, tzinfo=timezone.utc)
    delta = utc - epoch
    micros = delta.days * 86400 * 1_000_000 + delta.seconds * 1_000_000 + delta.microseconds
    return canonical_decimal_seconds(Decimal(micros) / Decimal(1_000_000))


def parse_source_timestamp(value: Any, *, allow_zoned: bool) -> str:
    if isinstance(value, str):
        text = value.strip()
        if text in {"", "-", "(empty)"}:
            raise IngestReject("missing_timestamp")
        if _UNIX_TEXT.fullmatch(text):
            return parse_unix_timestamp(text)
        if allow_zoned:
            return parse_zoned_timestamp(text)
        raise IngestReject("timestamp_not_unix")
    if value is None:
        raise IngestReject("missing_timestamp")
    return parse_unix_timestamp(value)


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def compute_event_id(
    *,
    sensor_id: str,
    source_id: str,
    event_timestamp: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    protocol: int,
    adapter_record_id: str,
) -> str:
    """SHA-256 of the canonical pipe-joined identity fields.

    The Redis stream id is not an input. Retries and replays of the same
    source record produce the same event_id.
    """
    parts = [
        SCHEMA_VERSION,
        sensor_id,
        source_id,
        event_timestamp,
        src_ip,
        dst_ip,
        str(src_port),
        str(dst_port),
        str(protocol),
        adapter_record_id,
    ]
    return sha256_hex("|".join(parts).encode("utf-8"))


def typed_features(observed: Mapping[str, Any]) -> Optional[dict[str, Any]]:
    """Copy observed feature values. Missing keys stay missing.

    Unknown keys and zero-fill are not added. ``feature_version`` is the
    unassigned marker because W02 owns the production value.
    """
    cleaned: dict[str, Any] = {}
    for key in (
        "duration",
        "total_bytes",
        "packet_count",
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
        "unique_protocols",
        "protocol_diversity",
    ):
        if key not in observed or observed[key] is None:
            continue
        value = observed[key]
        if isinstance(value, bool) or isinstance(value, (bytes, bytearray, str)):
            raise IngestReject("invalid_feature_type")
        if key in INTEGER_FEATURES:
            if not isinstance(value, int):
                raise IngestReject("invalid_feature_type")
            cleaned[key] = value
            continue
        if not isinstance(value, (int, float)):
            raise IngestReject("invalid_feature_type")
        number = float(value)
        if number != number or number in (float("inf"), float("-inf")):
            raise IngestReject("invalid_feature_type")
        cleaned[key] = number
    if not cleaned:
        return None
    cleaned["feature_version"] = FEATURE_VERSION_UNASSIGNED
    return cleaned
