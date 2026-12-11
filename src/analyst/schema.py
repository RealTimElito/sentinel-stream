"""Build sentinel.alert.v1 records for the analyst API.

Severity labels come from a fixture scale. That scale is not a release scale.
"""

from __future__ import annotations

import hashlib
import json
import time
from typing import Any, Callable, Mapping, Sequence

from src.processing.schema import (
    ALERT_ACTIONS,
    ALERT_SCHEMA,
    EVENT_SCHEMA,
    SchemaReject,
    canonical_alert_id,
    canonical_event_id,
    parse_stream_fields,
)

ANALYST_SCHEMA = "sentinel.analyst.v1"
FEEDBACK_SCHEMA = "sentinel.feedback.v1"
SUPPRESSION_SCHEMA = "sentinel.suppression.v1"
DEDUP_SCHEMA = "sentinel.dedup.v1"
INCIDENT_SCHEMA = "sentinel.incident.v1"
ASSET_SCHEMA = "sentinel.asset.v1"
EXPORT_SCHEMA = "sentinel.export.v1"
SEVERITY_SCALE_ID = "fixture-w05"
SEVERITY_SCALE_STATUS = "not_a_release_scale"
SEVERITY_VALUES = ("fixture-high", "fixture-low")
AUTHORIZED_INPUT_CLASS = "synthetic_fixture"

_clock: Callable[[], float] = time.time


class AnalystInputError(ValueError):
    """The caller sent a record this interface will not store."""

    def __init__(self, error: str) -> None:
        super().__init__(error)
        self.error = error


class AnalystNotFound(Exception):
    """The addressed analyst record is not in the store."""

    def __init__(self, error: str) -> None:
        super().__init__(error)
        self.error = error


class AnalystConflict(Exception):
    """The lifecycle transition is not available from the current status."""

    def __init__(self, error: str) -> None:
        super().__init__(error)
        self.error = error


def set_clock(clock: Callable[[], float]) -> None:
    """Replace the clock used for audit timestamps. Tests restore the default."""
    global _clock
    _clock = clock


def current_time_text() -> str:
    """Return the current UTC unix time as a decimal string."""
    return decimal_timestamp(_clock())


def decimal_timestamp(moment: float) -> str:
    """Format a finite non-negative unix time without scientific notation."""
    if isinstance(moment, bool) or not isinstance(moment, (int, float)):
        raise AnalystInputError("timestamp_invalid")
    if moment != moment or moment in (float("inf"), float("-inf")) or moment < 0:
        raise AnalystInputError("timestamp_invalid")
    text = f"{moment:.6f}".rstrip("0").rstrip(".")
    if "." not in text:
        text = f"{text}.0"
    return text


def require_identity(value: Any, field: str) -> str:
    """Accept a single-line identity string with no pipe characters."""
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise AnalystInputError(f"{field}_invalid")
    if "|" in value or "\n" in value or "\x00" in value:
        raise AnalystInputError(f"{field}_invalid")
    return value


def stable_id(*parts: str) -> str:
    """Hex SHA-256 of pipe-joined identity parts."""
    material = [require_identity(part, "id_part") for part in parts]
    return hashlib.sha256("|".join(material).encode("utf-8")).hexdigest()


def redact(value: Any) -> Any:
    """Copy a document, replacing strings inside objects marked sensitive."""
    if isinstance(value, dict):
        if value.get("sensitive") is True:
            hidden: dict[str, Any] = {}
            for key, item in value.items():
                if key == "sensitive":
                    hidden[key] = True
                elif isinstance(item, str):
                    hidden[key] = "redacted"
                else:
                    hidden[key] = redact(item)
            return hidden
        return {key: redact(item) for key, item in value.items()}
    if isinstance(value, list):
        return [redact(item) for item in value]
    return value


def build_created_alert(
    *,
    engine_version: str,
    model_version: str,
    threshold_version: str,
    severity: str,
    anomaly_score: float,
    events: Sequence[Mapping[str, Any]],
    actor: str,
    at: str,
) -> dict[str, Any]:
    """Mint one created alert from synthetic evidence events."""
    if severity not in SEVERITY_VALUES:
        raise AnalystInputError("severity_not_in_fixture_scale")
    _finite_score(anomaly_score)
    require_identity(engine_version, "engine_version")
    require_identity(model_version, "model_version")
    require_identity(threshold_version, "threshold_version")
    require_identity(actor, "actor")
    require_identity(at, "at")
    if not events:
        raise AnalystInputError("evidence_required")
    sealed = [_seal_event(event) for event in events]
    ordered = sorted(sealed, key=lambda item: (float(item["event_timestamp"]), item["event_id"]))
    earliest = ordered[0]
    latest = ordered[-1]
    evidence = sorted(
        ({"event_id": item["event_id"], "evidence_ref": item["evidence_ref"]} for item in sealed),
        key=lambda item: item["event_id"],
    )
    alert: dict[str, Any] = {
        "schema_version": ALERT_SCHEMA,
        "evidence": evidence,
        "engine": "tgn",
        "engine_version": engine_version,
        "model_version": model_version,
        "threshold_version": threshold_version,
        "severity": severity,
        "source": {"src_ip": earliest["src_ip"], "src_port": earliest["src_port"]},
        "destination": {"dst_ip": earliest["dst_ip"], "dst_port": earliest["dst_port"]},
        "first_observed": earliest["event_timestamp"],
        "last_observed": latest["event_timestamp"],
        "anomaly_score": float(anomaly_score),
        "status": "created",
        "audit_history": [
            {
                "at": at,
                "actor": actor,
                "action": "created",
                "evidence_ref": earliest["evidence_ref"],
            }
        ],
    }
    alert["alert_id"] = canonical_alert_id(alert)
    return ensure_alert(alert)


def append_audit(
    alert: Mapping[str, Any],
    *,
    action: str,
    actor: str,
    at: str,
    evidence_ref: str,
    status: str | None = None,
) -> dict[str, Any]:
    """Return a new alert with one allowed audit entry appended."""
    if action not in ALERT_ACTIONS:
        raise AnalystInputError("audit_action_invalid")
    require_identity(actor, "actor")
    require_identity(at, "at")
    require_identity(evidence_ref, "evidence_ref")
    updated = dict(alert)
    updated["audit_history"] = [
        *list(alert["audit_history"]),
        {"at": at, "actor": actor, "action": action, "evidence_ref": evidence_ref},
    ]
    if status is not None:
        updated["status"] = status
    return ensure_alert(updated)


def ensure_alert(alert: Mapping[str, Any]) -> dict[str, Any]:
    """Reject an alert that the v1 schema would not store."""
    try:
        parsed = parse_stream_fields({"alert_json": json.dumps(alert)})
    except SchemaReject as exc:
        raise AnalystInputError(exc.reason) from exc
    return dict(parsed.body)


def _seal_event(event: Mapping[str, Any]) -> dict[str, Any]:
    if not isinstance(event, Mapping):
        raise AnalystInputError("event_invalid")
    body = dict(event)
    if body.get("schema_version") != EVENT_SCHEMA:
        raise AnalystInputError("event_schema_invalid")
    provenance = body.get("provenance")
    if (
        not isinstance(provenance, Mapping)
        or provenance.get("input_class") != AUTHORIZED_INPUT_CLASS
    ):
        raise AnalystInputError("input_class_not_synthetic_fixture")
    try:
        expected = canonical_event_id(body)
    except SchemaReject as exc:
        raise AnalystInputError(exc.reason) from exc
    supplied = body.get("event_id")
    if supplied is not None and supplied != expected:
        raise AnalystInputError("event_id_mismatch")
    body["event_id"] = expected
    try:
        parsed = parse_stream_fields({"event_json": json.dumps(body)})
    except SchemaReject as exc:
        raise AnalystInputError(exc.reason) from exc
    if parsed.body["provenance"]["input_class"] != AUTHORIZED_INPUT_CLASS:
        raise AnalystInputError("input_class_not_synthetic_fixture")
    return dict(parsed.body)


def _finite_score(value: Any) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise AnalystInputError("anomaly_score_invalid")
    if value != value or value in (float("inf"), float("-inf")):
        raise AnalystInputError("anomaly_score_invalid")
    return float(value)
