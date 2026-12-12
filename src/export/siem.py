"""Cursor-backed SIEM export.

Record ids are a SHA-256 of the schema, kind, and source id, so the same
analyst record always exports as the same id. Sensitive strings are replaced
before a record is returned. The cursor file stores the ids that were
acknowledged. A pull that is interrupted before acknowledge is returned
again. An acknowledged id is not returned again. An id that was never
acknowledged is still returned when it sorts before an acknowledged id.
"""

from __future__ import annotations

import copy
import hashlib
import json
import sqlite3
import threading
from pathlib import Path
from typing import Any

SCHEMA = "sentinel.siem.v1"
RECORD_SCHEMA = "sentinel.siem.record.v1"
CURSOR_SCHEMA = "sentinel.siem.cursor.v1"
ORIGIN_CURSOR = "origin"
SEVERITY_SCALE_STATUS = "not_a_release_scale"
AUTHORIZED_INPUT_CLASS = "synthetic_fixture"
RECORD_KINDS = frozenset(
    {"alert", "incident", "asset", "feedback", "suppression", "dedup", "sensor"}
)
_SENSITIVE_KEYS = frozenset(
    {
        "secret",
        "password",
        "token",
        "credential",
        "authorization",
        "payload",
        "packet_payload",
        "packet_bytes",
    }
)
_SCORECARD_KEYS = frozenset({"recall", "precision", "latency", "availability", "rpo", "rto"})


class SiemExportError(ValueError):
    """The export input or cursor update cannot be applied."""

    def __init__(self, error: str) -> None:
        super().__init__(error)
        self.error = error


def stable_record_id(kind: str, source_id: str) -> str:
    """Hex SHA-256 of the SIEM identity. The same pair always mints the same id."""
    _identity(kind, "kind")
    _identity(source_id, "source_id")
    material = f"{SCHEMA}|{kind}|{source_id}"
    return hashlib.sha256(material.encode("utf-8")).hexdigest()


def cursor_token(acknowledged: set[str]) -> str:
    """Stable token for one acknowledged set. Empty is the origin cursor."""
    if not acknowledged:
        return ORIGIN_CURSOR
    joined = "|".join(sorted(acknowledged))
    return hashlib.sha256(f"{CURSOR_SCHEMA}|{joined}".encode("utf-8")).hexdigest()


def redact_sensitive(value: Any) -> Any:
    """Copy a document with sensitive strings replaced and scorecard keys omitted."""
    if isinstance(value, dict):
        if value.get("sensitive") is True:
            hidden: dict[str, Any] = {}
            for key, item in value.items():
                if str(key).lower() in _SCORECARD_KEYS:
                    continue
                if key == "sensitive":
                    hidden[key] = True
                elif isinstance(item, str):
                    hidden[key] = "redacted"
                else:
                    hidden[key] = redact_sensitive(item)
            return hidden
        hidden = {}
        for key, item in value.items():
            if str(key).lower() in _SCORECARD_KEYS:
                continue
            if str(key).lower() in _SENSITIVE_KEYS and isinstance(item, str):
                hidden[key] = "redacted"
            elif key == "note" and isinstance(item, str):
                hidden[key] = "redacted"
            else:
                hidden[key] = redact_sensitive(item)
        return hidden
    if isinstance(value, list):
        return [redact_sensitive(item) for item in value]
    return value


def load_fixture_records(path: Path) -> list[dict[str, Any]]:
    """Load synthetic SIEM records. Other input classes are refused."""
    document = json.loads(Path(path).read_text(encoding="utf-8"))
    if not isinstance(document, dict):
        raise SiemExportError("fixture_invalid")
    if document.get("input_class") != AUTHORIZED_INPUT_CLASS:
        raise SiemExportError("input_class_not_synthetic_fixture")
    records = document.get("records")
    if not isinstance(records, list) or not records:
        raise SiemExportError("records_required")
    return records


def records_from_analyst_document(document: dict[str, Any]) -> list[dict[str, Any]]:
    """Flatten a W05 export document into SIEM source rows.

    Ids already minted by the analyst store are reused as source ids.
    This does not rewrite that export.
    """
    if not isinstance(document, dict):
        raise SiemExportError("document_invalid")
    if document.get("input_class") != AUTHORIZED_INPUT_CLASS:
        raise SiemExportError("input_class_not_synthetic_fixture")
    mapping = (
        ("alerts", "alert", "alert_id", "first_observed"),
        ("incidents", "incident", "incident_id", None),
        ("assets", "asset", "asset_id", None),
        ("feedback", "feedback", "feedback_id", "at"),
        ("suppressions", "suppression", "suppression_id", "at"),
        ("dedup", "dedup", "dedup_id", "at"),
    )
    records: list[dict[str, Any]] = []
    for collection, kind, id_field, time_field in mapping:
        items = document.get(collection, [])
        if not isinstance(items, list):
            raise SiemExportError("document_invalid")
        for item in items:
            if not isinstance(item, dict):
                raise SiemExportError("record_invalid")
            source_id = item.get(id_field)
            observed = "0.0"
            if time_field is not None and isinstance(item.get(time_field), str):
                observed = item[time_field]
            records.append(
                {
                    "kind": kind,
                    "source_id": source_id,
                    "observed_at": observed,
                    "body": item,
                }
            )
    return records


def prepare_records(raw_records: list[dict[str, Any]]) -> list[dict[str, Any]]:
    """Mint stable ids, redact, and sort by record id."""
    prepared: list[dict[str, Any]] = []
    seen: set[str] = set()
    for item in raw_records:
        if not isinstance(item, dict):
            raise SiemExportError("record_invalid")
        kind = _identity(item.get("kind"), "kind")
        if kind not in RECORD_KINDS:
            raise SiemExportError("kind_invalid")
        source_id = _identity(item.get("source_id"), "source_id")
        observed = _observed(item.get("observed_at"))
        body = item.get("body", {})
        if not isinstance(body, dict):
            raise SiemExportError("body_invalid")
        record_id = stable_record_id(kind, source_id)
        if record_id in seen:
            raise SiemExportError("duplicate_record_id")
        seen.add(record_id)
        prepared.append(
            {
                "schema_version": RECORD_SCHEMA,
                "record_id": record_id,
                "kind": kind,
                "source_id": source_id,
                "observed_at": observed,
                "input_class": AUTHORIZED_INPUT_CLASS,
                "severity_scale_status": SEVERITY_SCALE_STATUS,
                "body": redact_sensitive(body),
            }
        )
    prepared.sort(key=lambda record: record["record_id"])
    return prepared


class CursorStore:
    """Sqlite cursor. A new process opens the same file and continues."""

    def __init__(self, path: Path) -> None:
        self.path = Path(path)
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(str(self.path), check_same_thread=False)
        self._conn.execute("""
            CREATE TABLE IF NOT EXISTS siem_cursor (
                id INTEGER PRIMARY KEY CHECK (id = 1),
                cursor TEXT NOT NULL,
                acknowledged TEXT NOT NULL
            )
            """)
        self._conn.execute(
            "INSERT OR IGNORE INTO siem_cursor (id, cursor, acknowledged) VALUES (1, ?, ?)",
            (ORIGIN_CURSOR, "[]"),
        )
        self._conn.commit()

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def read(self) -> tuple[str, frozenset[str]]:
        with self._lock:
            row = self._conn.execute(
                "SELECT cursor, acknowledged FROM siem_cursor WHERE id = 1"
            ).fetchone()
        if row is None:
            raise SiemExportError("cursor_missing")
        loaded = json.loads(row[1])
        if not isinstance(loaded, list) or not all(isinstance(item, str) for item in loaded):
            raise SiemExportError("cursor_corrupt")
        return str(row[0]), frozenset(loaded)

    def acknowledge(self, record_ids: list[str], known_ids: set[str]) -> str:
        """Persist exported ids in one transaction.

        Ids that are not in this export are refused, and the file is left
        unchanged. Ids already stored stay stored once.
        """
        cleaned = _validate_ack(record_ids, known_ids)
        with self._lock:
            row = self._conn.execute("SELECT acknowledged FROM siem_cursor WHERE id = 1").fetchone()
            if row is None:
                raise SiemExportError("cursor_missing")
            current = set(json.loads(row[0]))
            current.update(cleaned)
            token = cursor_token(current)
            payload = json.dumps(sorted(current), separators=(",", ":"))
            self._conn.execute(
                "UPDATE siem_cursor SET cursor = ?, acknowledged = ? WHERE id = 1",
                (token, payload),
            )
            self._conn.commit()
        return token


class SiemExporter:
    """Pull the next unacknowledged records and advance the cursor on ack."""

    def __init__(self, records: list[dict[str, Any]], store: CursorStore) -> None:
        self._records = prepare_records(records)
        self._known = {item["record_id"] for item in self._records}
        self._store = store

    def pull(self, limit: int) -> dict[str, Any]:
        """Return the next records without advancing the cursor."""
        if isinstance(limit, bool) or not isinstance(limit, int) or limit < 1 or limit > 500:
            raise SiemExportError("limit_invalid")
        cursor, acknowledged = self._store.read()
        pending = [item for item in self._records if item["record_id"] not in acknowledged]
        batch = [copy.deepcopy(item) for item in pending[:limit]]
        return {
            "schema_version": SCHEMA,
            "input_class": AUTHORIZED_INPUT_CLASS,
            "severity_scale_status": SEVERITY_SCALE_STATUS,
            "cursor": cursor,
            "cursor_schema": CURSOR_SCHEMA,
            "pending_count": len(pending),
            "records": batch,
        }

    def acknowledge(self, record_ids: list[str]) -> dict[str, Any]:
        """Advance the cursor to include these exported ids."""
        token = self._store.acknowledge(record_ids, self._known)
        acknowledged = self._store.read()[1]
        return {
            "schema_version": CURSOR_SCHEMA,
            "input_class": AUTHORIZED_INPUT_CLASS,
            "cursor": token,
            "acknowledged_count": len(acknowledged),
        }


def _validate_ack(record_ids: list[str], known_ids: set[str]) -> list[str]:
    if not isinstance(record_ids, list) or not record_ids:
        raise SiemExportError("record_ids_required")
    cleaned: list[str] = []
    for record_id in record_ids:
        if not _is_record_id(record_id):
            raise SiemExportError("record_id_invalid")
        if record_id not in known_ids:
            raise SiemExportError("unknown_record_id")
        cleaned.append(record_id)
    return cleaned


def _is_record_id(value: Any) -> bool:
    if not isinstance(value, str) or len(value) != 64:
        return False
    if value != value.lower():
        return False
    try:
        int(value, 16)
    except ValueError:
        return False
    return True


def _identity(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise SiemExportError(f"{field}_invalid")
    if "|" in value or "\n" in value or "\x00" in value:
        raise SiemExportError(f"{field}_invalid")
    if len(value) > 200:
        raise SiemExportError(f"{field}_invalid")
    return value


def _observed(value: Any) -> str:
    if not isinstance(value, str) or not value or value != value.strip():
        raise SiemExportError("observed_at_invalid")
    whole, dot, frac = value.partition(".")
    if not whole.isdigit():
        raise SiemExportError("observed_at_invalid")
    if dot and (not frac or not frac.isdigit()):
        raise SiemExportError("observed_at_invalid")
    return value
