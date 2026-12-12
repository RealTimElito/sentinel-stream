"""In-process analyst store.

migrations/0002_analyst.sql is the PostgreSQL shape of these tables. This
process keeps the same records in sqlite so fixture tests do not need a
database server. Retention duration is unagreed. Nothing here expires a row.
"""

from __future__ import annotations

import json
import sqlite3
import threading
from typing import Any, Callable, TypeVar, cast

from .schema import (
    ASSET_SCHEMA,
    AUTHORIZED_INPUT_CLASS,
    DEDUP_SCHEMA,
    EXPORT_SCHEMA,
    FEEDBACK_SCHEMA,
    INCIDENT_SCHEMA,
    SEVERITY_SCALE_ID,
    SEVERITY_SCALE_STATUS,
    SUPPRESSION_SCHEMA,
    AnalystConflict,
    AnalystInputError,
    AnalystNotFound,
    append_audit,
    redact,
    require_identity,
    stable_id,
)

_T = TypeVar("_T")

_DDL = """
CREATE TABLE analyst_alerts (
    alert_id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    body TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('created', 'resolved')),
    severity TEXT NOT NULL,
    severity_scale_id TEXT NOT NULL,
    severity_scale_status TEXT NOT NULL CHECK (severity_scale_status = 'not_a_release_scale')
);
CREATE TABLE analyst_audit (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    alert_id TEXT NOT NULL,
    at_text TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL CHECK (
        action IN ('created', 'resolved', 'false_positive_feedback', 'suppressed')
    ),
    evidence_ref TEXT
);
CREATE TABLE analyst_feedback (
    feedback_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    actor TEXT NOT NULL,
    at_text TEXT NOT NULL,
    evidence_ref TEXT NOT NULL,
    note TEXT
);
CREATE TABLE analyst_suppressions (
    suppression_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    at_text TEXT NOT NULL,
    evidence_ref TEXT NOT NULL,
    reason TEXT NOT NULL
);
CREATE TABLE analyst_dedup (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    dedup_id TEXT NOT NULL UNIQUE,
    alert_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    at_text TEXT NOT NULL,
    evidence_fingerprint TEXT NOT NULL
);
CREATE TABLE analyst_incidents (
    incident_id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    body TEXT NOT NULL,
    created_by TEXT NOT NULL
);
CREATE TABLE analyst_assets (
    asset_id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    body TEXT NOT NULL,
    created_by TEXT NOT NULL
);
"""

_store: AnalystStore | None = None
_store_lock = threading.Lock()


class AnalystStore:
    """Sqlite records for alerts, feedback, suppression, and export."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(":memory:", check_same_thread=False, isolation_level=None)
        self._conn.row_factory = sqlite3.Row
        self._conn.executescript(_DDL)

    def close(self) -> None:
        self._conn.close()

    def create_alert(
        self, alert: dict[str, Any], actor: str, at: str
    ) -> tuple[dict[str, Any], bool]:
        """Insert an alert, or record a duplicate of the same alert id."""

        def run() -> tuple[dict[str, Any], bool]:
            existing = self._alert(alert["alert_id"])
            if existing is not None:
                self._insert_dedup(existing["alert_id"], actor, at)
                return existing, True
            self._conn.execute(
                """
                INSERT INTO analyst_alerts (
                    alert_id, schema_version, body, status, severity,
                    severity_scale_id, severity_scale_status
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    alert["alert_id"],
                    alert["schema_version"],
                    json.dumps(alert),
                    alert["status"],
                    alert["severity"],
                    SEVERITY_SCALE_ID,
                    SEVERITY_SCALE_STATUS,
                ),
            )
            self._insert_audit_row(alert["alert_id"], alert["audit_history"][0])
            return alert, False

        return self._mutate(run)

    def list_alerts(self) -> list[dict[str, Any]]:
        def run() -> list[dict[str, Any]]:
            rows = self._conn.execute("SELECT body FROM analyst_alerts ORDER BY rowid").fetchall()
            return [json.loads(row["body"]) for row in rows]

        return self._read(run)

    def get_alert(self, alert_id: str) -> dict[str, Any]:
        def run() -> dict[str, Any]:
            alert = self._alert(alert_id)
            if alert is None:
                raise AnalystNotFound("alert_not_found")
            return alert

        return self._read(run)

    def add_feedback(
        self,
        alert_id: str,
        actor: str,
        at: str,
        evidence_ref: str,
        note: dict[str, Any] | None,
    ) -> dict[str, Any]:
        def run() -> dict[str, Any]:
            alert = self._require_created(alert_id)
            updated = append_audit(
                alert,
                action="false_positive_feedback",
                actor=actor,
                at=at,
                evidence_ref=evidence_ref,
            )
            sequence = self._count("analyst_feedback", alert_id) + 1
            feedback_id = stable_id(
                FEEDBACK_SCHEMA, alert_id, actor, at, evidence_ref, str(sequence)
            )
            record: dict[str, Any] = {
                "schema_version": FEEDBACK_SCHEMA,
                "feedback_id": feedback_id,
                "alert_id": alert_id,
                "actor": actor,
                "action": "false_positive_feedback",
                "at": at,
                "evidence_ref": evidence_ref,
            }
            if note is not None:
                record["note"] = note
            self._save_alert(updated)
            self._insert_audit_row(alert_id, updated["audit_history"][-1])
            self._conn.execute(
                """
                INSERT INTO analyst_feedback (
                    feedback_id, alert_id, schema_version, actor, at_text, evidence_ref, note
                ) VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    feedback_id,
                    alert_id,
                    FEEDBACK_SCHEMA,
                    actor,
                    at,
                    evidence_ref,
                    None if note is None else json.dumps(note),
                ),
            )
            return record

        return self._mutate(run)

    def list_feedback(self, alert_id: str | None = None) -> list[dict[str, Any]]:
        def run() -> list[dict[str, Any]]:
            if alert_id is None:
                rows = self._conn.execute(
                    "SELECT note, feedback_id, alert_id, actor, at_text, evidence_ref "
                    "FROM analyst_feedback ORDER BY rowid"
                ).fetchall()
            else:
                rows = self._conn.execute(
                    """
                    SELECT note, feedback_id, alert_id, actor, at_text, evidence_ref
                    FROM analyst_feedback WHERE alert_id = ? ORDER BY rowid
                    """,
                    (alert_id,),
                ).fetchall()
            return [_feedback_row(row) for row in rows]

        return self._read(run)

    def suppress(
        self,
        alert_id: str,
        actor: str,
        at: str,
        evidence_ref: str,
        reason: str,
    ) -> dict[str, Any]:
        require_identity(reason, "reason")

        def run() -> dict[str, Any]:
            alert = self._require_created(alert_id)
            updated = append_audit(
                alert,
                action="suppressed",
                actor=actor,
                at=at,
                evidence_ref=evidence_ref,
            )
            sequence = self._count("analyst_suppressions", alert_id) + 1
            suppression_id = stable_id(
                SUPPRESSION_SCHEMA, alert_id, actor, at, evidence_ref, str(sequence)
            )
            record = {
                "schema_version": SUPPRESSION_SCHEMA,
                "suppression_id": suppression_id,
                "alert_id": alert_id,
                "actor": actor,
                "action": "suppressed",
                "at": at,
                "evidence_ref": evidence_ref,
                "reason": reason,
            }
            self._save_alert(updated)
            self._insert_audit_row(alert_id, updated["audit_history"][-1])
            self._conn.execute(
                """
                INSERT INTO analyst_suppressions (
                    suppression_id, alert_id, actor, at_text, evidence_ref, reason
                ) VALUES (?, ?, ?, ?, ?, ?)
                """,
                (suppression_id, alert_id, actor, at, evidence_ref, reason),
            )
            return record

        return self._mutate(run)

    def list_suppressions(self, alert_id: str) -> list[dict[str, Any]]:
        def run() -> list[dict[str, Any]]:
            self._require_alert(alert_id)
            rows = self._conn.execute(
                """
                SELECT suppression_id, alert_id, actor, at_text, evidence_ref, reason
                FROM analyst_suppressions WHERE alert_id = ? ORDER BY rowid
                """,
                (alert_id,),
            ).fetchall()
            return [
                {
                    "schema_version": SUPPRESSION_SCHEMA,
                    "suppression_id": row["suppression_id"],
                    "alert_id": row["alert_id"],
                    "actor": row["actor"],
                    "action": "suppressed",
                    "at": row["at_text"],
                    "evidence_ref": row["evidence_ref"],
                    "reason": row["reason"],
                }
                for row in rows
            ]

        return self._read(run)

    def list_dedup(self, alert_id: str) -> list[dict[str, Any]]:
        def run() -> list[dict[str, Any]]:
            self._require_alert(alert_id)
            rows = self._conn.execute(
                """
                SELECT dedup_id, alert_id, actor, at_text, evidence_fingerprint
                FROM analyst_dedup WHERE alert_id = ? ORDER BY id
                """,
                (alert_id,),
            ).fetchall()
            return [
                {
                    "schema_version": DEDUP_SCHEMA,
                    "dedup_id": row["dedup_id"],
                    "alert_id": row["alert_id"],
                    "actor": row["actor"],
                    "at": row["at_text"],
                    "evidence_fingerprint": row["evidence_fingerprint"],
                }
                for row in rows
            ]

        return self._read(run)

    def resolve(self, alert_id: str, actor: str, at: str, evidence_ref: str) -> dict[str, Any]:
        def run() -> dict[str, Any]:
            alert = self._require_created(alert_id)
            updated = append_audit(
                alert,
                action="resolved",
                actor=actor,
                at=at,
                evidence_ref=evidence_ref,
                status="resolved",
            )
            self._save_alert(updated)
            self._insert_audit_row(alert_id, updated["audit_history"][-1])
            return updated

        return self._mutate(run)

    def list_audit(self, alert_id: str | None = None) -> list[dict[str, Any]]:
        def run() -> list[dict[str, Any]]:
            if alert_id is None:
                rows = self._conn.execute("""
                    SELECT alert_id, at_text, actor, action, evidence_ref
                    FROM analyst_audit ORDER BY id
                    """).fetchall()
            else:
                self._require_alert(alert_id)
                rows = self._conn.execute(
                    """
                    SELECT alert_id, at_text, actor, action, evidence_ref
                    FROM analyst_audit WHERE alert_id = ? ORDER BY id
                    """,
                    (alert_id,),
                ).fetchall()
            history = []
            for row in rows:
                entry: dict[str, Any] = {
                    "alert_id": row["alert_id"],
                    "at": row["at_text"],
                    "actor": row["actor"],
                    "action": row["action"],
                }
                if row["evidence_ref"] is not None:
                    entry["evidence_ref"] = row["evidence_ref"]
                history.append(entry)
            return history

        return self._read(run)

    def create_incident(
        self, title: str, alert_ids: list[str], actor: str
    ) -> tuple[dict[str, Any], bool]:
        require_identity(title, "title")
        require_identity(actor, "actor")
        if not alert_ids:
            raise AnalystInputError("alert_ids_required")
        unique = sorted({require_identity(alert_id, "alert_id") for alert_id in alert_ids})

        def run() -> tuple[dict[str, Any], bool]:
            for alert_id in unique:
                if self._alert(alert_id) is None:
                    raise AnalystInputError("unknown_alert_id")
            incident_id = stable_id(INCIDENT_SCHEMA, title, *unique)
            existing = self._body("analyst_incidents", "incident_id", incident_id)
            if existing is not None:
                return existing, True
            body = {
                "schema_version": INCIDENT_SCHEMA,
                "incident_id": incident_id,
                "title": title,
                "alert_ids": unique,
                "opened_by": actor,
                "status": "open",
                "input_class": AUTHORIZED_INPUT_CLASS,
            }
            self._conn.execute(
                """
                INSERT INTO analyst_incidents (incident_id, schema_version, body, created_by)
                VALUES (?, ?, ?, ?)
                """,
                (incident_id, INCIDENT_SCHEMA, json.dumps(body), actor),
            )
            return body, False

        return self._mutate(run)

    def list_incidents(self) -> list[dict[str, Any]]:
        return self._read(lambda: self._bodies("analyst_incidents"))

    def get_incident(self, incident_id: str) -> dict[str, Any]:
        def run() -> dict[str, Any]:
            body = self._body("analyst_incidents", "incident_id", incident_id)
            if body is None:
                raise AnalystNotFound("incident_not_found")
            return body

        return self._read(run)

    def create_asset(
        self, ip: str, sensor_id: str, label: str, actor: str
    ) -> tuple[dict[str, Any], bool]:
        require_identity(ip, "ip")
        require_identity(sensor_id, "sensor_id")
        require_identity(label, "label")
        require_identity(actor, "actor")
        asset_id = stable_id(ASSET_SCHEMA, sensor_id, ip)

        def run() -> tuple[dict[str, Any], bool]:
            existing = self._body("analyst_assets", "asset_id", asset_id)
            if existing is not None:
                return existing, True
            body = {
                "schema_version": ASSET_SCHEMA,
                "asset_id": asset_id,
                "ip": ip,
                "sensor_id": sensor_id,
                "label": label,
                "input_class": AUTHORIZED_INPUT_CLASS,
            }
            self._conn.execute(
                """
                INSERT INTO analyst_assets (asset_id, schema_version, body, created_by)
                VALUES (?, ?, ?, ?)
                """,
                (asset_id, ASSET_SCHEMA, json.dumps(body), actor),
            )
            return body, False

        return self._mutate(run)

    def list_assets(self) -> list[dict[str, Any]]:
        return self._read(lambda: self._bodies("analyst_assets"))

    def get_asset(self, asset_id: str) -> dict[str, Any]:
        def run() -> dict[str, Any]:
            body = self._body("analyst_assets", "asset_id", asset_id)
            if body is None:
                raise AnalystNotFound("asset_not_found")
            return body

        return self._read(run)

    def export_document(self) -> dict[str, Any]:
        """Export stored records. Sensitive strings are replaced. Ids stay put."""

        def run() -> dict[str, Any]:
            alerts = [
                json.loads(row["body"])
                for row in self._conn.execute(
                    "SELECT body FROM analyst_alerts ORDER BY alert_id"
                ).fetchall()
            ]
            incidents = self._bodies("analyst_incidents")
            assets = self._bodies("analyst_assets")
            feedback = [_feedback_row(row) for row in self._conn.execute("""
                    SELECT note, feedback_id, alert_id, actor, at_text, evidence_ref
                    FROM analyst_feedback ORDER BY feedback_id
                    """).fetchall()]
            suppressions = [
                {
                    "schema_version": SUPPRESSION_SCHEMA,
                    "suppression_id": row["suppression_id"],
                    "alert_id": row["alert_id"],
                    "actor": row["actor"],
                    "action": "suppressed",
                    "at": row["at_text"],
                    "evidence_ref": row["evidence_ref"],
                    "reason": row["reason"],
                }
                for row in self._conn.execute("""
                    SELECT suppression_id, alert_id, actor, at_text, evidence_ref, reason
                    FROM analyst_suppressions ORDER BY suppression_id
                    """).fetchall()
            ]
            dedup = [
                {
                    "schema_version": DEDUP_SCHEMA,
                    "dedup_id": row["dedup_id"],
                    "alert_id": row["alert_id"],
                    "actor": row["actor"],
                    "at": row["at_text"],
                    "evidence_fingerprint": row["evidence_fingerprint"],
                }
                for row in self._conn.execute("""
                    SELECT dedup_id, alert_id, actor, at_text, evidence_fingerprint
                    FROM analyst_dedup ORDER BY dedup_id
                    """).fetchall()
            ]
            document = {
                "schema_version": EXPORT_SCHEMA,
                "export_id": stable_id(
                    EXPORT_SCHEMA,
                    *(item["alert_id"] for item in alerts),
                    *(item["incident_id"] for item in incidents),
                    *(item["asset_id"] for item in assets),
                    *(item["feedback_id"] for item in feedback),
                    *(item["suppression_id"] for item in suppressions),
                    *(item["dedup_id"] for item in dedup),
                ),
                "input_class": AUTHORIZED_INPUT_CLASS,
                "severity_scale_id": SEVERITY_SCALE_ID,
                "severity_scale_status": SEVERITY_SCALE_STATUS,
                "alerts": alerts,
                "incidents": incidents,
                "assets": assets,
                "feedback": feedback,
                "suppressions": suppressions,
                "dedup": dedup,
            }
            return cast(dict[str, Any], redact(document))

        return self._read(run)

    def _require_created(self, alert_id: str) -> dict[str, Any]:
        alert = self._require_alert(alert_id)
        if alert["status"] != "created":
            raise AnalystConflict("invalid_transition")
        return alert

    def _require_alert(self, alert_id: str) -> dict[str, Any]:
        alert = self._alert(alert_id)
        if alert is None:
            raise AnalystNotFound("alert_not_found")
        return alert

    def _alert(self, alert_id: str) -> dict[str, Any] | None:
        return self._body("analyst_alerts", "alert_id", alert_id)

    def _body(self, table: str, key: str, value: str) -> dict[str, Any] | None:
        if table not in {"analyst_alerts", "analyst_incidents", "analyst_assets"}:
            raise AnalystInputError("table_invalid")
        if key not in {"alert_id", "incident_id", "asset_id"}:
            raise AnalystInputError("key_invalid")
        row = self._conn.execute(
            f"SELECT body FROM {table} WHERE {key} = ?",
            (value,),
        ).fetchone()
        if row is None:
            return None
        return cast(dict[str, Any], json.loads(row["body"]))

    def _bodies(self, table: str) -> list[dict[str, Any]]:
        if table not in {"analyst_incidents", "analyst_assets"}:
            raise AnalystInputError("table_invalid")
        id_column = "incident_id" if table == "analyst_incidents" else "asset_id"
        rows = self._conn.execute(f"SELECT body FROM {table} ORDER BY {id_column}").fetchall()
        return [json.loads(row["body"]) for row in rows]

    def _save_alert(self, alert: dict[str, Any]) -> None:
        self._conn.execute(
            """
            UPDATE analyst_alerts
            SET body = ?, status = ?, severity = ?
            WHERE alert_id = ?
            """,
            (json.dumps(alert), alert["status"], alert["severity"], alert["alert_id"]),
        )

    def _insert_audit_row(self, alert_id: str, entry: dict[str, Any]) -> None:
        self._conn.execute(
            """
            INSERT INTO analyst_audit (alert_id, at_text, actor, action, evidence_ref)
            VALUES (?, ?, ?, ?, ?)
            """,
            (
                alert_id,
                entry["at"],
                entry["actor"],
                entry["action"],
                entry.get("evidence_ref"),
            ),
        )

    def _insert_dedup(self, alert_id: str, actor: str, at: str) -> None:
        sequence = self._count("analyst_dedup", alert_id) + 1
        dedup_id = stable_id(DEDUP_SCHEMA, alert_id, actor, at, str(sequence))
        self._conn.execute(
            """
            INSERT INTO analyst_dedup (
                dedup_id, alert_id, actor, at_text, evidence_fingerprint
            ) VALUES (?, ?, ?, ?, ?)
            """,
            (dedup_id, alert_id, actor, at, alert_id),
        )

    def _count(self, table: str, alert_id: str) -> int:
        if table not in {"analyst_feedback", "analyst_suppressions", "analyst_dedup"}:
            raise AnalystInputError("table_invalid")
        row = self._conn.execute(
            f"SELECT COUNT(*) AS n FROM {table} WHERE alert_id = ?",
            (alert_id,),
        ).fetchone()
        return int(row["n"])

    def _mutate(self, fn: Callable[[], _T]) -> _T:
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                result = fn()
            except Exception:
                self._conn.rollback()
                raise
            self._conn.commit()
            return result

    def _read(self, fn: Callable[[], _T]) -> _T:
        with self._lock:
            return fn()


def get_store() -> AnalystStore:
    """Return the process store, creating it on first use."""
    global _store
    with _store_lock:
        if _store is None:
            _store = AnalystStore()
        return _store


def reset_store() -> AnalystStore:
    """Drop the process store so the next test starts empty."""
    global _store
    with _store_lock:
        if _store is not None:
            _store.close()
        _store = AnalystStore()
        return _store


def _feedback_row(row: sqlite3.Row) -> dict[str, Any]:
    record: dict[str, Any] = {
        "schema_version": FEEDBACK_SCHEMA,
        "feedback_id": row["feedback_id"],
        "alert_id": row["alert_id"],
        "actor": row["actor"],
        "action": "false_positive_feedback",
        "at": row["at_text"],
        "evidence_ref": row["evidence_ref"],
    }
    if row["note"] is not None:
        record["note"] = json.loads(row["note"])
    return record
