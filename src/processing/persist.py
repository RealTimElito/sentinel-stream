"""Idempotent PostgreSQL persistence for durable events and alerts."""

from __future__ import annotations

from typing import Any, Mapping, cast

import psycopg
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .accounting import COUNTER_COLUMNS, UPSTREAM_COUNTERS, public_counts
from .bounds import LIVE_SCOPE
from .errors import PersistenceError
from .schema import KIND_ALERT, KIND_EVENT, ParsedRecord

_TABLES = (
    "durable_events",
    "durable_alerts",
    "quarantine_records",
    "delivery_attempts",
    "loss_counters",
)
_TERMINAL_STATES = ("committed", "quarantined", "duplicate")


def _clip(text: str, limit: int = 500) -> str:
    if len(text) <= limit:
        return text
    return text[:limit]


def _optional_dict_row(row: Any) -> dict[str, Any] | None:
    """Give fetchone() a concrete type when psycopg stubs are not installed."""
    return cast(dict[str, Any] | None, row)


class ResultStore:
    """PostgreSQL store. Each public write commits before it returns."""

    def __init__(self, dsn: str, run_id: str, accounting_scope: str = LIVE_SCOPE) -> None:
        if accounting_scope not in (LIVE_SCOPE, "replay"):
            raise PersistenceError("accounting_scope must be live or replay")
        self.dsn = dsn
        self.run_id = run_id
        self.accounting_scope = accounting_scope
        try:
            self.conn = psycopg.connect(
                dsn,
                autocommit=True,
                connect_timeout=5,
                row_factory=dict_row,
            )
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc

    def close(self) -> None:
        try:
            self.conn.close()
        except psycopg.Error:
            return

    def truncate(self) -> None:
        names = ", ".join(_TABLES)
        try:
            self.conn.execute(f"TRUNCATE {names} RESTART IDENTITY")
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc

    def begin_attempt(
        self,
        *,
        stream_id: str,
        identity_id: str,
        sensor_id: str,
        record_kind: str,
    ) -> int:
        """Record a delivery attempt. The first sight also counts a queue accept."""
        try:
            with self.conn.transaction():
                with self.conn.cursor() as cur:
                    cur.execute(
                        """
                        INSERT INTO delivery_attempts (
                            stream_id, identity_id, record_kind, sensor_id,
                            attempt_count, state
                        )
                        VALUES (%s, %s, %s, %s, 1, 'inflight')
                        ON CONFLICT (stream_id) DO NOTHING
                        RETURNING stream_id
                        """,
                        (stream_id, identity_id, record_kind, sensor_id),
                    )
                    if cur.fetchone() is not None:
                        self._add(cur, sensor_id, queue_accepts=1, in_flight=1)
                        return 1
                    cur.execute(
                        """
                        UPDATE delivery_attempts
                        SET attempt_count = attempt_count + 1,
                            updated_at = now(),
                            last_error = NULL
                        WHERE stream_id = %s AND state = 'inflight'
                        RETURNING attempt_count
                        """,
                        (stream_id,),
                    )
                    updated = cur.fetchone()
                    if updated is not None:
                        return int(updated["attempt_count"])
                    cur.execute(
                        "SELECT attempt_count FROM delivery_attempts WHERE stream_id = %s",
                        (stream_id,),
                    )
                    existing = cur.fetchone()
                    if existing is None:
                        raise PersistenceError("delivery attempt disappeared")
                    return int(existing["attempt_count"])
        except PersistenceError:
            raise
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc

    def identity_exists(self, parsed: ParsedRecord) -> bool:
        table, column = _identity_target(parsed.kind)
        try:
            row = self.conn.execute(
                f"SELECT 1 AS present FROM {table} WHERE {column} = %s",
                (parsed.identity_id,),
            ).fetchone()
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc
        return row is not None

    def commit(self, parsed: ParsedRecord, stream_id: str) -> bool:
        """Commit one durable row. Return True when this call inserted it."""
        try:
            with self.conn.transaction():
                with self.conn.cursor() as cur:
                    inserted = (
                        self._insert_event(cur, parsed, stream_id)
                        if parsed.kind == KIND_EVENT
                        else self._insert_alert(cur, parsed, stream_id)
                    )
                    if inserted:
                        self._set_attempt_state(cur, stream_id, "committed")
                        self._add(
                            cur,
                            parsed.sensor_id,
                            durable_commits=1,
                            in_flight=-1,
                        )
                        return True
                    if self._set_attempt_state(cur, stream_id, "duplicate", only_inflight=True):
                        self._add(
                            cur,
                            parsed.sensor_id,
                            duplicates_collapsed=1,
                            in_flight=-1,
                        )
                    return False
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc

    def finish_duplicate_once(self, stream_id: str, sensor_id: str) -> bool:
        """Count a new stream id whose durable identity already exists."""
        try:
            with self.conn.transaction():
                with self.conn.cursor() as cur:
                    moved = self._set_attempt_state(cur, stream_id, "duplicate", only_inflight=True)
                    if not moved:
                        return False
                    self._add(cur, sensor_id, duplicates_collapsed=1, in_flight=-1)
                    return True
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc

    def record_error(self, stream_id: str, error: str) -> None:
        try:
            self.conn.execute(
                """
                UPDATE delivery_attempts
                SET last_error = %s, updated_at = now()
                WHERE stream_id = %s AND state = 'inflight'
                """,
                (_clip(error), stream_id),
            )
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc

    def quarantine_malformed(
        self,
        *,
        stream_id: str,
        reason: str,
        raw_fields: Mapping[str, Any] | None,
        raw_fields_stored: bool,
        sensor_id: str,
        identity_id: str | None,
    ) -> bool:
        """Quarantine a record that cannot be validated. Return True if new."""
        try:
            with self.conn.transaction():
                with self.conn.cursor() as cur:
                    inserted = self._insert_quarantine(
                        cur,
                        stream_id=stream_id,
                        identity_id=identity_id,
                        sensor_id=sensor_id,
                        reason=reason,
                        raw_fields=raw_fields,
                        raw_fields_stored=raw_fields_stored,
                        attempt_count=1,
                    )
                    cur.execute(
                        """
                        INSERT INTO delivery_attempts (
                            stream_id, identity_id, record_kind, sensor_id,
                            attempt_count, state, last_error
                        )
                        VALUES (%s, %s, 'malformed', %s, 1, 'quarantined', %s)
                        ON CONFLICT (stream_id) DO NOTHING
                        """,
                        (stream_id, identity_id, sensor_id, _clip(reason)),
                    )
                    if inserted:
                        self._add(cur, sensor_id, queue_accepts=1, quarantine_count=1)
                    return inserted
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc

    def quarantine_bounded(
        self,
        *,
        stream_id: str,
        sensor_id: str,
        identity_id: str,
        reason: str,
        error: str,
        attempt_count: int,
        raw_fields: Mapping[str, Any] | None,
        raw_fields_stored: bool,
    ) -> bool:
        """Quarantine a record after the retry bound. Do not count it as success."""
        try:
            with self.conn.transaction():
                with self.conn.cursor() as cur:
                    self._insert_quarantine(
                        cur,
                        stream_id=stream_id,
                        identity_id=identity_id,
                        sensor_id=sensor_id,
                        reason=reason,
                        raw_fields=raw_fields,
                        raw_fields_stored=raw_fields_stored,
                        attempt_count=attempt_count,
                    )
                    moved = self._set_attempt_state(
                        cur,
                        stream_id,
                        "quarantined",
                        only_inflight=True,
                        last_error=_clip(error),
                    )
                    if moved:
                        self._add(cur, sensor_id, quarantine_count=1, in_flight=-1)
                    return moved
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc

    def note_upstream(self, sensor_id: str, **deltas: int) -> None:
        """Record adapter and source counts the consumer does not observe."""
        unknown = set(deltas) - set(UPSTREAM_COUNTERS)
        if unknown:
            raise PersistenceError(f"upstream counter is not recordable: {sorted(unknown)}")
        if any(int(value) < 0 for value in deltas.values()):
            raise PersistenceError("upstream counts must be non-negative")
        try:
            with self.conn.transaction():
                with self.conn.cursor() as cur:
                    self._add(cur, sensor_id, **deltas)
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc

    def counts(self, sensor_id: str) -> dict[str, int]:
        try:
            row = self.conn.execute(
                """
                SELECT source_records_seen, adapter_accepts, adapter_rejects,
                       queue_accepts, queue_drops, durable_commits,
                       quarantine_count, duplicates_collapsed, in_flight
                FROM loss_counters
                WHERE run_id = %s AND sensor_id = %s AND accounting_scope = %s
                """,
                (self.run_id, sensor_id, self.accounting_scope),
            ).fetchone()
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc
        if row is None:
            return public_counts({column: 0 for column in COUNTER_COLUMNS})
        return public_counts(row)

    def count_table(self, table: str) -> int:
        if table not in _TABLES:
            raise PersistenceError(f"unknown table {table}")
        try:
            row = self.conn.execute(f"SELECT count(*) AS n FROM {table}").fetchone()
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc
        return int(cast(Mapping[str, Any], row)["n"])

    def event_row(self, event_id: str) -> dict[str, Any] | None:
        try:
            return _optional_dict_row(
                self.conn.execute(
                    "SELECT * FROM durable_events WHERE event_id = %s",
                    (event_id,),
                ).fetchone()
            )
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc

    def alert_row(self, alert_id: str) -> dict[str, Any] | None:
        try:
            return _optional_dict_row(
                self.conn.execute(
                    "SELECT * FROM durable_alerts WHERE alert_id = %s",
                    (alert_id,),
                ).fetchone()
            )
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc

    def event_timestamps(self) -> list[str]:
        try:
            rows = self.conn.execute("""
                SELECT event_timestamp
                FROM durable_events
                ORDER BY event_timestamp::numeric, event_id
                """).fetchall()
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc
        return [str(row["event_timestamp"]) for row in rows]

    def attempt_row(self, stream_id: str) -> dict[str, Any] | None:
        try:
            return _optional_dict_row(
                self.conn.execute(
                    "SELECT * FROM delivery_attempts WHERE stream_id = %s",
                    (stream_id,),
                ).fetchone()
            )
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc

    def quarantine_row(self, stream_id: str) -> dict[str, Any] | None:
        try:
            return _optional_dict_row(
                self.conn.execute(
                    "SELECT * FROM quarantine_records WHERE stream_id = %s",
                    (stream_id,),
                ).fetchone()
            )
        except psycopg.Error as exc:
            raise PersistenceError(str(exc)) from exc

    def _insert_event(self, cur: psycopg.Cursor[Any], parsed: ParsedRecord, stream_id: str) -> bool:
        body = parsed.body
        cur.execute(
            """
            INSERT INTO durable_events (
                event_id, schema_version, sensor_id, source_id, event_timestamp,
                ingest_timestamp, src_ip, dst_ip, src_port, dst_port, protocol,
                packet_size, tcp_flags, adapter_record_id, evidence_ref,
                provenance, features, event_body, stream_id, accounting_scope
            )
            VALUES (
                %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s, %s,
                %s, %s, %s, %s,
                %s, %s, %s, %s, %s
            )
            ON CONFLICT (event_id) DO NOTHING
            RETURNING event_id
            """,
            (
                parsed.identity_id,
                body["schema_version"],
                body["sensor_id"],
                body["source_id"],
                body["event_timestamp"],
                body["ingest_timestamp"],
                body["src_ip"],
                body["dst_ip"],
                int(body["src_port"]),
                int(body["dst_port"]),
                int(body["protocol"]),
                None if body.get("packet_size") is None else int(body["packet_size"]),
                None if body.get("tcp_flags") is None else int(body["tcp_flags"]),
                body["adapter_record_id"],
                body["evidence_ref"],
                Jsonb(body["provenance"]),
                None if body.get("features") is None else Jsonb(body["features"]),
                Jsonb(body),
                stream_id,
                self.accounting_scope,
            ),
        )
        return cur.fetchone() is not None

    def _insert_alert(self, cur: psycopg.Cursor[Any], parsed: ParsedRecord, stream_id: str) -> bool:
        body = parsed.body
        cur.execute(
            """
            INSERT INTO durable_alerts (
                alert_id, schema_version, engine, engine_version, model_version,
                threshold_version, severity, status, anomaly_score, first_observed,
                last_observed, evidence, source, destination, audit_history,
                alert_body, stream_id, accounting_scope
            )
            VALUES (
                %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s,
                %s, %s, %s, %s, %s,
                %s, %s, %s
            )
            ON CONFLICT (alert_id) DO NOTHING
            RETURNING alert_id
            """,
            (
                parsed.identity_id,
                body["schema_version"],
                body["engine"],
                body["engine_version"],
                body["model_version"],
                body["threshold_version"],
                body["severity"],
                body["status"],
                float(body["anomaly_score"]),
                body["first_observed"],
                body["last_observed"],
                Jsonb(body["evidence"]),
                Jsonb(body["source"]),
                Jsonb(body["destination"]),
                Jsonb(body["audit_history"]),
                Jsonb(body),
                stream_id,
                self.accounting_scope,
            ),
        )
        return cur.fetchone() is not None

    def _insert_quarantine(
        self,
        cur: psycopg.Cursor[Any],
        *,
        stream_id: str,
        identity_id: str | None,
        sensor_id: str,
        reason: str,
        raw_fields: Mapping[str, Any] | None,
        raw_fields_stored: bool,
        attempt_count: int,
    ) -> bool:
        cur.execute(
            """
            INSERT INTO quarantine_records (
                stream_id, identity_id, sensor_id, reject_reason,
                raw_fields, raw_fields_stored, attempt_count
            )
            VALUES (%s, %s, %s, %s, %s, %s, %s)
            ON CONFLICT (stream_id) DO NOTHING
            RETURNING id
            """,
            (
                stream_id,
                identity_id,
                sensor_id,
                _clip(reason),
                None if raw_fields is None else Jsonb(dict(raw_fields)),
                raw_fields_stored,
                attempt_count,
            ),
        )
        return cur.fetchone() is not None

    def _set_attempt_state(
        self,
        cur: psycopg.Cursor[Any],
        stream_id: str,
        state: str,
        *,
        only_inflight: bool = False,
        last_error: str | None = None,
    ) -> bool:
        if state not in _TERMINAL_STATES:
            raise PersistenceError(f"attempt state is not terminal: {state}")
        if only_inflight:
            cur.execute(
                """
                UPDATE delivery_attempts
                SET state = %s,
                    last_error = COALESCE(%s, last_error),
                    updated_at = now()
                WHERE stream_id = %s AND state = 'inflight'
                RETURNING stream_id
                """,
                (state, last_error, stream_id),
            )
        else:
            cur.execute(
                """
                UPDATE delivery_attempts
                SET state = %s, updated_at = now()
                WHERE stream_id = %s
                RETURNING stream_id
                """,
                (state, stream_id),
            )
        return cur.fetchone() is not None

    def _add(self, cur: psycopg.Cursor[Any], sensor_id: str, **deltas: int) -> None:
        unknown = set(deltas) - set(COUNTER_COLUMNS)
        if unknown:
            raise PersistenceError(f"unknown counter {sorted(unknown)}")
        cur.execute(
            """
            INSERT INTO loss_counters (run_id, sensor_id, accounting_scope)
            VALUES (%s, %s, %s)
            ON CONFLICT (run_id, sensor_id, accounting_scope) DO NOTHING
            """,
            (self.run_id, sensor_id, self.accounting_scope),
        )
        parts: list[str] = []
        params: list[Any] = []
        for column, delta in deltas.items():
            if delta == 0:
                continue
            parts.append(f"{column} = loss_counters.{column} + %s")
            params.append(int(delta))
        if not parts:
            return
        params.extend([self.run_id, sensor_id, self.accounting_scope])
        cur.execute(
            f"""
            UPDATE loss_counters
            SET {", ".join(parts)}
            WHERE run_id = %s AND sensor_id = %s AND accounting_scope = %s
            """,
            params,
        )


def _identity_target(kind: str) -> tuple[str, str]:
    if kind == KIND_EVENT:
        return "durable_events", "event_id"
    if kind == KIND_ALERT:
        return "durable_alerts", "alert_id"
    raise PersistenceError(f"unknown record kind {kind}")
