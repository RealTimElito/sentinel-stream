"""Dedicated Redis consumer. A stream id is acknowledged only after commit.

The in-process loop in ``src/inference/api.py`` is not this consumer. A worker
that dies after the database commit and before ACK leaves one durable row and
a pending stream entry. The next poll reads that pending entry, or reclaims it
once it is stale, and acknowledges it without inserting a second row.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from redis.exceptions import RedisError

from ..ingestion.redis_buffer import RedisBuffer
from .accounting import UNKNOWN_SENSOR_ID
from .bounds import DURABLE_CONSUMER_GROUP, MAX_DELIVERY_ATTEMPTS, STALE_PENDING_IDLE_MS
from .errors import PersistenceError, SchemaReject
from .persist import ResultStore
from .schema import ParsedRecord, parse_stream_fields, raw_fields_are_storable

logger = logging.getLogger(__name__)


@dataclass(frozen=True)
class Outcome:
    """What happened to one stream id during a poll."""

    stream_id: str
    disposition: str
    identity_id: str | None
    acked: bool
    detail: str | None = None


class DurableConsumer:
    """Read ``network_flows``, persist idempotently, then ACK."""

    def __init__(
        self,
        buffer: RedisBuffer,
        store: ResultStore,
        *,
        consumer_name: str,
        consumer_group: str = DURABLE_CONSUMER_GROUP,
        stale_idle_ms: int = STALE_PENDING_IDLE_MS,
        max_attempts: int = MAX_DELIVERY_ATTEMPTS,
        after_commit: Callable[[Mapping[str, Any]], None] | None = None,
    ) -> None:
        if max_attempts < 1:
            raise ValueError("max_attempts must be at least 1")
        if stale_idle_ms < 0:
            raise ValueError("stale_idle_ms must be non-negative")
        self.buffer = buffer
        self.store = store
        self.consumer_name = consumer_name
        self.consumer_group = consumer_group
        self.stale_idle_ms = stale_idle_ms
        self.max_attempts = max_attempts
        self.after_commit = after_commit
        self.broker_failures = 0

    def poll(self, count: int = 10, block: int | None = None) -> list[Outcome]:
        """Recover pending and stale records, then read new ones.

        Each record is committed, quarantined, or left pending on its own.
        A failed commit does not roll back an earlier commit in the same poll
        and does not acknowledge the failed stream id.
        """
        try:
            self.buffer.ensure_consumer_group(self.consumer_group)
            batches = (
                self.buffer.read_pending(self.consumer_group, self.consumer_name, count=count),
                self.buffer.claim_stale(
                    self.consumer_group,
                    self.consumer_name,
                    self.stale_idle_ms,
                    count=count,
                ),
                self.buffer.read_new(
                    self.consumer_group,
                    self.consumer_name,
                    count=count,
                    block=block,
                ),
            )
        except RedisError:
            self.broker_failures += 1
            raise

        outcomes: list[Outcome] = []
        seen: set[str] = set()
        for batch in batches:
            for message in batch:
                stream_id = str(message["id"])
                if stream_id in seen:
                    continue
                seen.add(stream_id)
                outcomes.append(self.handle(message))
        return outcomes

    def handle(self, message: Mapping[str, Any]) -> Outcome:
        """Persist or quarantine one delivered record, then ACK only if durable."""
        stream_id = str(message["id"])
        fields = dict(message.get("fields") or {})
        try:
            parsed = parse_stream_fields(fields)
        except SchemaReject as exc:
            return self._quarantine_malformed(stream_id, fields, exc)

        try:
            attempt = self.store.begin_attempt(
                stream_id=stream_id,
                identity_id=parsed.identity_id,
                sensor_id=parsed.sensor_id,
                record_kind=parsed.kind,
            )
        except PersistenceError as exc:
            return Outcome(stream_id, "database_failure", parsed.identity_id, False, str(exc))

        try:
            already_durable = self.store.identity_exists(parsed)
        except PersistenceError as exc:
            return Outcome(stream_id, "database_failure", parsed.identity_id, False, str(exc))
        if already_durable:
            return self._acknowledge_existing(stream_id, parsed)

        try:
            inserted = self.store.commit(parsed, stream_id)
        except PersistenceError as exc:
            return self._on_commit_failure(stream_id, parsed, fields, attempt, exc)

        if inserted and self.after_commit is not None:
            self.after_commit(parsed.body)
        acked = self._ack(stream_id)
        disposition = "committed" if inserted else "duplicate"
        logger.info("stream %s %s acked=%s", stream_id, disposition, acked)
        return Outcome(stream_id, disposition, parsed.identity_id, acked)

    def _quarantine_malformed(
        self, stream_id: str, fields: Mapping[str, Any], exc: SchemaReject
    ) -> Outcome:
        stored = raw_fields_are_storable(fields)
        sensor_id = exc.sensor_id or UNKNOWN_SENSOR_ID
        try:
            self.store.quarantine_malformed(
                stream_id=stream_id,
                reason=exc.reason,
                raw_fields=dict(fields) if stored else None,
                raw_fields_stored=stored,
                sensor_id=sensor_id,
                identity_id=exc.identity_id,
            )
        except PersistenceError as db_exc:
            return Outcome(stream_id, "database_failure", exc.identity_id, False, str(db_exc))
        acked = self._ack(stream_id)
        logger.info("stream %s quarantined reason=%s", stream_id, exc.reason)
        return Outcome(stream_id, "quarantined", exc.identity_id, acked, exc.reason)

    def _acknowledge_existing(self, stream_id: str, parsed: ParsedRecord) -> Outcome:
        try:
            self.store.finish_duplicate_once(stream_id, parsed.sensor_id)
        except PersistenceError as exc:
            return Outcome(stream_id, "database_failure", parsed.identity_id, False, str(exc))
        acked = self._ack(stream_id)
        return Outcome(stream_id, "duplicate", parsed.identity_id, acked)

    def _on_commit_failure(
        self,
        stream_id: str,
        parsed: ParsedRecord,
        fields: Mapping[str, Any],
        attempt: int,
        exc: PersistenceError,
    ) -> Outcome:
        if attempt >= self.max_attempts:
            stored = raw_fields_are_storable(fields)
            try:
                self.store.quarantine_bounded(
                    stream_id=stream_id,
                    sensor_id=parsed.sensor_id,
                    identity_id=parsed.identity_id,
                    reason="retry_bound_exceeded",
                    error=str(exc),
                    attempt_count=attempt,
                    raw_fields=dict(fields) if stored else None,
                    raw_fields_stored=stored,
                )
            except PersistenceError as db_exc:
                return Outcome(
                    stream_id, "database_failure", parsed.identity_id, False, str(db_exc)
                )
            acked = self._ack(stream_id)
            return Outcome(
                stream_id,
                "quarantined",
                parsed.identity_id,
                acked,
                "retry_bound_exceeded",
            )
        try:
            self.store.record_error(stream_id, str(exc))
        except PersistenceError as db_exc:
            return Outcome(stream_id, "database_failure", parsed.identity_id, False, str(db_exc))
        logger.info("stream %s retry attempt=%s", stream_id, attempt)
        return Outcome(stream_id, "retry", parsed.identity_id, False, str(exc))

    def _ack(self, stream_id: str) -> bool:
        try:
            self.buffer.acknowledge_result(self.consumer_group, stream_id)
        except RedisError:
            self.broker_failures += 1
            logger.error("ACK failed for stream id %s", stream_id)
            return False
        return True
