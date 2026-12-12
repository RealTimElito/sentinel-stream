"""Wire the accepted ingest and durable public APIs for one synthetic slice.

This module does not reimplement adapters, readiness, or the consumer.
Redis publication uses the buffer's connected client because
``RedisBuffer.add_packet`` cannot carry a ``sentinel.event.v1`` body.
The durable consumer already accepts that body in an ``event_json`` field.
"""

from __future__ import annotations

import json
import os
import subprocess
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlparse

from src.ingestion.adapters import ingest_fixture
from src.ingestion.publish import Publisher
from src.ingestion.redis_buffer import RedisBuffer
from src.pipeline.translate import translate_adapter_event
from src.processing.accounting import (
    capacity_loss_gate,
    checkpoints_consistent,
    unexplained_loss,
)
from src.processing.bounds import (
    DURABLE_CONSUMER_GROUP,
    DURABLE_STREAM_NAME,
    REPLAY_SCOPE,
    STALE_PENDING_IDLE_MS,
)
from src.processing.consumer import DurableConsumer, Outcome
from src.processing.migrate import apply_migrations
from src.processing.persist import ResultStore
from src.processing.retention import retention_policy

BASE_SHA = "5beb0d51e8f0dcfbf49cb274d8230545eb53e2f7"
REFUSED_PORTS = frozenset({6379, 8000, 3000, 8443})

# Proposed scorecard rows and authorizations this slice does not close.
OPEN_GATES = (
    "scorecard recall",
    "precision",
    "false positives",
    "p95 latency",
    "unexplained loss",
    "availability",
    "agreed RPO/RTO",
    "hosted CI ubuntu-26.04 + Python 3.11",
    "pilot authorization",
    "production promotion",
)

_DUMP_TABLES = (
    "durable_events",
    "durable_alerts",
    "quarantine_records",
    "delivery_attempts",
    "loss_counters",
)


def refuse_port(port: int) -> None:
    """Reject the demo and ingress ports this slice must not publish."""
    if port in REFUSED_PORTS:
        raise RuntimeError(f"refusing port {port}")


class ReleaseOrchestrator:
    """One replay-scoped process: normalize, publish, then let W04 commit."""

    def __init__(
        self,
        *,
        redis_port: int,
        database_url: str,
        run_id: str,
        consumer_name: str,
        postgres_container: str = "w08-release-2-postgres",
        redis_host: str = "127.0.0.1",
    ) -> None:
        refuse_port(redis_port)
        parsed = urlparse(database_url)
        if parsed.port is None:
            raise RuntimeError("database URL is missing a port")
        refuse_port(parsed.port)
        if parsed.hostname not in {"127.0.0.1", "localhost"}:
            raise RuntimeError("database host must be loopback")
        if redis_host not in {"127.0.0.1", "localhost"}:
            raise RuntimeError("redis host must be loopback")
        self.redis_port = redis_port
        self.database_url = database_url
        self.run_id = run_id
        self.consumer_name = consumer_name
        self.postgres_container = postgres_container
        self.db_user = parsed.username or "sentinel"
        self.db_name = parsed.path.lstrip("/").split("?")[0]
        self.buffer = RedisBuffer(
            host=redis_host,
            port=redis_port,
            stream_name=DURABLE_STREAM_NAME,
        )
        self.store = ResultStore(database_url, run_id=run_id, accounting_scope=REPLAY_SCOPE)

    @classmethod
    def from_env(cls) -> ReleaseOrchestrator:
        """Build the process described by the W08 fixture environment."""
        return cls(
            redis_port=int(os.environ["W08_REDIS_PORT"]),
            database_url=os.environ["W08_DATABASE_URL"],
            run_id=os.environ["W08_RUN_ID"],
            consumer_name=os.environ["W08_CONSUMER"],
            postgres_container=os.environ.get("W08_POSTGRES_CONTAINER", "w08-release-2-postgres"),
        )

    def close(self) -> None:
        self.store.close()
        client = self.buffer.redis_client
        if client is not None:
            client.close()

    def apply_schema(self, migrations_dir: str | Path) -> list[str]:
        """Apply the existing durable migrations. Does not edit them."""
        return apply_migrations(self.database_url, migrations_dir)

    def normalize(self, path: str | Path, *, max_queue_size: int = 1000) -> dict[str, Any]:
        """Run a W03 adapter over one synthetic fixture. Does not open a capture."""
        publisher = Publisher(max_queue_size=max_queue_size, accounting="replay")
        ingest_fixture(Path(path), publisher)
        publisher.assert_invariants()
        return publisher.snapshot()

    def record_upstream(self, snapshot: Mapping[str, Any]) -> None:
        """Copy adapter counters the consumer cannot see into the durable ledger."""
        counters = snapshot.get("counters")
        if not isinstance(counters, Mapping):
            raise ValueError("fixture snapshot is missing counters")
        for sensor_id, row in counters.items():
            self.store.note_upstream(
                str(sensor_id),
                source_records_seen=int(row["source_records_seen"]),
                adapter_accepts=int(row["accepts"]),
                adapter_rejects=int(row["rejects"]),
                queue_drops=int(row["drops"]),
            )

    def publish_events(self, events: list[Mapping[str, Any]]) -> list[str]:
        """Place each ``sentinel.event.v1`` body on the durable stream.

        Adapter events still carry ``provenance.adapter_name``. Each body is
        translated onto ``provenance.adapter`` before it is written.
        ``RedisBuffer.add_packet`` stores only the beta packet fields, so it
        cannot feed the durable consumer. The consumer's public parser reads
        ``event_json``.
        """
        client = self.buffer.redis_client
        if client is None:
            raise RuntimeError("redis client is not connected")
        message_ids: list[str] = []
        for event in events:
            durable = translate_adapter_event(event)
            raw_id = client.xadd(
                self.buffer.stream_name,
                {"event_json": json.dumps(durable, separators=(",", ":"), sort_keys=True)},
            )
            if isinstance(raw_id, bytes):
                message_ids.append(raw_id.decode())
            else:
                message_ids.append(str(raw_id))
        return message_ids

    def consume(
        self,
        *,
        after_commit: Callable[[Mapping[str, Any]], None] | None = None,
        stale_idle_ms: int = STALE_PENDING_IDLE_MS,
        count: int = 10,
    ) -> list[Outcome]:
        """Poll with the existing durable consumer. ACK stays inside that consumer."""
        consumer = DurableConsumer(
            self.buffer,
            self.store,
            consumer_name=self.consumer_name,
            after_commit=after_commit,
            stale_idle_ms=stale_idle_ms,
        )
        return consumer.poll(count=count, block=None)

    def pending_count(self) -> int:
        return self.buffer.pending_count(DURABLE_CONSUMER_GROUP)

    def counts(self, sensor_id: str) -> dict[str, int]:
        return self.store.counts(sensor_id)

    def event_row(self, event_id: str) -> dict[str, Any] | None:
        return self.store.event_row(event_id)

    def event_count(self) -> int:
        return self.store.count_table("durable_events")

    def dump_database(self) -> bytes:
        """Return a custom-format data dump of the durable tables."""
        command = [
            "docker",
            "exec",
            self.postgres_container,
            "pg_dump",
            "-U",
            self.db_user,
            "-d",
            self.db_name,
            "--format=custom",
            "--data-only",
            "--no-owner",
            "--no-acl",
        ]
        for table in _DUMP_TABLES:
            command.extend(["-t", table])
        completed = subprocess.run(command, check=True, capture_output=True)
        if not completed.stdout:
            raise RuntimeError("pg_dump returned an empty archive")
        return completed.stdout

    def restore_database(self, dump: bytes) -> None:
        """Load ``dump`` into the durable tables. The caller empties them first."""
        completed = subprocess.run(
            [
                "docker",
                "exec",
                "-i",
                self.postgres_container,
                "pg_restore",
                "-U",
                self.db_user,
                "-d",
                self.db_name,
                "--data-only",
                "--no-owner",
                "--no-acl",
                "--disable-triggers",
                "--single-transaction",
                "--exit-on-error",
            ],
            input=dump,
            check=False,
            capture_output=True,
        )
        if completed.returncode != 0:
            detail = completed.stderr.decode(errors="replace") or completed.stdout.decode(
                errors="replace"
            )
            raise RuntimeError(detail.strip() or f"pg_restore exited {completed.returncode}")


def overload_report(snapshot: Mapping[str, Any], sensor_id: str) -> dict[str, Any]:
    """Describe a queue-full fixture. This is not a capacity or latency measurement."""
    row = snapshot["counters"][sensor_id]
    return {
        "sensor_id": sensor_id,
        "source_records_seen": int(row["source_records_seen"]),
        "drops": int(row["drops"]),
        "backpressure": int(row["backpressure"]),
        "queue_accepts": int(row["queue_accepts"]),
        "capacity_gate": "not_measured",
        "latency_gate": "not_measured",
        "declared_load": None,
        "declared_capacity": None,
    }


def fixture_reconciliation(counts: Mapping[str, int]) -> dict[str, Any]:
    """Reconcile one fixture. The scorecard loss gate stays open."""
    gate = capacity_loss_gate()
    policy = retention_policy()
    return {
        "unexplained_loss_on_fixture": unexplained_loss(counts),
        "checkpoints_consistent_on_fixture": checkpoints_consistent(counts),
        "loss_gate": gate["decision"],
        "loss_gate_reason": gate["reason"],
        "recovery_point_objective": policy["recovery_point_objective"],
        "recovery_time_objective": policy["recovery_time_objective"],
        "retention_duration": policy["retention_duration"],
        "open_gates": list(OPEN_GATES),
    }


def main() -> None:
    """Exit 86 after a durable commit and before ACK. Used by the slice test."""
    if os.environ.get("W08_KILL_AFTER_COMMIT") != "1":
        raise SystemExit("set W08_KILL_AFTER_COMMIT=1 to run the commit-before-ACK fixture hook")
    orchestrator = ReleaseOrchestrator.from_env()

    def _die(_body: Mapping[str, Any]) -> None:
        os._exit(86)

    try:
        orchestrator.consume(after_commit=_die)
    finally:
        orchestrator.close()
    raise SystemExit("commit hook did not run")


if __name__ == "__main__":
    main()
