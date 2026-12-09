"""Fixture proofs for the durable consumer.

Synthetic fixtures only. Retention duration, RPO, and RTO stay unagreed.
The capacity loss gate stays open.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import psycopg
import pytest
import redis
from redis.exceptions import RedisError

from src.ingestion.redis_buffer import RedisBuffer
from src.processing.accounting import (
    capacity_loss_gate,
    checkpoints_consistent,
    unexplained_loss,
)
from src.processing.bounds import (
    DURABLE_CONSUMER_GROUP,
    DURABLE_STREAM_NAME,
    MAX_DELIVERY_ATTEMPTS,
    STALE_PENDING_IDLE_MS,
)
from src.processing.consumer import DurableConsumer
from src.processing.migrate import apply_migrations
from src.processing.persist import ResultStore
from src.processing.retention import retention_policy
from src.processing.schema import canonical_alert_id, canonical_event_id

os.environ.setdefault("TORCH_DEVICE", "cpu")

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "durable"
MIGRATIONS = ROOT / "migrations"
BASE_SHA = "5b97c8fb06cd4a78e66408d7c036a0fd72935783"
W04_CANDIDATE_SHA = "09e9b1101e177db116094bde1992aea5e7f5b7c9"
STREAM = DURABLE_STREAM_NAME
GROUP = DURABLE_CONSUMER_GROUP

REDIS_PORT = int(os.environ["W04_REDIS_PORT"])
DATABASE_URL = os.environ["W04_DATABASE_URL"]
if REDIS_PORT in (6379, 8000, 3000) or urlparse(DATABASE_URL).port in (6379, 8000, 3000):
    raise RuntimeError("durable tests refuse ports 6379, 8000, and 3000")


class AckSpy(RedisBuffer):
    """Records ACK attempts made by the durable consumer."""

    def __init__(self, *args, **kwargs) -> None:
        super().__init__(*args, **kwargs)
        self.ack_calls: list[str] = []

    def acknowledge_result(self, consumer_group: str, message_id: str) -> int:
        self.ack_calls.append(message_id)
        return super().acknowledge_result(consumer_group, message_id)


def _wait_for_postgres(dsn: str) -> None:
    deadline = time.time() + 30
    last: Exception | None = None
    while time.time() < deadline:
        try:
            with psycopg.connect(dsn, connect_timeout=2) as conn:
                conn.execute("SELECT 1")
            return
        except psycopg.Error as exc:
            last = exc
            time.sleep(0.4)
    raise RuntimeError(f"postgres did not become ready: {last}")


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def seal_event(event: dict) -> dict:
    body = dict(event)
    body.pop("event_id", None)
    body["event_id"] = canonical_event_id(body)
    return body


def publish_mapping(client: redis.Redis, fields: dict, stream: str = STREAM) -> str:
    return str(client.xadd(stream, fields))


def publish_event(client: redis.Redis, event: dict, stream: str = STREAM) -> str:
    return publish_mapping(client, {"event_json": json.dumps(event)}, stream)


def make_consumer(buffer: RedisBuffer, store: ResultStore, **kwargs) -> DurableConsumer:
    kwargs.setdefault("consumer_name", "durable-worker")
    kwargs.setdefault("consumer_group", GROUP)
    return DurableConsumer(buffer, store, **kwargs)


def install_fail_trigger(conn: psycopg.Connection, event_ids: list[str]) -> None:
    for event_id in event_ids:
        if re.fullmatch(r"[0-9a-f]{64}", event_id) is None:
            raise AssertionError("refusing to embed a non-hash event id in a trigger")
    quoted = ", ".join("'" + event_id + "'" for event_id in event_ids)
    conn.execute(f"""
        CREATE OR REPLACE FUNCTION w04_fail_event() RETURNS trigger
        LANGUAGE plpgsql AS $$
        BEGIN
            IF NEW.event_id IN ({quoted}) THEN
                RAISE EXCEPTION 'injected commit failure';
            END IF;
            RETURN NEW;
        END;
        $$
        """)
    conn.execute("DROP TRIGGER IF EXISTS w04_fail_event_trigger ON durable_events")
    conn.execute("""
        CREATE TRIGGER w04_fail_event_trigger
        BEFORE INSERT ON durable_events
        FOR EACH ROW
        EXECUTE FUNCTION w04_fail_event()
        """)


def drop_fail_trigger(conn: psycopg.Connection) -> None:
    conn.execute("DROP TRIGGER IF EXISTS w04_fail_event_trigger ON durable_events")
    conn.execute("DROP FUNCTION IF EXISTS w04_fail_event()")


@pytest.fixture(scope="module")
def database_url() -> str:
    _wait_for_postgres(DATABASE_URL)
    apply_migrations(DATABASE_URL, MIGRATIONS)
    return DATABASE_URL


@pytest.fixture(autouse=True)
def _isolated(database_url: str) -> None:
    store = ResultStore(database_url, run_id="isolate")
    drop_fail_trigger(store.conn)
    store.truncate()
    store.close()
    client = redis.Redis(
        host="127.0.0.1",
        port=REDIS_PORT,
        socket_connect_timeout=2,
        decode_responses=True,
    )
    client.ping()
    client.flushdb()
    client.close()


@pytest.fixture
def store(database_url: str) -> ResultStore:
    result = ResultStore(database_url, run_id="test-run")
    yield result
    result.close()


@pytest.fixture
def redis_client() -> redis.Redis:
    client = redis.Redis(
        host="127.0.0.1",
        port=REDIS_PORT,
        socket_connect_timeout=2,
        decode_responses=True,
    )
    yield client
    client.close()


@pytest.fixture
def buffer() -> RedisBuffer:
    result = RedisBuffer(host="127.0.0.1", port=REDIS_PORT, stream_name=STREAM)
    yield result
    result.redis_client.close()


def test_migrations_apply_on_empty_database(database_url: str) -> None:
    admin = psycopg.connect(database_url, autocommit=True)
    admin.execute(
        "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = 'sentinel_migtest'"
    )
    admin.execute("DROP DATABASE IF EXISTS sentinel_migtest")
    admin.execute("CREATE DATABASE sentinel_migtest")
    mig_url = database_url.rsplit("/", 1)[0] + "/sentinel_migtest"
    try:
        first = apply_migrations(mig_url, MIGRATIONS)
        assert first == ["0001_durable_results.sql", "0002_analyst.sql"]
        assert apply_migrations(mig_url, MIGRATIONS) == []
        with psycopg.connect(mig_url) as conn:
            names = {row[0] for row in conn.execute("""
                    SELECT table_name FROM information_schema.tables
                    WHERE table_schema = 'public'
                    """).fetchall()}
            assert {
                "schema_migrations",
                "durable_events",
                "durable_alerts",
                "quarantine_records",
                "delivery_attempts",
                "loss_counters",
            } <= names
            versions = [
                row[0]
                for row in conn.execute("SELECT version FROM schema_migrations ORDER BY version")
            ]
            assert versions == ["0001_durable_results.sql", "0002_analyst.sql"]
    finally:
        admin.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity "
            "WHERE datname = 'sentinel_migtest'"
        )
        admin.execute("DROP DATABASE IF EXISTS sentinel_migtest")
        admin.close()


def test_event_id_uses_canonical_pipe_formula() -> None:
    event = seal_event(_load("events.json")["basic"][0])
    material = "|".join(
        [
            event["schema_version"],
            event["sensor_id"],
            event["source_id"],
            event["event_timestamp"],
            event["src_ip"],
            event["dst_ip"],
            str(event["src_port"]),
            str(event["dst_port"]),
            str(event["protocol"]),
            event["adapter_record_id"],
        ]
    )
    assert event["event_id"] == hashlib.sha256(material.encode("utf-8")).hexdigest()
    assert canonical_event_id(event) == event["event_id"]


def test_one_row_per_event_id_under_duplicates(
    store: ResultStore, buffer: RedisBuffer, redis_client: redis.Redis
) -> None:
    event = seal_event(_load("events.json")["basic"][0])
    first = publish_event(redis_client, event)
    second = publish_event(redis_client, event)
    consumer = make_consumer(buffer, store)
    outcomes = consumer.poll(count=10, block=None)
    assert [item.disposition for item in outcomes] == ["committed", "duplicate"]
    assert all(item.acked for item in outcomes)
    assert store.count_table("durable_events") == 1
    assert store.event_row(event["event_id"])["stream_id"] == first
    counts = store.counts("sensor-a")
    assert counts["durable_commits"] == 1
    assert counts["duplicates_collapsed"] == 1
    assert counts["queue_accepts"] == 2
    assert buffer.pending_count(GROUP) == 0
    assert first != second


def test_ack_not_called_when_database_commit_fails(
    store: ResultStore, redis_client: redis.Redis
) -> None:
    event = seal_event(_load("events.json")["basic"][0])
    message_id = publish_event(redis_client, event)
    spy = AckSpy(host="127.0.0.1", port=REDIS_PORT, stream_name=STREAM)
    consumer = make_consumer(spy, store, max_attempts=5)
    install_fail_trigger(store.conn, [event["event_id"]])
    try:
        outcomes = consumer.poll(count=10, block=None)
    finally:
        drop_fail_trigger(store.conn)
    assert outcomes[0].disposition == "retry"
    assert outcomes[0].acked is False
    assert spy.ack_calls == []
    assert store.count_table("durable_events") == 0
    assert spy.pending_count(GROUP) == 1
    attempt = store.attempt_row(message_id)
    assert attempt["attempt_count"] == 1
    assert "injected commit failure" in attempt["last_error"]
    spy.redis_client.close()


def test_retries_are_bounded_and_recorded(store: ResultStore, redis_client: redis.Redis) -> None:
    assert MAX_DELIVERY_ATTEMPTS == 3
    event = seal_event(_load("events.json")["basic"][1])
    message_id = publish_event(redis_client, event)
    spy = AckSpy(host="127.0.0.1", port=REDIS_PORT, stream_name=STREAM)
    consumer = make_consumer(spy, store, max_attempts=MAX_DELIVERY_ATTEMPTS)
    install_fail_trigger(store.conn, [event["event_id"]])
    try:
        first = consumer.poll(count=10, block=None)
        assert first[0].disposition == "retry"
        assert spy.ack_calls == []
        assert store.attempt_row(message_id)["attempt_count"] == 1
        second = consumer.poll(count=10, block=None)
        assert second[0].disposition == "retry"
        assert store.attempt_row(message_id)["attempt_count"] == 2
        third = consumer.poll(count=10, block=None)
    finally:
        drop_fail_trigger(store.conn)
    assert third[0].disposition == "quarantined"
    assert third[0].detail == "retry_bound_exceeded"
    assert third[0].acked is True
    assert spy.ack_calls == [message_id]
    assert store.count_table("durable_events") == 0
    quarantine = store.quarantine_row(message_id)
    assert quarantine["attempt_count"] == 3
    assert quarantine["reject_reason"] == "retry_bound_exceeded"
    assert store.attempt_row(message_id)["state"] == "quarantined"
    assert store.counts("sensor-a")["quarantine"] == 1
    assert store.counts("sensor-a")["durable_commits"] == 0
    assert spy.pending_count(GROUP) == 0
    spy.redis_client.close()


def test_kill_after_commit_before_ack_recovers_one_row(
    database_url: str, redis_client: redis.Redis
) -> None:
    event = seal_event(_load("events.json")["basic"][0])
    publish_event(redis_client, event)
    env = os.environ.copy()
    env.update(
        {
            "PYTHONPATH": str(ROOT),
            "TORCH_DEVICE": "cpu",
            "W04_REDIS_PORT": str(REDIS_PORT),
            "W04_DATABASE_URL": database_url,
            "W04_RUN_ID": "kill-run",
            "W04_GROUP": GROUP,
            "W04_STREAM": STREAM,
            "W04_CONSUMER": "killed-worker",
        }
    )
    completed = subprocess.run(
        [sys.executable, "-c", _KILL_CHILD],
        cwd=ROOT,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert completed.returncode == 86, completed.stderr
    reader = ResultStore(database_url, run_id="kill-run")
    probe = RedisBuffer(host="127.0.0.1", port=REDIS_PORT, stream_name=STREAM)
    try:
        assert reader.count_table("durable_events") == 1
        assert reader.event_row(event["event_id"]) is not None
        assert probe.pending_count(GROUP) == 1
        counts = reader.counts("sensor-a")
        assert counts["durable_commits"] == 1
        assert counts["duplicates_collapsed"] == 0
        assert counts["in_flight"] == 0
        time.sleep(1.0)
        survivor = make_consumer(
            probe,
            reader,
            consumer_name="survivor",
            stale_idle_ms=200,
        )
        recovered = survivor.poll(count=10, block=None)
        assert recovered[0].disposition == "duplicate"
        assert recovered[0].acked is True
        assert reader.count_table("durable_events") == 1
        assert probe.pending_count(GROUP) == 0
        assert reader.counts("sensor-a")["durable_commits"] == 1
        assert reader.counts("sensor-a")["duplicates_collapsed"] == 0
    finally:
        probe.redis_client.close()
        reader.close()


def test_partial_batch_acks_only_committed_messages(
    store: ResultStore, redis_client: redis.Redis
) -> None:
    events = [seal_event(item) for item in _load("events.json")["partial_batch"]]
    message_ids = [publish_event(redis_client, event) for event in events]
    spy = AckSpy(host="127.0.0.1", port=REDIS_PORT, stream_name=STREAM)
    consumer = make_consumer(spy, store, max_attempts=5)
    install_fail_trigger(store.conn, [events[1]["event_id"]])
    try:
        outcomes = consumer.poll(count=10, block=None)
        assert [item.disposition for item in outcomes] == ["committed", "retry", "committed"]
        assert spy.ack_calls == [message_ids[0], message_ids[2]]
        assert spy.pending_count(GROUP) == 1
        assert store.count_table("durable_events") == 2
        drop_fail_trigger(store.conn)
        retried = consumer.poll(count=10, block=None)
    finally:
        drop_fail_trigger(store.conn)
    assert retried[0].disposition == "committed"
    assert retried[0].acked is True
    assert store.count_table("durable_events") == 3
    assert spy.pending_count(GROUP) == 0
    spy.redis_client.close()


def test_out_of_order_timestamps_are_accepted(
    store: ResultStore, buffer: RedisBuffer, redis_client: redis.Redis
) -> None:
    events = [seal_event(item) for item in _load("events.json")["out_of_order"]]
    arrival = [event["event_timestamp"] for event in events]
    for event in events:
        publish_event(redis_client, event)
    outcomes = make_consumer(buffer, store).poll(count=10, block=None)
    assert [item.disposition for item in outcomes] == ["committed", "committed", "committed"]
    assert all(item.acked for item in outcomes)
    stored = store.event_timestamps()
    assert stored == sorted(arrival, key=float)
    assert stored != arrival
    assert store.count_table("quarantine_records") == 0


def test_broker_unavailable_does_not_ack(store: ResultStore, redis_client: redis.Redis) -> None:
    event = seal_event(_load("events.json")["basic"][0])
    publish_event(redis_client, event)
    spy = AckSpy(host="127.0.0.1", port=REDIS_PORT, stream_name=STREAM)
    spy.ensure_consumer_group(GROUP)
    spy.redis_client = redis.Redis(
        host="127.0.0.1",
        port=1,
        socket_connect_timeout=1,
        socket_timeout=1,
    )
    consumer = make_consumer(spy, store)
    with pytest.raises(RedisError):
        consumer.poll(count=10, block=None)
    assert consumer.broker_failures == 1
    assert spy.ack_calls == []
    assert store.count_table("durable_events") == 0
    assert int(redis_client.xlen(STREAM)) == 1


def test_ack_failure_after_commit_leaves_one_row(
    store: ResultStore, redis_client: redis.Redis
) -> None:
    event = seal_event(_load("events.json")["basic"][0])
    publish_event(redis_client, event)

    class FailAck(AckSpy):
        def acknowledge_result(self, consumer_group: str, message_id: str) -> int:
            self.ack_calls.append(message_id)
            raise redis.exceptions.ConnectionError("broker lost before ack")

    failing = FailAck(host="127.0.0.1", port=REDIS_PORT, stream_name=STREAM)
    failed = make_consumer(failing, store, consumer_name="ack-lost")
    outcomes = failed.poll(count=10, block=None)
    assert outcomes[0].disposition == "committed"
    assert outcomes[0].acked is False
    assert store.count_table("durable_events") == 1
    assert failing.pending_count(GROUP) == 1
    healthy = RedisBuffer(host="127.0.0.1", port=REDIS_PORT, stream_name=STREAM)
    recovered = make_consumer(healthy, store, consumer_name="ack-lost").poll(count=10, block=None)
    assert recovered[0].acked is True
    assert store.count_table("durable_events") == 1
    assert store.counts("sensor-a")["duplicates_collapsed"] == 0
    assert healthy.pending_count(GROUP) == 0
    failing.redis_client.close()
    healthy.redis_client.close()


def test_database_unavailable_does_not_ack(
    store: ResultStore, redis_client: redis.Redis, database_url: str
) -> None:
    event = seal_event(_load("events.json")["basic"][0])
    publish_event(redis_client, event)
    spy = AckSpy(host="127.0.0.1", port=REDIS_PORT, stream_name=STREAM)
    store.conn.close()
    outcomes = make_consumer(spy, store).poll(count=10, block=None)
    assert outcomes[0].disposition == "database_failure"
    assert outcomes[0].acked is False
    assert spy.ack_calls == []
    assert spy.pending_count(GROUP) == 1
    reader = ResultStore(database_url, run_id="test-run")
    try:
        assert reader.count_table("durable_events") == 0
    finally:
        reader.close()
    spy.redis_client.close()


def test_malformed_records_are_quarantined(
    store: ResultStore, buffer: RedisBuffer, redis_client: redis.Redis
) -> None:
    cases = _load("malformed.json")["cases"]
    published = []
    for case in cases:
        published.append((case, publish_mapping(redis_client, case["fields"])))
    broken = dict(_load("events.json")["basic"][0])
    broken["event_id"] = "f" * 64
    broken.pop("event_timestamp")
    published.append(
        (
            {
                "reason": "missing event_timestamp",
                "raw_fields_stored": True,
            },
            publish_event(redis_client, broken),
        )
    )
    wrong = seal_event(_load("events.json")["basic"][1])
    wrong["event_id"] = "f" * 64
    published.append(
        (
            {
                "reason": "event_id does not match canonical identity",
                "raw_fields_stored": True,
            },
            publish_event(redis_client, wrong),
        )
    )
    live = seal_event(_load("events.json")["sensor_b"][0])
    live["provenance"] = dict(live["provenance"])
    live["provenance"]["input_class"] = "live_capture"
    published.append(
        (
            {
                "reason": "input_class is not authorized",
                "raw_fields_stored": True,
            },
            publish_event(redis_client, live),
        )
    )
    outcomes = make_consumer(buffer, store).poll(count=20, block=None)
    assert len(outcomes) == len(published)
    assert all(item.disposition == "quarantined" and item.acked for item in outcomes)
    assert store.count_table("durable_events") == 0
    for case, message_id in published:
        row = store.quarantine_row(message_id)
        assert case["reason"] in row["reject_reason"]
        assert row["raw_fields_stored"] is case["raw_fields_stored"]
    assert buffer.pending_count(GROUP) == 0


def test_secret_fields_are_not_stored(
    store: ResultStore, buffer: RedisBuffer, redis_client: redis.Redis
) -> None:
    secret_key = "pass" + "word"
    payload_key = "packet_" + "payload"
    fields = {
        "event_json": json.dumps(
            {
                secret_key: "not-a-credential",
                payload_key: "not-a-payload",
                "schema_version": "sentinel.event.v1",
            }
        )
    }
    message_id = publish_mapping(redis_client, fields)
    outcomes = make_consumer(buffer, store).poll(count=10, block=None)
    assert outcomes[0].disposition == "quarantined"
    row = store.quarantine_row(message_id)
    assert row["raw_fields_stored"] is False
    assert row["raw_fields"] is None
    stored = json.dumps(row, default=str)
    assert "not-a-credential" not in stored
    assert "not-a-payload" not in stored


def test_stale_pending_is_reclaimed(store: ResultStore, redis_client: redis.Redis) -> None:
    event = seal_event(_load("events.json")["sensor_b"][0])
    holder = RedisBuffer(host="127.0.0.1", port=REDIS_PORT, stream_name=STREAM)
    holder.ensure_consumer_group(GROUP)
    publish_event(redis_client, event)
    delivered = holder.read_new(GROUP, "worker-a", count=10, block=None)
    assert len(delivered) == 1
    assert holder.pending_count(GROUP) == 1
    time.sleep(0.6)
    worker = RedisBuffer(host="127.0.0.1", port=REDIS_PORT, stream_name=STREAM)
    outcomes = make_consumer(worker, store, consumer_name="worker-b", stale_idle_ms=200).poll(
        count=10, block=None
    )
    assert outcomes[0].disposition == "committed"
    assert outcomes[0].acked is True
    assert store.count_table("durable_events") == 1
    assert worker.pending_count(GROUP) == 0
    holder.redis_client.close()
    worker.redis_client.close()


def test_replay_does_not_create_a_second_row(
    store: ResultStore, buffer: RedisBuffer, redis_client: redis.Redis, database_url: str
) -> None:
    event = seal_event(_load("events.json")["basic"][0])
    publish_event(redis_client, event)
    live = make_consumer(buffer, store, consumer_name="live-worker")
    assert live.poll(count=10, block=None)[0].disposition == "committed"
    replay_store = ResultStore(database_url, run_id=store.run_id, accounting_scope="replay")
    try:
        publish_event(redis_client, event)
        replay = make_consumer(buffer, replay_store, consumer_name="replay-worker")
        outcome = replay.poll(count=10, block=None)[0]
        assert outcome.disposition == "duplicate"
        assert outcome.acked is True
        assert store.count_table("durable_events") == 1
        assert store.counts("sensor-a")["durable_commits"] == 1
        assert store.counts("sensor-a")["duplicates_collapsed"] == 0
        assert replay_store.counts("sensor-a")["durable_commits"] == 0
        assert replay_store.counts("sensor-a")["duplicates_collapsed"] == 1
    finally:
        replay_store.close()


def test_retention_duration_is_unagreed() -> None:
    policy = retention_policy()
    assert policy["retention_duration"] is None
    assert policy["retention_duration_status"] == "unagreed"
    assert policy["recovery_point_objective"] is None
    assert policy["recovery_time_objective"] is None
    assert policy["expires_rows_by_age"] is False
    assert policy["replay_creates_second_row"] is False
    assert policy["replay_accounting_separate_from_live"] is True
    assert policy["live_capture_is_authorized_replay_source"] is False
    assert policy["reclaim_idle_is_retention"] is False
    assert policy["retry_bound_is_retention"] is False
    assert "live_capture" not in policy["authorized_input_classes"]
    assert STALE_PENDING_IDLE_MS == 30_000
    assert MAX_DELIVERY_ATTEMPTS == 3
    blob = "\n".join(
        [
            (ROOT / "src" / "processing" / "retention.py").read_text(encoding="utf-8"),
            (ROOT / "migrations" / "0001_durable_results.sql").read_text(encoding="utf-8"),
        ]
    ).lower()
    assert "interval" not in blob
    for word in (" rpo", " rto", "retention_days", "timedelta"):
        assert word not in blob


def test_loss_identity_on_fixture_and_capacity_gate_stays_open(
    store: ResultStore, buffer: RedisBuffer, redis_client: redis.Redis
) -> None:
    events = _load("events.json")
    for item in events["basic"]:
        publish_event(redis_client, seal_event(item))
    broken = dict(events["basic"][0])
    del broken["event_timestamp"]
    broken["adapter_record_id"] = "fixture-broken"
    publish_event(redis_client, broken)
    store.note_upstream(
        "sensor-a",
        source_records_seen=5,
        adapter_accepts=4,
        adapter_rejects=1,
        queue_drops=1,
    )
    outcomes = make_consumer(buffer, store).poll(count=10, block=None)
    assert sorted(item.disposition for item in outcomes) == [
        "committed",
        "committed",
        "quarantined",
    ]
    counts = store.counts("sensor-a")
    assert counts["queue_accepts"] == 3
    assert counts["durable_commits"] == 2
    assert counts["quarantine"] == 1
    assert counts["duplicates_collapsed"] == 0
    assert counts["in_flight"] == 0
    assert unexplained_loss(counts) == 0
    assert checkpoints_consistent(counts) is True
    leaked = dict(counts)
    leaked["source_records_seen"] = counts["source_records_seen"] + 1
    assert unexplained_loss(leaked) == 1
    gate = capacity_loss_gate()
    assert gate["decision"] == "open"
    assert "capacity" in gate["reason"]


def test_sensor_counters_stay_partitioned(
    store: ResultStore, buffer: RedisBuffer, redis_client: redis.Redis
) -> None:
    events = _load("events.json")
    publish_event(redis_client, seal_event(events["basic"][0]))
    publish_event(redis_client, seal_event(events["sensor_b"][0]))
    for sensor_id in ("sensor-a", "sensor-b"):
        store.note_upstream(
            sensor_id,
            source_records_seen=1,
            adapter_accepts=1,
            adapter_rejects=0,
            queue_drops=0,
        )
    make_consumer(buffer, store).poll(count=10, block=None)
    for sensor_id in ("sensor-a", "sensor-b"):
        counts = store.counts(sensor_id)
        assert counts["durable_commits"] == 1
        assert counts["queue_accepts"] == 1
        assert unexplained_loss(counts) == 0
        assert checkpoints_consistent(counts) is True


def test_missing_feature_keys_are_not_zero_filled(
    store: ResultStore, buffer: RedisBuffer, redis_client: redis.Redis
) -> None:
    events = [seal_event(item) for item in _load("events.json")["basic"]]
    for event in events:
        publish_event(redis_client, event)
    make_consumer(buffer, store).poll(count=10, block=None)
    with_features = store.event_row(events[0]["event_id"])
    without_features = store.event_row(events[1]["event_id"])
    assert set(with_features["features"]) == {"feature_version", "packet_count"}
    assert with_features["features"]["packet_count"] == 1
    assert "size_mean" not in with_features["features"]
    assert without_features["features"] is None
    assert without_features["tcp_flags"] is None
    assert without_features["packet_size"] is None


def test_alert_duplicate_is_one_row(
    store: ResultStore, buffer: RedisBuffer, redis_client: redis.Redis
) -> None:
    event = seal_event(_load("events.json")["basic"][0])
    alert = dict(_load("alert.json")["alert"])
    alert["evidence"] = [dict(alert["evidence"][0])]
    alert["evidence"][0]["event_id"] = event["event_id"]
    alert["alert_id"] = canonical_alert_id(alert)
    material = "|".join(
        [
            alert["engine"],
            alert["engine_version"],
            alert["model_version"],
            alert["threshold_version"],
            event["event_id"],
        ]
    )
    assert alert["alert_id"] == hashlib.sha256(material.encode("utf-8")).hexdigest()
    publish_mapping(redis_client, {"alert_json": json.dumps(alert)})
    publish_mapping(redis_client, {"alert_json": json.dumps(alert)})
    outcomes = make_consumer(buffer, store).poll(count=10, block=None)
    assert [item.disposition for item in outcomes] == ["committed", "duplicate"]
    assert store.count_table("durable_alerts") == 1
    row = store.alert_row(alert["alert_id"])
    assert row["severity"] == "unspecified"
    assert "calibrated_confidence" not in row["alert_body"]
    assert row["anomaly_score"] == pytest.approx(0.25)


def test_flat_redis_fields_round_trip(
    store: ResultStore, buffer: RedisBuffer, redis_client: redis.Redis
) -> None:
    event = seal_event(_load("events.json")["basic"][0])
    fields = {}
    for key, value in event.items():
        if isinstance(value, (dict, list)):
            fields[key] = json.dumps(value)
        else:
            fields[key] = str(value)
    publish_mapping(redis_client, fields)
    outcomes = make_consumer(buffer, store).poll(count=10, block=None)
    assert outcomes[0].disposition == "committed"
    assert store.event_row(event["event_id"])["sensor_id"] == "sensor-a"


def test_pending_read_returns_unacked_entries(
    buffer: RedisBuffer, redis_client: redis.Redis
) -> None:
    event = seal_event(_load("events.json")["basic"][0])
    publish_event(redis_client, event)
    group = "beta_inference_workers"
    first = buffer.read_messages(group, "inference_worker_1", count=10, block=1)
    assert len(first) == 1
    pending = buffer.read_pending(group, "inference_worker_1", count=10)
    assert [item["id"] for item in pending] == [first[0]["id"]]
    second = buffer.read_messages(group, "inference_worker_1", count=10, block=1)
    assert second == []
    buffer.acknowledge(group, first[0]["id"])
    assert buffer.pending_count(group) == 0


def _commit_present(sha: str) -> bool:
    probe = subprocess.run(
        ["git", "cat-file", "-e", f"{sha}^{{commit}}"],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    return probe.returncode == 0


def test_inference_api_is_unchanged() -> None:
    # Guard the W04 candidate against the product base. The integrated tree
    # also contains the accepted W01 readiness edit of this file. A clone that
    # does not contain those historical commits cannot replay the range.
    if not _commit_present(BASE_SHA) or not _commit_present(W04_CANDIDATE_SHA):
        pytest.skip("historical commits are not in this clone")
    diff = subprocess.run(
        [
            "git",
            "diff",
            "--exit-code",
            f"{BASE_SHA}..{W04_CANDIDATE_SHA}",
            "--",
            "src/inference/api.py",
        ],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert diff.returncode == 0, diff.stdout + diff.stderr


_KILL_CHILD = """
import os
from src.ingestion.redis_buffer import RedisBuffer
from src.processing.consumer import DurableConsumer
from src.processing.persist import ResultStore

def _die(_event):
    os._exit(86)

buffer = RedisBuffer(
    host="127.0.0.1",
    port=int(os.environ["W04_REDIS_PORT"]),
    stream_name=os.environ["W04_STREAM"],
)
store = ResultStore(os.environ["W04_DATABASE_URL"], run_id=os.environ["W04_RUN_ID"])
consumer = DurableConsumer(
    buffer,
    store,
    consumer_name=os.environ["W04_CONSUMER"],
    consumer_group=os.environ["W04_GROUP"],
    after_commit=_die,
)
consumer.poll(count=10, block=None)
raise SystemExit("commit hook did not run")
"""
