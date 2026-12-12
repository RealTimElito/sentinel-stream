"""Local synthetic ingest-to-durable slice. Scorecard gates stay open."""

from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from urllib.parse import urlparse

import psycopg
import pytest

from src.pipeline.orchestrator import BASE_SHA, OPEN_GATES, ReleaseOrchestrator, overload_report
from src.pipeline.readiness_probe import exercise_readiness
from src.pipeline.translate import translate_adapter_event
from src.processing.errors import SchemaReject
from src.processing.schema import parse_stream_fields

os.environ.setdefault("TORCH_DEVICE", "cpu")

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = ROOT / "tests" / "fixtures" / "release"
RUNBOOK = ROOT / "docs" / "release" / "RUNBOOK.md"
FLOW = FIXTURES / "flow_replay.jsonl"
OVERLOAD = FIXTURES / "overload.jsonl"
SENSOR = "sensor-w08"
OVERLOAD_SENSOR = "sensor-w08-overload"

REDIS_PORT = int(os.environ["W08_REDIS_PORT"])
DATABASE_URL = os.environ["W08_DATABASE_URL"]
POSTGRES_CONTAINER = os.environ.get("W08_POSTGRES_CONTAINER", "w08-release-2-postgres")
MIGRATIONS = ROOT / "migrations"
_db_port = urlparse(DATABASE_URL).port
if REDIS_PORT in (6379, 8000, 3000, 8443) or _db_port in (6379, 8000, 3000, 8443):
    raise RuntimeError("release slice refuses ports 6379, 8000, 3000, and 8443")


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


def _orchestrator(consumer_name: str) -> ReleaseOrchestrator:
    return ReleaseOrchestrator(
        redis_port=REDIS_PORT,
        database_url=DATABASE_URL,
        run_id="w08-slice",
        consumer_name=consumer_name,
        postgres_container=POSTGRES_CONTAINER,
    )


def test_runbook_names_the_base_and_leaves_the_gates_open() -> None:
    text = RUNBOOK.read_text(encoding="utf-8")
    assert BASE_SHA in text
    for gate in OPEN_GATES:
        assert gate in text
    lowered = text.lower()
    assert "not signed" in lowered
    assert "not agreed" in lowered
    assert "demo" in lowered
    assert "not a detection-quality result" in lowered
    for claim in (
        "scorecard recall: passed",
        "precision: passed",
        "false positives: passed",
        "p95 latency: passed",
        "unexplained loss: passed",
        "availability: passed",
        "pilot authorization: granted",
        "production promotion: authorized",
        "hosted ci: passed",
    ):
        assert claim not in lowered


def test_readiness_rollback_keeps_demo_and_missing_unready(tmp_path: Path) -> None:
    report = exercise_readiness(tmp_path, FIXTURES)
    checked = report["checked"]
    assert checked["missing"]["production_ready"] is False
    assert checked["missing"]["reason"] == "checkpoint_missing"
    assert checked["demo_only"]["production_ready"] is False
    assert checked["demo_only"]["reason"] == "checkpoint_demo_only"
    assert checked["legacy_demo"]["production_ready"] is False
    assert checked["legacy_demo"]["reason"] == "checkpoint_demo_only"
    assert checked["legacy_demo"]["legacy_demo"] is True
    assert checked["untrusted"]["production_ready"] is False
    assert checked["untrusted"]["reason"] == "provenance_untrusted"
    assert checked["feature_mismatch"]["production_ready"] is False
    assert checked["feature_mismatch"]["reason"] == "feature_version_mismatch"
    assert checked["incompatible"]["production_ready"] is False
    assert checked["incompatible"]["reason"] == "checkpoint_incompatible"
    assert checked["digest_mismatch"]["production_ready"] is False
    assert checked["digest_mismatch"]["reason"] == "checkpoint_corrupt"
    assert checked["test_approval_without_flag"]["production_ready"] is False
    assert checked["test_approval_without_flag"]["reason"] == "threshold_not_approved"
    assert checked["test_approval"]["production_ready"] is True
    assert checked["test_approval"]["release_scorecard_satisfied"] is False
    assert checked["test_approval"]["detection_quality_result"] is False

    default_service = report["default_service"]
    assert default_service["production_ready"] is False
    assert default_service["reason"] == "feature_version_unknown"
    assert default_service["release_scorecard_satisfied"] is False

    rollback = report["rollback"]
    assert rollback["legacy_activate_production_ready"] is False
    assert rollback["legacy_reason"] == "checkpoint_demo_only"
    assert rollback["rollback_after_legacy"] is False
    assert rollback["untrusted_activate_production_ready"] is False
    assert rollback["untrusted_reason"] == "provenance_untrusted"
    assert rollback["feature_mismatch_activate_production_ready"] is False
    assert rollback["feature_mismatch_reason"] == "feature_version_mismatch"
    assert rollback["incompatible_activate_production_ready"] is False
    assert rollback["incompatible_reason"] == "checkpoint_incompatible"
    assert rollback["digest_mismatch_activate_production_ready"] is False
    assert rollback["digest_mismatch_reason"] == "checkpoint_corrupt"
    assert rollback["demo_activate_production_ready"] is False
    assert rollback["demo_reason"] == "checkpoint_demo_only"
    assert rollback["demo_compatible"] is True
    assert rollback["rollback_after_demo"] is False
    assert rollback["test_approval_activate_production_ready"] is True
    assert rollback["threshold_approval"] == "test"
    assert rollback["release_scorecard_satisfied"] is False
    assert rollback["detection_quality_result"] is False
    assert rollback["demo_after_test_approval_production_ready"] is False
    assert rollback["rollback_restored_test_approval"] is True

    demo_score = report["demo_score"]
    assert demo_score["score_class"] == "demo"
    assert demo_score["detection_quality_result"] is False
    assert demo_score["production_ready_at_score"] is False
    assert isinstance(demo_score["anomaly_score"], float)
    assert 0.0 <= demo_score["anomaly_score"] <= 1.0
    assert isinstance(demo_score["is_anomaly"], bool)


def test_overload_fixture_increases_drop_and_backpressure() -> None:
    _wait_for_postgres(DATABASE_URL)
    orchestrator = _orchestrator("w08-overload")
    try:
        snapshot = orchestrator.normalize(OVERLOAD, max_queue_size=1)
    finally:
        orchestrator.close()
    report = overload_report(snapshot, OVERLOAD_SENSOR)
    assert report["source_records_seen"] == 3
    assert report["queue_accepts"] == 1
    assert report["drops"] == 2
    assert report["backpressure"] == 2
    assert report["drops"] > 0
    assert report["backpressure"] > 0
    assert report["capacity_gate"] == "not_measured"
    assert report["latency_gate"] == "not_measured"
    assert report["declared_load"] is None
    assert report["declared_capacity"] is None
    assert snapshot["unexplained_loss"][OVERLOAD_SENSOR] == 0
    assert len(snapshot["events"]) == 1


def _prepare(consumer_name: str) -> ReleaseOrchestrator:
    orchestrator = _orchestrator(consumer_name)
    orchestrator.apply_schema(MIGRATIONS)
    orchestrator.store.truncate()
    client = orchestrator.buffer.redis_client
    if client is None:
        raise RuntimeError("redis client is not connected")
    client.flushdb()
    return orchestrator


def _provenance(row: dict) -> dict:
    provenance = row["provenance"]
    if isinstance(provenance, str):
        provenance = json.loads(provenance)
    return provenance


def test_adapter_provenance_translates_without_changing_owners() -> None:
    """W03 keeps adapter_name. The pipeline copies that identity to adapter."""
    _wait_for_postgres(DATABASE_URL)
    orchestrator = _orchestrator("w08-translate")
    try:
        snapshot = orchestrator.normalize(FLOW)
    finally:
        orchestrator.close()
    assert snapshot["accounting"] == "replay"
    assert len(snapshot["events"]) == 1
    event = snapshot["events"][0]
    assert event["schema_version"] == "sentinel.event.v1"
    assert event["provenance"]["input_class"] == "synthetic_fixture"
    assert event["provenance"]["adapter_name"] == "flow_metadata"
    assert "adapter" not in event["provenance"]
    with pytest.raises(SchemaReject) as caught:
        parse_stream_fields({"event_json": json.dumps(event)})
    assert "adapter_name" in str(caught.value)

    translated = translate_adapter_event(event)
    assert event["provenance"]["adapter_name"] == "flow_metadata"
    assert "adapter" not in event["provenance"]
    assert translated["event_id"] == event["event_id"]
    assert translated["provenance"]["adapter"] == "flow_metadata"
    assert translated["provenance"]["adapter"] == event["provenance"]["adapter_name"]
    assert "adapter_name" not in translated["provenance"]
    assert translated["provenance"]["adapter_version"] == event["provenance"]["adapter_version"]
    assert translated["provenance"]["input_class"] == event["provenance"]["input_class"]
    assert translated["provenance"]["timestamp_basis"] == event["provenance"]["timestamp_basis"]
    parsed = parse_stream_fields({"event_json": json.dumps(translated)})
    assert parsed.body["provenance"]["adapter"] == "flow_metadata"
    assert "adapter_name" not in parsed.body["provenance"]


def test_one_row_is_committed_before_ack_and_stays_one_row() -> None:
    _wait_for_postgres(DATABASE_URL)
    orchestrator = _prepare("w08-commit")
    try:
        snapshot = orchestrator.normalize(FLOW)
        event = snapshot["events"][0]
        message_ids = orchestrator.publish_events(snapshot["events"])
        assert len(message_ids) == 1
        observed: dict[str, object] = {}

        def _before_ack(body: dict) -> None:
            observed["event_id"] = body["event_id"]
            observed["rows_before_ack"] = orchestrator.event_count()
            observed["pending_before_ack"] = orchestrator.pending_count()

        outcomes = orchestrator.consume(after_commit=_before_ack)
        assert observed["rows_before_ack"] == 1
        assert observed["pending_before_ack"] == 1
        assert outcomes[0].disposition == "committed"
        assert outcomes[0].acked is True
        assert outcomes[0].identity_id == event["event_id"]
        assert orchestrator.pending_count() == 0
        assert orchestrator.event_count() == 1
        stored = _provenance(orchestrator.event_row(event["event_id"]))
        assert stored["adapter"] == event["provenance"]["adapter_name"]
        assert "adapter_name" not in stored

        orchestrator.publish_events([event])
        replayed = orchestrator.consume()
        assert replayed[0].disposition == "duplicate"
        assert replayed[0].acked is True
        assert replayed[0].identity_id == event["event_id"]
        assert orchestrator.event_count() == 1
        assert orchestrator.pending_count() == 0
    finally:
        orchestrator.close()


def test_kill_before_ack_restart_and_restore_keep_one_row() -> None:
    _wait_for_postgres(DATABASE_URL)
    orchestrator = _prepare("w08-killed")
    try:
        snapshot = orchestrator.normalize(FLOW)
        event = snapshot["events"][0]
        orchestrator.publish_events(snapshot["events"])
        env = os.environ.copy()
        env.update(
            {
                "PYTHONPATH": str(ROOT),
                "TORCH_DEVICE": "cpu",
                "W08_KILL_AFTER_COMMIT": "1",
                "W08_REDIS_PORT": str(REDIS_PORT),
                "W08_DATABASE_URL": DATABASE_URL,
                "W08_RUN_ID": "w08-slice",
                "W08_CONSUMER": "w08-killed",
                "W08_POSTGRES_CONTAINER": POSTGRES_CONTAINER,
            }
        )
        completed = subprocess.run(
            [sys.executable, "-m", "src.pipeline.orchestrator"],
            cwd=ROOT,
            env=env,
            capture_output=True,
            text=True,
            timeout=60,
            check=False,
        )
        assert completed.returncode == 86, completed.stderr
        assert orchestrator.event_count() == 1
        row = orchestrator.event_row(event["event_id"])
        assert row is not None
        assert _provenance(row)["adapter"] == "flow_metadata"
        assert orchestrator.pending_count() == 1

        restarted = orchestrator.consume()
        assert len(restarted) == 1
        assert restarted[0].disposition == "duplicate"
        assert restarted[0].acked is True
        assert restarted[0].identity_id == event["event_id"]
        assert orchestrator.event_count() == 1
        assert orchestrator.pending_count() == 0

        dump = orchestrator.dump_database()
        orchestrator.store.truncate()
        assert orchestrator.event_count() == 0
        assert orchestrator.event_row(event["event_id"]) is None
        orchestrator.restore_database(dump)
        restored = orchestrator.event_row(event["event_id"])
        assert restored is not None
        assert orchestrator.event_count() == 1
        assert _provenance(restored)["adapter"] == "flow_metadata"
        assert "adapter_name" not in _provenance(restored)
    finally:
        orchestrator.close()
