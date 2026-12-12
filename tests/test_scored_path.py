"""Fixture path: replay, normalize, Redis, model, PostgreSQL, ACK.

The checkpoint is a fixture. This test does not close a scorecard gate.
"""

from __future__ import annotations

import os
import time
from pathlib import Path

import psycopg

from src.pipeline.orchestrator import ReleaseOrchestrator
from src.pipeline.scored_path import (
    load_fixture_service,
    run_scored_replay,
    write_distinct_flow_fixture,
    write_fixture_inference_config,
)

os.environ.setdefault("TORCH_DEVICE", "cpu")

ROOT = Path(__file__).resolve().parents[1]
FLOW = ROOT / "tests" / "fixtures" / "release" / "flow_replay.jsonl"
MIGRATIONS = ROOT / "migrations"
MODEL = Path(os.environ.get("W08_MODEL_PATH", str(ROOT / "models" / "tgn_model.pt")))
REDIS_PORT = int(os.environ["W08_REDIS_PORT"])
DATABASE_URL = os.environ["W08_DATABASE_URL"]
POSTGRES_CONTAINER = os.environ.get("W08_POSTGRES_CONTAINER", "w08-path-fix-postgres")
REFUSED = frozenset({6379, 8000, 3000, 8443})
_db_port = DATABASE_URL.rsplit(":", 1)[-1].split("/")[0]
if REDIS_PORT in REFUSED or (_db_port.isdigit() and int(_db_port) in REFUSED):
    raise RuntimeError("scored path refuses ports 6379, 8000, 3000, and 8443")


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


def _orchestrator() -> ReleaseOrchestrator:
    orchestrator = ReleaseOrchestrator(
        redis_port=REDIS_PORT,
        database_url=DATABASE_URL,
        run_id="w08-path",
        consumer_name="w08-path",
        postgres_container=POSTGRES_CONTAINER,
    )
    orchestrator.apply_schema(MIGRATIONS)
    orchestrator.store.truncate()
    client = orchestrator.buffer.redis_client
    if client is None:
        raise RuntimeError("redis client is not connected")
    client.flushdb()
    return orchestrator


def test_distinct_flows_are_scored_before_commit_and_deduped(tmp_path: Path) -> None:
    """One path shows aggregation and both dedup points, then commits and ACKs."""
    if not MODEL.is_file():
        raise RuntimeError(f"fixture checkpoint is missing: {MODEL}")
    _wait_for_postgres(DATABASE_URL)
    config = write_fixture_inference_config(tmp_path, MODEL)
    service = load_fixture_service(config)
    fixture = write_distinct_flow_fixture(
        FLOW,
        tmp_path / "distinct.jsonl",
        copies_of_primary=2,
        include_distinct_flow=True,
        include_publisher_duplicate=True,
    )
    assert fixture["fixture"] is True
    assert fixture["production_ready"] is False
    assert fixture["input_class"] == "synthetic_fixture"
    assert fixture["source_data_records"] == 4
    assert fixture["distinct_flows_written"] == 2

    orchestrator = _orchestrator()
    try:
        result = run_scored_replay(
            orchestrator,
            tmp_path / "distinct.jsonl",
            service,
            republish_first=True,
        )
    finally:
        orchestrator.close()

    assert result["fixture"] is True
    assert result["checkpoint_label"] == "fixture"
    assert result["production_ready"] is False
    assert result["readiness_reason"] == "checkpoint_demo_only"
    assert result["score_class"] == "demo"
    assert result["detection_quality_result"] is False
    assert result["score_recorded_as_release"] is False
    assert result["device"] == "cpu"
    assert service.redis_buffer is None
    assert result["scored_before_insert"] is True
    assert result["rows_before_inference"] == 0
    assert result["predict_calls"] == 1
    assert result["model_calls"] == 1
    assert isinstance(result["inference_seconds"], float)
    assert result["inference_seconds"] > 0.0
    timings = result["timings"]
    assert timings["full_path_seconds"] >= timings["queue_lag_seconds"]
    assert timings["queue_lag_seconds"] >= result["inference_seconds"]

    counts = result["counts"]
    assert counts["source_records_seen"] == 4
    assert counts["accepted"] == 3
    assert counts["rejected"] == 0
    assert counts["publisher_deduplicated"] == 1
    assert counts["dropped"] == 0
    assert counts["normalized_events"] == 3
    assert counts["redis_messages"] == 4
    assert counts["inference_input_records"] == 4
    assert counts["distinct_flow_identities"] == 2
    assert counts["aggregated_flows"] == 2
    assert counts["aggregated_flows"] < counts["inference_input_records"]
    assert counts["model_calls"] == 1
    assert counts["postgresql_rows"] == 3
    assert counts["postgresql_rows"] < counts["redis_messages"]
    assert counts["postgresql_rows"] == counts["normalized_events"]
    assert counts["durable_deduplicated"] == 1
    assert counts["committed_outcomes"] == 3
    assert counts["acked"] == 4
    assert counts["pending"] == 0

    by_stage = {row["stage"]: row["count"] for row in result["stages"]}
    assert by_stage["replay_source"] == 4
    assert by_stage["aggregated_flows"] == 2
    assert by_stage["model_forward"] == 1
    assert by_stage["postgresql_rows"] == 3
    assert by_stage["redis_ack"] == 4
    assert len(result["aggregated_flow_identities"]) == 2

    dispositions = [row["disposition"] for row in result["outcomes"]]
    assert dispositions.count("committed") == 3
    assert dispositions.count("duplicate") == 1
    assert all(row["acked"] is True for row in result["outcomes"])
    duplicate_ids = {
        row["identity_id"] for row in result["outcomes"] if row["disposition"] == "duplicate"
    }
    committed_ids = {
        row["identity_id"] for row in result["outcomes"] if row["disposition"] == "committed"
    }
    assert duplicate_ids <= committed_ids
    assert len(committed_ids) == 3
