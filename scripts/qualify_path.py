"""Measure the fixture scored path. This does not close a release gate.

Inputs are derived from tests/fixtures/release/flow_replay.jsonl. No dataset
is downloaded. Live capture is not started. Ports 6379, 8000, 3000, and 8443
are refused. The checkpoint is a fixture and is not production-ready.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import math
import os
import platform
import shutil
import tempfile
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import torch

from src.pipeline.orchestrator import ReleaseOrchestrator
from src.pipeline.scored_path import (
    PathInterrupt,
    load_fixture_service,
    resume_scored_pending,
    run_scored_replay,
    write_distinct_flow_fixture,
    write_fixture_inference_config,
)
from src.processing.retention import retention_policy

ROOT = Path(__file__).resolve().parents[1]
FLOW = ROOT / "tests" / "fixtures" / "release" / "flow_replay.jsonl"
MIGRATIONS = ROOT / "migrations"
PERCENTILE_METHOD = "nearest-rank ceil(0.95 * n)"
STEADY_SAMPLES = 30
BURST_SAMPLES = 10
WARMUP = 1


def stamp(moment: datetime | None = None) -> str:
    """Local time with a numeric offset, for example 2026-12-08T23:40:00.000+0100."""
    current = datetime.now().astimezone() if moment is None else moment
    return current.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + current.strftime("%z")


def ms(seconds: float) -> float:
    return round(seconds * 1000.0, 3)


def p95(samples: list[float]) -> float:
    if not samples:
        raise RuntimeError("percentile requires at least one sample")
    ordered = sorted(samples)
    rank = math.ceil(0.95 * len(ordered))
    return ordered[rank - 1]


def cpu_model() -> str:
    for line in Path("/proc/cpuinfo").read_text(encoding="utf-8").splitlines():
        if line.startswith("model name"):
            return line.split(":", 1)[1].strip()
    return platform.processor() or "unknown"


def mem_kib(key: str) -> int | None:
    prefix = key + ":"
    for line in Path("/proc/meminfo").read_text(encoding="utf-8").splitlines():
        if line.startswith(prefix):
            return int(line.split()[1])
    return None


def hardware() -> dict[str, Any]:
    return {
        "observed_device": "cpu",
        "torch_device_env": os.environ.get("TORCH_DEVICE", ""),
        "torch_version": torch.__version__,
        "cuda_available": bool(torch.cuda.is_available()),
        "cpu_model": cpu_model(),
        "cpu_count": os.cpu_count(),
        "mem_total_kib": mem_kib("MemTotal"),
        "production_envelope": False,
        "note": (
            "This is the machine that ran the fixture. It is not a declared "
            "production hardware envelope."
        ),
    }


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


def prepare(orchestrator: ReleaseOrchestrator) -> None:
    orchestrator.apply_schema(MIGRATIONS)
    orchestrator.store.truncate()
    client = orchestrator.buffer.redis_client
    if client is None:
        raise RuntimeError("redis client is not connected")
    client.flushdb()


def series_ms(samples: list[float]) -> dict[str, Any]:
    ordered = sorted(samples)
    return {
        "sample_count": len(samples),
        "min_ms": ms(ordered[0]),
        "max_ms": ms(ordered[-1]),
        "p95_ms": ms(p95(samples)),
        "percentile_method": PERCENTILE_METHOD,
    }


def rate(count: int, seconds: float) -> float:
    if seconds <= 0:
        raise RuntimeError("rate requires a positive duration")
    return round(count / seconds, 6)


def same_counts(results: list[dict[str, Any]]) -> dict[str, int]:
    first = results[0]["counts"]
    for result in results[1:]:
        if result["counts"] != first:
            raise RuntimeError("sample counts changed inside one trial")
    return dict(first)


def run_trial(
    orchestrator: ReleaseOrchestrator,
    service: Any,
    fixture: Path,
    *,
    samples: int,
    warmup: int,
    workload: str,
) -> dict[str, Any]:
    window_start = datetime.now().astimezone()
    wall_started = time.perf_counter()
    for _ in range(warmup):
        prepare(orchestrator)
        run_scored_replay(orchestrator, fixture, service, republish_first=True)
    measured: list[dict[str, Any]] = []
    timed_started = time.perf_counter()
    for _ in range(samples):
        prepare(orchestrator)
        measured.append(run_scored_replay(orchestrator, fixture, service, republish_first=True))
    timed_elapsed = time.perf_counter() - timed_started
    wall_elapsed = time.perf_counter() - wall_started
    window_end = datetime.now().astimezone()
    counts = same_counts(measured)
    full = [float(item["timings"]["full_path_seconds"]) for item in measured]
    infer = [float(item["inference_seconds"]) for item in measured]
    lag = [float(item["timings"]["queue_lag_seconds"]) for item in measured]
    full_sum = sum(full)
    source_total = counts["source_records_seen"] * samples
    acked_total = counts["acked"] * samples
    rows_total = counts["postgresql_rows"] * samples
    model_total = counts["model_calls"] * samples
    below = all(
        item["inference_seconds"] < 0.2 and item["timings"]["full_path_seconds"] < 0.2
        for item in measured
    )
    return {
        "fixture": True,
        "production_ready": False,
        "checkpoint_label": "fixture",
        "score_class": "demo",
        "detection_quality_result": False,
        "score_recorded": False,
        "declared_load": None,
        "declared_load_agreed": False,
        "latency_gate": "open",
        "latency_gate_reason": (
            "Declared load is unagreed. A fixture p95 is not the release gate "
            "'below 200 ms at declared load'."
        ),
        "capacity_gate": "open",
        "workload": workload,
        "pacing": "unpaced",
        "warmup_samples_excluded": warmup,
        "sample_count": samples,
        "duration_seconds": round(wall_elapsed, 6),
        "timed_path_seconds": round(full_sum, 6),
        "timed_window_includes_db_reset": True,
        "reset_note": (
            "Each sample truncates PostgreSQL and flushes Redis before the "
            "timed path. duration_seconds includes those resets and the warmup. "
            "timed_path_seconds is the sum of full-path samples only. Throughput "
            "uses timed_path_seconds."
        ),
        "window_start": stamp(window_start),
        "window_end": stamp(window_end),
        "input_rate_source_records_per_second": rate(source_total, full_sum),
        "achieved_ack_per_second": rate(acked_total, full_sum),
        "achieved_durable_rows_per_second": rate(rows_total, full_sum),
        "achieved_model_calls_per_second": rate(model_total, full_sum),
        "input_rate_definition": (
            "Source records across samples divided by the sum of full-path "
            "durations. There is no external pacer. Reset time is excluded."
        ),
        "achieved_throughput_definition": (
            "Acked Redis messages, durable rows, and model calls each divided "
            "by the same full-path sum. Dedup and aggregation make these three "
            "rates different."
        ),
        "inference": series_ms(infer),
        "full_path": series_ms(full),
        "queue_lag": series_ms(lag),
        "queue_lag_definition": (
            "Wall clock from the return of the last XADD until "
            "DurableConsumer.poll returns. InferenceService.predict runs inside "
            "that interval, before the PostgreSQL insert and before ACK."
        ),
        "full_path_definition": (
            "Wall clock from the start of normalization until " "DurableConsumer.poll returns."
        ),
        "below_200ms_on_fixture_samples": below,
        "counts_per_sample": counts,
        "counts_across_samples": {
            "source_records_seen": source_total,
            "accepted": counts["accepted"] * samples,
            "rejected": counts["rejected"] * samples,
            "publisher_deduplicated": counts["publisher_deduplicated"] * samples,
            "dropped": counts["dropped"] * samples,
            "durable_deduplicated": counts["durable_deduplicated"] * samples,
            "postgresql_rows": rows_total,
            "acked": acked_total,
            "pending": counts["pending"],
            "model_calls": model_total,
            "aggregated_flows": counts["aggregated_flows"] * samples,
            "inference_input_records": counts["inference_input_records"] * samples,
        },
        "pending_per_sample": counts["pending"],
        "stages_per_sample": measured[0]["stages"],
        "readiness_reason": measured[0]["readiness_reason"],
        "device": measured[0]["device"],
        "timed_loop_seconds_including_reset": round(timed_elapsed, 6),
    }


def _stop_before_ack(_body: Any) -> None:
    raise PathInterrupt()


def measure_recovery(
    orchestrator: ReleaseOrchestrator,
    service: Any,
    fixture: Path,
) -> dict[str, Any]:
    prepare(orchestrator)
    window_start = datetime.now().astimezone()
    try:
        run_scored_replay(
            orchestrator,
            fixture,
            service,
            republish_first=True,
            after_commit=_stop_before_ack,
        )
    except PathInterrupt as exc:
        partial = exc.partial
    else:
        raise RuntimeError("recovery fixture did not stop between commit and ACK")
    if not isinstance(partial, dict):
        raise RuntimeError("interrupted path did not record a partial result")
    if partial.get("scored_before_insert") is not True:
        raise RuntimeError("interrupt happened before the scored insert")
    rows_at_interrupt = orchestrator.event_count()
    pending_at_interrupt = orchestrator.pending_count()
    restart_started = time.perf_counter()
    resumed = resume_scored_pending(orchestrator, service)
    restart_seconds = time.perf_counter() - restart_started
    rows_after_resume = orchestrator.event_count()
    pending_after_resume = orchestrator.pending_count()
    expected_rows = int(partial["counts"]["normalized_events"])
    if rows_at_interrupt < 1 or pending_at_interrupt < 1:
        raise RuntimeError("restart fixture did not leave a committed row and a pending entry")
    if resumed["committed_outcomes"] < 1 or resumed["model_calls"] < 1:
        raise RuntimeError("resume did not score a not-yet-committed row")
    if pending_after_resume != 0 or rows_after_resume != expected_rows:
        raise RuntimeError(
            f"resume reconciled to rows={rows_after_resume} pending={pending_after_resume}, "
            f"expected rows={expected_rows} pending=0"
        )
    restart_loss = max(0, rows_at_interrupt - rows_after_resume)
    unrecovered = max(0, expected_rows - rows_after_resume)

    dump_started = time.perf_counter()
    dump = orchestrator.dump_database()
    dump_seconds = time.perf_counter() - dump_started
    rows_before_restore = orchestrator.event_count()
    orchestrator.store.truncate()
    rows_after_truncate = orchestrator.event_count()
    restore_started = time.perf_counter()
    orchestrator.restore_database(dump)
    restore_seconds = time.perf_counter() - restore_started
    rows_after_restore = orchestrator.event_count()
    restore_loss = rows_before_restore - rows_after_restore
    window_end = datetime.now().astimezone()
    policy = retention_policy()
    return {
        "fixture": True,
        "production_ready": False,
        "checkpoint_label": "fixture",
        "sample_count": 1,
        "warmup_samples_excluded": 0,
        "window_start": stamp(window_start),
        "window_end": stamp(window_end),
        "workload": (
            "Steady fixture. after_commit raises PathInterrupt after the first "
            "PostgreSQL insert and before Redis ACK. resume_scored_pending then "
            "scores any not-yet-committed Redis entries before their inserts and "
            "acknowledges the pending duplicate. pg_dump, truncate, and "
            "pg_restore follow. Restart time is the resume wall clock. Recovery "
            "time is the pg_restore wall clock. Dump time is separate."
        ),
        "restart": {
            "rows_at_interrupt": rows_at_interrupt,
            "pending_at_interrupt": pending_at_interrupt,
            "resume_model_calls": resumed["model_calls"],
            "resume_predict_calls": resumed["predict_calls"],
            "resume_rows_before_inference": resumed["rows_before_inference"],
            "rows_after_resume": rows_after_resume,
            "pending_after_resume": pending_after_resume,
            "expected_rows": expected_rows,
            "restart_seconds": round(restart_seconds, 6),
            "observed_data_loss_rows": restart_loss,
            "unrecovered_rows": unrecovered,
            "acked_on_resume": resumed["acked"],
            "durable_deduplicated_on_resume": resumed["durable_deduplicated"],
            "committed_on_resume": resumed["committed_outcomes"],
        },
        "pg_restore": {
            "dump_seconds": round(dump_seconds, 6),
            "recovery_time_seconds": round(restore_seconds, 6),
            "rows_before": rows_before_restore,
            "rows_after_truncate": rows_after_truncate,
            "rows_after_restore": rows_after_restore,
            "observed_data_loss_rows": restore_loss,
        },
        "proposed": {
            "agreement": "open",
            "plan_text": "Verified recovery within agreed RPO/RTO",
            "rpo": policy["recovery_point_objective"],
            "rto": policy["recovery_time_objective"],
            "retention_duration": policy["retention_duration"],
            "w00_scorecard": (
                "RPO and RTO are not agreed. No numeric retention duration is recorded."
            ),
        },
        "observation_meets_proposal": False,
        "meets_proposal_reason": (
            "The plan proposes verified recovery within agreed RPO/RTO and records "
            "no numeric RPO, RTO, or retention. These fixture times do not meet an "
            "objective that is still unagreed. Agreement stays open."
        ),
        "recovery_gate": "open",
        "partial_counts_at_interrupt": partial["counts"],
        "inference_ran_before_interrupt_insert": partial["scored_before_insert"],
    }


def build(model_path: Path, output: Path) -> dict[str, Any]:
    if not model_path.is_file():
        raise RuntimeError(f"fixture checkpoint is missing: {model_path}")
    config_dir = Path(tempfile.mkdtemp(prefix="w08-path-infer-"))
    fixture_dir = Path(tempfile.mkdtemp(prefix="w08-path-fixture-"))
    config = write_fixture_inference_config(config_dir, model_path)
    service = load_fixture_service(config)
    if service.production_ready:
        raise RuntimeError("refusing to measure a production-ready checkpoint")
    orchestrator = ReleaseOrchestrator(
        redis_port=int(os.environ["W08_REDIS_PORT"]),
        database_url=os.environ["W08_DATABASE_URL"],
        run_id=os.environ.get("W08_RUN_ID", "w08-path"),
        consumer_name=os.environ.get("W08_CONSUMER", "w08-path"),
        postgres_container=os.environ.get("W08_POSTGRES_CONTAINER", "w08-path-fix-postgres"),
    )
    steady_path = fixture_dir / "steady.jsonl"
    burst_path = fixture_dir / "burst.jsonl"
    try:
        steady_meta = write_distinct_flow_fixture(
            FLOW,
            steady_path,
            copies_of_primary=2,
            include_distinct_flow=True,
            include_publisher_duplicate=True,
        )
        burst_meta = write_distinct_flow_fixture(
            FLOW,
            burst_path,
            copies_of_primary=8,
            include_distinct_flow=True,
            include_publisher_duplicate=True,
        )
        steady = run_trial(
            orchestrator,
            service,
            steady_path,
            samples=STEADY_SAMPLES,
            warmup=WARMUP,
            workload=(
                "Unpaced steady fixture derived from flow_replay.jsonl. Two records "
                "share one 5-tuple, one record uses another 5-tuple, and one source "
                "line repeats the first record so the publisher dedups it. The first "
                "normalized event is written to Redis again so the durable consumer "
                "dedups it. One model call scores the Redis batch before the first "
                "insert. 30 samples after 1 discarded warmup."
            ),
        )
        burst = run_trial(
            orchestrator,
            service,
            burst_path,
            samples=BURST_SAMPLES,
            warmup=WARMUP,
            workload=(
                "Unpaced burst fixture derived from the same source record. Eight "
                "records share one 5-tuple, one record uses another 5-tuple, one "
                "source line is an exact publisher duplicate, and the first event is "
                "republished to Redis. Aggregation collapses the repeated 5-tuple. "
                "10 samples after 1 discarded warmup."
            ),
        )
        recovery = measure_recovery(orchestrator, service, steady_path)
    finally:
        orchestrator.close()
        shutil.rmtree(config_dir, ignore_errors=True)
        shutil.rmtree(fixture_dir, ignore_errors=True)
    return {
        "schema_version": "sentinel.evidence.v1",
        "record_type": "local_scored_path_measurement",
        "work_id": "W08",
        "fixture": True,
        "checkpoint_label": "fixture",
        "production_ready": False,
        "score_class": "demo",
        "detection_quality_result": False,
        "input_class": "synthetic_fixture",
        "candidate_sha_without_this_path": "141253a481b09b12025499ff2ff98fef8489e2e2",
        "missing_connection_at_141253a": {
            "function": "DurableConsumer.handle",
            "module": "src/processing/consumer.py",
            "called_from": "ReleaseOrchestrator.consume in src/pipeline/orchestrator.py",
            "missing_call": "InferenceService.predict",
            "missing_field": (
                "event_json is the only field ReleaseOrchestrator.publish_events "
                "writes. InferenceService.process_redis_stream reads src_ip, "
                "dst_ip, src_port, dst_port, protocol, timestamp, and packet_size. "
                "Those fields are not on the durable message. The durable body "
                "uses event_timestamp, which predict does not read. after_commit "
                "runs only after ResultStore.commit."
            ),
        },
        "connection_added": "src/pipeline/scored_path.py run_scored_replay",
        "model_path": str(model_path),
        "model_sha256": sha256_file(model_path),
        "model_is_gitignored_local_file": True,
        "readiness_reason": service.readiness_reason,
        "device": str(service.device),
        "redis_enabled_on_inference_service": service.redis_buffer is not None,
        "explainability_enable_shap": False,
        "hardware": hardware(),
        "declared_load": None,
        "declared_load_agreed": False,
        "gates_closed": [],
        "capture_live": False,
        "make_docker_up": False,
        "ports_not_published": [6379, 8000, 3000, 8443],
        "steady": steady,
        "burst": burst,
        "recovery": recovery,
        "fixtures": {"steady": steady_meta, "burst": burst_meta},
        "envelope": "measured local fixture envelope, not a closed release gate",
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Measure the fixture scored path")
    default_model = os.environ.get("W08_MODEL_PATH", str(ROOT / "models" / "tgn_model.pt"))
    parser.add_argument(
        "--model",
        type=Path,
        default=Path(default_model),
    )
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "docs" / "release" / "measurements" / "path_qualification.json",
    )
    args = parser.parse_args()
    payload = build(args.model, args.output)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(args.output)


if __name__ == "__main__":
    main()
