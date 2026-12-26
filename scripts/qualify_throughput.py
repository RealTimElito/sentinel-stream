"""Provisional sustained fixture replay and two service outages.

The input is tests/fixtures/release/flow_replay.jsonl. No dataset is
downloaded. Live capture is not started. Host ports 6379, 8000, 3000, and
8443 are refused. The checkpoint stays a fixture. Declared load is unagreed,
so the latency and capacity gates stay open. Observed loss and recovery time
are not an agreed RPO or RTO.

Redis and PostgreSQL are the caller's ephemeral containers. This script
pauses Redis and kills PostgreSQL only after checking that both containers
belong to compose project qual-throughput.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import math
import os
import platform
import shutil
import subprocess
import tempfile
import time
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Mapping

import redis
import torch
from redis.exceptions import RedisError, ResponseError

from src.inference.readiness import FEATURE_VERSION
from src.pipeline.orchestrator import ReleaseOrchestrator
from src.pipeline.scored_path import (
    _InferBeforeCommit,
    _copy_record,
    _decode,
    _event_to_flow,
    _offset_timestamp,
    _single_counter,
    _source_record,
    load_fixture_service,
    resume_scored_pending,
    run_scored_replay,
    write_fixture_inference_config,
)
from src.processing.persist import ResultStore
from src.processing.retention import retention_policy

os.environ.setdefault("TORCH_DEVICE", "cpu")

ROOT = Path(__file__).resolve().parents[1]
FLOW = ROOT / "tests" / "fixtures" / "release" / "flow_replay.jsonl"
MIGRATIONS = ROOT / "migrations"
PERCENTILE_METHOD = "nearest-rank ceil(0.95 * n)"
REFUSED_PORTS = frozenset({6379, 8000, 3000, 8443})
EXPECTED_ORIGIN_MAIN = "374912c16d295fc98f76790643d4a17426151ac0"
MEASURED_CODE_SHA = "f9aaa95e32d5c21607b4ea5e9bfa5e8206f23022"
COMPOSE_PROJECT = "qual-throughput"
LOCAL_PATH_MARKERS = ("/home/", "/mnt/")


def stamp(moment: datetime | None = None) -> str:
    """Local time with a numeric offset, for example 2026-12-12T11:00:00.000+0100."""
    current = datetime.now().astimezone() if moment is None else moment
    return current.strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + current.strftime("%z")


def ms(seconds: float) -> float:
    return round(seconds * 1000.0, 3)


def p95(samples: list[float]) -> float:
    """Nearest-rank 95th percentile. Rank is ceil(0.95 * n), 1-based."""
    if not samples:
        raise RuntimeError("percentile requires at least one sample")
    ordered = sorted(samples)
    rank = math.ceil(0.95 * len(ordered))
    return ordered[rank - 1]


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


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    digest.update(path.read_bytes())
    return digest.hexdigest()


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


def detection_quality() -> dict[str, Any]:
    """No detection-quality number is computed. Null is not a measured rate."""
    return {
        "approved_labeled_holdout_present": False,
        "evidence": "insufficient",
        "recall": None,
        "precision": None,
        "false_positive_rate": None,
        "dataset_downloaded": False,
    }


def open_gates() -> dict[str, str]:
    return {
        "inference_p95_below_200ms_at_declared_load": "open",
        "zero_unexplained_loss_within_declared_capacity": "open",
        "recovery_within_agreed_rpo_rto": "open",
        "recall_at_least_95_percent": "open",
        "precision_at_least_90_percent": "open",
        "false_positives_at_most_1_percent": "open",
        "availability_99_9_percent": "open",
        "pilot": "open",
        "production": "open",
    }


def assert_no_local_paths(text: str) -> None:
    for marker in LOCAL_PATH_MARKERS:
        if marker in text:
            raise RuntimeError(f"portable evidence contains {marker}")


def git_sha(rev: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", rev],
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def docker(*args: str, timeout: float = 60) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        ["docker", *args],
        check=True,
        capture_output=True,
        text=True,
        timeout=timeout,
    )


def container_status(name: str) -> str:
    return docker("inspect", "-f", "{{.State.Status}}", name).stdout.strip()


def assert_qual_throughput_container(name: str) -> None:
    project = docker(
        "inspect",
        "-f",
        '{{index .Config.Labels "com.docker.compose.project"}}',
        name,
    ).stdout.strip()
    if project != COMPOSE_PROJECT:
        raise RuntimeError(f"refusing fault injection on {name}; compose project is {project!r}")


def host_bindings(container: str) -> list[str]:
    text = docker("port", container).stdout
    bindings: list[str] = []
    for line in text.splitlines():
        if "->" not in line:
            continue
        host = line.split("->", 1)[1].strip()
        bindings.append(host)
        if not host.startswith("127.0.0.1:"):
            raise RuntimeError(f"{container} is not bound to loopback: {line}")
        port = int(host.rsplit(":", 1)[1])
        if port in REFUSED_PORTS:
            raise RuntimeError(f"{container} publishes refused host port {port}")
    if not bindings:
        raise RuntimeError(f"{container} publishes no ports")
    return bindings


def restore_service(name: str) -> str:
    """Unpause or start a container. Returns the status observed before repair."""
    status = container_status(name)
    if status == "paused":
        docker("unpause", name)
    elif status != "running":
        docker("start", name)
    return status


def wait_ready(container: str, *exec_args: str, timeout: float = 30) -> float:
    started = time.perf_counter()
    deadline = started + timeout
    while time.perf_counter() < deadline:
        probe = subprocess.run(
            ["docker", "exec", container, *exec_args],
            capture_output=True,
            text=True,
        )
        if probe.returncode == 0:
            return time.perf_counter() - started
        time.sleep(0.1)
    raise RuntimeError(f"{container} did not become ready")


def pending_or_zero(orchestrator: ReleaseOrchestrator) -> int:
    """Pending count. A missing group means nothing has been consumed yet."""
    try:
        return orchestrator.pending_count()
    except ResponseError as exc:
        if "NOGROUP" not in str(exc):
            raise
        return 0


def redis_client(orchestrator: ReleaseOrchestrator) -> Any:
    client = orchestrator.buffer.redis_client
    if client is None:
        raise RuntimeError("redis client is not connected")
    return client


def arm_redis_timeout(orchestrator: ReleaseOrchestrator, seconds: float) -> None:
    """Replace the client so the next connection uses this socket timeout.

    Updating connection kwargs on the existing pool does not change Connection
    objects that the pool reuses, and those objects keep a missing timeout.
    """
    buffer = orchestrator.buffer
    old = buffer.redis_client
    buffer.redis_client = redis.Redis(
        host=buffer.host,
        port=buffer.port,
        decode_responses=False,
        socket_connect_timeout=seconds,
        socket_timeout=seconds,
    )
    if old is not None:
        old.close()


def reset_stores(orchestrator: ReleaseOrchestrator) -> None:
    orchestrator.store.truncate()
    redis_client(orchestrator).flushdb()


def reconnect_store(orchestrator: ReleaseOrchestrator) -> None:
    orchestrator.store.close()
    orchestrator.store = ResultStore(
        orchestrator.database_url,
        run_id=orchestrator.run_id,
        accounting_scope="replay",
    )


def durable_rows(orchestrator: ReleaseOrchestrator) -> dict[str, int]:
    row = orchestrator.store.conn.execute("""
        SELECT count(*) AS row_count, count(DISTINCT event_id) AS identities
        FROM durable_events
        """).fetchone()
    if row is None:
        raise RuntimeError("durable row count returned no row")
    return {"rows": int(row["row_count"]), "identities": int(row["identities"])}


def write_repeated_batch(destination: Path, batch_index: int) -> None:
    """One synthetic batch. Ids differ per batch so later batches are new events."""
    header, base = _source_record(FLOW)
    if header.get("input_class") != "synthetic_fixture":
        raise ValueError("source fixture input_class must be synthetic_fixture")
    written = dict(header)
    written["fixture_id"] = "qual-throughput-sustained"
    written["sensor_id"] = "sensor-qual-throughput"
    written["input_class"] = "synthetic_fixture"
    origin = Decimal(str(base["event_timestamp"]))
    primary = int(base["dst_port"])
    other = primary + 1 if primary < 65535 else primary - 1
    step = batch_index * 4
    first = _copy_record(
        base,
        record_id=f"qual-tp-{batch_index}-a-1",
        event_timestamp=_offset_timestamp(origin, step),
        dst_port=primary,
    )
    second = _copy_record(
        base,
        record_id=f"qual-tp-{batch_index}-a-2",
        event_timestamp=_offset_timestamp(origin, step + 1),
        dst_port=primary,
    )
    third = _copy_record(
        base,
        record_id=f"qual-tp-{batch_index}-b-1",
        event_timestamp=_offset_timestamp(origin, step + 2),
        dst_port=other,
    )
    records = [first, second, third, dict(first)]
    lines = [json.dumps(written, separators=(",", ":"))]
    lines.extend(json.dumps(record, separators=(",", ":"), sort_keys=True) for record in records)
    destination.write_text("\n".join(lines) + "\n", encoding="utf-8")


def flows_for_ids(
    orchestrator: ReleaseOrchestrator, message_ids: list[str]
) -> list[dict[str, Any]]:
    client = redis_client(orchestrator)
    stream = orchestrator.buffer.stream_name
    flows: list[dict[str, Any]] = []
    for message_id in message_ids:
        rows: Any = client.xrange(stream, message_id, message_id)
        if len(rows) != 1:
            raise RuntimeError(f"redis is missing stream id {message_id}")
        _stream_id, fields = rows[0]
        decoded = {_decode(key): _decode(value) for key, value in dict(fields).items()}
        raw = decoded.get("event_json")
        if not isinstance(raw, str):
            raise RuntimeError("durable stream entry is missing event_json")
        event = json.loads(raw)
        if not isinstance(event, dict):
            raise RuntimeError("event_json is not an object")
        flows.append(_event_to_flow(event))
    return flows


def assert_batch_identity(sample: Mapping[str, int]) -> None:
    source = sample["source"]
    accounted = (
        sample["accepted"]
        + sample["rejected"]
        + sample["publisher_deduplicated"]
        + sample["dropped"]
    )
    if source != accounted:
        raise RuntimeError(
            f"source records {source} do not match accept/reject/dedup/drop {accounted}"
        )
    if sample["rows"] != sample["committed"]:
        raise RuntimeError(
            f"durable rows {sample['rows']} do not match committed outcomes {sample['committed']}"
        )
    if sample["pending"] != 0:
        raise RuntimeError(f"batch left pending entries: {sample['pending']}")
    if sample["acked"] != sample["redis_messages"]:
        raise RuntimeError(
            f"acked {sample['acked']} does not match redis messages {sample['redis_messages']}"
        )


def one_batch(
    orchestrator: ReleaseOrchestrator,
    service: Any,
    fixture: Path,
) -> dict[str, Any]:
    """Normalize, publish, score, commit, and ACK one batch. Does not flush."""
    if service.production_ready:
        raise RuntimeError("fixture path refuses a production-ready checkpoint")
    if FEATURE_VERSION is not None:
        raise RuntimeError("FEATURE_VERSION must stay unset")
    rows_before = orchestrator.event_count()
    started = time.perf_counter()
    snapshot = orchestrator.normalize(fixture)
    normalize_done = time.perf_counter()
    events = list(snapshot["events"])
    if not events:
        raise RuntimeError("fixture normalized to zero events")
    orchestrator.record_upstream(snapshot)
    message_ids = list(orchestrator.publish_events(events))
    message_ids.extend(orchestrator.publish_events([events[0]]))
    published = time.perf_counter()
    flows = flows_for_ids(orchestrator, message_ids)
    gate = _InferBeforeCommit(orchestrator.store, service, flows)
    hook = service.model.register_forward_hook(gate.count_forward)
    orchestrator.store = gate
    try:
        outcomes = orchestrator.consume(after_commit=None, count=len(message_ids))
    finally:
        hook.remove()
        orchestrator.store = gate.inner
    finished = time.perf_counter()
    if gate.inference_seconds is None or gate.predict_calls < 1 or gate.model_calls < 1:
        raise RuntimeError("batch completed without a timed model call")
    counters = _single_counter(snapshot)
    committed = sum(1 for item in outcomes if item.disposition == "committed")
    duplicated = sum(1 for item in outcomes if item.disposition == "duplicate")
    acked = sum(1 for item in outcomes if item.acked)
    sample = {
        "source": int(counters["source_records_seen"]),
        "accepted": int(counters["accepts"]),
        "rejected": int(counters["rejects"]),
        "publisher_deduplicated": int(counters["duplicates_collapsed"]),
        "dropped": int(counters["drops"]),
        "redis_messages": len(message_ids),
        "committed": committed,
        "durable_deduplicated": duplicated,
        "rows": orchestrator.event_count() - rows_before,
        "acked": acked,
        "pending": orchestrator.pending_count(),
        "model_calls": gate.model_calls,
        "full_path_seconds": finished - started,
        "inference_seconds": float(gate.inference_seconds),
        "queue_lag_seconds": finished - published,
        "normalize_seconds": normalize_done - started,
    }
    assert_batch_identity(sample)
    return sample


def run_window(
    orchestrator: ReleaseOrchestrator,
    service: Any,
    fixture: Path,
    seconds: float,
    *,
    batch_index: list[int],
    keep: bool,
) -> dict[str, Any]:
    samples: list[dict[str, Any]] = []
    window_start = datetime.now().astimezone()
    started = time.perf_counter()
    while True:
        write_repeated_batch(fixture, batch_index[0])
        batch_index[0] += 1
        sample = one_batch(orchestrator, service, fixture)
        if keep:
            samples.append(sample)
        if time.perf_counter() - started >= seconds:
            break
    elapsed = time.perf_counter() - started
    return {
        "window_start": stamp(window_start),
        "window_end": stamp(),
        "duration_seconds": round(elapsed, 6),
        "batches": len(samples) if keep else batch_index[0],
        "samples": samples,
    }


def summarize_sustained(
    warmup: Mapping[str, Any],
    measured: Mapping[str, Any],
    *,
    rows_at_start: int,
    rows_at_end: int,
    pending_at_end: int,
    require_60: bool,
) -> dict[str, Any]:
    samples = list(measured["samples"])
    if not samples:
        raise RuntimeError("sustained window produced no batches")
    duration = float(measured["duration_seconds"])
    if require_60 and duration < 60:
        raise RuntimeError("measured window is shorter than 60 seconds")
    full = [float(item["full_path_seconds"]) for item in samples]
    infer = [float(item["inference_seconds"]) for item in samples]
    lag = [float(item["queue_lag_seconds"]) for item in samples]
    full_sum = sum(full)

    def total(key: str) -> int:
        return sum(int(item[key]) for item in samples)

    source = total("source")
    accepted = total("accepted")
    rejected = total("rejected")
    publisher_deduplicated = total("publisher_deduplicated")
    dropped = total("dropped")
    durable_deduplicated = total("durable_deduplicated")
    rows = total("rows")
    acked = total("acked")
    model_calls = total("model_calls")
    if rows != rows_at_end - rows_at_start:
        raise RuntimeError(
            f"summed rows {rows} do not match table delta {rows_at_end - rows_at_start}"
        )
    window_seconds = duration
    below = all(item < 0.2 for item in full) and all(item < 0.2 for item in infer)
    return {
        "label": "PROVISIONAL",
        "fixture": True,
        "production_ready": False,
        "production_validation": False,
        "checkpoint_label": "fixture",
        "score_class": "demo",
        "detection_quality_result": False,
        "score_recorded": False,
        "declared_load": None,
        "declared_load_agreed": False,
        "declared_capacity_agreed": False,
        "latency_gate": "open",
        "capacity_gate": "open",
        "latency_gate_reason": (
            "Declared load is unagreed. A fixture p95 is not the release gate "
            "'below 200 ms at declared load'."
        ),
        "capacity_gate_reason": (
            "Declared capacity is unagreed. A fixture replay rate does not close "
            "the unexplained-loss capacity gate."
        ),
        "warmup": {
            "excluded_from_measured_counts": True,
            "target_seconds": 5,
            "duration_seconds": warmup["duration_seconds"],
            "batches_discarded": warmup["batches"],
            "window_start": warmup["window_start"],
            "window_end": warmup["window_end"],
            "method": (
                "The same repeated flow_replay batches run before the clock "
                "starts. Their counts, percentiles, and rates are discarded. "
                "Their durable rows stay in PostgreSQL and are excluded by "
                "using only measured-window deltas."
            ),
        },
        "workload": (
            "Unpaced repeated synthetic fixture derived from "
            "tests/fixtures/release/flow_replay.jsonl. Each batch has two "
            "records on one 5-tuple, one record on another 5-tuple, and one "
            "exact publisher duplicate of the first line. The first normalized "
            "event is published to Redis again. Record ids and timestamps are "
            "unique per batch, so a later batch is not a durable duplicate of "
            "an earlier batch. Redis and PostgreSQL are not flushed inside the "
            "window. The file rewrite sits in the wall clock and outside full_path."
        ),
        "pacing": "unpaced",
        "reset_between_batches": False,
        "sample_count": len(samples),
        "duration_seconds": round(window_seconds, 6),
        "timed_path_seconds": round(full_sum, 6),
        "window_start": measured["window_start"],
        "window_end": measured["window_end"],
        "input_rate_source_records_per_second": rate(source, window_seconds),
        "input_rate_definition": (
            "Source records in the measured window divided by the wall clock "
            "of that window, including fixture rewrite and loop overhead, "
            "excluding the warm-up."
        ),
        "processing_input_rate_source_records_per_second": rate(source, full_sum),
        "processing_input_rate_definition": (
            "Source records divided by the sum of full-path durations. Full "
            "path starts at normalization and ends when DurableConsumer.poll "
            "returns. Reset time is not included because the stores are not "
            "reset between batches."
        ),
        "achieved_ack_per_second": rate(acked, window_seconds),
        "achieved_durable_rows_per_second": rate(rows, window_seconds),
        "achieved_model_calls_per_second": rate(model_calls, window_seconds),
        "achieved_throughput_definition": (
            "Acks, durable rows, and model calls in the measured window, each "
            "divided by the same wall clock. Dedup and aggregation make the "
            "three rates different. These are provisional fixture rates."
        ),
        "processing_ack_per_second": rate(acked, full_sum),
        "processing_durable_rows_per_second": rate(rows, full_sum),
        "processing_model_calls_per_second": rate(model_calls, full_sum),
        "inference_ms": series_ms(infer),
        "full_path_ms": series_ms(full),
        "queue_lag_ms": series_ms(lag),
        "queue_lag_definition": (
            "Wall clock from the return of the last XADD in the batch until "
            "DurableConsumer.poll returns. InferenceService.predict runs inside "
            "that interval, before the PostgreSQL insert and before ACK."
        ),
        "full_path_definition": (
            "Wall clock from the start of normalization until DurableConsumer.poll returns."
        ),
        "below_200ms_on_fixture_samples": below,
        "below_200ms_is_not_the_latency_gate": True,
        "counts": {
            "source_records_seen": source,
            "accepted": accepted,
            "rejected": rejected,
            "publisher_deduplicated": publisher_deduplicated,
            "durable_deduplicated": durable_deduplicated,
            "deduplicated": publisher_deduplicated + durable_deduplicated,
            "dropped": dropped,
            "pending": pending_at_end,
            "postgresql_rows": rows,
            "acked": acked,
            "model_calls": model_calls,
        },
        "deduplicated_definition": (
            "publisher_deduplicated plus durable_deduplicated. Those are "
            "different stages and are also stored separately."
        ),
        "pending_definition": (
            "Redis pending entries for the consumer group at the end of the window."
        ),
        "rows_before_window_including_warmup": rows_at_start,
        "rows_after_window": rows_at_end,
    }


def publish_one(orchestrator: ReleaseOrchestrator, fixture: Path) -> list[str]:
    snapshot = orchestrator.normalize(fixture)
    events = list(snapshot["events"])
    if len(events) != 1:
        raise RuntimeError("outage fixture must normalize to one event")
    orchestrator.record_upstream(snapshot)
    return list(orchestrator.publish_events(events))


def consume_flows(
    orchestrator: ReleaseOrchestrator,
    service: Any,
    flows: list[dict[str, Any]],
) -> dict[str, Any]:
    """Score on the first insert, then commit and ACK. Caller owns the outage."""
    if service.production_ready:
        raise RuntimeError("fixture path refuses a production-ready checkpoint")
    if not flows:
        raise RuntimeError("consume_flows requires at least one flow")
    gate = _InferBeforeCommit(orchestrator.store, service, flows)
    hook = service.model.register_forward_hook(gate.count_forward)
    orchestrator.store = gate
    try:
        outcomes = orchestrator.consume(count=len(flows))
    finally:
        hook.remove()
        orchestrator.store = gate.inner
    return {
        "dispositions": [item.disposition for item in outcomes],
        "acked": sum(1 for item in outcomes if item.acked),
        "committed": sum(1 for item in outcomes if item.disposition == "committed"),
        "database_failures": sum(1 for item in outcomes if item.disposition == "database_failure"),
        "model_calls": gate.model_calls,
        "predict_calls": gate.predict_calls,
        "errors": [clip(item.detail) for item in outcomes if item.detail],
    }


def clip(text: str, limit: int = 240) -> str:
    if len(text) <= limit:
        return text
    return text[:limit]


def inject_redis(
    orchestrator: ReleaseOrchestrator,
    service: Any,
    fixture: Path,
    container: str,
) -> dict[str, Any]:
    assert_qual_throughput_container(container)
    reset_stores(orchestrator)
    message_ids = publish_one(orchestrator, fixture)
    flows = flows_for_ids(orchestrator, message_ids)
    rows_before = orchestrator.event_count()
    pending_before = pending_or_zero(orchestrator)
    arm_redis_timeout(orchestrator, 2)
    docker("pause", container)
    started = time.perf_counter()
    refused_type = ""
    refused_error = ""
    try:
        consume_flows(orchestrator, service, flows)
    except RedisError as exc:
        refused_type = type(exc).__name__
        refused_error = clip(str(exc))
    refusal_seconds = time.perf_counter() - started
    if not refused_type:
        restore_service(container)
        raise RuntimeError("redis pause did not refuse the in-flight consume")
    rows_during = orchestrator.event_count()
    restore_started = time.perf_counter()
    docker("unpause", container)
    ready_seconds = wait_ready(container, "redis-cli", "ping")
    arm_redis_timeout(orchestrator, 10)
    pending_after_unpause = pending_or_zero(orchestrator)
    recovered = consume_flows(orchestrator, service, flows)
    rows_after = durable_rows(orchestrator)
    pending_after = orchestrator.pending_count()
    recovery_seconds = time.perf_counter() - restore_started
    expected = 1
    return {
        "injection": "docker pause of the ephemeral Redis container",
        "when": "after XADD of one normalized flow_replay event and before consume",
        "in_flight": "one event published to Redis and not yet consumed",
        "during_outage": "refused",
        "refusal": {
            "exception_type": refused_type,
            "error": refused_error,
            "seconds": round(refusal_seconds, 6),
        },
        "rows_before": rows_before,
        "pending_before": pending_before,
        "rows_while_refused": rows_during,
        "acked_while_refused": 0,
        "pending_after_unpause_before_retry": pending_after_unpause,
        "after_recovery": {
            "dispositions": recovered["dispositions"],
            "acked": recovered["acked"],
            "committed": recovered["committed"],
            "model_calls": recovered["model_calls"],
            "rows": rows_after["rows"],
            "identities": rows_after["identities"],
            "pending": pending_after,
        },
        "observed_durable_loss_rows": max(0, expected - rows_after["rows"]),
        "observed_unrecovered_rows": max(0, expected - rows_after["rows"]),
        "redis_ready_seconds": round(ready_seconds, 6),
        "recovery_time_seconds": round(recovery_seconds, 6),
        "recovery_time_definition": (
            "Wall clock from docker unpause until the recovered consume "
            "returns and the row count is read. Includes Redis ready time."
        ),
        "recovered": rows_after["rows"] == expected
        and pending_after == 0
        and recovered["acked"] == 1,
    }


def inject_postgres(
    orchestrator: ReleaseOrchestrator,
    service: Any,
    fixture: Path,
    container: str,
) -> dict[str, Any]:
    assert_qual_throughput_container(container)
    reset_stores(orchestrator)
    message_ids = publish_one(orchestrator, fixture)
    flows = flows_for_ids(orchestrator, message_ids)
    rows_before = orchestrator.event_count()
    docker("kill", container)
    started = time.perf_counter()
    attempted = consume_flows(orchestrator, service, flows)
    refusal_seconds = time.perf_counter() - started
    if attempted["database_failures"] < 1 or attempted["acked"] != 0:
        docker("start", container)
        wait_ready(container, "pg_isready", "-U", "sentinel", "-d", "sentinel_durable")
        reconnect_store(orchestrator)
        raise RuntimeError(
            "postgres kill did not refuse the in-flight commit "
            f"dispositions={attempted['dispositions']} acked={attempted['acked']}"
        )
    restore_started = time.perf_counter()
    docker("start", container)
    ready_seconds = wait_ready(container, "pg_isready", "-U", "sentinel", "-d", "sentinel_durable")
    reconnect_store(orchestrator)
    rows_before_retry = orchestrator.event_count()
    pending_before_retry = orchestrator.pending_count()
    recovered = consume_flows(orchestrator, service, flows)
    rows_after = durable_rows(orchestrator)
    pending_after = orchestrator.pending_count()
    recovery_seconds = time.perf_counter() - restore_started
    expected = 1
    return {
        "injection": "docker kill of the ephemeral PostgreSQL container, then docker start",
        "when": "after XADD of one normalized flow_replay event and before consume",
        "in_flight": "one Redis entry delivered into the pending list while PostgreSQL was down",
        "during_outage": "refused",
        "refusal": {
            "dispositions": attempted["dispositions"],
            "acked": attempted["acked"],
            "database_failures": attempted["database_failures"],
            "errors": [clip(item) for item in attempted["errors"]],
            "seconds": round(refusal_seconds, 6),
        },
        "rows_before": rows_before,
        "rows_after_restart_before_retry": rows_before_retry,
        "pending_after_restart_before_retry": pending_before_retry,
        "after_recovery": {
            "dispositions": recovered["dispositions"],
            "acked": recovered["acked"],
            "committed": recovered["committed"],
            "model_calls": recovered["model_calls"],
            "rows": rows_after["rows"],
            "identities": rows_after["identities"],
            "pending": pending_after,
        },
        "observed_durable_loss_rows": max(0, expected - rows_after["rows"]),
        "observed_unrecovered_rows": max(0, expected - rows_after["rows"]),
        "postgres_ready_seconds": round(ready_seconds, 6),
        "recovery_time_seconds": round(recovery_seconds, 6),
        "recovery_time_definition": (
            "Wall clock from docker start until the retry consume returns and "
            "the row count is read. Includes PostgreSQL ready time. This is "
            "not an agreed RTO."
        ),
        "recovered": (
            rows_before_retry == 0
            and rows_after["rows"] == expected
            and rows_after["identities"] == expected
            and pending_after == 0
            and recovered["acked"] == 1
        ),
    }


def inject_commit_before_ack(
    orchestrator: ReleaseOrchestrator,
    service: Any,
    fixture: Path,
    redis_container: str,
) -> dict[str, Any]:
    assert_qual_throughput_container(redis_container)
    reset_stores(orchestrator)
    arm_redis_timeout(orchestrator, 2)
    paused = {"done": False}

    def pause_after_commit(_body: Mapping[str, Any]) -> None:
        docker("pause", redis_container)
        paused["done"] = True
        # Stop before XACK. A timed-out XACK can still be applied when Redis resumes.
        raise RuntimeError("stopped after commit and before ack")

    try:
        try:
            run_scored_replay(
                orchestrator,
                fixture,
                service,
                republish_first=False,
                after_commit=pause_after_commit,
            )
        except RuntimeError as exc:
            if "stopped after commit and before ack" not in str(exc):
                raise
    finally:
        if container_status(redis_container) == "paused":
            docker("unpause", redis_container)
    if not paused["done"]:
        raise RuntimeError("commit-before-ack hook did not pause Redis")
    arm_redis_timeout(orchestrator, 10)
    rows_before_restart = durable_rows(orchestrator)
    pending_before_restart = orchestrator.pending_count()
    if rows_before_restart["rows"] != 1 or pending_before_restart < 1:
        raise RuntimeError(
            "commit-before-ack did not leave one unacked durable row: "
            f"rows={rows_before_restart} pending={pending_before_restart}"
        )
    restart_started = time.perf_counter()
    resumed = resume_scored_pending(orchestrator, service)
    restart_seconds = time.perf_counter() - restart_started
    rows_after = durable_rows(orchestrator)
    pending_after = orchestrator.pending_count()
    single = rows_after["rows"] == 1 and rows_after["identities"] == 1 and pending_after == 0
    return {
        "injection": (
            "docker pause of Redis inside after_commit, after the PostgreSQL "
            "insert and before XACK, then unpause and consume the pending entry"
        ),
        "during_outage": (
            "insert committed; the process stopped before XACK while Redis was paused"
        ),
        "acked_before_restart": False,
        "rows_before_restart": rows_before_restart["rows"],
        "identities_before_restart": rows_before_restart["identities"],
        "pending_before_restart": pending_before_restart,
        "resume_dispositions": [item["disposition"] for item in resumed["outcomes"]],
        "resume_acked": resumed["acked"],
        "resume_committed": resumed["committed_outcomes"],
        "resume_durable_deduplicated": resumed["durable_deduplicated"],
        "rows_after_restart": rows_after["rows"],
        "identities_after_restart": rows_after["identities"],
        "pending_after_restart": pending_after,
        "single_durable_row": single,
        "observed_durable_loss_rows": max(0, 1 - rows_after["rows"]),
        "observed_duplicate_rows": max(0, rows_after["rows"] - 1),
        "recovery_time_seconds": round(restart_seconds, 6),
        "recovery_time_definition": (
            "Wall clock of resume_scored_pending after Redis is unpaused. "
            "The pause itself is not included. This is not an agreed RTO."
        ),
    }


def image_name(container: str) -> str:
    return docker("inspect", "-f", "{{.Config.Image}}", container).stdout.strip()


def build_report(
    *,
    service: Any,
    model_path: Path,
    sustained: Mapping[str, Any],
    redis_outage: Mapping[str, Any],
    postgres_outage: Mapping[str, Any],
    commit_before_ack: Mapping[str, Any],
    bindings: Mapping[str, list[str]],
    include_local_paths: bool,
) -> dict[str, Any]:
    origin = git_sha("origin/main")
    if origin != EXPECTED_ORIGIN_MAIN:
        raise RuntimeError(f"origin/main is {origin}, expected {EXPECTED_ORIGIN_MAIN}")
    head = git_sha("HEAD")
    policy = retention_policy()
    model = {
        "filename": model_path.name,
        "repo_relative": "models/tgn_model.pt",
        "sha256": sha256_file(model_path),
        "gitignored_local_file": True,
        "production_checkpoint": False,
        "release_artifact": False,
    }
    if include_local_paths:
        model["local_path"] = str(model_path)
    return {
        "schema_version": "sentinel.evidence.v1",
        "record_type": "provisional_throughput_and_outage",
        "label": "PROVISIONAL",
        "recorded_at": stamp(),
        "fixture": True,
        "production_validation": False,
        "fixture_results_are_production_validation": False,
        "production_ready": False,
        "checkpoint_label": "fixture",
        "score_class": "demo",
        "readiness_reason": service.readiness_reason,
        "feature_version": FEATURE_VERSION,
        "feature_version_stays_unset": FEATURE_VERSION is None,
        "detection_quality_result": False,
        "detection_quality": detection_quality(),
        "input_class": "synthetic_fixture",
        "fixture_source": "tests/fixtures/release/flow_replay.jsonl",
        "measured_code_sha": MEASURED_CODE_SHA,
        "head_sha_at_run": head,
        "local_branch": "qual/post-merge",
        "origin_main_sha": origin,
        "origin_main_moved": False,
        "pushed": False,
        "pull_request_opened": False,
        "deployed": False,
        "capture_live": False,
        "dataset_downloaded": False,
        "repo_compose_up": False,
        "hardware": hardware(),
        "model": model,
        "services": {
            "compose_project": COMPOSE_PROJECT,
            "redis_container": "qual-throughput-redis",
            "postgres_container": "qual-throughput-postgres",
            "redis_image": image_name("qual-throughput-redis"),
            "postgres_image": image_name("qual-throughput-postgres"),
            "redis_bind": bindings["redis"],
            "postgres_bind": bindings["postgres"],
            "host_ports_not_published": sorted(REFUSED_PORTS),
            "torn_down_by_script": False,
        },
        "sustained": dict(sustained),
        "failure_injection": {
            "targets": {
                "agreement": "open",
                "rpo": policy["recovery_point_objective"],
                "rto": policy["recovery_time_objective"],
                "retention_duration": policy["retention_duration"],
                "note": (
                    "Observed loss and recovery time are recorded separately. "
                    "They do not set or meet an agreed RPO or RTO."
                ),
            },
            "redis": dict(redis_outage),
            "postgresql": dict(postgres_outage),
            "commit_before_ack": dict(commit_before_ack),
        },
        "official_gates": open_gates(),
        "official_gates_closed": [],
        "gates_remaining_open": [
            "approved labeled holdout before any recall, precision, or false-positive claim",
            "inference p95 below 200 ms at an agreed declared load",
            "unexplained loss within an agreed declared capacity",
            "agreed RPO/RTO and retention",
            "pilot authorization",
            "production deploy",
            "FEATURE_VERSION still unset, so a default production process stays unready",
            "fixture checkpoint is not production-ready",
        ],
    }


def write_json(path: Path, payload: Mapping[str, Any], *, portable: bool) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if portable:
        assert_no_local_paths(text)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Provisional fixture throughput and outages")
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--local-output", type=Path)
    parser.add_argument("--window-seconds", type=float, default=60)
    parser.add_argument("--warmup-seconds", type=float, default=5)
    parser.add_argument("--redis-container", default="qual-throughput-redis")
    parser.add_argument("--postgres-container", default="qual-throughput-postgres")
    parser.add_argument(
        "--allow-short",
        action="store_true",
        help="Permit a window under 60 seconds. Do not use this for the evidence file.",
    )
    return parser.parse_args()


def main() -> None:
    logging.getLogger("src").setLevel(logging.WARNING)
    args = parse_args()
    if args.window_seconds < 60 and not args.allow_short:
        raise SystemExit("window must be at least 60 seconds")
    if not args.model.is_file():
        raise SystemExit(f"fixture checkpoint is missing: {args.model.name}")
    redis_port = int(os.environ["W08_REDIS_PORT"])
    database_url = os.environ["W08_DATABASE_URL"]
    if redis_port in REFUSED_PORTS:
        raise SystemExit(f"refusing redis port {redis_port}")
    bindings = {
        "redis": host_bindings(args.redis_container),
        "postgres": host_bindings(args.postgres_container),
    }
    assert_qual_throughput_container(args.redis_container)
    assert_qual_throughput_container(args.postgres_container)
    config_dir = Path(tempfile.mkdtemp(prefix="qual-throughput-"))
    fixture_dir = Path(tempfile.mkdtemp(prefix="qual-throughput-fixture-"))
    batch_path = fixture_dir / "batch.jsonl"
    config = write_fixture_inference_config(config_dir, args.model)
    service = load_fixture_service(config)
    if service.production_ready or FEATURE_VERSION is not None:
        raise RuntimeError("refusing a production-ready or versioned fixture service")
    if str(service.device) != "cpu":
        raise RuntimeError(f"fixture device is {service.device}")
    orchestrator = ReleaseOrchestrator(
        redis_port=redis_port,
        database_url=database_url,
        run_id="qual-throughput",
        consumer_name="qual-throughput",
        postgres_container=args.postgres_container,
    )
    try:
        orchestrator.apply_schema(MIGRATIONS)
        arm_redis_timeout(orchestrator, 10)
        reset_stores(orchestrator)
        batch_index = [0]
        print(f"warmup target {args.warmup_seconds}s", flush=True)
        warmup = run_window(
            orchestrator,
            service,
            batch_path,
            args.warmup_seconds,
            batch_index=batch_index,
            keep=False,
        )
        warmup["batches"] = batch_index[0]
        rows_at_start = orchestrator.event_count()
        print(f"measured window target {args.window_seconds}s", flush=True)
        measured = run_window(
            orchestrator,
            service,
            batch_path,
            args.window_seconds,
            batch_index=batch_index,
            keep=True,
        )
        sustained = summarize_sustained(
            warmup,
            measured,
            rows_at_start=rows_at_start,
            rows_at_end=orchestrator.event_count(),
            pending_at_end=orchestrator.pending_count(),
            require_60=not args.allow_short,
        )
        sustained["duration_seconds_meets_60s"] = float(measured["duration_seconds"]) >= 60
        print(
            f"sustained batches={sustained['sample_count']} "
            f"seconds={sustained['duration_seconds']}",
            flush=True,
        )
        restore_service(args.redis_container)
        restore_service(args.postgres_container)
        wait_ready(
            args.postgres_container, "pg_isready", "-U", "sentinel", "-d", "sentinel_durable"
        )
        reconnect_store(orchestrator)
        arm_redis_timeout(orchestrator, 10)
        print("redis outage", flush=True)
        redis_outage = inject_redis(orchestrator, service, FLOW, args.redis_container)
        print("postgres outage", flush=True)
        postgres_outage = inject_postgres(orchestrator, service, FLOW, args.postgres_container)
        print("commit before ack", flush=True)
        commit_before_ack = inject_commit_before_ack(
            orchestrator, service, FLOW, args.redis_container
        )
        if service.production_ready or FEATURE_VERSION is not None:
            raise RuntimeError("run changed production readiness or FEATURE_VERSION")
        report = build_report(
            service=service,
            model_path=args.model,
            sustained=sustained,
            redis_outage=redis_outage,
            postgres_outage=postgres_outage,
            commit_before_ack=commit_before_ack,
            bindings=bindings,
            include_local_paths=False,
        )
        write_json(args.output, report, portable=True)
        print(args.output, flush=True)
        if args.local_output is not None:
            local = build_report(
                service=service,
                model_path=args.model,
                sustained=sustained,
                redis_outage=redis_outage,
                postgres_outage=postgres_outage,
                commit_before_ack=commit_before_ack,
                bindings=bindings,
                include_local_paths=True,
            )
            write_json(args.local_output, local, portable=False)
            print(args.local_output, flush=True)
    finally:
        restore_service(args.redis_container)
        restore_service(args.postgres_container)
        try:
            orchestrator.close()
        except Exception:
            pass
        shutil.rmtree(config_dir, ignore_errors=True)
        shutil.rmtree(fixture_dir, ignore_errors=True)


if __name__ == "__main__":
    main()
