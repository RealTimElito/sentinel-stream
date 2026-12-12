"""Provisional stability evidence on synthetic fixtures.

The input is tests/fixtures/release/flow_replay.jsonl, plus the overload
fixture for the queue-drop check. No dataset is downloaded. Live capture is
not started. Host ports 6379, 8000, 3000, and 8443 are refused.

A 60 second smoke must finish before the longer replay starts. The longer
replay targets 10 minutes. It may stop after 3 minutes when sustained batches
become very slow. The load ramp raises the offered record count until the
publisher drops or per-event latency climbs. Those rates are provisional.
They are not an agreed capacity and not a detection-quality result.

The demo checkpoint stays unready. Official gates stay open. Redis and
PostgreSQL are compose project qual-stability and are removed on the way out.
"""

from __future__ import annotations

import argparse
import json
import logging
import os
import shutil
import socket
import subprocess
import sys
import tempfile
import time
from datetime import datetime
from decimal import Decimal
from pathlib import Path
from typing import Any, Mapping, Sequence

import psycopg
import redis
from redis.exceptions import RedisError

from scripts.qualify_throughput import (
    EXPECTED_ORIGIN_MAIN,
    PERCENTILE_METHOD,
    REFUSED_PORTS,
    arm_redis_timeout,
    assert_no_local_paths,
    detection_quality,
    git_sha,
    hardware,
    host_bindings,
    open_gates,
    p95,
    rate,
    reset_stores,
    series_ms,
    sha256_file,
    stamp,
    wait_ready,
)
from src.inference.readiness import FEATURE_VERSION
from src.pipeline.orchestrator import ReleaseOrchestrator, overload_report
from src.pipeline.scored_path import (
    _InferBeforeCommit,
    _copy_record,
    _decode,
    _offset_timestamp,
    _single_counter,
    _source_record,
    load_fixture_service,
    write_fixture_inference_config,
)
from src.processing.accounting import checkpoints_consistent

os.environ.setdefault("TORCH_DEVICE", "cpu")

ROOT = Path(__file__).resolve().parents[1]
FLOW = ROOT / "tests" / "fixtures" / "release" / "flow_replay.jsonl"
OVERLOAD = ROOT / "tests" / "fixtures" / "release" / "overload.jsonl"
MIGRATIONS = ROOT / "migrations"
COMPOSE_PROJECT = "qual-stability"
BRANCH = "qual/stability"
REDIS_CONTAINER = "qual-stability-redis"
POSTGRES_CONTAINER = "qual-stability-postgres"
SENSOR = "sensor-qual-stability"
PORT_CANDIDATES = (
    (16379, 15432),
    (26379, 25432),
    (36379, 35432),
    (46379, 45432),
)
OFFERED_UNIQUE = (4, 16, 32, 64, 128, 256, 512, 1024)
RAMP_MAX_QUEUE = 128
CLIMB_MULTIPLE = 2.0
CLIMB_ABSOLUTE_SECONDS = 0.005
SLOW_BATCH_SECONDS = 5.0
SLOW_STREAK = 3
MIN_LONG_SECONDS = 180.0
SMOKE_TARGET_SECONDS = 60.0
LONG_TARGET_SECONDS = 600.0
GATES_REMAINING_OPEN = (
    "approved labeled holdout before any recall, precision, or false-positive claim",
    "inference p95 below 200 ms at an agreed declared load",
    "unexplained loss within an agreed declared capacity",
    "agreed RPO/RTO and retention",
    "pilot authorization",
    "production deploy",
    "FEATURE_VERSION still unset, so a default production process stays unready",
    "fixture checkpoint is not production-ready",
    "provisional fixture rate is not a declared capacity",
)


def port_in_use(port: int) -> bool:
    """Return whether 127.0.0.1:port accepts a bind. A refused port is treated as busy."""
    if port in REFUSED_PORTS:
        return True
    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    try:
        sock.bind(("127.0.0.1", port))
    except OSError:
        return True
    finally:
        sock.close()
    return False


def choose_ports(busy: set[int]) -> tuple[int, int]:
    """Pick a loopback Redis/Postgres pair. Prefer 16379 and 15432 when both are free."""
    for redis_port, postgres_port in PORT_CANDIDATES:
        if redis_port in REFUSED_PORTS or postgres_port in REFUSED_PORTS:
            raise RuntimeError("port candidate includes a refused host port")
        if redis_port in busy or postgres_port in busy:
            continue
        return redis_port, postgres_port
    raise RuntimeError("no free loopback ports for ephemeral redis and postgres")


def expected_queue_drops(unique_records: int, max_queue_size: int) -> int:
    """Drops after exact duplicate lines collapse. Duplicates do not take a queue slot."""
    if unique_records < 1:
        raise RuntimeError("unique_records must be positive")
    if max_queue_size < 1:
        raise RuntimeError("max_queue_size must be positive")
    return max(0, unique_records - max_queue_size)


def publisher_identity(sample: Mapping[str, int]) -> None:
    """Source records partition into accepts, rejects, and publisher duplicates.

    Accepts include queued events and queue drops. Adding drops on top of
    accepts would count a dropped record twice.
    """
    source = int(sample["source"])
    accepts = int(sample["accepts"])
    rejects = int(sample["rejected"])
    dedup = int(sample["publisher_deduplicated"])
    drops = int(sample["dropped"])
    queued = int(sample["queue_accepts"])
    backpressure = int(sample["backpressure"])
    if source != accepts + rejects + dedup:
        raise RuntimeError(
            f"source {source} != accepts {accepts} + rejects {rejects} + dedup {dedup}"
        )
    if accepts != queued + drops:
        raise RuntimeError(f"accepts {accepts} != queued {queued} + drops {drops}")
    if drops != backpressure:
        raise RuntimeError(f"drops {drops} != backpressure {backpressure}")
    unexplained = source - (accepts + rejects + dedup)
    if unexplained != 0:
        raise RuntimeError(f"unexplained publisher loss {unexplained}")


def latency_climbed(per_event_p95_seconds: float, baseline_per_event_p95_seconds: float) -> bool:
    """Observation rule for the ramp. This does not close the latency gate."""
    if baseline_per_event_p95_seconds <= 0:
        raise RuntimeError("baseline per-event p95 must be positive")
    threshold = max(
        baseline_per_event_p95_seconds * CLIMB_MULTIPLE,
        baseline_per_event_p95_seconds + CLIMB_ABSOLUTE_SECONDS,
    )
    return per_event_p95_seconds > threshold


def judge_candidate(
    *,
    name: str,
    source_records_per_second: float,
    drops: int,
    pending: int,
    per_event_p95_seconds: float,
    baseline_per_event_p95_seconds: float | None,
) -> dict[str, Any]:
    """A candidate is sustainable when it does not drop, leave pending, or climb."""
    if baseline_per_event_p95_seconds is None:
        climbed = False
        threshold = None
    else:
        climbed = latency_climbed(per_event_p95_seconds, baseline_per_event_p95_seconds)
        threshold = max(
            baseline_per_event_p95_seconds * CLIMB_MULTIPLE,
            baseline_per_event_p95_seconds + CLIMB_ABSOLUTE_SECONDS,
        )
    sustainable = drops == 0 and pending == 0 and not climbed
    return {
        "name": name,
        "source_records_per_second": source_records_per_second,
        "drops": drops,
        "pending": pending,
        "per_event_full_path_p95_seconds": per_event_p95_seconds,
        "climb_threshold_seconds": threshold,
        "latency_climbed": climbed,
        "sustainable": sustainable,
        "provisional": True,
        "declared_capacity": False,
    }


def maximum_sustainable(candidates: Sequence[Mapping[str, Any]]) -> dict[str, Any]:
    """Highest observed sustainable rate. None when every candidate climbed or dropped."""
    sustainable = [item for item in candidates if item["sustainable"]]
    if not sustainable:
        return {
            "maximum_sustainable_rate_source_records_per_second": None,
            "candidate": None,
            "provisional": True,
            "declared_capacity": False,
            "note": "No candidate stayed free of drops, pending entries, and latency climb.",
        }
    best = max(
        sustainable,
        key=lambda item: (float(item["source_records_per_second"]), str(item["name"])),
    )
    return {
        "maximum_sustainable_rate_source_records_per_second": best["source_records_per_second"],
        "candidate": best["name"],
        "drops": best["drops"],
        "pending": best["pending"],
        "per_event_full_path_p95_seconds": best["per_event_full_path_p95_seconds"],
        "provisional": True,
        "declared_capacity": False,
        "note": (
            "Highest source-record rate among candidates with zero drops, zero pending, "
            "and no per-event latency climb against the smoke baseline. Provisional. "
            "Not an agreed capacity."
        ),
    }


def first_ramp_event(steps: Sequence[Mapping[str, Any]], key: str) -> dict[str, Any] | None:
    for index, step in enumerate(steps):
        if not step[key]:
            continue
        return {
            "step_index": index,
            "offered_unique_records": step["offered_unique_records"],
            "max_queue_size": step["max_queue_size"],
            "source_records_per_second": step["input_rate_source_records_per_second"],
            "queued_records_per_second": step["queued_records_per_second"],
            "drops": step["drops"],
            "pending": step["pending"],
            "per_event_full_path_p95_ms": step["per_event_full_path_ms"]["p95_ms"],
            "full_path_p95_ms": step["full_path_ms"]["p95_ms"],
            "sample_count": step["sample_count"],
        }
    return None


def render_compose(redis_port: int, postgres_port: int) -> str:
    if redis_port in REFUSED_PORTS or postgres_port in REFUSED_PORTS:
        raise RuntimeError("refusing to publish a denied host port")
    return "\n".join(
        [
            "services:",
            "  redis:",
            "    image: redis:7-alpine",
            f"    container_name: {REDIS_CONTAINER}",
            "    ports:",
            f'      - "127.0.0.1:{redis_port}:6379"',
            "  postgres:",
            "    image: postgres:17-alpine",
            f"    container_name: {POSTGRES_CONTAINER}",
            "    environment:",
            "      POSTGRES_USER: sentinel",
            "      POSTGRES_HOST_AUTH_METHOD: trust",
            "      POSTGRES_DB: sentinel_durable",
            "    ports:",
            f'      - "127.0.0.1:{postgres_port}:5432"',
            "",
        ]
    )


def write_sustained_batch(destination: Path, batch_index: int) -> None:
    """Two records on one 5-tuple, one on another, and one exact duplicate line."""
    header, base = _source_record(FLOW)
    if header.get("input_class") != "synthetic_fixture":
        raise ValueError("source fixture input_class must be synthetic_fixture")
    written = dict(header)
    written["fixture_id"] = "qual-stability-sustained"
    written["sensor_id"] = SENSOR
    written["input_class"] = "synthetic_fixture"
    origin = Decimal(str(base["event_timestamp"]))
    primary = int(base["dst_port"])
    other = primary + 1 if primary < 65535 else primary - 1
    step = batch_index * 4
    first = _copy_record(
        base,
        record_id=f"qual-stability-{batch_index}-a-1",
        event_timestamp=_offset_timestamp(origin, step),
        dst_port=primary,
    )
    second = _copy_record(
        base,
        record_id=f"qual-stability-{batch_index}-a-2",
        event_timestamp=_offset_timestamp(origin, step + 1),
        dst_port=primary,
    )
    third = _copy_record(
        base,
        record_id=f"qual-stability-{batch_index}-b-1",
        event_timestamp=_offset_timestamp(origin, step + 2),
        dst_port=other,
    )
    _write_jsonl(destination, written, [first, second, third, dict(first)])


def write_load_batch(destination: Path, batch_index: int, unique_records: int) -> None:
    """Unique synthetic records plus one exact duplicate of the first line."""
    if unique_records < 1:
        raise ValueError("unique_records must be at least 1")
    header, base = _source_record(FLOW)
    if header.get("input_class") != "synthetic_fixture":
        raise ValueError("source fixture input_class must be synthetic_fixture")
    written = dict(header)
    written["fixture_id"] = "qual-stability-load"
    written["sensor_id"] = SENSOR
    written["input_class"] = "synthetic_fixture"
    origin = Decimal(str(base["event_timestamp"]))
    primary = int(base["dst_port"])
    records: list[dict[str, Any]] = []
    step = batch_index * (unique_records + 2)
    for index in range(unique_records):
        port = (primary + index - 1) % 65535 + 1
        records.append(
            _copy_record(
                base,
                record_id=f"qual-stability-load-{batch_index}-{index}",
                event_timestamp=_offset_timestamp(origin, step + index),
                dst_port=port,
            )
        )
    records.append(dict(records[0]))
    _write_jsonl(destination, written, records)


def _write_jsonl(
    destination: Path, header: Mapping[str, Any], records: list[dict[str, Any]]
) -> None:
    lines = [json.dumps(dict(header), separators=(",", ":"))]
    lines.extend(json.dumps(record, separators=(",", ":"), sort_keys=True) for record in records)
    destination.write_text("\n".join(lines) + "\n", encoding="utf-8")


def flows_for_ids(
    orchestrator: ReleaseOrchestrator, message_ids: list[str]
) -> list[dict[str, Any]]:
    client = orchestrator.buffer.redis_client
    if client is None:
        raise RuntimeError("redis client is not connected")
    stream = orchestrator.buffer.stream_name
    flows: list[dict[str, Any]] = []
    for message_id in message_ids:
        rows: Any = client.xrange(stream, message_id, message_id)
        if len(rows) != 1:
            raise RuntimeError("redis is missing a stream id from this batch")
        _stream_id, fields = rows[0]
        decoded = {_decode(key): _decode(value) for key, value in dict(fields).items()}
        raw = decoded.get("event_json")
        if not isinstance(raw, str):
            raise RuntimeError("durable stream entry is missing event_json")
        event = json.loads(raw)
        if not isinstance(event, dict):
            raise RuntimeError("event_json is not an object")
        raw_size = event.get("packet_size")
        size = int(raw_size) if raw_size is not None else 0
        flows.append(
            {
                "src_ip": str(event["src_ip"]),
                "dst_ip": str(event["dst_ip"]),
                "src_port": int(event["src_port"]),
                "dst_port": int(event["dst_port"]),
                "protocol": int(event["protocol"]),
                "timestamp": float(event["event_timestamp"]),
                "packet_size": size,
                "size": size,
                "event_id": str(event["event_id"]),
            }
        )
    return flows


def assert_service_unready(service: Any) -> None:
    if service.production_ready:
        raise RuntimeError("fixture path refuses a production-ready checkpoint")
    if FEATURE_VERSION is not None:
        raise RuntimeError("FEATURE_VERSION must stay unset")
    if service.readiness_reason != "checkpoint_demo_only":
        raise RuntimeError("fixture checkpoint readiness_reason is not checkpoint_demo_only")
    if str(service.device) != "cpu":
        raise RuntimeError("fixture device is not cpu")


def score_batch(
    orchestrator: ReleaseOrchestrator,
    service: Any,
    fixture: Path,
    *,
    max_queue_size: int,
    republish_first: bool,
) -> dict[str, Any]:
    """Normalize, publish, score, commit, and ACK one fixture file. Does not flush."""
    assert_service_unready(service)
    rows_before = orchestrator.event_count()
    started = time.perf_counter()
    snapshot = orchestrator.normalize(fixture, max_queue_size=max_queue_size)
    events = list(snapshot["events"])
    if not events:
        raise RuntimeError("fixture normalized to zero queued events")
    orchestrator.record_upstream(snapshot)
    message_ids = list(orchestrator.publish_events(events))
    if republish_first:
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
    messages = len(message_ids)
    full_path = finished - started
    sample = {
        "source": int(counters["source_records_seen"]),
        "accepts": int(counters["accepts"]),
        "rejected": int(counters["rejects"]),
        "publisher_deduplicated": int(counters["duplicates_collapsed"]),
        "dropped": int(counters["drops"]),
        "backpressure": int(counters["backpressure"]),
        "queue_accepts": int(counters["queue_accepts"]),
        "normalized_events": len(events),
        "redis_messages": messages,
        "committed": committed,
        "durable_deduplicated": duplicated,
        "rows": orchestrator.event_count() - rows_before,
        "acked": acked,
        "pending": orchestrator.pending_count(),
        "model_calls": gate.model_calls,
        "full_path_seconds": full_path,
        "inference_seconds": float(gate.inference_seconds),
        "queue_lag_seconds": finished - published,
        "per_event_full_path_seconds": full_path / messages,
        "production_ready": bool(service.production_ready),
    }
    publisher_identity(sample)
    if sample["production_ready"]:
        raise RuntimeError("batch observed a production-ready checkpoint")
    if sample["pending"] != 0:
        raise RuntimeError("batch left pending entries")
    if sample["acked"] != sample["redis_messages"]:
        raise RuntimeError("acked count does not match redis messages")
    if sample["rows"] != sample["queue_accepts"]:
        raise RuntimeError("durable rows do not match queued events")
    if sample["committed"] != sample["rows"]:
        raise RuntimeError("committed outcomes do not match durable rows")
    expected_dup = 1 if republish_first else 0
    if sample["durable_deduplicated"] != expected_dup:
        raise RuntimeError("durable duplicate count does not match the republish")
    extra = 1 if republish_first else 0
    if sample["redis_messages"] != sample["normalized_events"] + extra:
        raise RuntimeError("redis messages do not match queued events plus republish")
    return sample


def assert_sustained_batch(sample: Mapping[str, int]) -> None:
    if int(sample["dropped"]) != 0:
        raise RuntimeError("sustained batch dropped records")
    if int(sample["publisher_deduplicated"]) != 1:
        raise RuntimeError("sustained batch did not collapse exactly one publisher duplicate")
    if int(sample["source"]) != 4:
        raise RuntimeError("sustained batch did not see 4 source records")


def assert_load_batch(sample: Mapping[str, int], unique_records: int) -> None:
    drops = expected_queue_drops(unique_records, RAMP_MAX_QUEUE)
    if int(sample["dropped"]) != drops:
        raise RuntimeError(
            f"load batch drops {sample['dropped']} != expected {drops} for {unique_records}"
        )
    if int(sample["publisher_deduplicated"]) != 1:
        raise RuntimeError("load batch did not collapse exactly one publisher duplicate")
    if int(sample["source"]) != unique_records + 1:
        raise RuntimeError(
            "load batch source count does not match unique records plus one duplicate"
        )
    if int(sample["queue_accepts"]) != min(unique_records, RAMP_MAX_QUEUE):
        raise RuntimeError("load batch queue accepts do not match the queue bound")


def summarize_window(
    samples: Sequence[Mapping[str, Any]],
    *,
    duration: float,
    window_start: datetime,
    window_end: datetime,
    rows_before: int,
    rows_after: int,
    pending: int,
    target_seconds: float,
    stopped_early: bool,
    stopped_early_reason: str | None,
    workload: str,
) -> dict[str, Any]:
    if not samples:
        raise RuntimeError("window produced no batches")
    if duration <= 0:
        raise RuntimeError("window duration must be positive")
    full = [float(item["full_path_seconds"]) for item in samples]
    infer = [float(item["inference_seconds"]) for item in samples]
    lag = [float(item["queue_lag_seconds"]) for item in samples]
    per_event = [float(item["per_event_full_path_seconds"]) for item in samples]

    def total(key: str) -> int:
        return sum(int(item[key]) for item in samples)

    rows = total("rows")
    if rows != rows_after - rows_before:
        raise RuntimeError(
            f"summed rows {rows} do not match table delta {rows_after - rows_before}"
        )
    per_event_p95 = p95(per_event)
    return {
        "label": "PROVISIONAL",
        "fixture": True,
        "production_ready": False,
        "production_validation": False,
        "detection_quality_result": False,
        "score_class": "demo",
        "declared_load": None,
        "declared_load_agreed": False,
        "declared_capacity_agreed": False,
        "latency_gate": "open",
        "capacity_gate": "open",
        "workload": workload,
        "pacing": "unpaced",
        "reset_between_batches": False,
        "sample_count": len(samples),
        "target_seconds": target_seconds,
        "duration_seconds": round(duration, 6),
        "duration_seconds_meets_target": (not stopped_early) and duration >= target_seconds,
        "stopped_early": stopped_early,
        "stopped_early_reason": stopped_early_reason,
        "window_start": stamp(window_start),
        "window_end": stamp(window_end),
        "input_rate_source_records_per_second": rate(total("source"), duration),
        "achieved_ack_per_second": rate(total("acked"), duration),
        "achieved_durable_rows_per_second": rate(rows, duration),
        "achieved_model_calls_per_second": rate(total("model_calls"), duration),
        "inference_ms": series_ms(infer),
        "full_path_ms": series_ms(full),
        "queue_lag_ms": series_ms(lag),
        "per_event_full_path_ms": series_ms(per_event),
        "per_event_full_path_p95_seconds": per_event_p95,
        "percentile_method": PERCENTILE_METHOD,
        "per_event_definition": (
            "Full path of one batch divided by Redis messages in that batch, "
            "including the republished duplicate. The percentile is over batches."
        ),
        "full_path_definition": (
            "Wall clock from the start of normalization until DurableConsumer.poll returns."
        ),
        "counts": {
            "source_records_seen": total("source"),
            "accepted": total("accepts"),
            "rejected": total("rejected"),
            "publisher_deduplicated": total("publisher_deduplicated"),
            "durable_deduplicated": total("durable_deduplicated"),
            "dropped": total("dropped"),
            "backpressure": total("backpressure"),
            "queue_accepts": total("queue_accepts"),
            "pending": pending,
            "postgresql_rows": rows,
            "acked": total("acked"),
            "model_calls": total("model_calls"),
        },
        "rows_before_window_including_warmup": rows_before,
        "rows_after_window": rows_after,
        "pending_at_end": pending,
    }


def run_sustained(
    orchestrator: ReleaseOrchestrator,
    service: Any,
    fixture: Path,
    *,
    seconds: float,
    warmup_seconds: float,
    batch_index: list[int],
    stop_if_degraded: bool,
    phase: str,
) -> dict[str, Any]:
    def one(keep: bool, samples: list[dict[str, Any]]) -> dict[str, Any]:
        write_sustained_batch(fixture, batch_index[0])
        batch_index[0] += 1
        sample = score_batch(
            orchestrator,
            service,
            fixture,
            max_queue_size=1000,
            republish_first=True,
        )
        assert_sustained_batch(sample)
        if keep:
            samples.append(sample)
        return sample

    print(f"{phase} warmup target {warmup_seconds}s", flush=True)
    warmup_started = time.perf_counter()
    warmup_batches = 0
    while time.perf_counter() - warmup_started < warmup_seconds:
        one(False, [])
        warmup_batches += 1
    rows_before = orchestrator.event_count()
    samples: list[dict[str, Any]] = []
    slow_streak = 0
    stopped_early = False
    reason: str | None = None
    window_start = datetime.now().astimezone()
    started = time.perf_counter()
    next_report = 30.0
    print(f"{phase} measured target {seconds}s", flush=True)
    while True:
        sample = one(True, samples)
        elapsed = time.perf_counter() - started
        if sample["full_path_seconds"] >= SLOW_BATCH_SECONDS:
            slow_streak += 1
        else:
            slow_streak = 0
        if stop_if_degraded and elapsed >= MIN_LONG_SECONDS and slow_streak >= SLOW_STREAK:
            stopped_early = True
            reason = (
                "Three consecutive sustained batches each took at least 5 seconds "
                "after 180 seconds had elapsed, so the run stopped before the "
                "600 second target."
            )
            print(f"{phase} stopped early at {elapsed:.1f}s", flush=True)
            break
        if elapsed >= seconds:
            break
        if elapsed >= next_report:
            print(
                f"{phase} elapsed={elapsed:.1f}s batches={len(samples)} "
                f"last_full_path_ms={sample['full_path_seconds'] * 1000:.1f}",
                flush=True,
            )
            next_report += 30.0
    duration = time.perf_counter() - started
    if stop_if_degraded and duration < MIN_LONG_SECONDS:
        raise RuntimeError("long window ended before 180 seconds")
    pending = orchestrator.pending_count()
    summary = summarize_window(
        samples,
        duration=duration,
        window_start=window_start,
        window_end=datetime.now().astimezone(),
        rows_before=rows_before,
        rows_after=orchestrator.event_count(),
        pending=pending,
        target_seconds=seconds,
        stopped_early=stopped_early,
        stopped_early_reason=reason,
        workload=(
            "Unpaced repeated synthetic fixture derived from "
            "tests/fixtures/release/flow_replay.jsonl. Each batch has two "
            "records on one 5-tuple, one record on another 5-tuple, and one "
            "exact publisher duplicate of the first line. The first normalized "
            "event is published to Redis again. Record ids and timestamps are "
            "unique per batch. Redis and PostgreSQL are not flushed inside the "
            "window. Warm-up batches are excluded from the measured counts."
        ),
    )
    summary["warmup_batches_discarded"] = warmup_batches
    summary["warmup_seconds"] = round(warmup_seconds, 6)
    print(
        f"{phase} batches={summary['sample_count']} seconds={summary['duration_seconds']} "
        f"source_per_s={summary['input_rate_source_records_per_second']} "
        f"full_path_p95_ms={summary['full_path_ms']['p95_ms']}",
        flush=True,
    )
    return summary


RAMP_FIT_SECONDS = 15.0


def run_ramp(
    orchestrator: ReleaseOrchestrator,
    service: Any,
    fixture: Path,
    *,
    batch_index: list[int],
    baseline_per_event_p95_seconds: float,
) -> dict[str, Any]:
    steps: list[dict[str, Any]] = []
    for unique in OFFERED_UNIQUE:
        reset_stores(orchestrator)
        samples: list[dict[str, Any]] = []
        started_wall = datetime.now().astimezone()
        started = time.perf_counter()
        while len(samples) < 400:
            write_load_batch(fixture, batch_index[0], unique)
            batch_index[0] += 1
            sample = score_batch(
                orchestrator,
                service,
                fixture,
                max_queue_size=RAMP_MAX_QUEUE,
                republish_first=True,
            )
            assert_load_batch(sample, unique)
            samples.append(sample)
            if unique > RAMP_MAX_QUEUE:
                break
            if time.perf_counter() - started >= RAMP_FIT_SECONDS:
                break
        duration = time.perf_counter() - started
        pending = orchestrator.pending_count()
        per_event = [float(item["per_event_full_path_seconds"]) for item in samples]
        full = [float(item["full_path_seconds"]) for item in samples]
        infer = [float(item["inference_seconds"]) for item in samples]
        source = sum(int(item["source"]) for item in samples)
        drops = sum(int(item["dropped"]) for item in samples)
        queued = sum(int(item["queue_accepts"]) for item in samples)
        per_event_p95 = p95(per_event)
        climbed = latency_climbed(per_event_p95, baseline_per_event_p95_seconds)
        step = {
            "offered_unique_records": unique,
            "publisher_duplicate_lines": 1,
            "max_queue_size": RAMP_MAX_QUEUE,
            "expected_drops_per_batch": expected_queue_drops(unique, RAMP_MAX_QUEUE),
            "sample_count": len(samples),
            "duration_seconds": round(duration, 6),
            "window_start": stamp(started_wall),
            "window_end": stamp(),
            "input_rate_source_records_per_second": rate(source, duration),
            "queued_records_per_second": rate(queued, duration),
            "step_policy": (
                "one batch, to observe drops"
                if unique > RAMP_MAX_QUEUE
                else "repeat until 15 seconds, while the offer fits in the queue"
            ),
            "drops": drops,
            "backpressure": sum(int(item["backpressure"]) for item in samples),
            "queue_accepts": sum(int(item["queue_accepts"]) for item in samples),
            "publisher_deduplicated": sum(int(item["publisher_deduplicated"]) for item in samples),
            "durable_deduplicated": sum(int(item["durable_deduplicated"]) for item in samples),
            "pending": pending,
            "full_path_ms": series_ms(full),
            "inference_ms": series_ms(infer),
            "per_event_full_path_ms": series_ms(per_event),
            "per_event_full_path_p95_seconds": per_event_p95,
            "latency_climbed": climbed,
            "drops_observed": drops > 0,
            "sustainable": drops == 0 and pending == 0 and not climbed,
            "production_ready": False,
            "detection_quality_result": False,
        }
        steps.append(step)
        print(
            f"ramp unique={unique} seconds={step['duration_seconds']} "
            f"source_per_s={step['input_rate_source_records_per_second']} "
            f"drops={drops} per_event_p95_ms={step['per_event_full_path_ms']['p95_ms']} "
            f"climbed={climbed}",
            flush=True,
        )
    if not any(step["drops_observed"] or step["latency_climbed"] for step in steps):
        raise RuntimeError("load ramp did not reach drops or a latency climb")
    return {
        "label": "PROVISIONAL",
        "fixture": True,
        "production_ready": False,
        "detection_quality_result": False,
        "declared_capacity": False,
        "capacity_gate": "open",
        "latency_gate": "open",
        "max_queue_size": RAMP_MAX_QUEUE,
        "offered_unique_records": list(OFFERED_UNIQUE),
        "climb_rule": (
            "A step climbs when its per-event full-path p95 exceeds the smoke "
            "per-event p95 by 2x, and also exceeds that baseline by at least "
            "5 ms. Batch p95 is recorded separately because a larger batch is "
            "a longer batch. This rule is an observation. It is not the release "
            "gate 'below 200 ms at declared load'."
        ),
        "fit_window_seconds": RAMP_FIT_SECONDS,
        "source_rate_on_dropping_steps_includes_dropped_records": True,
        "baseline": "smoke per-event full-path p95",
        "baseline_per_event_p95_seconds": baseline_per_event_p95_seconds,
        "steps": steps,
        "drops_started": first_ramp_event(steps, "drops_observed"),
        "latency_climb_started": first_ramp_event(steps, "latency_climbed"),
    }


def run_overload(orchestrator: ReleaseOrchestrator, service: Any) -> dict[str, Any]:
    """Force queue drops on the overload fixture. This does not score quality."""
    assert_service_unready(service)
    reset_stores(orchestrator)
    snapshot = orchestrator.normalize(OVERLOAD, max_queue_size=1)
    report = overload_report(snapshot, next(iter(snapshot["counters"])))
    unexplained = snapshot["unexplained_loss"][report["sensor_id"]]
    if report["source_records_seen"] != 3 or report["drops"] != 2 or report["backpressure"] != 2:
        raise RuntimeError("overload fixture counters did not match the 3-record queue of 1")
    if report["queue_accepts"] != 1 or unexplained != 0:
        raise RuntimeError(
            "overload fixture did not keep one queued event and zero unexplained loss"
        )
    if report["capacity_gate"] != "not_measured" or report["latency_gate"] != "not_measured":
        raise RuntimeError("overload report measured a gate")
    orchestrator.record_upstream(snapshot)
    events = list(snapshot["events"])
    if len(events) != 1:
        raise RuntimeError("overload queue did not retain exactly one event")
    message_ids = list(orchestrator.publish_events(events))
    flows = flows_for_ids(orchestrator, message_ids)
    gate = _InferBeforeCommit(orchestrator.store, service, flows)
    hook = service.model.register_forward_hook(gate.count_forward)
    orchestrator.store = gate
    try:
        outcomes = orchestrator.consume(count=len(message_ids))
    finally:
        hook.remove()
        orchestrator.store = gate.inner
    rows = orchestrator.event_count()
    ledger = orchestrator.counts(str(report["sensor_id"]))
    if rows != 1:
        raise RuntimeError("overload path committed a dropped record or missed the queued record")
    if ledger["queue_drops"] != 2:
        raise RuntimeError("durable ledger queue_drops did not match the publisher drops")
    if not checkpoints_consistent(ledger):
        raise RuntimeError("overload ledger checkpoints are not consistent")
    if any(item.disposition == "duplicate" for item in outcomes):
        raise RuntimeError("overload fixture was treated as a duplicate")
    assert_service_unready(service)
    return {
        "label": "PROVISIONAL",
        "fixture": True,
        "fixture_source": "tests/fixtures/release/overload.jsonl",
        "production_ready": False,
        "detection_quality_result": False,
        "score_recorded": False,
        "max_queue_size": 1,
        "sensor_id": report["sensor_id"],
        "source_records_seen": report["source_records_seen"],
        "queue_accepts": report["queue_accepts"],
        "drops": report["drops"],
        "backpressure": report["backpressure"],
        "unexplained_loss": unexplained,
        "drops_equal_backpressure": report["drops"] == report["backpressure"],
        "durable_rows": rows,
        "durable_queue_drops": ledger["queue_drops"],
        "durable_ledger": ledger,
        "checkpoints_consistent": checkpoints_consistent(ledger),
        "capacity_gate": "not_measured",
        "latency_gate": "not_measured",
        "declared_load": None,
        "declared_capacity": None,
        "official_capacity_gate": "open",
        "note": (
            "Queue-full counters on the synthetic overload fixture. "
            "This is not a capacity measurement and not detection quality."
        ),
    }


def run_duplicate_probe(
    orchestrator: ReleaseOrchestrator,
    service: Any,
    fixture: Path,
    batch_index: list[int],
) -> dict[str, Any]:
    reset_stores(orchestrator)
    write_sustained_batch(fixture, batch_index[0])
    batch_index[0] += 1
    sample = score_batch(
        orchestrator,
        service,
        fixture,
        max_queue_size=1000,
        republish_first=True,
    )
    assert_sustained_batch(sample)
    identities = orchestrator.store.conn.execute(
        "SELECT count(*) AS rows, count(DISTINCT event_id) AS identities FROM durable_events"
    ).fetchone()
    if identities is None:
        raise RuntimeError("duplicate probe count returned no row")
    rows = int(identities["rows"])
    distinct = int(identities["identities"])
    if rows != 3 or distinct != 3:
        raise RuntimeError("duplicate probe did not keep three distinct durable rows")
    if sample["durable_deduplicated"] != 1 or sample["publisher_deduplicated"] != 1:
        raise RuntimeError("duplicate probe missed a publisher or durable duplicate")
    return {
        "label": "PROVISIONAL",
        "fixture": True,
        "production_ready": False,
        "detection_quality_result": False,
        "publisher_duplicate_collapsed": True,
        "publisher_deduplicated": sample["publisher_deduplicated"],
        "durable_redelivery_disposition": "duplicate",
        "durable_deduplicated": sample["durable_deduplicated"],
        "durable_rows": rows,
        "distinct_event_ids": distinct,
        "observed_extra_durable_rows": rows - distinct,
        "source_records_seen": sample["source"],
        "queue_accepts": sample["queue_accepts"],
        "redis_messages": sample["redis_messages"],
        "dropped": sample["dropped"],
        "note": (
            "One exact duplicate line collapses in the publisher. "
            "Publishing the first event to Redis a second time commits once "
            "and acknowledges the redelivery as a duplicate."
        ),
    }


def readiness_snapshot(service: Any, phase: str) -> dict[str, Any]:
    assert_service_unready(service)
    return {
        "phase": phase,
        "production_ready": False,
        "readiness_reason": "checkpoint_demo_only",
        "feature_version": FEATURE_VERSION,
        "feature_version_unset": True,
        "device": "cpu",
    }


def assemble_report(
    *,
    smoke: Mapping[str, Any],
    sustained: Mapping[str, Any] | None,
    sustained_skipped: bool,
    ramp: Mapping[str, Any],
    overload: Mapping[str, Any],
    duplicates: Mapping[str, Any],
    readiness: Sequence[Mapping[str, Any]],
    candidates: Sequence[Mapping[str, Any]],
    services: Mapping[str, Any],
    model: Mapping[str, Any],
    observed_hardware: Mapping[str, Any],
    head_sha: str,
    origin_sha: str,
    branch: str,
) -> dict[str, Any]:
    if origin_sha != EXPECTED_ORIGIN_MAIN:
        raise RuntimeError("origin/main moved")
    if branch != BRANCH:
        raise RuntimeError("evidence branch is not qual/stability")
    if sustained is None and not sustained_skipped:
        raise RuntimeError("sustained window is missing")
    for name, section in (
        ("smoke", smoke),
        ("ramp", ramp),
        ("overload", overload),
        ("duplicates", duplicates),
    ):
        if section.get("production_ready") is True:
            raise RuntimeError(f"{name} marked production_ready")
        if section.get("detection_quality_result") is True:
            raise RuntimeError(f"{name} recorded a detection-quality result")
    if sustained is not None and sustained.get("production_ready") is True:
        raise RuntimeError("sustained window marked production_ready")
    if not readiness:
        raise RuntimeError("readiness snapshots are missing")
    for snap in readiness:
        if snap.get("production_ready") is not False:
            raise RuntimeError("readiness snapshot is production ready")
        if snap.get("readiness_reason") != "checkpoint_demo_only":
            raise RuntimeError("readiness snapshot is not the demo checkpoint")
        if snap.get("feature_version_unset") is not True:
            raise RuntimeError("FEATURE_VERSION changed")
    sustainable = maximum_sustainable(candidates)
    report = {
        "schema_version": "sentinel.evidence.v1",
        "record_type": "provisional_stability",
        "label": "PROVISIONAL",
        "recorded_at": stamp(),
        "fixture": True,
        "production_validation": False,
        "fixture_results_are_production_validation": False,
        "fixture_results_are_detection_quality": False,
        "production_ready": False,
        "checkpoint_label": "fixture",
        "score_class": "demo",
        "readiness_reason": "checkpoint_demo_only",
        "feature_version": None,
        "feature_version_stays_unset": True,
        "detection_quality_result": False,
        "detection_quality": detection_quality(),
        "input_class": "synthetic_fixture",
        "fixture_source": "tests/fixtures/release/flow_replay.jsonl",
        "overload_fixture_source": "tests/fixtures/release/overload.jsonl",
        "measured_code_sha": head_sha,
        "head_sha_at_run": head_sha,
        "harness_uncommitted_at_run": True,
        "measured_code_note": (
            "HEAD when the run started, before this evidence file was committed. "
            "The harness was in the worktree and is committed with this evidence."
        ),
        "local_branch": branch,
        "origin_main_sha": origin_sha,
        "origin_main_moved": False,
        "pushed": False,
        "pull_request_opened": False,
        "deployed": False,
        "capture_live": False,
        "dataset_downloaded": False,
        "repo_compose_up": False,
        "hardware": dict(observed_hardware),
        "model": dict(model),
        "services": dict(services),
        "smoke": dict(smoke),
        "sustained": None if sustained is None else dict(sustained),
        "sustained_skipped": sustained_skipped,
        "load_ramp": dict(ramp),
        "sustainable_candidates": [dict(item) for item in candidates],
        "maximum_sustainable": sustainable,
        "overload": dict(overload),
        "duplicates": dict(duplicates),
        "readiness_snapshots": [dict(item) for item in readiness],
        "official_gates": open_gates(),
        "official_gates_closed": [],
        "gates_remaining_open": list(GATES_REMAINING_OPEN),
    }
    if set(report["official_gates"].values()) != {"open"}:
        raise RuntimeError("a gate was closed")
    if report["official_gates_closed"]:
        raise RuntimeError("official_gates_closed is not empty")
    return report


def write_json(path: Path, payload: Mapping[str, Any], *, portable: bool) -> None:
    text = json.dumps(payload, indent=2, sort_keys=True) + "\n"
    if portable:
        assert_no_local_paths(text)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding="utf-8")


def _run(args: list[str], *, timeout: float = 120) -> subprocess.CompletedProcess[str]:
    completed = subprocess.run(args, capture_output=True, text=True, timeout=timeout)
    if completed.returncode != 0:
        if completed.stderr:
            print(completed.stderr, file=sys.stderr, flush=True)
        raise RuntimeError("docker command failed")
    return completed


def compose(compose_file: Path, *args: str, timeout: float = 180) -> None:
    _run(
        ["docker", "compose", "-p", COMPOSE_PROJECT, "-f", str(compose_file), *args],
        timeout=timeout,
    )


def wait_loopback(redis_port: int, postgres_port: int, timeout: float = 30) -> None:
    """Wait until host loopback accepts Redis and PostgreSQL, not only in-container probes."""
    if redis_port in REFUSED_PORTS or postgres_port in REFUSED_PORTS:
        raise RuntimeError("refusing to probe a denied host port")
    deadline = time.perf_counter() + timeout
    redis_ok = False
    postgres_ok = False
    while time.perf_counter() < deadline:
        if not redis_ok:
            client = redis.Redis(
                host="127.0.0.1",
                port=redis_port,
                socket_connect_timeout=2,
                socket_timeout=2,
            )
            try:
                redis_ok = bool(client.ping())
            except RedisError:
                redis_ok = False
            finally:
                client.close()
        if not postgres_ok:
            try:
                conn = psycopg.connect(
                    database_url(postgres_port),
                    autocommit=True,
                    connect_timeout=3,
                )
            except psycopg.Error:
                postgres_ok = False
            else:
                conn.close()
                postgres_ok = True
        if redis_ok and postgres_ok:
            return
        time.sleep(0.3)
    raise RuntimeError("loopback redis or postgres did not accept a connection")


def start_services(directory: Path) -> dict[str, Any]:
    busy = {port for pair in PORT_CANDIDATES for port in pair if port_in_use(port)}
    ordered = [pair for pair in PORT_CANDIDATES if pair[0] not in busy and pair[1] not in busy]
    if not ordered:
        raise RuntimeError("no free loopback ports for ephemeral redis and postgres")
    compose_file = directory / "compose.yml"
    last_failure = "docker compose up failed"
    for redis_port, postgres_port in ordered:
        compose_file.write_text(render_compose(redis_port, postgres_port), encoding="utf-8")
        try:
            compose(compose_file, "down", "-v", timeout=120)
            compose(compose_file, "up", "-d", "--pull", "never", timeout=180)
        except RuntimeError as exc:
            last_failure = str(exc)
            try:
                compose(compose_file, "down", "-v", timeout=120)
            except RuntimeError:
                pass
            continue
        try:
            wait_ready(REDIS_CONTAINER, "redis-cli", "ping")
            wait_ready(POSTGRES_CONTAINER, "pg_isready", "-U", "sentinel", "-d", "sentinel_durable")
            wait_loopback(redis_port, postgres_port)
            bindings = {
                "redis": host_bindings(REDIS_CONTAINER),
                "postgres": host_bindings(POSTGRES_CONTAINER),
            }
        except Exception:
            try:
                compose(compose_file, "down", "-v", timeout=120)
            except RuntimeError:
                pass
            raise
        print(
            f"services up redis={redis_port} postgres={postgres_port}",
            flush=True,
        )
        return {
            "compose_file": compose_file,
            "redis_port": redis_port,
            "postgres_port": postgres_port,
            "bindings": bindings,
        }
    raise RuntimeError(last_failure)


def stop_services(compose_file: Path | None) -> bool:
    if compose_file is None:
        return False
    try:
        compose(compose_file, "down", "-v", timeout=180)
    except RuntimeError:
        return False
    return True


def current_branch() -> str:
    completed = subprocess.run(
        ["git", "-C", str(ROOT), "rev-parse", "--abbrev-ref", "HEAD"],
        check=True,
        capture_output=True,
        text=True,
    )
    return completed.stdout.strip()


def database_url(port: int) -> str:
    if port in REFUSED_PORTS:
        raise RuntimeError("refusing database port")
    return f"postgresql://sentinel@127.0.0.1:{port}/sentinel_durable"


def official_output(path: Path) -> bool:
    return path.name == "STABILITY.json"


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Provisional fixture stability replay")
    parser.add_argument("--model", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--smoke-seconds", type=float, default=SMOKE_TARGET_SECONDS)
    parser.add_argument("--long-seconds", type=float, default=LONG_TARGET_SECONDS)
    parser.add_argument("--warmup-seconds", type=float, default=5.0)
    parser.add_argument("--allow-short", action="store_true")
    parser.add_argument("--skip-long", action="store_true")
    return parser.parse_args()


def guard_official_args(args: argparse.Namespace) -> None:
    if not official_output(args.output):
        return
    if args.allow_short or args.skip_long:
        raise SystemExit("STABILITY.json requires the full smoke and long window")
    if args.smoke_seconds < SMOKE_TARGET_SECONDS or args.long_seconds < LONG_TARGET_SECONDS:
        raise SystemExit("STABILITY.json requires a 60s smoke and a 600s target")


def main() -> None:
    logging.getLogger("src").setLevel(logging.WARNING)
    logging.getLogger("src.inference.api").setLevel(logging.ERROR)
    args = parse_args()
    guard_official_args(args)
    if args.smoke_seconds < SMOKE_TARGET_SECONDS and not args.allow_short:
        raise SystemExit("smoke must be at least 60 seconds")
    if not args.skip_long and args.long_seconds < MIN_LONG_SECONDS and not args.allow_short:
        raise SystemExit("long window must target at least 180 seconds")
    if not args.model.is_file():
        raise SystemExit("fixture checkpoint is missing")
    branch = current_branch()
    if branch != BRANCH:
        raise SystemExit("refusing to record stability evidence on another branch")
    origin = git_sha("origin/main")
    if origin != EXPECTED_ORIGIN_MAIN:
        raise SystemExit("origin/main moved")
    head = git_sha("HEAD")
    started_load = os.getloadavg()
    directory = Path(tempfile.mkdtemp(prefix="qual-stability-"))
    services_handle: dict[str, Any] | None = None
    orchestrator: ReleaseOrchestrator | None = None
    torn_down = False
    try:
        services_handle = start_services(directory)
        compose_file = services_handle["compose_file"]
        config_dir = directory / "config"
        fixture_path = directory / "batch.jsonl"
        config = write_fixture_inference_config(config_dir, args.model)
        service = load_fixture_service(config)
        readiness: list[dict[str, Any]] = [readiness_snapshot(service, "loaded")]
        orchestrator = ReleaseOrchestrator(
            redis_port=int(services_handle["redis_port"]),
            database_url=database_url(int(services_handle["postgres_port"])),
            run_id="qual-stability",
            consumer_name="qual-stability",
            postgres_container=POSTGRES_CONTAINER,
        )
        orchestrator.apply_schema(MIGRATIONS)
        arm_redis_timeout(orchestrator, 30)
        batch_index = [0]
        reset_stores(orchestrator)
        smoke = run_sustained(
            orchestrator,
            service,
            fixture_path,
            seconds=args.smoke_seconds,
            warmup_seconds=args.warmup_seconds,
            batch_index=batch_index,
            stop_if_degraded=False,
            phase="smoke",
        )
        if smoke["counts"]["dropped"] != 0 or smoke["pending_at_end"] != 0:
            raise RuntimeError("smoke dropped records or left pending entries")
        if float(smoke["duration_seconds"]) < args.smoke_seconds:
            raise RuntimeError("smoke ended before its target")
        readiness.append(readiness_snapshot(service, "after_smoke"))
        sustained: dict[str, Any] | None = None
        if not args.skip_long:
            reset_stores(orchestrator)
            sustained = run_sustained(
                orchestrator,
                service,
                fixture_path,
                seconds=args.long_seconds,
                warmup_seconds=args.warmup_seconds,
                batch_index=batch_index,
                stop_if_degraded=True,
                phase="long",
            )
            if sustained["counts"]["dropped"] != 0 or sustained["pending_at_end"] != 0:
                raise RuntimeError("long window dropped records or left pending entries")
            if (
                not sustained["stopped_early"]
                and float(sustained["duration_seconds"]) < args.long_seconds
            ):
                raise RuntimeError("long window ended before its target")
            readiness.append(readiness_snapshot(service, "after_long"))
        baseline = float(smoke["per_event_full_path_p95_seconds"])
        ramp = run_ramp(
            orchestrator,
            service,
            fixture_path,
            batch_index=batch_index,
            baseline_per_event_p95_seconds=baseline,
        )
        readiness.append(readiness_snapshot(service, "after_ramp"))
        overload = run_overload(orchestrator, service)
        readiness.append(readiness_snapshot(service, "after_overload"))
        duplicates = run_duplicate_probe(orchestrator, service, fixture_path, batch_index)
        readiness.append(readiness_snapshot(service, "after_duplicates"))
        candidates = [
            judge_candidate(
                name="smoke",
                source_records_per_second=float(smoke["input_rate_source_records_per_second"]),
                drops=int(smoke["counts"]["dropped"]),
                pending=int(smoke["pending_at_end"]),
                per_event_p95_seconds=float(smoke["per_event_full_path_p95_seconds"]),
                baseline_per_event_p95_seconds=None,
            )
        ]
        if sustained is not None:
            candidates.append(
                judge_candidate(
                    name="sustained_long",
                    source_records_per_second=float(
                        sustained["input_rate_source_records_per_second"]
                    ),
                    drops=int(sustained["counts"]["dropped"]),
                    pending=int(sustained["pending_at_end"]),
                    per_event_p95_seconds=float(sustained["per_event_full_path_p95_seconds"]),
                    baseline_per_event_p95_seconds=baseline,
                )
            )
        for step in ramp["steps"]:
            candidates.append(
                judge_candidate(
                    name=f"ramp_unique_{step['offered_unique_records']}",
                    source_records_per_second=float(step["input_rate_source_records_per_second"]),
                    drops=int(step["drops"]),
                    pending=int(step["pending"]),
                    per_event_p95_seconds=float(step["per_event_full_path_p95_seconds"]),
                    baseline_per_event_p95_seconds=baseline,
                )
            )
        image_redis = _run(
            ["docker", "inspect", "-f", "{{.Config.Image}}", REDIS_CONTAINER]
        ).stdout.strip()
        image_postgres = _run(
            ["docker", "inspect", "-f", "{{.Config.Image}}", POSTGRES_CONTAINER]
        ).stdout.strip()
        observed = hardware()
        observed["loadavg_start"] = [round(value, 2) for value in started_load]
        observed["loadavg_end"] = [round(value, 2) for value in os.getloadavg()]
        model = {
            "filename": args.model.name,
            "repo_relative": "models/tgn_model.pt",
            "sha256": sha256_file(args.model),
            "gitignored_local_file": True,
            "production_checkpoint": False,
            "release_artifact": False,
        }
        services = {
            "compose_project": COMPOSE_PROJECT,
            "redis_container": REDIS_CONTAINER,
            "postgres_container": POSTGRES_CONTAINER,
            "redis_image": image_redis,
            "postgres_image": image_postgres,
            "redis_bind": services_handle["bindings"]["redis"],
            "postgres_bind": services_handle["bindings"]["postgres"],
            "redis_port": services_handle["redis_port"],
            "postgres_port": services_handle["postgres_port"],
            "host_ports_not_published": sorted(REFUSED_PORTS),
            "torn_down_by_script": False,
            "volumes_removed": False,
        }
        report = assemble_report(
            smoke=smoke,
            sustained=sustained,
            sustained_skipped=args.skip_long,
            ramp=ramp,
            overload=overload,
            duplicates=duplicates,
            readiness=readiness,
            candidates=candidates,
            services=services,
            model=model,
            observed_hardware=observed,
            head_sha=head,
            origin_sha=origin,
            branch=branch,
        )
        orchestrator.close()
        orchestrator = None
        torn_down = stop_services(compose_file)
        report["services"]["torn_down_by_script"] = torn_down
        report["services"]["volumes_removed"] = torn_down
        if not torn_down:
            raise RuntimeError("failed to remove qual-stability containers")
        write_json(args.output, report, portable=True)
        print(args.output.name, flush=True)
    finally:
        if orchestrator is not None:
            try:
                orchestrator.close()
            except Exception:
                pass
        if not torn_down and services_handle is not None:
            stop_services(services_handle["compose_file"])
        shutil.rmtree(directory, ignore_errors=True)


if __name__ == "__main__":
    main()
