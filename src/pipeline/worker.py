"""Production-profile worker for the scored path.

The production service command, set on ``inference-api`` in
``deploy/docker-compose.prod.yml``, is::

    python -m uvicorn src.inference.api:app --host 0.0.0.0 --port 8000

That process sets ``SENTINEL_PROFILE=production``. Lifespan then runs
``InferenceService.process_redis_stream``, which calls
``run_production_profile_worker``. The worker uses the same order as
``run_scored_replay``: ``InferenceService.predict``, then the PostgreSQL
commit, then the Redis acknowledgement.

A ``checkpoint_demo_only`` checkpoint, a manifest with ``demo_only`` set,
or any checkpoint that is not production-ready is rejected before
``predict``. ``production_ready`` is not changed. The fixture profile is
``run_scored_replay`` and is the only path that scores the demo checkpoint.
"""

from __future__ import annotations

import asyncio
import json
import logging
import os
import sys
from typing import Any, Mapping, cast

from src.processing.bounds import DURABLE_CONSUMER_GROUP, LIVE_SCOPE
from src.processing.consumer import DurableConsumer
from src.processing.persist import ResultStore

logger = logging.getLogger(__name__)

PRODUCTION_PROFILE = "production"
FIXTURE_PROFILE = "fixture"
CONSUMER_NAME = "production-worker"


class ProductionCheckpointRejected(RuntimeError):
    """Production profile refused to score this checkpoint."""

    def __init__(self, reason: str) -> None:
        self.reason = reason
        super().__init__(f"production profile rejected checkpoint {reason}; not scoring")


def checkpoint_rejected(service: Any) -> str | None:
    """Return a refusal reason, or None when production scoring may proceed.

    ``demo_only`` is refused even if ``production_ready`` were set. This
    function does not change ``production_ready``.
    """
    manifest = getattr(service, "manifest", None)
    if isinstance(manifest, dict):
        provenance = manifest.get("provenance")
        if isinstance(provenance, dict) and provenance.get("demo_only") is True:
            return "checkpoint_demo_only"
    reason = getattr(service, "readiness_reason", None)
    if reason == "checkpoint_demo_only":
        return "checkpoint_demo_only"
    if not getattr(service, "production_ready", False):
        if isinstance(reason, str) and reason:
            return reason
        return "checkpoint_not_production_ready"
    return None


def production_decision(service: Any) -> dict[str, Any]:
    """Describe the production gate. A refusal has not called ``predict``."""
    reason = checkpoint_rejected(service)
    ready = bool(getattr(service, "production_ready", False))
    if reason is not None:
        return {
            "profile": PRODUCTION_PROFILE,
            "uses_scored_path": True,
            "allowed": False,
            "scored": False,
            "predict_calls": 0,
            "production_ready": ready,
            "readiness_reason": reason,
        }
    return {
        "profile": PRODUCTION_PROFILE,
        "uses_scored_path": True,
        "allowed": True,
        "scored": None,
        "predict_calls": 0,
        "production_ready": ready,
        "readiness_reason": getattr(service, "readiness_reason", "ready"),
    }


def run_production_scored_batch(
    buffer: Any,
    store: Any,
    service: Any,
    *,
    count: int = 10,
) -> dict[str, Any]:
    """Predict, then commit, then ACK one durable poll.

    Refuses a demo or unready checkpoint before the consumer reads.
    """
    reason = checkpoint_rejected(service)
    if reason is not None:
        raise ProductionCheckpointRejected(reason)
    gate = _PredictBeforeCommit(store, service)
    consumer = DurableConsumer(
        buffer,
        cast(ResultStore, gate),
        consumer_name=CONSUMER_NAME,
        consumer_group=DURABLE_CONSUMER_GROUP,
    )
    outcomes = consumer.poll(count=count, block=None)
    return {
        "profile": PRODUCTION_PROFILE,
        "uses_scored_path": True,
        "allowed": True,
        "scored": gate.predict_calls > 0,
        "predict_calls": gate.predict_calls,
        "production_ready": True,
        "readiness_reason": service.readiness_reason,
        "acked": sum(1 for item in outcomes if item.acked),
        "outcomes": outcomes,
    }


class _PredictBeforeCommit:
    """Call ``predict`` inside ``commit``, before the durable insert."""

    def __init__(self, inner: ResultStore, service: Any) -> None:
        self.inner = inner
        self._service = service
        self.predict_calls = 0

    def commit(self, parsed: Any, stream_id: str) -> bool:
        reason = checkpoint_rejected(self._service)
        if reason is not None:
            raise ProductionCheckpointRejected(reason)
        flow = _event_to_flow(parsed.body)
        self._service.predict([flow])
        self.predict_calls += 1
        return self.inner.commit(parsed, stream_id)

    def __getattr__(self, name: str) -> Any:
        return getattr(self.inner, name)


def _event_to_flow(event: Mapping[str, Any]) -> dict[str, Any]:
    """Map a durable event onto the dict ``predict`` accepts.

    Same fields as the fixture path: ``event_timestamp`` becomes
    ``timestamp``, and ``packet_size`` is copied to ``size``.
    """
    raw_size = event.get("packet_size")
    size = int(raw_size) if raw_size is not None else 0
    return {
        "src_ip": str(event["src_ip"]),
        "dst_ip": str(event["dst_ip"]),
        "src_port": int(event["src_port"]),
        "dst_port": int(event["dst_port"]),
        "protocol": int(event["protocol"]),
        "timestamp": float(event["event_timestamp"]),
        "packet_size": size,
        "size": size,
    }


def open_production_store() -> ResultStore:
    """Open the production database. Does not default to a published host port."""
    dsn = os.environ.get("DATABASE_URL") or os.environ.get("W08_DATABASE_URL")
    if not dsn:
        user = os.environ.get("POSTGRES_USER", "")
        password = os.environ.get("POSTGRES_PASSWORD", "")
        database = os.environ.get("POSTGRES_DB", "")
        host = os.environ.get("POSTGRES_HOST", "postgres")
        port = os.environ.get("POSTGRES_PORT", "5432")
        if not user or not database:
            raise RuntimeError("production scored path has no database url")
        auth = user if password == "" else f"{user}:{password}"
        dsn = f"postgresql://{auth}@{host}:{port}/{database}"
    run_id = os.environ.get("SENTINEL_RUN_ID", "production-worker")
    return ResultStore(dsn, run_id=run_id, accounting_scope=LIVE_SCOPE)


async def _score_when_ready(service: Any) -> None:
    buffer = getattr(service, "redis_buffer", None)
    if buffer is None:
        logger.error("production profile has no redis buffer; not scoring")
        while True:
            await asyncio.sleep(60)
    store = open_production_store()
    try:
        while True:
            run_production_scored_batch(buffer, store, service)
            await asyncio.sleep(0.1)
    finally:
        store.close()


async def run_production_profile_worker(service: Any) -> None:
    """Reject a fixture checkpoint, or score through the durable consumer."""
    decision = production_decision(service)
    service.production_worker_decision = decision
    if decision["allowed"] is not True:
        logger.error(
            "production profile rejected checkpoint (%s); production_ready=%s; predict_calls=0",
            decision["readiness_reason"],
            decision["production_ready"],
        )
        while True:
            await asyncio.sleep(60)
    await _score_when_ready(service)


def main() -> int:
    """Print the production decision. Exit 2 when the checkpoint is refused.

    ``InferenceService`` is imported here because ``src.inference.api``
    imports this module. A module-level import would cycle.
    """
    profile = os.environ.get("SENTINEL_PROFILE", PRODUCTION_PROFILE)
    if profile == FIXTURE_PROFILE:
        sys.stderr.write(
            "fixture profile scores only through run_scored_replay; "
            "this command does not score a demo checkpoint\n"
        )
        return 2
    if profile != PRODUCTION_PROFILE:
        sys.stderr.write(f"unsupported SENTINEL_PROFILE={profile}\n")
        return 2
    from src.inference.api import InferenceService

    service = InferenceService()
    decision = production_decision(service)
    json.dump(decision, sys.stdout)
    sys.stdout.write("\n")
    if decision["scored"] is False:
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
