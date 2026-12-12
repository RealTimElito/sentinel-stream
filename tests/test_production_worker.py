"""Production profile rejects the demo checkpoint and does not score it.

The fixture checkpoint stays checkpoint_demo_only. production_ready stays
false. Ordering of predict, commit, and ACK is checked with a stand-in
service, not by relabeling the fixture checkpoint.
"""

from __future__ import annotations

import asyncio
import contextlib
import json
import os
from pathlib import Path
from urllib.parse import urlparse

import psycopg
import pytest
import torch
import yaml

from src.inference.checkpoint import (
    SCORER_MODEL_CONFIG,
    SCORER_MODEL_VERSION,
    build_checkpoint,
    save_checkpoint,
)
from src.inference.readiness import FEATURE_VERSION
from src.ml.tgn_model import TemporalGraphNetwork
from src.pipeline.scored_path import load_fixture_service, write_fixture_inference_config
from src.pipeline.worker import (
    ProductionCheckpointRejected,
    ProductionScoringRefused,
    production_decision,
    run_production_profile_worker,
    run_production_scored_batch,
)
from src.processing.migrate import apply_migrations, missing_migrations
from src.processing.persist import ResultStore
from src.processing.schema import canonical_event_id

os.environ.setdefault("TORCH_DEVICE", "cpu")

ROOT = Path(__file__).resolve().parents[1]
MODEL = Path(os.environ.get("W08_MODEL_PATH", str(ROOT / "models" / "tgn_model.pt")))
DURABLE_EVENTS = ROOT / "tests" / "fixtures" / "durable" / "events.json"
DOCUMENTED_COMMAND = "python -m uvicorn src.inference.api:app --host 0.0.0.0 --port 8000"


def _sealed_event() -> dict:
    document = json.loads(DURABLE_EVENTS.read_text(encoding="utf-8"))
    body = dict(document["basic"][0])
    body.pop("event_id", None)
    body["event_id"] = canonical_event_id(body)
    return body


class _ReadyService:
    production_ready = True
    readiness_reason = "ready"
    manifest = {"provenance": {"demo_only": False}}

    def __init__(self, order: list[str]) -> None:
        self.order = order
        self.flows: list[dict] = []

    def predict(self, flows: list[dict]) -> dict:
        self.order.append("predict")
        self.flows.extend(flows)
        return {"anomaly_score": 0.2, "is_anomaly": False}


class _Store:
    def __init__(self, order: list[str]) -> None:
        self.order = order

    def begin_attempt(self, **_kwargs: object) -> int:
        self.order.append("begin")
        return 1

    def identity_exists(self, _parsed: object) -> bool:
        self.order.append("exists")
        return False

    def commit(self, _parsed: object, _stream_id: str) -> bool:
        self.order.append("commit")
        return True


class _Buffer:
    def __init__(self, order: list[str], event: dict) -> None:
        self.order = order
        self.event = event
        self.sent = False

    def ensure_consumer_group(self, _group: str) -> None:
        return None

    def read_pending(self, *_args: object, **_kwargs: object) -> list:
        return []

    def claim_stale(self, *_args: object, **_kwargs: object) -> list:
        return []

    def read_new(self, *_args: object, **_kwargs: object) -> list:
        if self.sent:
            return []
        self.sent = True
        return [{"id": "1-0", "fields": {"event_json": json.dumps(self.event)}}]

    def acknowledge_result(self, _group: str, message_id: str) -> int:
        self.order.append("ack")
        assert message_id == "1-0"
        return 1


class _Explode:
    def __getattr__(self, name: str) -> object:
        raise AssertionError(f"production path touched {name}")


def test_documented_command_is_the_production_profile() -> None:
    compose = (ROOT / "deploy" / "docker-compose.prod.yml").read_text(encoding="utf-8")
    document = (ROOT / "deploy" / "CI.md").read_text(encoding="utf-8")
    assert DOCUMENTED_COMMAND in document
    assert "SENTINEL_PROFILE: production" in compose
    assert "src.inference.api:app" in compose
    assert "8000:8000" not in compose
    assert "6379:6379" not in compose
    assert "3000:3000" not in compose
    assert "8443:8443" not in compose


def test_tls_publish_uses_a_non_internal_network() -> None:
    """An internal network drops published ports, so ingress needs an edge."""
    document = yaml.safe_load(
        (ROOT / "deploy" / "docker-compose.prod.yml").read_text(encoding="utf-8")
    )
    networks = document["networks"]
    assert networks["sentinel-private"]["internal"] is True
    assert networks["sentinel-edge"].get("internal") is not True
    ingress_networks = document["services"]["ingress"]["networks"]
    assert ingress_networks == ["sentinel-private", "sentinel-edge"]
    for name, body in document["services"].items():
        if name == "ingress":
            continue
        assert body["networks"] == ["sentinel-private"]


def test_demo_checkpoint_is_rejected_before_scoring(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    if not MODEL.is_file():
        raise RuntimeError(f"fixture checkpoint is missing: {MODEL}")
    config = write_fixture_inference_config(tmp_path, MODEL)
    service = load_fixture_service(config)
    assert service.production_ready is False
    assert service.readiness_reason == "checkpoint_demo_only"
    calls = {"n": 0}

    def _count(_module: object, _inputs: object, _output: object) -> None:
        calls["n"] += 1

    hook = service.model.register_forward_hook(_count)
    try:
        with pytest.raises(ProductionCheckpointRejected) as refused:
            run_production_scored_batch(_Explode(), _Explode(), service)
        assert refused.value.reason == "checkpoint_demo_only"
        decision = production_decision(service)
        assert decision["profile"] == "production"
        assert decision["uses_scored_path"] is True
        assert decision["allowed"] is False
        assert decision["scored"] is False
        assert decision["predict_calls"] == 0
        assert decision["production_ready"] is False
        assert decision["readiness_reason"] == "checkpoint_demo_only"
        assert service.production_ready is False

        monkeypatch.setenv("SENTINEL_PROFILE", "production")
        service.redis_buffer = _Explode()

        async def _run() -> None:
            task = asyncio.create_task(service.process_redis_stream())
            for _ in range(50):
                if getattr(service, "production_worker_decision", None):
                    break
                await asyncio.sleep(0.05)
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

        asyncio.run(_run())
    finally:
        hook.remove()

    assert calls["n"] == 0
    recorded = service.production_worker_decision
    assert recorded["scored"] is False
    assert recorded["production_ready"] is False
    assert recorded["readiness_reason"] == "checkpoint_demo_only"


def test_demo_only_manifest_is_not_scored_when_flag_is_set() -> None:
    class _Mislabeled:
        production_ready = True
        readiness_reason = "ready"
        manifest = {"provenance": {"demo_only": True}}

        def predict(self, _flows: list[dict]) -> dict:
            raise AssertionError("scored a demo_only manifest")

    service = _Mislabeled()
    decision = production_decision(service)
    assert decision["scored"] is False
    assert decision["allowed"] is False
    assert decision["readiness_reason"] == "checkpoint_demo_only"
    assert service.production_ready is True
    with pytest.raises(ProductionCheckpointRejected):
        run_production_scored_batch(_Explode(), _Explode(), service)


def test_ready_standin_predicts_before_commit_then_acks() -> None:
    order: list[str] = []
    service = _ReadyService(order)
    event = _sealed_event()
    result = run_production_scored_batch(_Buffer(order, event), _Store(order), service)
    assert result["scored"] is True
    assert result["predict_calls"] == 1
    assert result["acked"] == 1
    assert result["production_ready"] is True
    assert service.flows[0]["src_ip"] == event["src_ip"]
    assert order == ["begin", "exists", "predict", "commit", "ack"]


def test_unset_feature_version_stays_unready_and_does_not_score(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A synthetic release-shaped file is not a production model.

    FEATURE_VERSION stays unset, so the default service stays unready and
    the production worker does not score.
    """
    assert FEATURE_VERSION is None
    torch.manual_seed(0)
    network = TemporalGraphNetwork(**SCORER_MODEL_CONFIG)
    state = {key: value.detach().cpu().clone() for key, value in network.state_dict().items()}
    manifest_path = ROOT / "tests" / "fixtures" / "readiness" / "manifest_release.json"
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    assert manifest["provenance"]["demo_only"] is False
    assert manifest["provenance"]["input_class"] == "synthetic"
    assert manifest["provenance"]["producer"] == "w01-fixture"
    assert manifest["model_version"] == SCORER_MODEL_VERSION
    path = tmp_path / "synthetic-release-shape.pt"
    save_checkpoint(str(path), build_checkpoint(state, manifest=manifest))
    service = load_fixture_service(write_fixture_inference_config(tmp_path, path))
    assert service.production_ready is False
    assert service.readiness_reason == "feature_version_unknown"
    calls = {"n": 0}

    def _count(_module: object, _inputs: object, _output: object) -> None:
        calls["n"] += 1

    hook = service.model.register_forward_hook(_count)
    try:
        decision = production_decision(service)
        assert decision["allowed"] is False
        assert decision["scored"] is False
        assert decision["predict_calls"] == 0
        assert decision["production_ready"] is False
        assert decision["readiness_reason"] == "feature_version_unknown"
        with pytest.raises(ProductionCheckpointRejected) as refused:
            run_production_scored_batch(_Explode(), _Explode(), service)
        assert refused.value.reason == "feature_version_unknown"
        assert service.production_ready is False

        monkeypatch.setenv("SENTINEL_PROFILE", "production")
        service.redis_buffer = _Explode()

        async def _run() -> None:
            task = asyncio.create_task(service.process_redis_stream())
            for _ in range(50):
                if getattr(service, "production_worker_decision", None):
                    break
                await asyncio.sleep(0.05)
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

        asyncio.run(_run())
    finally:
        hook.remove()

    assert calls["n"] == 0
    recorded = service.production_worker_decision
    assert recorded["scored"] is False
    assert recorded["predict_calls"] == 0
    assert recorded["production_ready"] is False
    assert recorded["readiness_reason"] == "feature_version_unknown"
    assert service.production_ready is False


def test_ready_flag_with_unset_feature_version_does_not_score() -> None:
    """A ready flag does not score when the service feature version is unset."""

    class _Mislabeled:
        production_ready = True
        readiness_reason = "ready"
        manifest = {"provenance": {"demo_only": False, "input_class": "synthetic"}}
        _expected_feature_version = None

        def predict(self, _flows: list[dict]) -> dict:
            raise AssertionError("scored with an unset feature version")

    service = _Mislabeled()
    decision = production_decision(service)
    assert decision["allowed"] is False
    assert decision["scored"] is False
    assert decision["predict_calls"] == 0
    assert decision["readiness_reason"] == "feature_version_unknown"
    assert service.production_ready is True
    with pytest.raises(ProductionCheckpointRejected) as refused:
        run_production_scored_batch(_Explode(), _Explode(), service)
    assert refused.value.reason == "feature_version_unknown"
    assert service.production_ready is True


_QUAL_DATABASES = ("sentinel_qual_empty", "sentinel_qual_partial")


def _database_url() -> str:
    url = os.environ.get("W04_DATABASE_URL") or os.environ.get("W08_DATABASE_URL")
    if not url:
        pytest.fail("W04_DATABASE_URL is unset; migration refusal was not measured")
    port = urlparse(url).port
    if port in (6379, 8000, 3000, 8443, 5432):
        pytest.fail(f"refusing database port {port}")
    return url


def _replace_database(admin_url: str, name: str) -> str:
    if name not in _QUAL_DATABASES:
        raise AssertionError("refusing to create an unexpected database name")
    admin = psycopg.connect(admin_url, autocommit=True)
    try:
        admin.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s",
            (name,),
        )
        admin.execute(f"DROP DATABASE IF EXISTS {name}")
        admin.execute(f"CREATE DATABASE {name}")
    finally:
        admin.close()
    return admin_url.rsplit("/", 1)[0] + "/" + name


def _drop_database(admin_url: str, name: str) -> None:
    if name not in _QUAL_DATABASES:
        raise AssertionError("refusing to drop an unexpected database name")
    admin = psycopg.connect(admin_url, autocommit=True)
    try:
        admin.execute(
            "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname = %s",
            (name,),
        )
        admin.execute(f"DROP DATABASE IF EXISTS {name}")
    finally:
        admin.close()


def _public_tables(dsn: str) -> set[str]:
    with psycopg.connect(dsn, autocommit=True) as conn:
        rows = conn.execute("""
            SELECT table_name FROM information_schema.tables
            WHERE table_schema = 'public'
            """).fetchall()
    return {str(row[0]) for row in rows}


def _durable_event_count(dsn: str) -> int:
    with psycopg.connect(dsn, autocommit=True) as conn:
        row = conn.execute("SELECT count(*) FROM durable_events").fetchone()
    assert row is not None
    return int(row[0])


def test_missing_migration_refuses_scoring_without_writing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """Detect a missing migration and refuse before any durable write."""
    admin_url = _database_url()
    empty_name = "sentinel_qual_empty"
    partial_name = "sentinel_qual_partial"
    empty_dsn = _replace_database(admin_url, empty_name)
    partial_dsn = _replace_database(admin_url, partial_name)
    try:
        expected_missing = ["0001_durable_results.sql", "0002_analyst.sql"]
        assert missing_migrations(empty_dsn, ROOT / "migrations") == expected_missing
        empty_store = ResultStore(empty_dsn, run_id="qual-empty")
        service = _ReadyService([])
        try:
            with pytest.raises(ProductionScoringRefused) as refused:
                run_production_scored_batch(_Explode(), empty_store, service)
            assert refused.value.reason == "migrations_missing"
            assert refused.value.missing == expected_missing
        finally:
            empty_store.close()
        assert service.order == []
        tables = _public_tables(empty_dsn)
        assert "schema_migrations" not in tables
        assert "durable_events" not in tables

        monkeypatch.setenv("DATABASE_URL", empty_dsn)
        monkeypatch.setenv("SENTINEL_RUN_ID", "qual-empty-worker")
        worker_service = _ReadyService([])
        worker_service.redis_buffer = _Explode()

        async def _run() -> None:
            task = asyncio.create_task(run_production_profile_worker(worker_service))
            for _ in range(50):
                recorded_now = getattr(worker_service, "production_worker_decision", None)
                if (
                    isinstance(recorded_now, dict)
                    and recorded_now.get("readiness_reason") == "migrations_missing"
                ):
                    break
                await asyncio.sleep(0.05)
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

        asyncio.run(_run())
        recorded = worker_service.production_worker_decision
        assert recorded["allowed"] is False
        assert recorded["scored"] is False
        assert recorded["predict_calls"] == 0
        assert recorded["readiness_reason"] == "migrations_missing"
        assert recorded["missing_migrations"] == expected_missing
        assert worker_service.order == []
        assert "schema_migrations" not in _public_tables(empty_dsn)
        assert "durable_events" not in _public_tables(empty_dsn)

        only_first = tmp_path / "only-0001"
        only_first.mkdir()
        source = ROOT / "migrations" / "0001_durable_results.sql"
        (only_first / source.name).write_text(source.read_text(encoding="utf-8"), encoding="utf-8")
        assert apply_migrations(partial_dsn, only_first) == ["0001_durable_results.sql"]
        assert missing_migrations(partial_dsn, ROOT / "migrations") == ["0002_analyst.sql"]
        partial_store = ResultStore(partial_dsn, run_id="qual-partial")
        partial_service = _ReadyService([])
        try:
            with pytest.raises(ProductionScoringRefused) as refused_partial:
                run_production_scored_batch(_Explode(), partial_store, partial_service)
            assert refused_partial.value.reason == "migrations_missing"
            assert refused_partial.value.missing == ["0002_analyst.sql"]
        finally:
            partial_store.close()
        assert partial_service.order == []
        assert _durable_event_count(partial_dsn) == 0
        assert apply_migrations(partial_dsn, ROOT / "migrations") == ["0002_analyst.sql"]
        assert missing_migrations(partial_dsn, ROOT / "migrations") == []
    finally:
        _drop_database(admin_url, empty_name)
        _drop_database(admin_url, partial_name)
