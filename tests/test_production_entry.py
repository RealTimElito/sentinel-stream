"""Runtime entry: image dependencies, production demo refusal, and /api prefix."""

from __future__ import annotations

import asyncio
import contextlib
import json
import sys
import types
from pathlib import Path

import pytest
import torch
from fastapi.testclient import TestClient

import src.inference.api as api_module
from src.inference.api import InferenceService, app
from src.inference.auth import reset_auth
from src.pipeline.worker import ProductionCheckpointRejected, run_production_scored_batch
from src.inference.checkpoint import (
    SCORER_MODEL_CONFIG,
    SCORER_MODEL_VERSION,
    build_checkpoint,
    save_checkpoint,
)
from src.ml.tgn_model import TemporalGraphNetwork

ROOT = Path(__file__).resolve().parents[1]
DEMO_MANIFEST = ROOT / "tests" / "fixtures" / "readiness" / "manifest_demo_only.json"
UNTRUSTED_MANIFEST = ROOT / "tests" / "fixtures" / "release" / "manifest_untrusted.json"
PRINCIPALS = ROOT / "tests" / "fixtures" / "analyst" / "principals.json"
_ONE_FLOW = [
    {
        "src_ip": "10.0.0.1",
        "dst_ip": "10.0.0.2",
        "src_port": 1234,
        "dst_port": 80,
        "protocol": 6,
        "timestamp": 1.0,
        "packet_size": 64,
    }
]
PUBLISHED_ROUTES = (
    ("/api/health", "/health"),
    ("/api/predict", "/predict"),
    ("/api/demo/predict", "/demo/predict"),
    ("/api/v1/alerts", "/v1/alerts"),
    ("/api/siem/export", "/siem/export"),
)


def _mounted_paths() -> set[str]:
    """Paths FastAPI actually serves, including routers included without a path."""
    paths: set[str] = set()
    for route in app.routes:
        path = getattr(route, "path", None)
        if isinstance(path, str):
            paths.add(path)
        original = getattr(route, "original_router", None)
        if original is None:
            continue
        for child in original.routes:
            child_path = getattr(child, "path", None)
            if isinstance(child_path, str):
                paths.add(child_path)
    return paths


def _strip_published_api(path: str) -> str:
    """Apply nginx proxy_pass URI replacement for location /api/ and URI /."""
    location = "/api/"
    if not path.startswith(location):
        raise AssertionError(path)
    return "/" + path[len(location) :]


class _RedisDown:
    """Stand-in so TestClient startup does not open a Redis socket."""

    def __init__(self, *args, **kwargs):
        raise ConnectionError("redis disabled in tests")


class _MislabeledDemo:
    """demo_only provenance with the ready flag left set. predict must not run."""

    production_ready = True
    readiness_reason = "ready"
    demo_compatible = True
    model_trained = True
    redis_buffer = None
    manifest = {"provenance": {"demo_only": True}}

    def __init__(self) -> None:
        self.predict_calls = 0

    def predict(self, _flows: list) -> dict:
        self.predict_calls += 1
        return {
            "anomaly_score": 0.1,
            "is_anomaly": False,
            "explanation": None,
            "topology": {"nodes": [], "links": []},
        }


@pytest.fixture(autouse=True)
def _isolate_runtime(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("MODEL_PATH", raising=False)
    monkeypatch.delenv("SENTINEL_PROFILE", raising=False)
    module = types.ModuleType("src.ingestion.redis_buffer")
    module.RedisBuffer = _RedisDown
    monkeypatch.setitem(sys.modules, "src.ingestion.redis_buffer", module)


def test_api_image_installs_pinned_psycopg_on_python_311() -> None:
    dockerfile = (ROOT / "Dockerfile.api").read_text(encoding="utf-8")
    requirements = (ROOT / "requirements.txt").read_text(encoding="utf-8")
    durable = (ROOT / "requirements-durable.txt").read_text(encoding="utf-8")
    pin = "psycopg[binary]==3.2.9"
    assert dockerfile.splitlines()[0] == "FROM python:3.11-slim"
    assert "COPY requirements.txt ." in dockerfile
    assert "pip install --no-cache-dir -r requirements.txt" in dockerfile
    assert "requirements-ci.txt" not in dockerfile
    assert pin in requirements
    assert pin in durable


def test_published_api_prefix_reaches_existing_routes() -> None:
    conf = (ROOT / "deploy" / "nginx-tls.conf").read_text(encoding="utf-8")
    api_proxy = [
        line.strip()
        for line in conf.splitlines()
        if line.strip().startswith("proxy_pass http://inference-api:")
    ]
    assert api_proxy == ["proxy_pass http://inference-api:8000/;"]
    assert "location /api/" in conf
    assert "proxy_pass http://dashboard:3000;" in conf
    routes = _mounted_paths()
    assert "/api" not in routes
    assert not any(path.startswith("/api/") for path in routes)
    for published, upstream in PUBLISHED_ROUTES:
        assert _strip_published_api(published) == upstream
        assert upstream in routes


def _write_config(directory: Path, model_path: Path) -> Path:
    config_path = directory / "inference_config.yaml"
    quoted = str(model_path).replace('"', "")
    config_path.write_text(
        "\n".join(
            [
                "server:",
                '  host: "127.0.0.1"',
                "  port: 8000",
                '  log_level: "warning"',
                "redis:",
                "  enabled: false",
                '  host: "127.0.0.1"',
                "  port: 16379",
                '  stream_name: "network_flows"',
                '  consumer_group: "inference_workers"',
                "  batch_size: 10",
                "  block_time: 100",
                "model:",
                f'  path: "{quoted}"',
                '  device: "cpu"',
                "  threshold: 0.5",
                "explainability:",
                "  enable_shap: false",
                "",
            ]
        ),
        encoding="utf-8",
    )
    return config_path


def _save_demo_checkpoint(directory: Path) -> Path:
    torch.manual_seed(0)
    network = TemporalGraphNetwork(**SCORER_MODEL_CONFIG)
    state = {key: value.detach().cpu().clone() for key, value in network.state_dict().items()}
    manifest = json.loads(DEMO_MANIFEST.read_text(encoding="utf-8"))
    assert manifest["model_version"] == SCORER_MODEL_VERSION
    assert manifest["provenance"]["demo_only"] is True
    path = directory / "demo.pt"
    save_checkpoint(str(path), build_checkpoint(state, manifest=manifest))
    return path


def test_production_profile_refuses_demo_checkpoint_before_predict(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    checkpoint = _save_demo_checkpoint(tmp_path)
    service = InferenceService(config_path=str(_write_config(tmp_path, checkpoint)))
    assert service.production_ready is False
    assert service.readiness_reason == "checkpoint_demo_only"
    assert service.demo_compatible is True
    calls = {"predict": 0, "forward": 0}
    original = service.predict

    def _count_predict(flows: list) -> dict:
        calls["predict"] += 1
        return original(flows)

    def _count_forward(_module: object, _inputs: object, _output: object) -> None:
        calls["forward"] += 1

    service.predict = _count_predict
    hook = service.model.register_forward_hook(_count_forward)
    try:
        with TestClient(app) as client:
            api_module.inference_service = service
            monkeypatch.setenv("SENTINEL_PROFILE", "production")
            health = client.get("/health")
            assert health.status_code == 200
            assert health.json()["status"] == "healthy"
            assert health.json()["production_ready"] is False

            refused = client.post("/demo/predict")
            assert refused.status_code == 503
            detail = refused.json()["detail"]
            assert detail["error"] == "production_scoring_declined"
            assert detail["production_ready"] is False
            assert detail["reason"] == "checkpoint_demo_only"
            assert "anomaly_score" not in refused.text
            assert calls["predict"] == 0
            assert calls["forward"] == 0
            assert service.production_ready is False
            assert service.readiness_reason == "checkpoint_demo_only"

            monkeypatch.setenv("SENTINEL_PROFILE", "fixture")
            scored = client.post("/demo/predict")
            assert scored.status_code == 200
            assert isinstance(scored.json()["anomaly_score"], float)
            assert calls["predict"] == 1
            assert calls["forward"] == 1
            assert service.production_ready is False

            mislabeled = _MislabeledDemo()
            api_module.inference_service = mislabeled
            monkeypatch.setenv("SENTINEL_PROFILE", "production")
            flagged = client.post("/demo/predict")
            assert flagged.status_code == 503
            assert flagged.json()["detail"]["reason"] == "checkpoint_demo_only"
            assert mislabeled.predict_calls == 0
            assert mislabeled.production_ready is True

            monkeypatch.setenv("SENTINEL_PROFILE", "fixture")
            allowed = client.post("/demo/predict")
            assert allowed.status_code == 200
            assert allowed.json()["anomaly_score"] == 0.1
            assert mislabeled.predict_calls == 1
            assert mislabeled.production_ready is True
    finally:
        hook.remove()


class _Scorer:
    """Stand-in checkpoint. predict must not run when production refuses it."""

    def __init__(
        self,
        reason: str,
        *,
        demo_only: bool = False,
        ready: bool = False,
    ) -> None:
        self.production_ready = ready
        self.readiness_reason = "ready" if ready else reason
        self.demo_compatible = True
        self.model_trained = True
        self.redis_buffer = None
        self.manifest = {"provenance": {"demo_only": demo_only}}
        self.predict_calls = 0

    def predict(self, _flows: list) -> dict:
        self.predict_calls += 1
        return {
            "anomaly_score": 0.1,
            "is_anomaly": False,
            "explanation": None,
            "topology": {"nodes": [], "links": []},
        }


class _Explode:
    def __getattr__(self, name: str) -> object:
        raise AssertionError(f"production path touched {name}")


def _analyst_headers() -> dict[str, str]:
    document = json.loads(PRINCIPALS.read_text(encoding="utf-8"))
    for item in document["principals"]:
        if item["role"] == "analyst":
            return {"Authorization": f"Bearer {item['token']}"}
    raise AssertionError("fixture analyst missing")


def _assert_scoring_routes_declined(client: TestClient, service: _Scorer, reason: str) -> None:
    headers = _analyst_headers()
    demo = client.post("/demo/predict")
    assert demo.status_code == 503
    assert demo.json()["detail"]["error"] == "production_scoring_declined"
    assert demo.json()["detail"]["reason"] == reason
    assert "anomaly_score" not in demo.text

    predicted = client.post("/predict", json=_ONE_FLOW, headers=headers)
    assert predicted.status_code == 503
    assert predicted.json()["detail"]["error"] == "production_scoring_declined"
    assert predicted.json()["detail"]["reason"] == reason
    assert "anomaly_score" not in predicted.text

    with client.websocket_connect("/ws", headers=headers) as socket:
        socket.send_json({"flows": _ONE_FLOW})
        declined = socket.receive_json()
    assert declined["error"] == "production_scoring_declined"
    assert declined["reason"] == reason
    assert "anomaly_score" not in declined
    assert service.predict_calls == 0


def test_production_profile_refuses_unready_checkpoints_on_every_scoring_route(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Missing, corrupt, incompatible, demo-only, untrusted, and digest mismatch.

    Digest mismatch is reported as checkpoint_corrupt. A demo-only manifest is
    refused even when production_ready was left set. The worker entry is the
    uvicorn lifespan loop.
    """
    reset_auth(str(PRINCIPALS))
    monkeypatch.setenv("SENTINEL_PROFILE", "production")
    refused = (
        "checkpoint_missing",
        "checkpoint_corrupt",
        "checkpoint_incompatible",
        "checkpoint_demo_only",
        "provenance_untrusted",
    )
    with TestClient(app) as client:
        for reason in refused:
            service = _Scorer(reason)
            api_module.inference_service = service
            _assert_scoring_routes_declined(client, service, reason)
            with pytest.raises(ProductionCheckpointRejected) as rejected:
                run_production_scored_batch(_Explode(), _Explode(), service)
            assert rejected.value.reason == reason
            assert service.predict_calls == 0

        mislabeled = _Scorer("checkpoint_demo_only", demo_only=True, ready=True)
        api_module.inference_service = mislabeled
        _assert_scoring_routes_declined(client, mislabeled, "checkpoint_demo_only")
        with pytest.raises(ProductionCheckpointRejected) as rejected:
            run_production_scored_batch(_Explode(), _Explode(), mislabeled)
        assert rejected.value.reason == "checkpoint_demo_only"
        assert mislabeled.predict_calls == 0
        assert mislabeled.production_ready is True

    startup = _Scorer("provenance_untrusted")
    startup.redis_buffer = _Explode()

    async def _startup_loop() -> None:
        task = asyncio.create_task(InferenceService.process_redis_stream(startup))
        for _ in range(50):
            if getattr(startup, "production_worker_decision", None):
                break
            await asyncio.sleep(0.05)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    asyncio.run(_startup_loop())
    recorded = startup.production_worker_decision
    assert recorded["allowed"] is False
    assert recorded["scored"] is False
    assert recorded["predict_calls"] == 0
    assert recorded["readiness_reason"] == "provenance_untrusted"
    assert startup.predict_calls == 0


def test_loaded_untrusted_checkpoint_is_not_scored_in_production(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A v1 file with trusted=false loads weights and must still not score."""
    reset_auth(str(PRINCIPALS))
    checkpoint = _save_checkpoint(tmp_path, UNTRUSTED_MANIFEST)
    service = InferenceService(config_path=str(_write_config(tmp_path, checkpoint)))
    assert service.production_ready is False
    assert service.demo_compatible is True
    assert service.readiness_reason == "provenance_untrusted"
    calls = {"predict": 0, "forward": 0}
    original = service.predict

    def _count_predict(flows: list) -> dict:
        calls["predict"] += 1
        return original(flows)

    def _count_forward(_module: object, _inputs: object, _output: object) -> None:
        calls["forward"] += 1

    service.predict = _count_predict
    hook = service.model.register_forward_hook(_count_forward)
    try:
        monkeypatch.setenv("SENTINEL_PROFILE", "production")
        with TestClient(app) as client:
            api_module.inference_service = service
            headers = _analyst_headers()
            demo = client.post("/demo/predict")
            assert demo.status_code == 503
            assert demo.json()["detail"]["reason"] == "provenance_untrusted"
            predicted = client.post("/predict", json=_ONE_FLOW, headers=headers)
            assert predicted.status_code == 503
            assert predicted.json()["detail"]["reason"] == "provenance_untrusted"
            with client.websocket_connect("/ws", headers=headers) as socket:
                socket.send_json({"flows": _ONE_FLOW})
                declined = socket.receive_json()
            assert declined["reason"] == "provenance_untrusted"
            assert "anomaly_score" not in declined
        service.redis_buffer = _Explode()

        async def _startup_loop() -> None:
            task = asyncio.create_task(service.process_redis_stream())
            for _ in range(50):
                if getattr(service, "production_worker_decision", None):
                    break
                await asyncio.sleep(0.05)
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

        asyncio.run(_startup_loop())
    finally:
        hook.remove()
    assert calls["predict"] == 0
    assert calls["forward"] == 0
    decision = service.production_worker_decision
    assert decision["allowed"] is False
    assert decision["scored"] is False
    assert decision["readiness_reason"] == "provenance_untrusted"


def _save_checkpoint(directory: Path, manifest_path: Path) -> Path:
    torch.manual_seed(0)
    network = TemporalGraphNetwork(**SCORER_MODEL_CONFIG)
    state = {key: value.detach().cpu().clone() for key, value in network.state_dict().items()}
    manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    path = directory / "checkpoint.pt"
    save_checkpoint(str(path), build_checkpoint(state, manifest=manifest))
    return path
