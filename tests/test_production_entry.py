"""Runtime entry: image dependencies, production demo refusal, and /api prefix."""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest
import torch
from fastapi.testclient import TestClient

import src.inference.api as api_module
from src.inference.api import InferenceService, app
from src.inference.checkpoint import (
    SCORER_MODEL_CONFIG,
    SCORER_MODEL_VERSION,
    build_checkpoint,
    save_checkpoint,
)
from src.ml.tgn_model import TemporalGraphNetwork

ROOT = Path(__file__).resolve().parents[1]
DEMO_MANIFEST = ROOT / "tests" / "fixtures" / "readiness" / "manifest_demo_only.json"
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
