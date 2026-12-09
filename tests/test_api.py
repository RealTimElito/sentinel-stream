"""API smoke tests using FastAPI TestClient."""

import json
import sys
import types
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import src.inference.api as api_module
from src.inference.api import InferenceService, app
from src.inference.auth import reset_auth

_PRINCIPALS = Path(__file__).resolve().parent / "fixtures" / "analyst" / "principals.json"


def _analyst_headers() -> dict[str, str]:
    document = json.loads(_PRINCIPALS.read_text(encoding="utf-8"))
    for item in document["principals"]:
        if item["role"] == "analyst":
            return {"Authorization": f"Bearer {item['token']}"}
    raise AssertionError("fixture analyst missing")


class _RedisDown:
    """Stand-in so TestClient startup does not open a Redis socket."""

    def __init__(self, *args, **kwargs):
        raise ConnectionError("redis disabled in tests")


@pytest.fixture(autouse=True)
def _isolate_runtime(monkeypatch):
    monkeypatch.delenv("MODEL_PATH", raising=False)
    module = types.ModuleType("src.ingestion.redis_buffer")
    module.RedisBuffer = _RedisDown
    monkeypatch.setitem(sys.modules, "src.ingestion.redis_buffer", module)
    reset_auth(str(_PRINCIPALS))


def test_health_and_predict(tmp_path):
    config_path = tmp_path / "inference_config.yaml"
    config_path.write_text("""
server:
  host: "127.0.0.1"
  port: 8000
  log_level: "info"
redis:
  enabled: false
  host: "localhost"
  port: 6379
  stream_name: "network_flows"
  consumer_group: "inference_workers"
  batch_size: 10
  block_time: 100
model:
  path: "./models/missing.pt"
  device: "cpu"
  threshold: 0.5
explainability:
  enable_shap: false
""")
    service = InferenceService(config_path=str(config_path))
    assert service.production_ready is False
    assert service.threshold == 0.5

    with TestClient(app) as client:
        api_module.inference_service = service

        health = client.get("/health")
        assert health.status_code == 200
        body = health.json()
        assert body["status"] == "healthy"
        assert body["model_loaded"] is True
        assert body["redis_connected"] is False
        assert body["production_ready"] is False

        payload = [
            {
                "src_ip": "10.0.0.1",
                "dst_ip": "10.0.0.2",
                "src_port": 1234,
                "dst_port": 80,
                "protocol": 6,
                "timestamp": 1.0,
                "packet_size": 100,
            },
            {
                "src_ip": "10.0.0.2",
                "dst_ip": "10.0.0.3",
                "src_port": 80,
                "dst_port": 443,
                "protocol": 6,
                "timestamp": 2.0,
                "packet_size": 200,
            },
        ]
        response = client.post("/predict", json=payload, headers=_analyst_headers())
        assert response.status_code == 503
        detail = response.json()["detail"]
        assert detail["error"] == "production_scoring_declined"
        assert detail["production_ready"] is False
        assert detail["reason"] == "checkpoint_missing"
        assert "anomaly_score" not in response.text
        assert "is_anomaly" not in response.text
