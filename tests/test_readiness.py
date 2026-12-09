"""Fixture checks for checkpoint readiness. No quality-gate numbers are measured."""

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
from scripts.create_demo_model import _synthetic_flows, main
from src.inference.api import InferenceService, app
from src.inference.auth import reset_auth
from src.inference.checkpoint import (
    CHECKPOINT_FORMAT,
    SCORER_MODEL_CONFIG,
    SCORER_MODEL_VERSION,
    build_checkpoint,
    digest_hex,
    save_checkpoint,
)
from src.inference.readiness import FEATURE_VERSION
from src.ml.tgn_model import TemporalGraphNetwork
from src.ml.training import TGNTrainer

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "readiness"
PRINCIPALS = Path(__file__).resolve().parent / "fixtures" / "analyst" / "principals.json"


def _analyst_headers() -> dict[str, str]:
    document = json.loads(PRINCIPALS.read_text(encoding="utf-8"))
    for item in document["principals"]:
        if item["role"] == "analyst":
            return {"Authorization": f"Bearer {item['token']}"}
    raise AssertionError("fixture analyst missing")


FEATURE = "fixture.feature.w01"
FLOWS = [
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


class _RedisDown:
    """Stand-in so TestClient startup does not open a Redis socket."""

    def __init__(self, *args, **kwargs):
        raise ConnectionError("redis disabled in tests")


class _AckBuffer:
    def __init__(self):
        self.calls = []
        self._sent = False

    def read_messages(self, consumer_group, consumer_name, count, block):
        del consumer_group, consumer_name, count, block
        if self._sent:
            return []
        self._sent = True
        return [
            {
                "id": "1-0",
                "fields": {
                    "src_ip": "10.0.0.1",
                    "dst_ip": "10.0.0.2",
                    "src_port": "1234",
                    "dst_port": "80",
                    "protocol": "6",
                    "timestamp": "1.0",
                    "packet_size": "100",
                },
            }
        ]

    def acknowledge(self, consumer_group, message_id):
        self.calls.append((consumer_group, message_id))


@pytest.fixture(autouse=True)
def _isolate_runtime(monkeypatch):
    monkeypatch.delenv("MODEL_PATH", raising=False)
    module = types.ModuleType("src.ingestion.redis_buffer")
    module.RedisBuffer = _RedisDown
    monkeypatch.setitem(sys.modules, "src.ingestion.redis_buffer", module)
    reset_auth(str(PRINCIPALS))


@pytest.fixture(scope="module")
def model_state():
    torch.manual_seed(0)
    network = TemporalGraphNetwork(**SCORER_MODEL_CONFIG)
    return {key: value.detach().cpu().clone() for key, value in network.state_dict().items()}


def _manifest(name: str) -> dict:
    document = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert document["model_version"] == SCORER_MODEL_VERSION
    assert document["thresholds"]["decision_threshold"] != 0.5
    return document


def _write_config(tmp_path: Path, model_path: Path, *, batch_size: int = 10) -> Path:
    tmp_path.mkdir(parents=True, exist_ok=True)
    config_path = tmp_path / "inference_config.yaml"
    config_path.write_text(
        f"""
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
  batch_size: {batch_size}
  block_time: 100
model:
  path: "{model_path}"
  device: "cpu"
  threshold: 0.5
explainability:
  enable_shap: false
""",
        encoding="utf-8",
    )
    return config_path


def _service(tmp_path: Path, model_path: Path, **kwargs) -> InferenceService:
    config_path = _write_config(tmp_path, model_path, batch_size=kwargs.pop("batch_size", 10))
    return InferenceService(config_path=str(config_path), **kwargs)


def _save_v1(path: Path, state, manifest_name: str, *, model_config=None) -> None:
    checkpoint = build_checkpoint(
        {key: value.clone() for key, value in state.items()},
        manifest=_manifest(manifest_name),
        model_config=model_config,
    )
    save_checkpoint(str(path), checkpoint)


def _assert_declined(response, reason: str) -> None:
    assert response.status_code == 503
    detail = response.json()["detail"]
    assert detail["error"] == "production_scoring_declined"
    assert detail["production_ready"] is False
    assert detail["reason"] == reason
    assert "anomaly_score" not in response.text
    assert "is_anomaly" not in response.text


def test_feature_version_is_unknown_until_assigned():
    assert FEATURE_VERSION is None


def test_create_demo_model_stays_importable():
    flows, labels = _synthetic_flows(n_flows=4, seed=1)
    assert len(flows) == 4
    assert len(labels) == 4
    assert callable(main)


def test_digest_matches_after_reload(tmp_path, model_state):
    checkpoint = build_checkpoint(model_state, manifest=_manifest("manifest_test.json"))
    path = tmp_path / "roundtrip.pt"
    save_checkpoint(str(path), checkpoint)
    loaded = torch.load(path, map_location="cpu", weights_only=True)
    assert loaded["format"] == CHECKPOINT_FORMAT
    assert loaded["manifest"]["digest"] == digest_hex(loaded)


def test_missing_corrupt_and_incompatible_decline_scoring(tmp_path, model_state):
    missing = tmp_path / "missing.pt"
    corrupt = tmp_path / "corrupt.pt"
    corrupt.write_bytes((FIXTURES / "corrupt.bin").read_bytes())
    incompatible = tmp_path / "incompatible.pt"
    bad_config = dict(SCORER_MODEL_CONFIG)
    bad_config["node_dim"] = 32
    _save_v1(incompatible, model_state, "manifest_release.json", model_config=bad_config)
    tampered = tmp_path / "tampered.pt"
    _save_v1(tampered, model_state, "manifest_release.json")
    payload = torch.load(tampered, map_location="cpu", weights_only=True)
    payload["manifest"]["digest"] = "0" * 64
    torch.save(payload, tampered)

    cases = [
        (missing, "checkpoint_missing"),
        (corrupt, "checkpoint_corrupt"),
        (tampered, "checkpoint_corrupt"),
        (incompatible, "checkpoint_incompatible"),
    ]
    for path, reason in cases:
        service = _service(tmp_path / reason, path)
        assert service.production_ready is False
        assert service.demo_compatible is False
        assert service.readiness_reason == reason
        with TestClient(app) as client:
            api_module.inference_service = service
            health = client.get("/health")
            assert health.status_code == 200
            body = health.json()
            assert body["status"] == "healthy"
            assert body["production_ready"] is False
            _assert_declined(
                client.post("/predict", json=FLOWS, headers=_analyst_headers()), reason
            )
            demo = client.post("/demo/predict")
            assert demo.status_code == 503
            assert "anomaly_score" not in demo.text


def test_config_threshold_is_not_release_approval(tmp_path, model_state):
    path = tmp_path / "release.pt"
    _save_v1(path, model_state, "manifest_release.json")
    unready = _service(tmp_path / "default", path)
    assert unready.threshold == 0.5
    assert unready.production_ready is False
    assert unready.readiness_reason == "feature_version_unknown"

    mismatched = _service(tmp_path / "mismatch", path, feature_version="other.feature")
    assert mismatched.production_ready is False
    assert mismatched.readiness_reason == "feature_version_mismatch"

    # Versions match and the manifest says release. The config value 0.5 is unused.
    ready = _service(tmp_path / "matched", path, feature_version=FEATURE)
    assert ready.production_ready is True
    assert ready.readiness_reason == "ready"
    assert ready.threshold == 0.5
    assert ready._decision_threshold() == 0.8


def test_test_approval_does_not_ready_a_default_service(tmp_path, model_state):
    path = tmp_path / "test-approval.pt"
    _save_v1(path, model_state, "manifest_test.json")
    blocked = _service(
        tmp_path / "blocked", path, feature_version=FEATURE, allow_test_approval=False
    )
    assert blocked.production_ready is False
    assert blocked.readiness_reason == "threshold_not_approved"


def test_demo_checkpoint_scores_without_production_readiness(tmp_path, model_state):
    legacy = tmp_path / "legacy.pt"
    network = TemporalGraphNetwork(**SCORER_MODEL_CONFIG)
    network.load_state_dict(model_state)
    TGNTrainer(network, device="cpu").save_model(str(legacy))

    bare = tmp_path / "bare.pt"
    torch.save({key: value.clone() for key, value in model_state.items()}, bare)

    demo_v1 = tmp_path / "demo-v1.pt"
    _save_v1(demo_v1, model_state, "manifest_demo_only.json")

    for path in (legacy, bare, demo_v1):
        service = _service(tmp_path / path.stem, path)
        assert service.production_ready is False
        assert service.demo_compatible is True
        assert service.model_trained is True
        assert service.readiness_reason == "checkpoint_demo_only"
        with TestClient(app) as client:
            api_module.inference_service = service
            health = client.get("/health").json()
            assert health["status"] == "healthy"
            assert health["model_loaded"] is True
            assert health["model_trained"] is True
            assert health["production_ready"] is False
            _assert_declined(
                client.post("/predict", json=FLOWS, headers=_analyst_headers()),
                "checkpoint_demo_only",
            )
            demo = client.post("/demo/predict")
            assert demo.status_code == 200
            body = demo.json()
            assert isinstance(body["anomaly_score"], float)
            assert 0.0 <= body["anomaly_score"] <= 1.0
            assert isinstance(body["is_anomaly"], bool)


def test_activation_and_rollback(tmp_path, model_state):
    missing = tmp_path / "missing.pt"
    approved = tmp_path / "approved.pt"
    demo_only = tmp_path / "demo-only.pt"
    _save_v1(approved, model_state, "manifest_test.json")
    _save_v1(demo_only, model_state, "manifest_demo_only.json")

    service = _service(
        tmp_path / "svc",
        missing,
        feature_version=FEATURE,
        allow_test_approval=True,
    )
    previous = service.production_ready
    assert previous is False

    with TestClient(app) as client:
        api_module.inference_service = service
        _assert_declined(
            client.post("/predict", json=FLOWS, headers=_analyst_headers()), "checkpoint_missing"
        )
        with client.websocket_connect("/ws", headers=_analyst_headers()) as socket:
            socket.send_json({"flows": FLOWS})
            declined = socket.receive_json()
        assert declined["error"] == "production_scoring_declined"
        assert declined["production_ready"] is False
        assert "anomaly_score" not in declined
        assert "is_anomaly" not in declined

        assert service.activate(str(approved)) is True
        assert service.production_ready is True
        assert service._decision_threshold() == 0.8
        scored = client.post("/predict", json=FLOWS, headers=_analyst_headers())
        assert scored.status_code == 200
        assert isinstance(scored.json()["anomaly_score"], float)
        with client.websocket_connect("/ws", headers=_analyst_headers()) as socket:
            socket.send_json({"flows": FLOWS})
            live = socket.receive_json()
        assert "anomaly_score" in live
        assert "is_anomaly" in live

        assert service.rollback() is previous
        assert service.production_ready is previous
        assert service._decision_threshold() == 0.5
        _assert_declined(
            client.post("/predict", json=FLOWS, headers=_analyst_headers()), "checkpoint_missing"
        )

        assert service.activate(str(approved)) is True
        assert service.activate(str(demo_only)) is False
        assert service.readiness_reason == "checkpoint_demo_only"
        assert service.rollback() is True
        assert service.production_ready is True


def test_process_redis_stream_acknowledgement_unchanged(tmp_path):
    service = _service(tmp_path, tmp_path / "missing.pt", batch_size=1)
    assert service.production_ready is False
    buffer = _AckBuffer()
    service.redis_buffer = buffer

    async def _run() -> None:
        task = asyncio.create_task(service.process_redis_stream())
        for _ in range(50):
            if buffer.calls:
                break
            await asyncio.sleep(0.05)
        task.cancel()
        with contextlib.suppress(asyncio.CancelledError):
            await task

    asyncio.run(_run())
    assert buffer.calls == [("inference_workers", "1-0")]
