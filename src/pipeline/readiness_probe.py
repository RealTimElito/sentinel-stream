"""Exercise W01 checkpoint readiness and rollback through their public API.

``threshold_approval: test`` can make ``production_ready`` true only when the
caller passes ``allow_test_approval``. That flag is a fixture switch. It does
not approve a release threshold and it does not close a scorecard row.
A demo score from ``InferenceService.predict`` is labeled demo.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping, cast

import torch

from src.inference.api import InferenceService
from src.inference.checkpoint import (
    SCORER_MODEL_CONFIG,
    SCORER_MODEL_VERSION,
    build_checkpoint,
    load_into,
    save_checkpoint,
)
from src.inference.readiness import decide
from src.ml.tgn_model import TemporalGraphNetwork
from src.ml.training import TGNTrainer
from src.utils.feature_engineering import feature_processing_record

DEMO_FLOWS = [
    {
        "src_ip": "10.8.0.1",
        "dst_ip": "10.8.0.2",
        "src_port": 4242,
        "dst_port": 53,
        "protocol": 17,
        "timestamp": 1700000100.5,
        "packet_size": 96,
    },
    {
        "src_ip": "10.8.0.2",
        "dst_ip": "10.8.0.3",
        "src_port": 53,
        "dst_port": 4242,
        "protocol": 17,
        "timestamp": 1700000100.7,
        "packet_size": 64,
    },
]


def _feature_version() -> str:
    recorded = feature_processing_record()["feature_version"]
    if not isinstance(recorded, str) or not recorded.strip():
        raise RuntimeError("feature processor did not record a feature_version")
    return recorded


def _write_config(directory: Path, model_path: Path) -> Path:
    directory.mkdir(parents=True, exist_ok=True)
    config_path = directory / "inference_config.yaml"
    config_path.write_text(
        f"""
server:
  host: "127.0.0.1"
  port: 18080
  log_level: "warning"
redis:
  enabled: false
  host: "127.0.0.1"
  port: 16379
  stream_name: "network_flows"
  consumer_group: "inference_workers"
  batch_size: 10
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


def _state_dict() -> dict[str, torch.Tensor]:
    torch.manual_seed(0)
    network = TemporalGraphNetwork(**SCORER_MODEL_CONFIG)
    return {key: value.detach().cpu().clone() for key, value in network.state_dict().items()}


def _load_manifest(path: Path) -> dict[str, Any]:
    document = cast(dict[str, Any], json.loads(path.read_text(encoding="utf-8")))
    if document.get("model_version") != SCORER_MODEL_VERSION:
        raise RuntimeError("fixture manifest model_version does not match the scorer")
    if document.get("threshold_approval") == "release":
        raise RuntimeError("fixture manifest must not claim release threshold approval")
    return document


def _save_v1(
    path: Path,
    state: Mapping[str, torch.Tensor],
    manifest: Mapping[str, Any],
    *,
    model_config: Mapping[str, Any] | None = None,
    digest: str | None = None,
) -> None:
    checkpoint = build_checkpoint(
        {key: value.clone() for key, value in state.items()},
        manifest=manifest,
        model_config=model_config,
    )
    if digest is not None:
        checkpoint["manifest"]["digest"] = digest
    save_checkpoint(str(path), checkpoint)


def assess_checkpoint(
    path: str | Path,
    *,
    feature_version: str,
    allow_test_approval: bool,
) -> dict[str, Any]:
    """Load one file with W01 and return the readiness decision."""
    network = TemporalGraphNetwork(**SCORER_MODEL_CONFIG)
    loaded = load_into(network, str(path))
    ready, reason = decide(
        loaded,
        expected_feature_version=feature_version,
        allow_test_approval=allow_test_approval,
    )
    return {
        "production_ready": ready,
        "reason": reason,
        "status": loaded.status,
        "legacy_demo": loaded.legacy_demo,
        "digest_ok": loaded.digest_ok,
        "config_compatible": loaded.config_compatible,
        "weights_loaded": loaded.weights_loaded,
        "release_scorecard_satisfied": False,
        "detection_quality_result": False,
    }


def exercise_readiness(tmp_path: Path, fixtures: Path) -> dict[str, Any]:
    """Activate and roll back fixture checkpoints. Do not treat demo as release."""
    feature_version = _feature_version()
    state = _state_dict()
    checkpoint_dir = tmp_path / "checkpoints"
    checkpoint_dir.mkdir(parents=True, exist_ok=True)
    missing = checkpoint_dir / "missing.pt"
    approved = checkpoint_dir / "test-approval.pt"
    demo = checkpoint_dir / "demo-only.pt"
    untrusted = checkpoint_dir / "untrusted.pt"
    mismatch = checkpoint_dir / "feature-mismatch.pt"
    incompatible = checkpoint_dir / "incompatible.pt"
    tampered = checkpoint_dir / "tampered-digest.pt"
    legacy = checkpoint_dir / "legacy-demo.pt"

    approved_manifest = _load_manifest(fixtures / "manifest_test_approval.json")
    if approved_manifest["feature_version"] != feature_version:
        raise RuntimeError("test-approval fixture feature_version does not match W02")
    _save_v1(approved, state, approved_manifest)
    _save_v1(demo, state, _load_manifest(fixtures / "manifest_demo_only.json"))
    _save_v1(untrusted, state, _load_manifest(fixtures / "manifest_untrusted.json"))
    _save_v1(mismatch, state, _load_manifest(fixtures / "manifest_feature_mismatch.json"))
    incompatible_config = dict(SCORER_MODEL_CONFIG)
    incompatible_config["node_dim"] = 8
    _save_v1(
        incompatible,
        state,
        approved_manifest,
        model_config=incompatible_config,
    )
    _save_v1(tampered, state, approved_manifest, digest="0" * 64)

    legacy_model = TemporalGraphNetwork(**SCORER_MODEL_CONFIG)
    legacy_model.load_state_dict(state)
    TGNTrainer(legacy_model, device="cpu").save_model(str(legacy))

    checked = {
        "missing": assess_checkpoint(
            missing, feature_version=feature_version, allow_test_approval=True
        ),
        "demo_only": assess_checkpoint(
            demo, feature_version=feature_version, allow_test_approval=True
        ),
        "legacy_demo": assess_checkpoint(
            legacy, feature_version=feature_version, allow_test_approval=True
        ),
        "untrusted": assess_checkpoint(
            untrusted, feature_version=feature_version, allow_test_approval=True
        ),
        "feature_mismatch": assess_checkpoint(
            mismatch, feature_version=feature_version, allow_test_approval=True
        ),
        "incompatible": assess_checkpoint(
            incompatible, feature_version=feature_version, allow_test_approval=True
        ),
        "digest_mismatch": assess_checkpoint(
            tampered, feature_version=feature_version, allow_test_approval=True
        ),
        "test_approval": assess_checkpoint(
            approved, feature_version=feature_version, allow_test_approval=True
        ),
        "test_approval_without_flag": assess_checkpoint(
            approved, feature_version=feature_version, allow_test_approval=False
        ),
    }
    bare_config = _write_config(tmp_path / "default-service", approved)
    bare = InferenceService(config_path=str(bare_config), allow_test_approval=True)
    default_service = {
        "production_ready": bare.production_ready,
        "reason": bare.readiness_reason,
        "release_scorecard_satisfied": False,
    }

    config_path = _write_config(tmp_path / "service", missing)
    service = InferenceService(
        config_path=str(config_path),
        feature_version=feature_version,
        allow_test_approval=True,
    )
    if service.production_ready:
        raise RuntimeError("a missing checkpoint was treated as production-ready")

    legacy_ready = service.activate(str(legacy))
    legacy_reason = service.readiness_reason
    rolled_after_legacy = service.rollback()

    untrusted_ready = service.activate(str(untrusted))
    untrusted_reason = service.readiness_reason
    service.rollback()

    mismatch_ready = service.activate(str(mismatch))
    mismatch_reason = service.readiness_reason
    service.rollback()

    incompatible_ready = service.activate(str(incompatible))
    incompatible_reason = service.readiness_reason
    service.rollback()

    tampered_ready = service.activate(str(tampered))
    tampered_reason = service.readiness_reason
    service.rollback()

    demo_ready = service.activate(str(demo))
    demo_reason = service.readiness_reason
    demo_compatible = service.demo_compatible
    if service.production_ready:
        raise RuntimeError("a demo-only checkpoint was treated as production-ready")
    scored = service.predict(DEMO_FLOWS)
    demo_score = {
        "score_class": "demo",
        "detection_quality_result": False,
        "production_ready_at_score": service.production_ready,
        "reason": service.readiness_reason,
        "anomaly_score": scored["anomaly_score"],
        "is_anomaly": scored["is_anomaly"],
    }
    rolled_after_demo = service.rollback()

    activated = service.activate(str(approved))
    approval = None
    if isinstance(service.manifest, dict):
        approval = service.manifest.get("threshold_approval")
    demo_again = service.activate(str(demo))
    restored = service.rollback()

    return {
        "feature_version": feature_version,
        "default_service": default_service,
        "checked": checked,
        "rollback": {
            "missing_production_ready": False,
            "missing_reason": "checkpoint_missing",
            "legacy_activate_production_ready": legacy_ready,
            "legacy_reason": legacy_reason,
            "rollback_after_legacy": rolled_after_legacy,
            "untrusted_activate_production_ready": untrusted_ready,
            "untrusted_reason": untrusted_reason,
            "feature_mismatch_activate_production_ready": mismatch_ready,
            "feature_mismatch_reason": mismatch_reason,
            "incompatible_activate_production_ready": incompatible_ready,
            "incompatible_reason": incompatible_reason,
            "digest_mismatch_activate_production_ready": tampered_ready,
            "digest_mismatch_reason": tampered_reason,
            "demo_activate_production_ready": demo_ready,
            "demo_reason": demo_reason,
            "demo_compatible": demo_compatible,
            "rollback_after_demo": rolled_after_demo,
            "test_approval_activate_production_ready": activated,
            "threshold_approval": approval,
            "allow_test_approval": True,
            "release_scorecard_satisfied": False,
            "detection_quality_result": False,
            "demo_after_test_approval_production_ready": demo_again,
            "rollback_restored_test_approval": restored,
        },
        "demo_score": demo_score,
    }
