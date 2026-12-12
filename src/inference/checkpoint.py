"""Constrained ``sentinel.checkpoint.v1`` checkpoints.

Production load reads a tensor checkpoint with ``weights_only=True`` and checks
a SHA-256 digest of the canonical checkpoint bytes. The digest field is left
out of those bytes. A legacy trainer save or a bare state dict is not this
format.
"""

from __future__ import annotations

import hashlib
import json
import os
from dataclasses import dataclass
from typing import Any, Mapping, TypedDict

import torch

CHECKPOINT_FORMAT = "sentinel.checkpoint.v1"


class ScorerModelConfig(TypedDict):
    """Beta scorer dimensions. A later contract revision has to change this set."""

    node_dim: int
    edge_dim: int
    time_dim: int
    memory_dim: int
    message_dim: int
    num_layers: int
    num_heads: int
    dropout: float


# Beta scorer dimensions. A later contract revision has to change this set.
SCORER_MODEL_CONFIG: ScorerModelConfig = {
    "node_dim": 64,
    "edge_dim": 32,
    "time_dim": 16,
    "memory_dim": 64,
    "message_dim": 64,
    "num_layers": 2,
    "num_heads": 4,
    "dropout": 0.1,
}

# Identity of the network InferenceService constructs from SCORER_MODEL_CONFIG.
SCORER_MODEL_VERSION = "tgn.sentinel.beta.v1"

_REQUIRED_TOP_LEVEL = ("format", "model_state_dict", "model_config", "manifest")


@dataclass
class CheckpointLoad:
    """Facts from a file read. Production readiness is decided separately."""

    status: str
    reason: str
    manifest: dict[str, Any] | None = None
    digest_ok: bool = False
    config_compatible: bool = False
    weights_loaded: bool = False
    legacy_demo: bool = False
    format_name: str | None = None


def config_compatible(model_config: Mapping[str, Any] | None) -> bool:
    """Return whether model_config is the beta scorer's dimension set."""
    if not isinstance(model_config, Mapping):
        return False
    if set(model_config.keys()) != set(SCORER_MODEL_CONFIG.keys()):
        return False
    for key, expected in SCORER_MODEL_CONFIG.items():
        actual = model_config[key]
        if isinstance(actual, bool) or isinstance(expected, bool):
            return False
        if isinstance(expected, float):
            if not isinstance(actual, (int, float)) or float(actual) != float(expected):
                return False
        elif actual != expected:
            return False
    return True


def canonical_checkpoint_bytes(checkpoint: Mapping[str, Any]) -> bytes:
    """UTF-8 canonical JSON of the checkpoint with manifest.digest removed."""
    payload = {key: value for key, value in checkpoint.items() if key != "manifest"}
    manifest = checkpoint.get("manifest")
    if isinstance(manifest, Mapping):
        payload["manifest"] = {key: value for key, value in manifest.items() if key != "digest"}
    else:
        payload["manifest"] = manifest
    return json.dumps(
        _normalize(payload),
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=True,
    ).encode("utf-8")


def digest_hex(checkpoint: Mapping[str, Any]) -> str:
    """Lowercase SHA-256 hex of the canonical checkpoint bytes."""
    return hashlib.sha256(canonical_checkpoint_bytes(checkpoint)).hexdigest()


def build_checkpoint(
    model_state_dict: Mapping[str, Any],
    *,
    manifest: Mapping[str, Any],
    model_config: Mapping[str, Any] | None = None,
    optimizer_state_dict: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Return a v1 checkpoint mapping with ``manifest.digest`` filled in."""
    body_manifest = {key: value for key, value in manifest.items() if key != "digest"}
    checkpoint: dict[str, Any] = {
        "format": CHECKPOINT_FORMAT,
        "model_state_dict": dict(model_state_dict),
        "model_config": dict(model_config or SCORER_MODEL_CONFIG),
        "manifest": body_manifest,
    }
    if optimizer_state_dict is not None:
        checkpoint["optimizer_state_dict"] = dict(optimizer_state_dict)
    checkpoint["manifest"] = {**body_manifest, "digest": digest_hex(checkpoint)}
    return checkpoint


def save_checkpoint(path: str, checkpoint: Mapping[str, Any]) -> None:
    """Write a checkpoint. Load this file only with ``weights_only=True``."""
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    torch.save(dict(checkpoint), path)


def load_into(model: torch.nn.Module, path: str) -> CheckpointLoad:
    """Load ``path`` into ``model`` when the weights are safe to apply.

    Missing, unreadable, and digest-mismatched files leave ``model`` unchanged.
    Dimension mismatches leave ``model`` unchanged. A legacy trainer checkpoint
    or bare state dict may update weights and is marked ``legacy_demo``.
    """
    if not os.path.isfile(path):
        return CheckpointLoad(status="missing", reason="checkpoint_missing")

    try:
        payload = torch.load(path, map_location="cpu", weights_only=True)
    except Exception:
        return CheckpointLoad(status="corrupt", reason="checkpoint_corrupt")

    if not isinstance(payload, Mapping):
        return CheckpointLoad(status="corrupt", reason="checkpoint_corrupt")

    format_name = payload.get("format") if isinstance(payload.get("format"), str) else None
    if format_name == CHECKPOINT_FORMAT:
        return _load_v1(model, payload)

    if format_name is not None:
        return CheckpointLoad(
            status="incompatible",
            reason="checkpoint_incompatible",
            format_name=format_name,
        )

    return _load_legacy(model, payload)


def _load_v1(model: torch.nn.Module, payload: Mapping[str, Any]) -> CheckpointLoad:
    if any(key not in payload for key in _REQUIRED_TOP_LEVEL):
        return CheckpointLoad(
            status="corrupt", reason="checkpoint_corrupt", format_name=CHECKPOINT_FORMAT
        )

    manifest = payload.get("manifest")
    model_config = payload.get("model_config")
    state = payload.get("model_state_dict")
    if not isinstance(manifest, Mapping) or not isinstance(state, Mapping):
        return CheckpointLoad(
            status="corrupt", reason="checkpoint_corrupt", format_name=CHECKPOINT_FORMAT
        )
    if not _tensor_state(state):
        return CheckpointLoad(
            status="corrupt", reason="checkpoint_corrupt", format_name=CHECKPOINT_FORMAT
        )

    recorded = manifest.get("digest")
    try:
        expected = digest_hex(payload)
    except TypeError:
        return CheckpointLoad(
            status="corrupt",
            reason="checkpoint_corrupt",
            format_name=CHECKPOINT_FORMAT,
        )
    digest_ok = isinstance(recorded, str) and recorded == expected
    if not digest_ok:
        return CheckpointLoad(
            status="corrupt",
            reason="checkpoint_corrupt",
            manifest=dict(manifest),
            digest_ok=False,
            format_name=CHECKPOINT_FORMAT,
        )

    compatible = config_compatible(model_config if isinstance(model_config, Mapping) else None)
    if not compatible:
        return CheckpointLoad(
            status="incompatible",
            reason="checkpoint_incompatible",
            manifest=dict(manifest),
            digest_ok=True,
            config_compatible=False,
            format_name=CHECKPOINT_FORMAT,
        )

    if not _apply_state_dict(model, state):
        return CheckpointLoad(
            status="incompatible",
            reason="checkpoint_incompatible",
            manifest=dict(manifest),
            digest_ok=True,
            config_compatible=True,
            format_name=CHECKPOINT_FORMAT,
        )

    return CheckpointLoad(
        status="loaded",
        reason="loaded",
        manifest=dict(manifest),
        digest_ok=True,
        config_compatible=True,
        weights_loaded=True,
        legacy_demo=False,
        format_name=CHECKPOINT_FORMAT,
    )


def _load_legacy(model: torch.nn.Module, payload: Mapping[str, Any]) -> CheckpointLoad:
    if "model_state_dict" in payload:
        state = payload.get("model_state_dict")
    elif _tensor_state(payload):
        state = payload
    else:
        return CheckpointLoad(status="corrupt", reason="checkpoint_corrupt")

    if not isinstance(state, Mapping) or not _tensor_state(state):
        return CheckpointLoad(status="corrupt", reason="checkpoint_corrupt")
    if not _apply_state_dict(model, state):
        return CheckpointLoad(
            status="incompatible", reason="checkpoint_incompatible", legacy_demo=True
        )
    return CheckpointLoad(
        status="loaded",
        reason="checkpoint_demo_only",
        weights_loaded=True,
        legacy_demo=True,
    )


def _tensor_state(state: Mapping[str, Any]) -> bool:
    if not state:
        return False
    return all(isinstance(value, torch.Tensor) for value in state.values())


def _apply_state_dict(model: torch.nn.Module, state: Mapping[str, Any]) -> bool:
    prior = {key: value.detach().cpu().clone() for key, value in model.state_dict().items()}
    try:
        model.load_state_dict(state, strict=True)
    except Exception:
        model.load_state_dict(prior)
        return False
    return True


def _normalize(value: Any) -> Any:
    if isinstance(value, torch.Tensor):
        cpu = value.detach().cpu().contiguous()
        return {
            "dtype": str(cpu.dtype).removeprefix("torch."),
            "shape": list(cpu.shape),
            "data_hex": cpu.numpy().tobytes(order="C").hex(),
        }
    if isinstance(value, Mapping):
        return {str(key): _normalize(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_normalize(item) for item in value]
    if isinstance(value, bool) or value is None or isinstance(value, (int, str)):
        return value
    if isinstance(value, float):
        return value
    raise TypeError(f"checkpoint value is not canonical: {type(value).__name__}")
