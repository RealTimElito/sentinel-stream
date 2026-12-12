"""Production readiness for a loaded checkpoint.

``FEATURE_VERSION`` stays unknown until the feature processor records one.
A manifest cannot match an unknown feature version, so a default service
stays unready. ``threshold_approval: test`` satisfies the approval check
only when the caller sets ``allow_test_approval``. That flag is how a test
exercises activation. It is not a release approval, and the config default
``0.5`` is not one either.
"""

from __future__ import annotations

import re
from typing import Any, Mapping

from .checkpoint import SCORER_MODEL_VERSION, CheckpointLoad

# None until the feature processor publishes a version string.
FEATURE_VERSION: str | None = None

_CREATED_AT = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$")
_MANIFEST_KEYS = (
    "digest",
    "provenance",
    "model_version",
    "feature_version",
    "threshold_version",
    "thresholds",
    "threshold_approval",
    "evaluation_ref",
)
_PROVENANCE_KEYS = ("producer", "input_class", "demo_only", "trusted", "created_at")


def decide(
    loaded: CheckpointLoad,
    *,
    expected_feature_version: str | None,
    allow_test_approval: bool,
) -> tuple[bool, str]:
    """Return ``(production_ready, reason)`` for one load result."""
    if loaded.status == "missing":
        return False, "checkpoint_missing"
    if loaded.status == "corrupt":
        return False, "checkpoint_corrupt"
    if loaded.status == "incompatible":
        return False, "checkpoint_incompatible"
    if loaded.legacy_demo:
        return False, "checkpoint_demo_only"
    if loaded.status != "loaded" or not loaded.digest_ok or not loaded.weights_loaded:
        return False, loaded.reason or "checkpoint_corrupt"

    reason = manifest_block_reason(
        loaded.manifest,
        expected_feature_version=expected_feature_version,
        allow_test_approval=allow_test_approval,
    )
    if reason is None:
        return True, "ready"
    return False, reason


def manifest_block_reason(
    manifest: Mapping[str, Any] | None,
    *,
    expected_feature_version: str | None,
    allow_test_approval: bool,
) -> str | None:
    """Return None when the manifest meets the production rule."""
    if not isinstance(manifest, Mapping) or not _shape_ok(manifest):
        return "manifest_incomplete"

    provenance = manifest["provenance"]
    if provenance["demo_only"] is True:
        return "checkpoint_demo_only"
    if provenance["trusted"] is not True:
        return "provenance_untrusted"
    if manifest["model_version"] != SCORER_MODEL_VERSION:
        return "model_version_mismatch"

    expected = expected_feature_version if isinstance(expected_feature_version, str) else None
    if not expected:
        return "feature_version_unknown"
    if manifest["feature_version"] != expected:
        return "feature_version_mismatch"
    if not _nonempty_str(manifest.get("evaluation_ref")):
        return "manifest_incomplete"

    approval = manifest["threshold_approval"]
    if approval == "release":
        return None
    if approval == "test" and allow_test_approval:
        return None
    return "threshold_not_approved"


def _shape_ok(manifest: Mapping[str, Any]) -> bool:
    if any(key not in manifest for key in _MANIFEST_KEYS):
        return False
    if not isinstance(manifest["digest"], str) or len(manifest["digest"]) != 64:
        return False
    provenance = manifest["provenance"]
    if not isinstance(provenance, Mapping):
        return False
    if any(key not in provenance for key in _PROVENANCE_KEYS):
        return False
    if not _nonempty_str(provenance.get("producer")) or not _nonempty_str(
        provenance.get("input_class")
    ):
        return False
    if not isinstance(provenance.get("demo_only"), bool) or not isinstance(
        provenance.get("trusted"), bool
    ):
        return False
    created_at = provenance.get("created_at")
    if not isinstance(created_at, str) or _CREATED_AT.fullmatch(created_at) is None:
        return False
    for key in ("model_version", "feature_version", "threshold_version"):
        if not _nonempty_str(manifest.get(key)):
            return False
    if manifest.get("threshold_approval") not in {"test", "release"}:
        return False
    thresholds = manifest.get("thresholds")
    if not isinstance(thresholds, Mapping) or "decision_threshold" not in thresholds:
        return False
    threshold = thresholds["decision_threshold"]
    if isinstance(threshold, bool) or not isinstance(threshold, (int, float)):
        return False
    return _nonempty_str(manifest.get("evaluation_ref"))


def _nonempty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())
