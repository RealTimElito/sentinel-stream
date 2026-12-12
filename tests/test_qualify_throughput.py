"""Helpers for the provisional throughput script.

These checks do not run a replay and do not record a measurement.
"""

from __future__ import annotations

import importlib.util
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location(
    "qualify_throughput",
    ROOT / "scripts" / "qualify_throughput.py",
)
assert SPEC is not None and SPEC.loader is not None
qualify = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(qualify)


def test_nearest_rank_p95_uses_ceil() -> None:
    assert qualify.p95([1, 2, 3, 4, 5, 6, 7, 8, 9, 10]) == 10
    assert qualify.p95([0.1, 0.2, 0.3]) == 0.3


def test_detection_quality_has_no_numeric_claims() -> None:
    quality = qualify.detection_quality()
    assert quality["recall"] is None
    assert quality["precision"] is None
    assert quality["false_positive_rate"] is None
    assert quality["approved_labeled_holdout_present"] is False
    assert quality["dataset_downloaded"] is False


def test_official_gates_stay_open() -> None:
    gates = qualify.open_gates()
    assert gates
    assert set(gates.values()) == {"open"}
    assert "inference_p95_below_200ms_at_declared_load" in gates
    assert "zero_unexplained_loss_within_declared_capacity" in gates
    assert "recovery_within_agreed_rpo_rto" in gates


def test_batch_identity_rejects_a_broken_count() -> None:
    qualify.assert_batch_identity(
        {
            "source": 4,
            "accepted": 3,
            "rejected": 0,
            "publisher_deduplicated": 1,
            "dropped": 0,
            "rows": 3,
            "committed": 3,
            "pending": 0,
            "acked": 4,
            "redis_messages": 4,
        }
    )
    try:
        qualify.assert_batch_identity(
            {
                "source": 4,
                "accepted": 3,
                "rejected": 0,
                "publisher_deduplicated": 0,
                "dropped": 0,
                "rows": 3,
                "committed": 3,
                "pending": 0,
                "acked": 4,
                "redis_messages": 4,
            }
        )
    except RuntimeError as exc:
        assert "source records" in str(exc)
    else:
        raise AssertionError("broken source identity was accepted")


def test_portable_evidence_rejects_local_path_markers() -> None:
    qualify.assert_no_local_paths('{"label": "PROVISIONAL"}')
    for marker in qualify.LOCAL_PATH_MARKERS:
        try:
            qualify.assert_no_local_paths(f"see {marker}models")
        except RuntimeError as exc:
            assert marker in str(exc)
        else:
            raise AssertionError(f"marker {marker} was accepted")
