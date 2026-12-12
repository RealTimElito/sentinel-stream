"""Helpers for the provisional stability script.

These checks do not run a replay and do not record a measurement.
"""

from __future__ import annotations

from pathlib import Path

import pytest

from scripts import qualify_stability as stability
from scripts.qualify_throughput import LOCAL_PATH_MARKERS


def test_choose_ports_prefers_the_free_ephemeral_pair() -> None:
    assert stability.choose_ports(set()) == (16379, 15432)
    assert stability.choose_ports({16379}) == (26379, 25432)
    assert stability.choose_ports({16379, 15432, 26379}) == (36379, 35432)


def test_choose_ports_rejects_a_full_set() -> None:
    busy = {port for pair in stability.PORT_CANDIDATES for port in pair}
    with pytest.raises(RuntimeError, match="no free loopback"):
        stability.choose_ports(busy)


def test_port_candidates_avoid_refused_host_ports() -> None:
    for redis_port, postgres_port in stability.PORT_CANDIDATES:
        assert redis_port not in stability.REFUSED_PORTS
        assert postgres_port not in stability.REFUSED_PORTS


def test_expected_drops_start_above_the_queue_bound() -> None:
    assert stability.expected_queue_drops(4, 128) == 0
    assert stability.expected_queue_drops(128, 128) == 0
    assert stability.expected_queue_drops(256, 128) == 128
    assert stability.expected_queue_drops(3, 1) == 2


def test_publisher_identity_counts_a_drop_once() -> None:
    stability.publisher_identity(
        {
            "source": 257,
            "accepts": 256,
            "rejected": 0,
            "publisher_deduplicated": 1,
            "dropped": 128,
            "queue_accepts": 128,
            "backpressure": 128,
        }
    )
    with pytest.raises(RuntimeError, match="source"):
        stability.publisher_identity(
            {
                "source": 100,
                "accepts": 256,
                "rejected": 0,
                "publisher_deduplicated": 1,
                "dropped": 128,
                "queue_accepts": 128,
                "backpressure": 128,
            }
        )


def test_latency_climb_uses_the_smoke_baseline() -> None:
    assert stability.latency_climbed(0.010, 0.009) is False
    assert stability.latency_climbed(0.020, 0.009) is True
    assert stability.latency_climbed(0.004, 0.001) is False
    assert stability.latency_climbed(0.007, 0.001) is True


def test_maximum_sustainable_ignores_climbed_and_dropped_steps() -> None:
    candidates = [
        stability.judge_candidate(
            name="smoke",
            source_records_per_second=140.0,
            drops=0,
            pending=0,
            per_event_p95_seconds=0.009,
            baseline_per_event_p95_seconds=None,
        ),
        stability.judge_candidate(
            name="ramp_unique_128",
            source_records_per_second=400.0,
            drops=0,
            pending=0,
            per_event_p95_seconds=0.030,
            baseline_per_event_p95_seconds=0.009,
        ),
        stability.judge_candidate(
            name="ramp_unique_256",
            source_records_per_second=500.0,
            drops=10,
            pending=0,
            per_event_p95_seconds=0.010,
            baseline_per_event_p95_seconds=0.009,
        ),
    ]
    assert candidates[1]["sustainable"] is False
    assert candidates[2]["sustainable"] is False
    chosen = stability.maximum_sustainable(candidates)
    assert chosen["candidate"] == "smoke"
    assert chosen["maximum_sustainable_rate_source_records_per_second"] == 140.0
    assert chosen["declared_capacity"] is False
    assert chosen["provisional"] is True


def test_first_ramp_event_reports_the_earliest_drop() -> None:
    steps = [
        {
            "drops_observed": False,
            "latency_climbed": False,
            "offered_unique_records": 4,
            "max_queue_size": 128,
            "input_rate_source_records_per_second": 100.0,
            "queued_records_per_second": 80.0,
            "drops": 0,
            "pending": 0,
            "per_event_full_path_ms": {"p95_ms": 8.0},
            "full_path_ms": {"p95_ms": 30.0},
            "sample_count": 5,
        },
        {
            "drops_observed": True,
            "latency_climbed": True,
            "offered_unique_records": 256,
            "max_queue_size": 128,
            "input_rate_source_records_per_second": 80.0,
            "queued_records_per_second": 40.0,
            "drops": 128,
            "pending": 0,
            "per_event_full_path_ms": {"p95_ms": 40.0},
            "full_path_ms": {"p95_ms": 900.0},
            "sample_count": 1,
        },
    ]
    started = stability.first_ramp_event(steps, "drops_observed")
    assert started is not None
    assert started["step_index"] == 1
    assert started["offered_unique_records"] == 256
    assert started["drops"] == 128
    assert stability.first_ramp_event(steps[:1], "drops_observed") is None


def test_detection_quality_and_gates_stay_open() -> None:
    quality = stability.detection_quality()
    assert quality["recall"] is None
    assert quality["precision"] is None
    assert quality["false_positive_rate"] is None
    gates = stability.open_gates()
    assert set(gates.values()) == {"open"}
    assert "inference_p95_below_200ms_at_declared_load" in gates
    assert "zero_unexplained_loss_within_declared_capacity" in gates


def test_assemble_report_stays_provisional(tmp_path: Path) -> None:
    smoke = _window(140.0, 0.009)
    sustained = _window(138.0, 0.010)
    ramp_step = {
        "offered_unique_records": 256,
        "max_queue_size": 128,
        "input_rate_source_records_per_second": 90.0,
        "drops": 128,
        "pending": 0,
        "sample_count": 1,
        "drops_observed": True,
        "latency_climbed": False,
        "per_event_full_path_ms": {"p95_ms": 12.0},
        "full_path_ms": {"p95_ms": 400.0},
        "production_ready": False,
        "detection_quality_result": False,
    }
    ramp = {
        "production_ready": False,
        "detection_quality_result": False,
        "steps": [ramp_step],
        "drops_started": {"offered_unique_records": 256},
        "latency_climb_started": None,
    }
    candidates = [
        stability.judge_candidate(
            name="smoke",
            source_records_per_second=140.0,
            drops=0,
            pending=0,
            per_event_p95_seconds=0.009,
            baseline_per_event_p95_seconds=None,
        )
    ]
    report = stability.assemble_report(
        smoke=smoke,
        sustained=sustained,
        sustained_skipped=False,
        ramp=ramp,
        overload=_section(),
        duplicates=_section(),
        readiness=[
            {
                "phase": "loaded",
                "production_ready": False,
                "readiness_reason": "checkpoint_demo_only",
                "feature_version_unset": True,
            }
        ],
        candidates=candidates,
        services={"compose_project": "qual-stability", "torn_down_by_script": True},
        model={"filename": "tgn_model.pt", "production_checkpoint": False},
        observed_hardware={"observed_device": "cpu", "production_envelope": False},
        head_sha="09a254177a6478adf4f237e2a62c367347df14a0",
        origin_sha=stability.EXPECTED_ORIGIN_MAIN,
        branch="qual/stability",
    )
    assert report["label"] == "PROVISIONAL"
    assert report["production_ready"] is False
    assert report["detection_quality_result"] is False
    assert report["fixture_results_are_detection_quality"] is False
    assert report["official_gates_closed"] == []
    assert set(report["official_gates"].values()) == {"open"}
    assert report["maximum_sustainable"]["declared_capacity"] is False
    text_path = tmp_path / "STABILITY.json"
    stability.write_json(text_path, report, portable=True)
    body = text_path.read_text(encoding="utf-8")
    stability.assert_no_local_paths(body)
    for marker in LOCAL_PATH_MARKERS:
        assert marker not in body


def test_assemble_report_rejects_a_ready_checkpoint() -> None:
    smoke = _window(1.0, 0.01)
    smoke["production_ready"] = True
    with pytest.raises(RuntimeError, match="production_ready"):
        stability.assemble_report(
            smoke=smoke,
            sustained=None,
            sustained_skipped=True,
            ramp=_section(),
            overload=_section(),
            duplicates=_section(),
            readiness=[
                {
                    "phase": "loaded",
                    "production_ready": False,
                    "readiness_reason": "checkpoint_demo_only",
                    "feature_version_unset": True,
                }
            ],
            candidates=[],
            services={},
            model={},
            observed_hardware={},
            head_sha="abc",
            origin_sha=stability.EXPECTED_ORIGIN_MAIN,
            branch="qual/stability",
        )


def test_portable_evidence_rejects_local_path_markers(tmp_path: Path) -> None:
    target = tmp_path / "out.json"
    for marker in LOCAL_PATH_MARKERS:
        with pytest.raises(RuntimeError, match="portable evidence"):
            stability.write_json(target, {"note": f"see {marker}models"}, portable=True)
        assert not target.exists()


def test_render_compose_binds_loopback_only() -> None:
    text = stability.render_compose(16379, 15432)
    assert ' "127.0.0.1:16379:6379"' in text
    assert ' "127.0.0.1:15432:5432"' in text
    assert '"6379:6379"' not in text
    assert "8000" not in text
    assert "3000" not in text
    assert "8443" not in text
    with pytest.raises(RuntimeError):
        stability.render_compose(6379, 15432)


def _window(rate: float, per_event: float) -> dict:
    return {
        "production_ready": False,
        "detection_quality_result": False,
        "input_rate_source_records_per_second": rate,
        "per_event_full_path_p95_seconds": per_event,
        "counts": {"dropped": 0},
        "pending_at_end": 0,
        "full_path_ms": {"p95_ms": 30.0},
        "inference_ms": {"p95_ms": 2.0},
    }


def _section() -> dict:
    return {"production_ready": False, "detection_quality_result": False}
