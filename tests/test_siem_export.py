"""SIEM export cursor recovery on synthetic fixtures.

No recall, precision, latency, availability, RPO, or RTO figure is measured.
Severity labels stay off the release scale.
"""

from __future__ import annotations

import json
import sys
import types
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

import src.inference.api as api_module
from src.analyst.store import reset_store
from src.export.routes import reset_cursor_store
from src.export.siem import (
    CursorStore,
    SiemExportError,
    SiemExporter,
    load_fixture_records,
    stable_record_id,
)
from src.inference.api import app
from src.inference.auth import reset_auth

ROOT = Path(__file__).resolve().parents[1]
FIXTURE = ROOT / "tests" / "fixtures" / "siem" / "records.json"
DASHBOARD_FIXTURE = ROOT / "dashboard" / "src" / "fixtures" / "analystView.json"
ANALYST = ROOT / "tests" / "fixtures" / "analyst"
PRINCIPALS = ANALYST / "principals.json"
SECRET = "fixture-siem-secret-marker"
SCORECARD_WORDS = ("recall", "precision", "latency", "availability", "rpo", "rto")


class _RedisDown:
    """Stand-in so TestClient startup does not open a Redis socket."""

    def __init__(self, *args, **kwargs):
        raise ConnectionError("redis disabled in tests")


@pytest.fixture(autouse=True)
def _isolate_runtime(monkeypatch, tmp_path):
    monkeypatch.delenv("MODEL_PATH", raising=False)
    monkeypatch.setenv("SENTINEL_SIEM_CURSOR_PATH", str(tmp_path / "siem-cursor.sqlite"))
    module = types.ModuleType("src.ingestion.redis_buffer")
    module.RedisBuffer = _RedisDown
    monkeypatch.setitem(sys.modules, "src.ingestion.redis_buffer", module)
    reset_auth(str(PRINCIPALS))
    reset_store()
    reset_cursor_store()


def _headers(role: str) -> dict[str, str]:
    document = json.loads(PRINCIPALS.read_text(encoding="utf-8"))
    for item in document["principals"]:
        if item["role"] == role:
            return {"Authorization": f"Bearer {item['token']}"}
    raise AssertionError(role)


def _alert_body(suffix: str) -> dict:
    document = json.loads((ANALYST / "create_alert.json").read_text(encoding="utf-8"))
    assert document.pop("input_class") == "synthetic_fixture"
    for event in document["evidence_events"]:
        event["adapter_record_id"] = f"{event['adapter_record_id']}-{suffix}"
    return document


def _feedback_body() -> dict:
    document = json.loads((ANALYST / "feedback.json").read_text(encoding="utf-8"))
    assert document.pop("input_class") == "synthetic_fixture"
    return document


def _earlier_source(bound: str) -> str:
    for index in range(64):
        source_id = f"fixture-siem-early-{index}"
        if stable_record_id("alert", source_id) < bound:
            return source_id
    raise AssertionError("expected a source id that sorts before the acknowledged id")


def _assert_no_scorecard(text: str) -> None:
    lowered = text.lower()
    for word in SCORECARD_WORDS:
        assert word not in lowered


def test_ids_stay_stable_and_sensitive_fields_are_redacted(tmp_path):
    records = load_fixture_records(FIXTURE)
    left = SiemExporter(records, CursorStore(tmp_path / "left.sqlite"))
    right = SiemExporter(records, CursorStore(tmp_path / "right.sqlite"))
    left_page = left.pull(10)
    right_page = right.pull(10)
    left_ids = [item["record_id"] for item in left_page["records"]]
    right_ids = [item["record_id"] for item in right_page["records"]]
    assert left_ids == right_ids
    assert left_ids == sorted(left_ids)
    expected = {stable_record_id(item["kind"], item["source_id"]) for item in records}
    assert set(left_ids) == expected
    text = json.dumps(left_page)
    assert SECRET not in text
    assert "redacted" in text
    _assert_no_scorecard(text)
    poisoned = json.loads(json.dumps(records))
    poisoned[0]["body"]["recall"] = 0.99
    poisoned_page = SiemExporter(poisoned, CursorStore(tmp_path / "poison.sqlite")).pull(10)
    poisoned_text = json.dumps(poisoned_page)
    assert "recall" not in poisoned_text.lower()
    assert "0.99" not in poisoned_text
    with pytest.raises(SiemExportError) as unknown:
        left.acknowledge(["0" * 64])
    assert unknown.value.error == "unknown_record_id"
    assert left.pull(10)["cursor"] == "origin"


def test_cursor_resumes_after_interruption(tmp_path):
    records = load_fixture_records(FIXTURE)
    path = tmp_path / "cursor.sqlite"
    store = CursorStore(path)
    exporter = SiemExporter(records, store)
    preview = exporter.pull(2)
    preview_ids = [item["record_id"] for item in preview["records"]]
    assert len(preview_ids) == 2
    assert preview["cursor"] == "origin"
    assert SECRET not in json.dumps(preview)
    store.close()

    resumed = SiemExporter(records, CursorStore(path))
    repeated = resumed.pull(2)
    assert [item["record_id"] for item in repeated["records"]] == preview_ids
    held = preview_ids[0]
    inflight = preview_ids[1]
    ack = resumed.acknowledge([held])
    assert ack["cursor"] != "origin"
    assert ack["acknowledged_count"] == 1
    same = resumed.acknowledge([held])
    assert same["cursor"] == ack["cursor"]
    assert same["acknowledged_count"] == 1

    early_source = _earlier_source(held)
    early_id = stable_record_id("alert", early_source)
    assert early_id < held
    extended = [
        *records,
        {
            "kind": "alert",
            "source_id": early_source,
            "observed_at": "1700003999.0",
            "body": {"severity": "fixture-low", "summary": "fixture arrived late"},
        },
    ]
    recovered = SiemExporter(extended, CursorStore(path))
    page = recovered.pull(10)
    got = [item["record_id"] for item in page["records"]]
    expected_remaining = {
        stable_record_id(item["kind"], item["source_id"]) for item in extended
    } - {held}
    assert held not in got
    assert inflight in got
    assert early_id in got
    assert set(got) == expected_remaining
    assert len(got) == len(set(got))
    assert SECRET not in json.dumps(page)
    recovered.acknowledge(got)

    finished = SiemExporter(extended, CursorStore(path))
    tail = finished.pull(10)
    assert tail["records"] == []
    assert tail["pending_count"] == 0
    assert finished.acknowledge(got)["cursor"] == finished.acknowledge([held])["cursor"]


def test_non_synthetic_input_is_refused(tmp_path):
    path = tmp_path / "live.json"
    path.write_text(
        json.dumps({"input_class": "live_capture", "records": [{"kind": "alert"}]}),
        encoding="utf-8",
    )
    with pytest.raises(SiemExportError) as refused:
        load_fixture_records(path)
    assert refused.value.error == "input_class_not_synthetic_fixture"


def test_dashboard_fixture_is_synthetic_and_has_screen_data():
    document = json.loads(DASHBOARD_FIXTURE.read_text(encoding="utf-8"))
    assert document["input_class"] == "synthetic_fixture"
    assert document["severity_scale_status"] == "not_a_release_scale"
    for key in ("alerts", "incidents", "sensors", "feedback", "topology"):
        assert document[key]
    assert document["topology"]["nodes"]
    assert document["topology"]["links"]
    text = DASHBOARD_FIXTURE.read_text(encoding="utf-8").lower()
    assert SECRET not in text
    assert "fixture-sensitive-marker" not in text
    _assert_no_scorecard(text)


def test_siem_route_resumes_without_repeating_acked_ids():
    analyst = _headers("analyst")
    viewer = _headers("viewer")
    with TestClient(app) as client:
        api_module.inference_service = None
        denied = client.get("/siem/export")
        assert denied.status_code == 401
        created = []
        for suffix in ("a", "b"):
            response = client.post("/v1/alerts", headers=analyst, json=_alert_body(suffix))
            assert response.status_code == 201
            created.append(response.json()["alert"]["alert_id"])
        feedback = client.post(
            f"/v1/alerts/{created[0]}/feedback",
            headers=analyst,
            json=_feedback_body(),
        )
        assert feedback.status_code == 201
        assert "fixture-sensitive-marker" in feedback.text
        legacy = client.get("/v1/export/alerts", headers=viewer)
        assert legacy.status_code == 200
        assert legacy.json()["schema_version"] == "sentinel.export.v1"
        assert "fixture-sensitive-marker" not in legacy.text
        page = client.get("/siem/export", params={"limit": 2}, headers=analyst)
        assert page.status_code == 200
        body = page.json()
        assert body["schema_version"] == "sentinel.siem.v1"
        assert body["cursor"] == "origin"
        assert body["severity_scale_status"] == "not_a_release_scale"
        preview_ids = [item["record_id"] for item in body["records"]]
        assert len(preview_ids) == 2
        assert "fixture-sensitive-marker" not in page.text
        _assert_no_scorecard(page.text)
        for item in body["records"]:
            if item["kind"] == "feedback":
                assert item["body"]["note"]["value"] == "redacted"
        repeated = client.get("/siem/export", params={"limit": 2}, headers=viewer)
        assert [item["record_id"] for item in repeated.json()["records"]] == preview_ids
        ack = client.post(
            "/siem/export/ack",
            headers=analyst,
            json={"record_ids": [preview_ids[0]]},
        )
        assert ack.status_code == 200
        assert ack.json()["cursor"] != "origin"
        held = preview_ids[0]
        inflight = preview_ids[1]
    reset_cursor_store()
    with TestClient(app) as client:
        resumed = client.get("/siem/export", params={"limit": 10}, headers=viewer)
        assert resumed.status_code == 200
        got = [item["record_id"] for item in resumed.json()["records"]]
        assert held not in got
        assert inflight in got
        assert len(got) == len(set(got))
        assert "fixture-sensitive-marker" not in resumed.text
        for item in resumed.json()["records"]:
            if item["kind"] == "feedback":
                assert item["body"]["note"]["value"] == "redacted"
        seen = set(preview_ids)
        seen.update(got)
        assert len(seen) == 3
        finish = client.post(
            "/siem/export/ack",
            headers=viewer,
            json={"record_ids": got},
        )
        assert finish.status_code == 200
        empty = client.get("/siem/export", params={"limit": 10}, headers=analyst)
        assert empty.json()["records"] == []
        assert empty.json()["pending_count"] == 0
