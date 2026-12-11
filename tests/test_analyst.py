"""Fixture checks for analyst access and the alert lifecycle.

No recall, precision, latency, availability, RPO, or RTO figure is measured.
The severity labels are a fixture scale, not a release scale.
"""

from __future__ import annotations

import hashlib
import json
import subprocess
import sys
import time
import types
from pathlib import Path

import pytest
from fastapi.testclient import TestClient
from starlette.websockets import WebSocketDisconnect

import src.inference.api as api_module
from src.analyst.access import OPERATIONS
from src.analyst.schema import (
    SEVERITY_SCALE_ID,
    SEVERITY_SCALE_STATUS,
    SEVERITY_VALUES,
    set_clock,
)
from src.analyst.store import reset_store
from src.inference.api import app
from src.inference.auth import configure_request_limit, reset_auth

ROOT = Path(__file__).resolve().parents[1]
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "analyst"
PRINCIPALS = FIXTURES / "principals.json"
BASE_SHA = "85783553da3d228d2cb98498974180b661368a1a"
SENSITIVE_MARKER = "fixture-sensitive-marker"
SCORECARD_WORDS = ("recall", "precision", "latency", "availability", "rpo", "rto")
FORBIDDEN_PATHS = [
    "src/processing",
    "src/ingestion",
    "src/ml",
    "src/inference/readiness.py",
    "src/inference/checkpoint.py",
    "tests/test_durable.py",
    "tests/test_ingestion.py",
    "tests/test_evaluation.py",
    # W06 leases dashboard/src and dashboard/public. Those trees are not
    # frozen here. Dockerfile, nginx.conf, and the other dashboard files
    # stay at BASE_SHA. src/export and src/inference/api.py are outside
    # this guard.
    "dashboard/Dockerfile",
    "dashboard/nginx.conf",
    "dashboard/package.json",
    "dashboard/postcss.config.js",
    "dashboard/tailwind.config.js",
    "docker-compose.yml",
    "deploy",
    ".github",
    "requirements.txt",
    "requirements-ci.txt",
    "requirements-durable.txt",
    "pyproject.toml",
    "Makefile",
    "Dockerfile.api",
    "migrations/0001_durable_results.sql",
    "coordination/LEDGER.md",
    "coordination/ledger.json",
    "coordination/contracts",
]
# The migration inventory in tests/test_durable.py must list 0001 then 0002.
# That file is excused from matching BASE_SHA. The W08 lint lease also
# reformats or pins the paths in W08_LINT_EXCUSED, and documents the
# production worker command. deploy/check_local.sh is excused with
# deploy/CI.md so the local check can record hosted run 48890566412.
# Those paths stay listed in the guard and are excluded from the diff.
W08_LINT_EXCUSED = (
    ".github/workflows/ci.yml",
    "deploy/CI.md",
    "deploy/check_local.sh",
    "deploy/docker-compose.prod.yml",
    "pyproject.toml",
    "requirements-ci.txt",
    "src/inference/checkpoint.py",
    "src/inference/readiness.py",
    "src/ml/evaluation.py",
    "src/ml/training.py",
    "src/processing/persist.py",
    "src/processing/schema.py",
)
# The replay helper selects the active interpreter instead of a machine path.
# That file stays listed and is excluded from the freeze diff.
PORTABLE_PATH_EXCUSED = ("tests/test_ingestion.py",)
# Type annotations for the mypy 3.11 check. The directories stay listed in
# the guard. These files are excluded from the freeze diff.
MYPY_ANNOTATION_EXCUSED = (
    "src/ingestion/redis_buffer.py",
    "src/ml/baseline.py",
    "src/ml/graph_construction.py",
    "src/ml/tgn_model.py",
)
# Production entry fix: Python 3.11 image, psycopg pin, and the /api/ strip.
# Those paths stay listed in the guard and are excluded from the freeze diff.
RUNTIME_ENTRY_EXCUSED = (
    "Dockerfile.api",
    "deploy/nginx-tls.conf",
    "requirements.txt",
)
BASE_GUARD_PATHS = [path for path in FORBIDDEN_PATHS if path != "tests/test_durable.py"]


def _guard_pathspecs() -> list[str]:
    specs = list(BASE_GUARD_PATHS)
    specs.extend(f":(exclude){path}" for path in W08_LINT_EXCUSED)
    specs.extend(f":(exclude){path}" for path in PORTABLE_PATH_EXCUSED)
    specs.extend(f":(exclude){path}" for path in MYPY_ANNOTATION_EXCUSED)
    specs.extend(f":(exclude){path}" for path in RUNTIME_ENTRY_EXCUSED)
    return specs


def _commit_present(sha: str) -> bool:
    probe = subprocess.run(
        ["git", "cat-file", "-e", f"{sha}^{{commit}}"],
        cwd=ROOT,
        capture_output=True,
        check=False,
    )
    return probe.returncode == 0


PREDICT_FLOWS = [
    {
        "src_ip": "203.0.113.10",
        "dst_ip": "198.51.100.20",
        "src_port": 40000,
        "dst_port": 443,
        "protocol": 6,
        "timestamp": 1700001000.0,
        "packet_size": 120,
    }
]


class _RedisDown:
    """Stand-in so TestClient startup does not open a Redis socket."""

    def __init__(self, *args, **kwargs):
        raise ConnectionError("redis disabled in tests")


class _Unready:
    production_ready = False
    readiness_reason = "checkpoint_missing"


@pytest.fixture(autouse=True)
def _isolate_runtime(monkeypatch):
    monkeypatch.delenv("MODEL_PATH", raising=False)
    module = types.ModuleType("src.ingestion.redis_buffer")
    module.RedisBuffer = _RedisDown
    monkeypatch.setitem(sys.modules, "src.ingestion.redis_buffer", module)
    reset_auth(str(PRINCIPALS))
    reset_store()
    set_clock(time.time)


@pytest.fixture
def client():
    with TestClient(app) as test_client:
        yield test_client


def _load(name: str) -> dict:
    document = json.loads((FIXTURES / name).read_text(encoding="utf-8"))
    assert document.pop("input_class") == "synthetic_fixture"
    return document


def _headers(role: str) -> dict[str, str]:
    document = json.loads(PRINCIPALS.read_text(encoding="utf-8"))
    for item in document["principals"]:
        if item["role"] == role:
            assert item["token"].startswith("fixture-")
            assert item["principal_id"].startswith("fixture-")
            return {"Authorization": f"Bearer {item['token']}"}
    raise AssertionError(role)


def _token(role: str) -> str:
    return _headers(role)["Authorization"].split(" ", 1)[1]


def _pipe_id(parts: list[str]) -> str:
    assert all("|" not in part for part in parts)
    return hashlib.sha256("|".join(parts).encode("utf-8")).hexdigest()


def _event_id(event: dict) -> str:
    return _pipe_id(
        [
            event["schema_version"],
            event["sensor_id"],
            event["source_id"],
            event["event_timestamp"],
            event["src_ip"],
            event["dst_ip"],
            str(event["src_port"]),
            str(event["dst_port"]),
            str(event["protocol"]),
            event["adapter_record_id"],
        ]
    )


def _fill(path: str, ids: dict[str, str]) -> str:
    filled = path
    for key, value in ids.items():
        filled = filled.replace("{" + key + "}", value)
    return filled


def _body_for(path: str, ids: dict[str, str]) -> dict | None:
    if path == "/v1/alerts":
        return _load("create_alert.json")
    if path.endswith("/feedback"):
        return _load("feedback.json")
    if path.endswith("/suppressions"):
        return _load("suppression.json")
    if path.endswith("/resolve"):
        return _load("resolve.json")
    if path == "/v1/incidents":
        body = _load("incident.json")
        body["alert_ids"] = [ids["alert_id"]]
        return body
    if path == "/v1/assets":
        return _load("asset.json")
    return None


def _request(client: TestClient, method: str, path: str, headers: dict | None, body: dict | None):
    if method == "GET":
        return client.get(path, headers=headers)
    return client.post(path, headers=headers, json=body)


def _assert_no_scorecard(text: str) -> None:
    lowered = text.lower()
    for word in SCORECARD_WORDS:
        assert word not in lowered


def _allow_order(operation) -> tuple:
    if operation.action == "read":
        return (0, operation.path)
    if operation.path.endswith("/feedback"):
        return (1, operation.path)
    if operation.path.endswith("/suppressions"):
        return (2, operation.path)
    if operation.path.endswith("/resolve"):
        return (3, operation.path)
    return (4, operation.path)


def _allow_statuses(operation) -> set[int]:
    if operation.method == "POST" and operation.path in {
        "/v1/alerts",
        "/v1/incidents",
        "/v1/assets",
    }:
        return {200}
    if operation.method == "POST" and operation.path.endswith(("/feedback", "/suppressions")):
        return {201}
    return {200}


def test_fixture_severity_scale_is_not_a_release_scale(client: TestClient):
    scale = json.loads((FIXTURES / "severity_scale.json").read_text(encoding="utf-8"))
    assert scale["input_class"] == "synthetic_fixture"
    assert scale["severity_scale_id"] == SEVERITY_SCALE_ID
    assert scale["severity_scale_status"] == "not_a_release_scale"
    assert scale["severity_scale_status"] == SEVERITY_SCALE_STATUS
    assert tuple(scale["values"]) == SEVERITY_VALUES
    meta = client.get("/v1/meta", headers=_headers("viewer"))
    assert meta.status_code == 200
    body = meta.json()
    assert body["severity_scale_status"] == "not_a_release_scale"
    assert body["severity_values"] == list(SEVERITY_VALUES)
    assert body["retention_duration"] is None
    assert body["retention_duration_status"] == "unagreed"
    assert body["request_limit"]["status"] == "implementation_bound_not_a_measured_capacity"
    _assert_no_scorecard(meta.text)

    rejected = _load("create_alert.json")
    rejected["severity"] = "critical"
    response = client.post("/v1/alerts", headers=_headers("analyst"), json=rejected)
    assert response.status_code == 400
    detail = response.json()["detail"]
    assert detail["error"] == "severity_not_in_fixture_scale"
    assert detail["severity_scale_status"] == "not_a_release_scale"


def test_request_limit_blocks_a_later_allowed_read(client: TestClient):
    configure_request_limit(2, 60)
    headers = _headers("analyst")
    assert client.get("/v1/alerts", headers=headers).status_code == 200
    assert client.get("/v1/alerts", headers=headers).status_code == 200
    limited = client.get("/v1/alerts", headers=headers)
    assert limited.status_code == 429
    detail = limited.json()["detail"]
    assert detail["error"] == "request_limit"
    assert detail["limit"] == 2
    assert detail["window_seconds"] == 60
    assert detail["status"] == "implementation_bound_not_a_measured_capacity"
    _assert_no_scorecard(limited.text)
    assert client.get("/v1/alerts").status_code == 401
    assert client.get("/v1/alerts", headers=_headers("viewer")).status_code == 200
    assert client.get("/health").status_code == 200


def test_access_matrix_denies_and_allows_every_operation(client: TestClient):
    root = client.get("/")
    health = client.get("/health")
    demo = client.post("/demo/predict")
    assert root.status_code == 200
    assert health.status_code == 200
    assert health.json()["status"] == "healthy"
    assert "production_ready" in health.json()
    assert demo.status_code != 401
    assert demo.status_code != 403

    hidden = client.post("/predict", json=PREDICT_FLOWS)
    assert hidden.status_code == 401
    assert hidden.json()["detail"]["error"] == "unauthenticated"
    assert "anomaly_score" not in hidden.text
    viewer_predict = client.post("/predict", json=PREDICT_FLOWS, headers=_headers("viewer"))
    assert viewer_predict.status_code == 403
    assert "anomaly_score" not in viewer_predict.text
    api_module.inference_service = _Unready()
    analyst_predict = client.post("/predict", json=PREDICT_FLOWS, headers=_headers("analyst"))
    assert analyst_predict.status_code == 503
    assert analyst_predict.json()["detail"]["error"] == "production_scoring_declined"
    assert analyst_predict.json()["detail"]["production_ready"] is False
    assert "anomaly_score" not in analyst_predict.text

    created = client.post(
        "/v1/alerts", headers=_headers("analyst"), json=_load("create_alert.json")
    )
    assert created.status_code == 201
    alert_id = created.json()["alert"]["alert_id"]
    incident_body = _load("incident.json")
    incident_body["alert_ids"] = [alert_id]
    incident = client.post("/v1/incidents", headers=_headers("analyst"), json=incident_body)
    assert incident.status_code == 201
    asset = client.post("/v1/assets", headers=_headers("analyst"), json=_load("asset.json"))
    assert asset.status_code == 201
    ids = {
        "alert_id": alert_id,
        "incident_id": incident.json()["incident"]["incident_id"],
        "asset_id": asset.json()["asset"]["asset_id"],
    }
    listed = client.get("/v1/alerts", headers=_headers("analyst"))
    assert len(listed.json()["alerts"]) == 1

    for operation in OPERATIONS:
        path = _fill(operation.path, ids)
        body = _body_for(operation.path, ids)
        anonymous = _request(client, operation.method, path, None, body)
        assert anonymous.status_code == 401, (operation.method, operation.path, anonymous.text)
        assert anonymous.json()["detail"]["error"] == "unauthenticated"
        viewer = _request(client, operation.method, path, _headers("viewer"), body)
        if operation.action == "read":
            assert viewer.status_code == 200, (operation.path, viewer.text)
        else:
            assert viewer.status_code == 403, (operation.path, viewer.text)
            assert viewer.json()["detail"]["error"] == "forbidden"
            assert viewer.json()["detail"]["role"] == "viewer"
    assert len(client.get("/v1/alerts", headers=_headers("analyst")).json()["alerts"]) == 1

    called = set()
    for operation in sorted(OPERATIONS, key=_allow_order):
        path = _fill(operation.path, ids)
        response = _request(
            client,
            operation.method,
            path,
            _headers("analyst"),
            _body_for(operation.path, ids),
        )
        assert response.status_code in _allow_statuses(operation), (
            operation.method,
            operation.path,
            response.status_code,
            response.text,
        )
        called.add((operation.method, operation.path))
    assert called == {(item.method, item.path) for item in OPERATIONS}

    matrix = client.get("/v1/access-matrix", headers=_headers("viewer"))
    assert matrix.status_code == 200
    described = {(item["method"], item["path"]) for item in matrix.json()["operations"]}
    assert described == called
    assert matrix.json()["websocket"]["unauthenticated"] == "deny"
    assert matrix.json()["websocket"]["viewer"] == "deny"
    assert matrix.json()["websocket"]["analyst"] == "allow"
    assert "/demo/predict" in matrix.json()["demo_routes_without_analyst_auth"]


def _walk_routes(routes):
    for route in routes:
        nested = getattr(route, "original_router", None)
        if nested is not None:
            yield from _walk_routes(nested.routes)
            continue
        yield route


def test_routes_match_the_access_matrix():
    found = set()
    for route in _walk_routes(app.routes):
        path = getattr(route, "path", "")
        methods = getattr(route, "methods", None) or set()
        if not str(path).startswith("/v1"):
            continue
        for method in methods:
            if method == "HEAD":
                continue
            found.add((method, path))
    declared = {(item.method, item.path) for item in OPERATIONS}
    assert found == declared


def test_alert_lifecycle_records_feedback_suppression_and_resolution(client: TestClient):
    created_body = _load("create_alert.json")
    event_ids = [_event_id(event) for event in created_body["evidence_events"]]
    expected_alert_id = _pipe_id(
        [
            "tgn",
            created_body["engine_version"],
            created_body["model_version"],
            created_body["threshold_version"],
            *sorted(event_ids),
        ]
    )
    analyst = _headers("analyst")
    viewer = _headers("viewer")

    created = client.post("/v1/alerts", headers=analyst, json=created_body)
    assert created.status_code == 201
    created_doc = created.json()
    assert created_doc["deduplicated"] is False
    assert created_doc["severity_scale_status"] == "not_a_release_scale"
    alert = created_doc["alert"]
    assert alert["schema_version"] == "sentinel.alert.v1"
    assert alert["alert_id"] == expected_alert_id
    assert alert["status"] == "created"
    assert alert["severity"] == "fixture-low"
    assert alert["first_observed"] == "1700001000.0"
    assert alert["last_observed"] == "1700001005.0"
    assert alert["source"] == {"src_ip": "203.0.113.10", "src_port": 40000}
    assert alert["destination"] == {"dst_ip": "198.51.100.20", "dst_port": 443}
    assert sorted(item["event_id"] for item in alert["evidence"]) == sorted(event_ids)
    assert "calibrated_confidence" not in alert
    assert [item["action"] for item in alert["audit_history"]] == ["created"]
    assert alert["audit_history"][0]["actor"] == "fixture-analyst"
    assert alert["audit_history"][0]["evidence_ref"] == "fixture:analyst/events.json"
    _assert_no_scorecard(created.text)

    duplicate_body = _load("create_alert.json")
    duplicate_body["anomaly_score"] = 0.99
    duplicate_body["severity"] = "fixture-high"
    duplicate = client.post("/v1/alerts", headers=analyst, json=duplicate_body)
    assert duplicate.status_code == 200
    assert duplicate.json()["deduplicated"] is True
    assert duplicate.json()["alert"]["alert_id"] == expected_alert_id
    assert duplicate.json()["alert"]["anomaly_score"] == 0.42
    assert duplicate.json()["alert"]["severity"] == "fixture-low"
    dedup = client.get(f"/v1/alerts/{expected_alert_id}/dedup", headers=viewer)
    assert dedup.status_code == 200
    assert len(dedup.json()["dedup"]) == 1
    assert dedup.json()["dedup"][0]["evidence_fingerprint"] == expected_alert_id
    assert dedup.json()["dedup"][0]["actor"] == "fixture-analyst"

    refused = client.post("/v1/alerts", headers=viewer, json=created_body)
    assert refused.status_code == 403
    assert (
        len(client.get(f"/v1/alerts/{expected_alert_id}/dedup", headers=viewer).json()["dedup"])
        == 1
    )

    feedback = client.post(
        f"/v1/alerts/{expected_alert_id}/feedback",
        headers=analyst,
        json=_load("feedback.json"),
    )
    assert feedback.status_code == 201
    assert feedback.json()["feedback"]["note"]["value"] == SENSITIVE_MARKER
    assert (
        client.get(f"/v1/alerts/{expected_alert_id}", headers=viewer).json()["alert"]["status"]
        == "created"
    )
    actions = [
        item["action"]
        for item in client.get(f"/v1/alerts/{expected_alert_id}/audit", headers=viewer).json()[
            "audit_history"
        ]
    ]
    assert actions == ["created", "false_positive_feedback"]

    assert (
        client.post(
            f"/v1/alerts/{expected_alert_id}/suppressions",
            headers=viewer,
            json=_load("suppression.json"),
        ).status_code
        == 403
    )
    suppressed = client.post(
        f"/v1/alerts/{expected_alert_id}/suppressions",
        headers=analyst,
        json=_load("suppression.json"),
    )
    assert suppressed.status_code == 201
    history = client.get(f"/v1/alerts/{expected_alert_id}/suppressions", headers=viewer)
    assert history.status_code == 200
    assert len(history.json()["suppressions"]) == 1
    assert history.json()["suppressions"][0]["reason"] == "fixture-suppression"
    assert history.json()["suppressions"][0]["action"] == "suppressed"

    resolved = client.post(
        f"/v1/alerts/{expected_alert_id}/resolve",
        headers=analyst,
        json=_load("resolve.json"),
    )
    assert resolved.status_code == 200
    resolved_alert = resolved.json()["alert"]
    assert resolved_alert["status"] == "resolved"
    assert resolved_alert["alert_id"] == expected_alert_id
    assert [item["action"] for item in resolved_alert["audit_history"]] == [
        "created",
        "false_positive_feedback",
        "suppressed",
        "resolved",
    ]
    recorded = client.get(f"/v1/alerts/{expected_alert_id}/audit", headers=analyst).json()[
        "audit_history"
    ]
    assert [item["action"] for item in recorded] == [
        "created",
        "false_positive_feedback",
        "suppressed",
        "resolved",
    ]
    assert all(item["evidence_ref"] == "fixture:analyst/events.json" for item in recorded)
    whole = client.get("/v1/audit", headers=viewer)
    assert whole.status_code == 200
    assert [item["action"] for item in whole.json()["audit_history"]] == [
        "created",
        "false_positive_feedback",
        "suppressed",
        "resolved",
    ]
    again = client.post(
        f"/v1/alerts/{expected_alert_id}/feedback",
        headers=analyst,
        json=_load("feedback.json"),
    )
    assert again.status_code == 409
    assert again.json()["detail"]["error"] == "invalid_transition"

    third = client.post("/v1/alerts", headers=analyst, json=created_body)
    assert third.status_code == 200
    assert third.json()["alert"]["status"] == "resolved"
    assert (
        len(client.get(f"/v1/alerts/{expected_alert_id}/dedup", headers=viewer).json()["dedup"])
        == 2
    )
    assert [item["action"] for item in third.json()["alert"]["audit_history"]] == [
        "created",
        "false_positive_feedback",
        "suppressed",
        "resolved",
    ]

    incident_body = _load("incident.json")
    incident_body["alert_ids"] = [expected_alert_id]
    incident = client.post("/v1/incidents", headers=analyst, json=incident_body)
    assert incident.status_code == 201
    incident_id = incident.json()["incident"]["incident_id"]
    assert incident_id == _pipe_id(["sentinel.incident.v1", "fixture-incident", expected_alert_id])
    asset = client.post("/v1/assets", headers=analyst, json=_load("asset.json"))
    assert asset.status_code == 201
    asset_id = asset.json()["asset"]["asset_id"]
    assert asset_id == _pipe_id(["sentinel.asset.v1", "fixture-sensor", "203.0.113.10"])
    again_asset = client.post("/v1/assets", headers=analyst, json=_load("asset.json"))
    assert again_asset.status_code == 200
    assert again_asset.json()["asset"]["asset_id"] == asset_id

    stored = client.get("/v1/feedback", headers=analyst)
    assert stored.status_code == 200
    assert SENSITIVE_MARKER in stored.text
    first_export = client.get("/v1/export/alerts", headers=analyst)
    second_export = client.get("/v1/export/alerts", headers=viewer)
    assert first_export.status_code == 200
    assert second_export.status_code == 200
    assert first_export.json()["export_id"] == second_export.json()["export_id"]
    assert first_export.json()["schema_version"] == "sentinel.export.v1"
    assert first_export.json()["severity_scale_status"] == "not_a_release_scale"
    assert first_export.json()["alerts"][0]["alert_id"] == expected_alert_id
    assert first_export.json()["incidents"][0]["incident_id"] == incident_id
    assert first_export.json()["assets"][0]["asset_id"] == asset_id
    assert first_export.json()["feedback"][0]["feedback_id"]
    assert first_export.json()["feedback"][0]["note"] == {
        "value": "redacted",
        "sensitive": True,
    }
    assert SENSITIVE_MARKER not in first_export.text
    assert SENSITIVE_MARKER not in second_export.text
    assert first_export.json()["suppressions"][0]["suppression_id"]
    assert (
        first_export.json()["dedup"][0]["dedup_id"] == second_export.json()["dedup"][0]["dedup_id"]
    )
    _assert_no_scorecard(first_export.text)

    before = len(client.get("/v1/alerts", headers=viewer).json()["alerts"])
    demo = client.post("/demo/predict")
    after = client.get("/v1/alerts", headers=viewer)
    assert demo.status_code != 401
    assert len(after.json()["alerts"]) == before
    missing = client.get("/v1/alerts/missing-alert", headers=analyst)
    assert missing.status_code == 404
    assert missing.json()["detail"]["error"] == "alert_not_found"


def test_websocket_rejects_unauthenticated_and_accepts_analyst(client: TestClient):
    api_module.inference_service = _Unready()
    with pytest.raises(WebSocketDisconnect) as anonymous:
        with client.websocket_connect("/ws") as socket:
            socket.receive_json()
    assert anonymous.value.code == 1008
    with pytest.raises(WebSocketDisconnect) as viewer:
        with client.websocket_connect("/ws", headers=_headers("viewer")) as socket:
            socket.receive_json()
    assert viewer.value.code == 1008
    bogus = {"Authorization": "Bearer fixture-not-a-principal"}
    with pytest.raises(WebSocketDisconnect) as unknown:
        with client.websocket_connect("/ws", headers=bogus) as socket:
            socket.receive_json()
    assert unknown.value.code == 1008

    with client.websocket_connect("/ws", headers=_headers("analyst")) as socket:
        socket.send_json({"flows": PREDICT_FLOWS})
        declined = socket.receive_json()
    assert declined["error"] == "production_scoring_declined"
    assert declined["production_ready"] is False
    assert "anomaly_score" not in declined
    assert "is_anomaly" not in declined

    with client.websocket_connect(f"/ws?access_token={_token('analyst')}") as socket:
        socket.send_json({"flows": PREDICT_FLOWS})
        query_declined = socket.receive_json()
    assert query_declined["error"] == "production_scoring_declined"


def test_other_workers_files_stay_at_the_branch_base():
    assert "tests/test_durable.py" not in BASE_GUARD_PATHS
    assert "migrations/0001_durable_results.sql" in BASE_GUARD_PATHS
    assert "dashboard" not in BASE_GUARD_PATHS
    assert "dashboard/src" not in BASE_GUARD_PATHS
    assert "dashboard/public" not in BASE_GUARD_PATHS
    assert "dashboard/Dockerfile" in BASE_GUARD_PATHS
    assert "dashboard/nginx.conf" in BASE_GUARD_PATHS
    assert "src/processing" in BASE_GUARD_PATHS
    assert "src/ingestion" in BASE_GUARD_PATHS
    assert "src/ml" in BASE_GUARD_PATHS
    assert "docker-compose.yml" in BASE_GUARD_PATHS
    assert "deploy" in BASE_GUARD_PATHS
    assert "requirements.txt" in BASE_GUARD_PATHS
    assert "requirements-ci.txt" in BASE_GUARD_PATHS
    assert "requirements-durable.txt" in BASE_GUARD_PATHS
    assert "requirements-ci.txt" in W08_LINT_EXCUSED
    for excused in (
        *W08_LINT_EXCUSED,
        *PORTABLE_PATH_EXCUSED,
        *MYPY_ANNOTATION_EXCUSED,
        *RUNTIME_ENTRY_EXCUSED,
    ):
        covered = any(
            excused == guard or excused.startswith(guard + "/") for guard in BASE_GUARD_PATHS
        )
        assert covered, excused
    status = subprocess.run(
        ["git", "status", "--porcelain", "--", *_guard_pathspecs()],
        cwd=ROOT,
        capture_output=True,
        text=True,
        check=False,
    )
    assert status.returncode == 0
    assert status.stdout == ""
    if _commit_present(BASE_SHA):
        diff = subprocess.run(
            ["git", "diff", "--exit-code", BASE_SHA, "--", *_guard_pathspecs()],
            cwd=ROOT,
            capture_output=True,
            text=True,
            check=False,
        )
        assert diff.returncode == 0, diff.stdout + diff.stderr
    migration = (ROOT / "migrations" / "0002_analyst.sql").read_text(encoding="utf-8")
    for name in (
        "analyst_alerts",
        "analyst_audit",
        "analyst_feedback",
        "analyst_suppressions",
        "analyst_dedup",
        "analyst_incidents",
        "analyst_assets",
    ):
        assert f"CREATE TABLE IF NOT EXISTS {name}" in migration
    assert "not_a_release_scale" in migration
    assert "false_positive_feedback" in migration
    lowered = migration.lower()
    for word in SCORECARD_WORDS:
        assert word not in lowered
    durable = (ROOT / "migrations" / "0001_durable_results.sql").read_bytes()
    assert b"CREATE TABLE IF NOT EXISTS durable_events" in durable
    if _commit_present(BASE_SHA):
        original = subprocess.check_output(
            ["git", "show", f"{BASE_SHA}:migrations/0001_durable_results.sql"],
            cwd=ROOT,
        )
        assert durable == original
