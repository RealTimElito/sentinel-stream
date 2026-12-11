"""Versioned alert, incident, asset, feedback, audit, and export routes."""

from __future__ import annotations

from typing import Any, Callable, TypeVar

from fastapi import APIRouter, Depends, HTTPException
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field

from src.analyst.access import access_document
from src.analyst.schema import (
    ANALYST_SCHEMA,
    SEVERITY_SCALE_ID,
    SEVERITY_SCALE_STATUS,
    SEVERITY_VALUES,
    AnalystConflict,
    AnalystInputError,
    AnalystNotFound,
    build_created_alert,
    current_time_text,
    require_identity,
)
from src.analyst.store import get_store
from src.inference.auth import Principal, request_limit_status, require

_T = TypeVar("_T")

router = APIRouter(prefix="/v1", tags=["analyst"])


class AlertCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    engine: str
    engine_version: str
    model_version: str
    threshold_version: str
    severity: str
    anomaly_score: float
    evidence_events: list[dict[str, Any]] = Field(min_length=1)


class NoteBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    value: str
    sensitive: bool


class FeedbackCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_ref: str
    note: NoteBody | None = None


class SuppressionCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_ref: str
    reason: str


class ResolveCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    evidence_ref: str


class IncidentCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    title: str
    alert_ids: list[str] = Field(min_length=1)


class AssetCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")

    ip: str
    sensor_id: str
    label: str


def _envelope(**payload: Any) -> dict[str, Any]:
    return {
        "schema_version": ANALYST_SCHEMA,
        "severity_scale_id": SEVERITY_SCALE_ID,
        "severity_scale_status": SEVERITY_SCALE_STATUS,
        **payload,
    }


def _json(status_code: int, payload: dict[str, Any]) -> JSONResponse:
    return JSONResponse(status_code=status_code, content=payload)


def _call(fn: Callable[[], _T]) -> _T:
    try:
        return fn()
    except AnalystNotFound as exc:
        raise HTTPException(status_code=404, detail={"error": exc.error}) from exc
    except AnalystConflict as exc:
        raise HTTPException(status_code=409, detail={"error": exc.error}) from exc
    except AnalystInputError as exc:
        detail: dict[str, Any] = {"error": exc.error}
        if exc.error == "severity_not_in_fixture_scale":
            detail["severity_scale_id"] = SEVERITY_SCALE_ID
            detail["severity_scale_status"] = SEVERITY_SCALE_STATUS
            detail["allowed"] = list(SEVERITY_VALUES)
        raise HTTPException(status_code=400, detail=detail) from exc


@router.get("/meta")
def read_meta(_: Principal = Depends(require("read"))) -> dict[str, Any]:
    return _envelope(
        severity_values=list(SEVERITY_VALUES),
        request_limit=request_limit_status(),
        retention_duration=None,
        retention_duration_status="unagreed",
    )


@router.get("/access-matrix")
def read_access_matrix(_: Principal = Depends(require("read"))) -> dict[str, Any]:
    return access_document()


@router.get("/alerts")
def list_alerts(_: Principal = Depends(require("read"))) -> dict[str, Any]:
    return _envelope(alerts=get_store().list_alerts())


@router.post("/alerts")
def create_alert(
    body: AlertCreate,
    principal: Principal = Depends(require("act")),
) -> JSONResponse:
    def run() -> JSONResponse:
        if body.engine != "tgn":
            raise AnalystInputError("engine_invalid")
        at = current_time_text()
        alert = build_created_alert(
            engine_version=body.engine_version,
            model_version=body.model_version,
            threshold_version=body.threshold_version,
            severity=body.severity,
            anomaly_score=body.anomaly_score,
            events=body.evidence_events,
            actor=principal.principal_id,
            at=at,
        )
        stored, duplicated = get_store().create_alert(alert, principal.principal_id, at)
        return _json(
            200 if duplicated else 201,
            _envelope(deduplicated=duplicated, alert=stored),
        )

    return _call(run)


@router.get("/alerts/{alert_id}")
def read_alert(alert_id: str, _: Principal = Depends(require("read"))) -> dict[str, Any]:
    return _call(lambda: _envelope(alert=get_store().get_alert(alert_id)))


@router.post("/alerts/{alert_id}/feedback")
def create_feedback(
    alert_id: str,
    body: FeedbackCreate,
    principal: Principal = Depends(require("act")),
) -> JSONResponse:
    def run() -> JSONResponse:
        note = None if body.note is None else body.note.model_dump()
        if note is not None:
            require_identity(note["value"], "note")
        record = get_store().add_feedback(
            alert_id,
            principal.principal_id,
            current_time_text(),
            require_identity(body.evidence_ref, "evidence_ref"),
            note,
        )
        return _json(201, _envelope(feedback=record))

    return _call(run)


@router.get("/feedback")
def list_feedback(_: Principal = Depends(require("read"))) -> dict[str, Any]:
    return _envelope(feedback=get_store().list_feedback())


@router.post("/alerts/{alert_id}/suppressions")
def create_suppression(
    alert_id: str,
    body: SuppressionCreate,
    principal: Principal = Depends(require("act")),
) -> JSONResponse:
    def run() -> JSONResponse:
        record = get_store().suppress(
            alert_id,
            principal.principal_id,
            current_time_text(),
            require_identity(body.evidence_ref, "evidence_ref"),
            body.reason,
        )
        return _json(201, _envelope(suppression=record))

    return _call(run)


@router.get("/alerts/{alert_id}/suppressions")
def list_suppressions(alert_id: str, _: Principal = Depends(require("read"))) -> dict[str, Any]:
    return _call(lambda: _envelope(suppressions=get_store().list_suppressions(alert_id)))


@router.get("/alerts/{alert_id}/dedup")
def list_dedup(alert_id: str, _: Principal = Depends(require("read"))) -> dict[str, Any]:
    return _call(lambda: _envelope(dedup=get_store().list_dedup(alert_id)))


@router.post("/alerts/{alert_id}/resolve")
def resolve_alert(
    alert_id: str,
    body: ResolveCreate,
    principal: Principal = Depends(require("act")),
) -> dict[str, Any]:
    def run() -> dict[str, Any]:
        alert = get_store().resolve(
            alert_id,
            principal.principal_id,
            current_time_text(),
            require_identity(body.evidence_ref, "evidence_ref"),
        )
        return _envelope(alert=alert)

    return _call(run)


@router.get("/alerts/{alert_id}/audit")
def read_alert_audit(alert_id: str, _: Principal = Depends(require("read"))) -> dict[str, Any]:
    return _call(lambda: _envelope(audit_history=get_store().list_audit(alert_id)))


@router.get("/audit")
def read_audit(_: Principal = Depends(require("read"))) -> dict[str, Any]:
    return _envelope(audit_history=get_store().list_audit())


@router.post("/incidents")
def create_incident(
    body: IncidentCreate,
    principal: Principal = Depends(require("act")),
) -> JSONResponse:
    def run() -> JSONResponse:
        incident, duplicated = get_store().create_incident(
            body.title,
            body.alert_ids,
            principal.principal_id,
        )
        return _json(
            200 if duplicated else 201,
            _envelope(deduplicated=duplicated, incident=incident),
        )

    return _call(run)


@router.get("/incidents")
def list_incidents(_: Principal = Depends(require("read"))) -> dict[str, Any]:
    return _envelope(incidents=get_store().list_incidents())


@router.get("/incidents/{incident_id}")
def read_incident(incident_id: str, _: Principal = Depends(require("read"))) -> dict[str, Any]:
    return _call(lambda: _envelope(incident=get_store().get_incident(incident_id)))


@router.post("/assets")
def create_asset(
    body: AssetCreate,
    principal: Principal = Depends(require("act")),
) -> JSONResponse:
    def run() -> JSONResponse:
        asset, duplicated = get_store().create_asset(
            body.ip,
            body.sensor_id,
            body.label,
            principal.principal_id,
        )
        return _json(200 if duplicated else 201, _envelope(deduplicated=duplicated, asset=asset))

    return _call(run)


@router.get("/assets")
def list_assets(_: Principal = Depends(require("read"))) -> dict[str, Any]:
    return _envelope(assets=get_store().list_assets())


@router.get("/assets/{asset_id}")
def read_asset(asset_id: str, _: Principal = Depends(require("read"))) -> dict[str, Any]:
    return _call(lambda: _envelope(asset=get_store().get_asset(asset_id)))


@router.get("/export/alerts")
def export_alerts(_: Principal = Depends(require("read"))) -> dict[str, Any]:
    return get_store().export_document()
