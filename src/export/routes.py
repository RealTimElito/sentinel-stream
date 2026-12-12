"""HTTP mount for the SIEM export.

Pull does not advance the cursor. The caller acknowledges ids after they
have been accepted. A process that stops between those two calls exports
the same ids again and does not skip the ones still unacknowledged.
"""

from __future__ import annotations

import os
import tempfile
import threading
from pathlib import Path
from typing import Any, Callable, TypeVar

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import BaseModel, ConfigDict, Field

from src.analyst.store import get_store
from src.export.siem import (
    CursorStore,
    SiemExportError,
    SiemExporter,
    records_from_analyst_document,
)
from src.inference.auth import Principal, require

_T = TypeVar("_T")

router = APIRouter(prefix="/siem", tags=["siem"])

_store: CursorStore | None = None
_store_lock = threading.Lock()


class AckBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    record_ids: list[str] = Field(min_length=1)


def reset_cursor_store() -> None:
    """Close the process cursor so the next call opens the configured path."""
    global _store
    with _store_lock:
        if _store is not None:
            _store.close()
        _store = None


def get_cursor_store() -> CursorStore:
    """Open the cursor file named by SENTINEL_SIEM_CURSOR_PATH."""
    global _store
    with _store_lock:
        if _store is None:
            configured = os.environ.get("SENTINEL_SIEM_CURSOR_PATH")
            if configured:
                path = Path(configured)
            else:
                path = Path(tempfile.gettempdir()) / "sentinel-siem-cursor.sqlite"
            _store = CursorStore(path)
        return _store


def _exporter() -> SiemExporter:
    document = get_store().export_document()
    return SiemExporter(records_from_analyst_document(document), get_cursor_store())


def _call(fn: Callable[[], _T]) -> _T:
    try:
        return fn()
    except SiemExportError as exc:
        raise HTTPException(status_code=400, detail={"error": exc.error}) from exc


@router.get("/export")
def export_siem(
    limit: int = Query(default=50, ge=1, le=500),
    _: Principal = Depends(require("read")),
) -> dict[str, Any]:
    return _call(lambda: _exporter().pull(limit))


@router.post("/export/ack")
def acknowledge_siem(
    body: AckBody,
    _: Principal = Depends(require("read")),
) -> dict[str, Any]:
    return _call(lambda: _exporter().acknowledge(body.record_ids))
