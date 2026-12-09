"""Translate a W03 adapter event into a body the durable parser accepts.

``build_provenance`` records the adapter identity as ``provenance.adapter_name``.
``parse_stream_fields`` requires ``provenance.adapter`` and rejects unknown
provenance keys. This module copies that identity onto the durable field.
It does not change the ingest contract or the durable contract.
"""

from __future__ import annotations

import copy
from typing import Any, Mapping

from src.processing.schema import EVENT_SCHEMA, parse_stream_fields


def translate_adapter_event(event: Mapping[str, Any]) -> dict[str, Any]:
    """Return a durable ``sentinel.event.v1`` body for one adapter event.

    The caller's event is not modified. ``provenance.adapter_name`` is copied
    to ``provenance.adapter`` and then omitted, because the durable parser
    rejects the adapter field name. The identity string itself is kept.
    ``parse_stream_fields`` must accept the result. A body it rejects is not
    returned.
    """
    if not isinstance(event, Mapping):
        raise ValueError("event must be an object")
    body = copy.deepcopy(dict(event))
    if body.get("schema_version") != EVENT_SCHEMA:
        raise ValueError("refusing to translate a record that is not sentinel.event.v1")
    raw_provenance = body.get("provenance")
    if not isinstance(raw_provenance, dict):
        raise ValueError("event provenance must be an object")
    provenance = dict(raw_provenance)
    adapter_name = provenance.pop("adapter_name", None)
    existing = provenance.get("adapter")
    if adapter_name is None and existing is None:
        raise ValueError("provenance is missing adapter_name")
    if adapter_name is not None:
        identity = _identity(adapter_name, "adapter_name")
        if existing is None:
            provenance["adapter"] = identity
        elif _identity(existing, "adapter") != identity:
            raise ValueError(
                "provenance.adapter does not match adapter_name; "
                "refusing to drop an adapter identity"
            )
    else:
        _identity(existing, "adapter")
    body["provenance"] = provenance
    parse_stream_fields(body)
    return body


def _identity(value: Any, field: str) -> str:
    if not isinstance(value, str) or not value.strip() or value != value.strip():
        raise ValueError(f"provenance.{field} must be a non-empty string")
    return value
