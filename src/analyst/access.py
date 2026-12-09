"""Role checks for the versioned analyst surface.

The fixture severity scale is not a release scale. Request limits are an
implementation bound, not a measured capacity.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Literal, Never

Role = Literal["analyst", "viewer"]
Action = Literal["read", "act"]

DEMO_ROUTES = ("/", "/health", "/demo/predict")
SCORING_HTTP_ROUTE = "/predict"
WEBSOCKET_ROUTE = "/ws"


def role_allows(role: Role, action: Action) -> bool:
    """Return whether this role may perform the action."""
    if action == "read":
        if role == "analyst" or role == "viewer":
            return True
        unexpected_role: Never = role
        raise AssertionError(unexpected_role)
    if action == "act":
        if role == "analyst":
            return True
        if role == "viewer":
            return False
        unexpected_role = role
        raise AssertionError(unexpected_role)
    unexpected_action: Never = action
    raise AssertionError(unexpected_action)


@dataclass(frozen=True)
class Operation:
    """One versioned analyst route and the action it requires."""

    method: str
    path: str
    action: Action


OPERATIONS: tuple[Operation, ...] = (
    Operation("GET", "/v1/meta", "read"),
    Operation("GET", "/v1/access-matrix", "read"),
    Operation("GET", "/v1/alerts", "read"),
    Operation("POST", "/v1/alerts", "act"),
    Operation("GET", "/v1/alerts/{alert_id}", "read"),
    Operation("POST", "/v1/alerts/{alert_id}/feedback", "act"),
    Operation("GET", "/v1/feedback", "read"),
    Operation("POST", "/v1/alerts/{alert_id}/suppressions", "act"),
    Operation("GET", "/v1/alerts/{alert_id}/suppressions", "read"),
    Operation("GET", "/v1/alerts/{alert_id}/dedup", "read"),
    Operation("POST", "/v1/alerts/{alert_id}/resolve", "act"),
    Operation("GET", "/v1/alerts/{alert_id}/audit", "read"),
    Operation("GET", "/v1/audit", "read"),
    Operation("POST", "/v1/incidents", "act"),
    Operation("GET", "/v1/incidents", "read"),
    Operation("GET", "/v1/incidents/{incident_id}", "read"),
    Operation("POST", "/v1/assets", "act"),
    Operation("GET", "/v1/assets", "read"),
    Operation("GET", "/v1/assets/{asset_id}", "read"),
    Operation("GET", "/v1/export/alerts", "read"),
)


def access_document() -> dict[str, object]:
    """Describe the access matrix. This is not a release-approval record."""
    operations = []
    for item in OPERATIONS:
        operations.append(
            {
                "method": item.method,
                "path": item.path,
                "action": item.action,
                "unauthenticated": "deny",
                "viewer": "allow" if role_allows("viewer", item.action) else "deny",
                "analyst": "allow" if role_allows("analyst", item.action) else "deny",
            }
        )
    return {
        "schema_version": "sentinel.access.v1",
        "roles": ["analyst", "viewer"],
        "unauthenticated": "deny",
        "operations": operations,
        "http_scoring": {
            "method": "POST",
            "path": SCORING_HTTP_ROUTE,
            "action": "act",
            "unauthenticated": "deny",
            "viewer": "deny",
            "analyst": "allow",
        },
        "websocket": {
            "path": WEBSOCKET_ROUTE,
            "action": "act",
            "unauthenticated": "deny",
            "viewer": "deny",
            "analyst": "allow",
        },
        "demo_routes_without_analyst_auth": list(DEMO_ROUTES),
    }
