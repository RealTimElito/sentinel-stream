"""Fixture-token authentication for analyst HTTP routes and the scoring socket.

Tokens are loaded from a caller-supplied file. This module does not embed a
production credential. The request limit is an implementation bound, not a
measured capacity.
"""

from __future__ import annotations

import json
import threading
import time
from dataclasses import dataclass
from typing import Annotated

from fastapi import Header, HTTPException, WebSocket

from src.analyst.access import Action, Role, role_allows

REQUEST_LIMIT_STATUS = "implementation_bound_not_a_measured_capacity"
DEFAULT_REQUEST_LIMIT = 100
DEFAULT_WINDOW_SECONDS = 60


@dataclass(frozen=True)
class Principal:
    """An authenticated fixture or configured user."""

    principal_id: str
    role: Role


class RequestLimiter:
    """Count allowed calls per principal inside a fixed window."""

    def __init__(self, limit: int, window_seconds: int) -> None:
        if limit < 1:
            raise ValueError("request limit must be at least 1")
        if window_seconds < 1:
            raise ValueError("request window must be at least 1 second")
        self.limit = limit
        self.window_seconds = window_seconds
        self._hits: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def allow(self, principal_id: str, now: float | None = None) -> bool:
        moment = time.monotonic() if now is None else now
        with self._lock:
            hits = [
                item
                for item in self._hits.get(principal_id, [])
                if moment - item < self.window_seconds
            ]
            if len(hits) >= self.limit:
                self._hits[principal_id] = hits
                return False
            hits.append(moment)
            self._hits[principal_id] = hits
            return True


_by_token: dict[str, Principal] = {}
_limiter = RequestLimiter(DEFAULT_REQUEST_LIMIT, DEFAULT_WINDOW_SECONDS)
_auth_lock = threading.Lock()


def reset_auth(
    path: str | None = None,
    *,
    limit: int = DEFAULT_REQUEST_LIMIT,
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
) -> None:
    """Replace principals and the limiter. An empty path accepts nobody."""
    global _by_token, _limiter
    loaded: dict[str, Principal] = {}
    if path:
        loaded = _load_principals(path)
    with _auth_lock:
        _by_token = loaded
        _limiter = RequestLimiter(limit, window_seconds)


def configure_request_limit(limit: int, window_seconds: int = DEFAULT_WINDOW_SECONDS) -> None:
    """Set the limit used by later HTTP calls and drop current counters."""
    global _limiter
    with _auth_lock:
        _limiter = RequestLimiter(limit, window_seconds)


def request_limit_status() -> dict[str, object]:
    """Describe the active limit without treating it as a capacity measurement."""
    limiter = _current_limiter()
    return {
        "limit": limiter.limit,
        "window_seconds": limiter.window_seconds,
        "status": REQUEST_LIMIT_STATUS,
        "applies_to": "authenticated HTTP routes the caller is allowed to use",
    }


def principal_from_authorization(header: str | None) -> Principal | None:
    """Return the principal for a Bearer header, or None when it does not match."""
    if header is None:
        return None
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token or token != token.strip():
        return None
    with _auth_lock:
        return _by_token.get(token)


def principal_from_websocket(websocket: WebSocket) -> Principal | None:
    """Accept a bearer header or an access_token query parameter."""
    principal = principal_from_authorization(websocket.headers.get("authorization"))
    if principal is not None:
        return principal
    token = websocket.query_params.get("access_token")
    if not token or token != token.strip():
        return None
    with _auth_lock:
        return _by_token.get(token)


def scoring_socket_allowed(principal: Principal | None) -> bool:
    """The scoring socket is an act. Viewers and anonymous clients are refused."""
    if principal is None:
        return False
    return role_allows(principal.role, "act")


def require(action: Action):
    """FastAPI dependency: authenticate, authorize, then apply the request limit."""

    def dependency(
        authorization: Annotated[str | None, Header()] = None,
    ) -> Principal:
        principal = principal_from_authorization(authorization)
        if principal is None:
            raise HTTPException(status_code=401, detail={"error": "unauthenticated"})
        if not role_allows(principal.role, action):
            raise HTTPException(
                status_code=403,
                detail={"error": "forbidden", "role": principal.role},
            )
        limiter = _current_limiter()
        if not limiter.allow(principal.principal_id):
            raise HTTPException(
                status_code=429,
                detail={
                    "error": "request_limit",
                    "limit": limiter.limit,
                    "window_seconds": limiter.window_seconds,
                    "status": REQUEST_LIMIT_STATUS,
                },
            )
        return principal

    return dependency


def _current_limiter() -> RequestLimiter:
    with _auth_lock:
        return _limiter


def _load_principals(path: str) -> dict[str, Principal]:
    with open(path, "r", encoding="utf-8") as handle:
        document = json.load(handle)
    if document.get("input_class") != "synthetic_fixture":
        raise ValueError("principal file input_class must be synthetic_fixture")
    found: dict[str, Principal] = {}
    seen_ids: set[str] = set()
    for item in document.get("principals", []):
        token = item.get("token")
        principal_id = item.get("principal_id")
        role = item.get("role")
        if not isinstance(token, str) or not token.startswith("fixture-"):
            raise ValueError("principal token must be an obvious fixture token")
        if not isinstance(principal_id, str) or not principal_id.startswith("fixture-"):
            raise ValueError("principal id must be an obvious fixture id")
        if role != "analyst" and role != "viewer":
            raise ValueError("principal role must be analyst or viewer")
        if token in found or principal_id in seen_ids:
            raise ValueError("duplicate fixture principal")
        found[token] = Principal(principal_id=principal_id, role=role)
        seen_ids.add(principal_id)
    if "analyst" not in {item.role for item in found.values()}:
        raise ValueError("fixture principals must include an analyst")
    if "viewer" not in {item.role for item in found.values()}:
        raise ValueError("fixture principals must include a viewer")
    return found
