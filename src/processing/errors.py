"""Errors raised by the durable consumer."""

from __future__ import annotations


class SchemaReject(ValueError):
    """A stream record cannot be made into a valid durable result."""

    def __init__(
        self,
        reason: str,
        *,
        sensor_id: str | None = None,
        identity_id: str | None = None,
    ) -> None:
        super().__init__(reason)
        self.reason = reason
        self.sensor_id = sensor_id
        self.identity_id = identity_id


class PersistenceError(RuntimeError):
    """A durable write or counter update failed."""
