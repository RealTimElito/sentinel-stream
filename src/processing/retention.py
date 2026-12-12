"""Retention and replay behavior.

The retention duration is unagreed. This module does not assign a duration,
a recovery point objective, or a recovery time objective. Durable rows and
stream entries are not expired by age.

Replay is a new read of an approved fixture or an approved passive replay
through the same validation and idempotent write path. It produces the same
event_id values. Replay does not insert a second durable row. Replay counters
are stored separately from live acceptance counters. Live capture is not an
authorized replay source.
"""

from __future__ import annotations

RETENTION_DURATION = None
RETENTION_DURATION_STATUS = "unagreed"
RECOVERY_POINT_OBJECTIVE = None
RECOVERY_TIME_OBJECTIVE = None

AUTHORIZED_INPUT_CLASSES = ("synthetic_fixture", "approved_passive_replay")
LIVE_CAPTURE_IS_REPLAY_SOURCE = False


def retention_policy() -> dict[str, object]:
    """Return the retention and replay rules this package implements."""
    return {
        "retention_duration": RETENTION_DURATION,
        "retention_duration_status": RETENTION_DURATION_STATUS,
        "recovery_point_objective": RECOVERY_POINT_OBJECTIVE,
        "recovery_time_objective": RECOVERY_TIME_OBJECTIVE,
        "expires_rows_by_age": False,
        "replay_creates_second_row": False,
        "replay_accounting_separate_from_live": True,
        "live_capture_is_authorized_replay_source": LIVE_CAPTURE_IS_REPLAY_SOURCE,
        "authorized_input_classes": list(AUTHORIZED_INPUT_CLASSES),
        "reclaim_idle_is_retention": False,
        "retry_bound_is_retention": False,
    }
