"""Local implementation bounds for the durable consumer.

These numbers are not measured service levels. They are not a retention
duration, a recovery point objective, or a recovery time objective.
"""

from __future__ import annotations

# Pending entries idle at least this long may be reclaimed by another consumer.
# This is an implementation bound, not a measured recovery-time objective.
STALE_PENDING_IDLE_MS = 30_000

# Failed delivery attempts before a record is quarantined instead of retried.
# This is an implementation bound, not a measured service level.
MAX_DELIVERY_ATTEMPTS = 3

DURABLE_CONSUMER_GROUP = "durable_workers"
DURABLE_STREAM_NAME = "network_flows"
LIVE_SCOPE = "live"
REPLAY_SCOPE = "replay"
