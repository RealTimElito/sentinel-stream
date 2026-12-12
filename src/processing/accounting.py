"""Loss accounting for one durable run.

Unexplained loss is source records seen minus the accounted outcomes.
Those outcomes partition a source record:

- adapter rejects
- queue drops, including trim
- durable commits
- quarantine
- duplicates collapsed
- in flight (read, not yet committed or quarantined)

adapter accepts and queue accepts are pipeline checkpoints. They are not
added into that sum, because they would count the same record again.

A second source record with the same event_id increments duplicates collapsed.
A broker redelivery of a stream id that is already committed is not a new
source record and does not increment duplicates collapsed.

The zero-unexplained-loss scorecard gate stays open. Declared capacity is
unknown, so a fixture that reconciles is not a measurement of that gate.
"""

from __future__ import annotations

from typing import Mapping

COUNTER_COLUMNS = (
    "source_records_seen",
    "adapter_accepts",
    "adapter_rejects",
    "queue_accepts",
    "queue_drops",
    "durable_commits",
    "quarantine_count",
    "duplicates_collapsed",
    "in_flight",
)

PUBLIC_COUNTER_NAMES = {
    "quarantine_count": "quarantine",
}

UPSTREAM_COUNTERS = (
    "source_records_seen",
    "adapter_accepts",
    "adapter_rejects",
    "queue_drops",
)

TERMINAL_AND_IN_FLIGHT = (
    "adapter_rejects",
    "queue_drops",
    "durable_commits",
    "quarantine",
    "duplicates_collapsed",
    "in_flight",
)

UNKNOWN_SENSOR_ID = "sentinel.unassigned"
ALERT_SENSOR_ID = "sentinel.alert"

LOSS_GATE_DECISION = "open"
LOSS_GATE_REASON = (
    "Declared capacity is unknown. Fixture reconciliation is not a "
    "measurement of the zero-unexplained-loss scorecard gate."
)


def public_counts(row: Mapping[str, int]) -> dict[str, int]:
    """Map stored counter columns onto the contract's count names."""
    public: dict[str, int] = {}
    for column in COUNTER_COLUMNS:
        name = PUBLIC_COUNTER_NAMES.get(column, column)
        public[name] = int(row.get(column, row.get(name, 0)))
    return public


def unexplained_loss(counts: Mapping[str, int]) -> int:
    """Return source records seen minus the accounted outcomes."""
    accounted = sum(int(counts.get(name, 0)) for name in TERMINAL_AND_IN_FLIGHT)
    return int(counts.get("source_records_seen", 0)) - accounted


def checkpoints_consistent(counts: Mapping[str, int]) -> bool:
    """Return whether the pipeline checkpoints reconcile."""
    source = int(counts.get("source_records_seen", 0))
    adapter_accepts = int(counts.get("adapter_accepts", 0))
    adapter_rejects = int(counts.get("adapter_rejects", 0))
    queue_accepts = int(counts.get("queue_accepts", 0))
    queue_drops = int(counts.get("queue_drops", 0))
    durable = int(counts.get("durable_commits", 0))
    quarantine = int(counts.get("quarantine", 0))
    duplicates = int(counts.get("duplicates_collapsed", 0))
    in_flight = int(counts.get("in_flight", 0))
    return (
        source == adapter_accepts + adapter_rejects
        and adapter_accepts == queue_accepts + queue_drops
        and queue_accepts == durable + quarantine + duplicates + in_flight
    )


def capacity_loss_gate() -> dict[str, str]:
    """Return the scorecard loss gate, which this package does not close."""
    return {
        "gate": "zero_unexplained_processing_loss",
        "decision": LOSS_GATE_DECISION,
        "reason": LOSS_GATE_REASON,
    }
