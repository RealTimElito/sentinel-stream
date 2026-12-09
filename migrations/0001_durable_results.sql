-- Retention duration is unagreed. This schema does not declare a row TTL,
-- a recovery point objective, or a recovery time objective.
-- Replay does not insert a second row for an event_id or alert_id that is
-- already committed. accounting_scope separates replay counters from live
-- acceptance counters.

CREATE TABLE IF NOT EXISTS durable_events (
    event_id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    sensor_id TEXT NOT NULL,
    source_id TEXT NOT NULL,
    event_timestamp TEXT NOT NULL,
    ingest_timestamp TEXT NOT NULL,
    src_ip TEXT NOT NULL,
    dst_ip TEXT NOT NULL,
    src_port INTEGER NOT NULL,
    dst_port INTEGER NOT NULL,
    protocol INTEGER NOT NULL,
    packet_size INTEGER,
    tcp_flags INTEGER,
    adapter_record_id TEXT NOT NULL,
    evidence_ref TEXT NOT NULL,
    provenance JSONB NOT NULL,
    features JSONB,
    event_body JSONB NOT NULL,
    stream_id TEXT NOT NULL,
    accounting_scope TEXT NOT NULL CHECK (accounting_scope IN ('live', 'replay')),
    committed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS durable_events_sensor_idx
    ON durable_events (sensor_id);

CREATE TABLE IF NOT EXISTS durable_alerts (
    alert_id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    engine TEXT NOT NULL,
    engine_version TEXT NOT NULL,
    model_version TEXT NOT NULL,
    threshold_version TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('created', 'resolved')),
    anomaly_score DOUBLE PRECISION NOT NULL,
    first_observed TEXT NOT NULL,
    last_observed TEXT NOT NULL,
    evidence JSONB NOT NULL,
    source JSONB NOT NULL,
    destination JSONB NOT NULL,
    audit_history JSONB NOT NULL,
    alert_body JSONB NOT NULL,
    stream_id TEXT NOT NULL,
    accounting_scope TEXT NOT NULL CHECK (accounting_scope IN ('live', 'replay')),
    committed_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS quarantine_records (
    id BIGSERIAL PRIMARY KEY,
    stream_id TEXT NOT NULL UNIQUE,
    identity_id TEXT,
    sensor_id TEXT,
    reject_reason TEXT NOT NULL,
    raw_fields JSONB,
    raw_fields_stored BOOLEAN NOT NULL,
    attempt_count INTEGER NOT NULL CHECK (attempt_count >= 1),
    quarantined_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS delivery_attempts (
    stream_id TEXT PRIMARY KEY,
    identity_id TEXT,
    record_kind TEXT NOT NULL CHECK (record_kind IN ('event', 'alert', 'malformed')),
    sensor_id TEXT NOT NULL,
    attempt_count INTEGER NOT NULL CHECK (attempt_count >= 1),
    last_error TEXT,
    state TEXT NOT NULL CHECK (state IN ('inflight', 'committed', 'quarantined', 'duplicate')),
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS loss_counters (
    run_id TEXT NOT NULL,
    sensor_id TEXT NOT NULL,
    accounting_scope TEXT NOT NULL CHECK (accounting_scope IN ('live', 'replay')),
    source_records_seen BIGINT NOT NULL DEFAULT 0 CHECK (source_records_seen >= 0),
    adapter_accepts BIGINT NOT NULL DEFAULT 0 CHECK (adapter_accepts >= 0),
    adapter_rejects BIGINT NOT NULL DEFAULT 0 CHECK (adapter_rejects >= 0),
    queue_accepts BIGINT NOT NULL DEFAULT 0 CHECK (queue_accepts >= 0),
    queue_drops BIGINT NOT NULL DEFAULT 0 CHECK (queue_drops >= 0),
    durable_commits BIGINT NOT NULL DEFAULT 0 CHECK (durable_commits >= 0),
    quarantine_count BIGINT NOT NULL DEFAULT 0 CHECK (quarantine_count >= 0),
    duplicates_collapsed BIGINT NOT NULL DEFAULT 0 CHECK (duplicates_collapsed >= 0),
    in_flight BIGINT NOT NULL DEFAULT 0 CHECK (in_flight >= 0),
    PRIMARY KEY (run_id, sensor_id, accounting_scope)
);
