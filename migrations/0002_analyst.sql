-- Analyst-interface tables. The durable consumer does not write these rows
-- and this file does not change commit-before-ACK.
-- Retention duration is unagreed. This file does not expire rows.
-- severity_scale_status is fixed to not_a_release_scale. Stored severity
-- labels use the fixture scale. That scale is not a release scale.

CREATE TABLE IF NOT EXISTS analyst_alerts (
    alert_id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    body JSONB NOT NULL,
    status TEXT NOT NULL CHECK (status IN ('created', 'resolved')),
    severity TEXT NOT NULL,
    severity_scale_id TEXT NOT NULL,
    severity_scale_status TEXT NOT NULL CHECK (severity_scale_status = 'not_a_release_scale'),
    created_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE IF NOT EXISTS analyst_audit (
    id BIGSERIAL PRIMARY KEY,
    alert_id TEXT NOT NULL,
    at_text TEXT NOT NULL,
    actor TEXT NOT NULL,
    action TEXT NOT NULL CHECK (
        action IN ('created', 'resolved', 'false_positive_feedback', 'suppressed')
    ),
    evidence_ref TEXT,
    recorded_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE INDEX IF NOT EXISTS analyst_audit_alert_idx
    ON analyst_audit (alert_id);

CREATE TABLE IF NOT EXISTS analyst_feedback (
    feedback_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    schema_version TEXT NOT NULL,
    actor TEXT NOT NULL,
    at_text TEXT NOT NULL,
    evidence_ref TEXT NOT NULL,
    note JSONB
);

CREATE INDEX IF NOT EXISTS analyst_feedback_alert_idx
    ON analyst_feedback (alert_id);

CREATE TABLE IF NOT EXISTS analyst_suppressions (
    suppression_id TEXT PRIMARY KEY,
    alert_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    at_text TEXT NOT NULL,
    evidence_ref TEXT NOT NULL,
    reason TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS analyst_suppressions_alert_idx
    ON analyst_suppressions (alert_id);

CREATE TABLE IF NOT EXISTS analyst_dedup (
    id BIGSERIAL PRIMARY KEY,
    dedup_id TEXT NOT NULL UNIQUE,
    alert_id TEXT NOT NULL,
    actor TEXT NOT NULL,
    at_text TEXT NOT NULL,
    evidence_fingerprint TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS analyst_dedup_alert_idx
    ON analyst_dedup (alert_id);

CREATE TABLE IF NOT EXISTS analyst_incidents (
    incident_id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    body JSONB NOT NULL,
    created_by TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS analyst_assets (
    asset_id TEXT PRIMARY KEY,
    schema_version TEXT NOT NULL,
    body JSONB NOT NULL,
    created_by TEXT NOT NULL
);
