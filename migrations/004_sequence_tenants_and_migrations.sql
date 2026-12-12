-- Migration 004: Monotonic sequence numbers, tenant registry, checkpoint algorithm metadata, and migration tracking

CREATE TABLE IF NOT EXISTS schema_migrations (
  version VARCHAR(64) PRIMARY KEY,
  description TEXT,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS tenants (
  tenant_id VARCHAR(128) PRIMARY KEY,
  name VARCHAR(256),
  status VARCHAR(32) NOT NULL DEFAULT 'active',
  attributes JSONB NOT NULL DEFAULT '{}'::jsonb,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

ALTER TABLE audit_events
  ADD COLUMN IF NOT EXISTS sequence_number BIGINT;

CREATE UNIQUE INDEX IF NOT EXISTS idx_audit_events_tenant_sequence_unique
  ON audit_events (tenant_id, sequence_number)
  WHERE sequence_number IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_audit_events_tenant_order
  ON audit_events (tenant_id, sequence_number ASC NULLS LAST, timestamp ASC, created_at ASC, audit_id ASC);

ALTER TABLE audit_checkpoints
  ADD COLUMN IF NOT EXISTS signature_algorithm VARCHAR(32) NOT NULL DEFAULT 'HMAC-SHA256';
