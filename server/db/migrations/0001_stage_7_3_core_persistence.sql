-- Querytel Sentinel — Stage 7.3 Core PostgreSQL Persistence Migration
-- Version: 0001_stage_7_3_core_persistence
-- Scope:
--   1. Supporting dataset catalog reference table (dataset_catalog)
--   2. Dataset import records and history (dataset_imports)
--   3. Security events with provenance & deduplication constraints (security_events)
--   4. Strictly append-only audit logs with DB-level mutation guard (audit_logs)
--   5. Collision-safe PostgreSQL sequences for runtime ID allocation

-- ---------------------------------------------------------------------------
-- 1. Dataset catalog reference records
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dataset_catalog (
  dataset_id TEXT PRIMARY KEY,
  dataset_name TEXT NOT NULL,
  adapter_id TEXT NOT NULL,
  origin TEXT NOT NULL CHECK (origin IN ('PUBLIC_DATASET', 'LOCAL_TELEMETRY')),
  source_url TEXT NOT NULL,
  license_summary TEXT NOT NULL,
  redistribution_note TEXT NOT NULL,
  attribution TEXT NOT NULL,
  requires_user_supplied_file BOOLEAN NOT NULL DEFAULT TRUE,
  supported_extensions JSONB NOT NULL DEFAULT '[]'::jsonb,
  is_historical BOOLEAN NOT NULL DEFAULT TRUE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- ---------------------------------------------------------------------------
-- 2. Dataset imports history
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS dataset_imports (
  import_id TEXT PRIMARY KEY,
  dataset_id TEXT NOT NULL,
  dataset_name TEXT NOT NULL,
  adapter_id TEXT NOT NULL,
  origin TEXT NOT NULL CHECK (origin IN ('PUBLIC_DATASET', 'LOCAL_TELEMETRY')),
  is_simulated BOOLEAN NOT NULL DEFAULT FALSE CHECK (is_simulated = FALSE),
  is_historical BOOLEAN NOT NULL DEFAULT TRUE,
  source_identifier TEXT NOT NULL,
  source_file_name TEXT NOT NULL,
  attribution TEXT NOT NULL,
  license_notice TEXT NOT NULL,
  file_sha256 TEXT NOT NULL,
  imported_at TIMESTAMPTZ NOT NULL,
  imported_by_analyst_id TEXT NOT NULL,
  imported_by_analyst_name TEXT NOT NULL,
  has_stable_source_line_numbers BOOLEAN NOT NULL DEFAULT FALSE,
  source_line_offset INTEGER NOT NULL DEFAULT 0 CHECK (source_line_offset >= 0),
  reference_year_used INTEGER NULL,
  timestamp_year_inferred_count INTEGER NOT NULL DEFAULT 0 CHECK (timestamp_year_inferred_count >= 0),
  total_lines_read INTEGER NOT NULL DEFAULT 0 CHECK (total_lines_read >= 0),
  parsed_events_count INTEGER NOT NULL DEFAULT 0 CHECK (parsed_events_count >= 0),
  imported_events_count INTEGER NOT NULL DEFAULT 0 CHECK (imported_events_count >= 0),
  duplicate_events_skipped INTEGER NOT NULL DEFAULT 0 CHECK (duplicate_events_skipped >= 0),
  malformed_lines_skipped INTEGER NOT NULL DEFAULT 0 CHECK (malformed_lines_skipped >= 0),
  ignored_noise_lines INTEGER NOT NULL DEFAULT 0 CHECK (ignored_noise_lines >= 0),
  warnings JSONB NOT NULL DEFAULT '[]'::jsonb,
  time_span_start TIMESTAMPTZ NULL,
  time_span_end TIMESTAMPTZ NULL,
  status TEXT NOT NULL CHECK (
    status IN ('completed', 'completed_with_warnings', 'duplicate_skipped', 'failed')
  )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_dataset_imports_active_file_hash
  ON dataset_imports (adapter_id, dataset_id, file_sha256)
  WHERE status <> 'failed';

CREATE INDEX IF NOT EXISTS idx_dataset_imports_imported_at
  ON dataset_imports (imported_at DESC, import_id DESC);

CREATE INDEX IF NOT EXISTS idx_dataset_imports_dataset_id
  ON dataset_imports (dataset_id);

CREATE INDEX IF NOT EXISTS idx_dataset_imports_status
  ON dataset_imports (status);

CREATE INDEX IF NOT EXISTS idx_dataset_imports_origin
  ON dataset_imports (origin);

-- ---------------------------------------------------------------------------
-- 3. Security events
-- ---------------------------------------------------------------------------
-- Note on DEFERRABLE INITIALLY DEFERRED foreign key on import_id:
-- DatasetIngestionService inserts the event batch and then records the exact
-- importedEventsCount / status into dataset_imports inside the same
-- runInTransaction unit-of-work. Deferring the FK check to transaction COMMIT
-- enforces full referential integrity without altering ingestion behavior.
CREATE TABLE IF NOT EXISTS security_events (
  id TEXT PRIMARY KEY,
  created_seq BIGSERIAL NOT NULL,
  event_timestamp TIMESTAMPTZ NOT NULL,
  origin TEXT NOT NULL CHECK (
    origin IN (
      'SIMULATED',
      'PUBLIC_DATASET',
      'LOCAL_TELEMETRY',
      'EXTERNAL_THREAT_INTEL',
      'AI_GENERATED'
    )
  ),
  is_simulated BOOLEAN NOT NULL,
  source_ip TEXT NOT NULL,
  destination_ip TEXT NOT NULL,
  source_port INTEGER NOT NULL CHECK (source_port >= 0 AND source_port <= 65535),
  destination_port INTEGER NOT NULL CHECK (destination_port >= 0 AND destination_port <= 65535),
  protocol TEXT NOT NULL CHECK (
    protocol IN ('TCP', 'UDP', 'HTTPS', 'DNS', 'SSH', 'SMB', 'HTTP')
  ),
  event_type TEXT NOT NULL,
  category TEXT NOT NULL CHECK (
    category IN (
      'authentication',
      'network_anomaly',
      'endpoint_execution',
      'data_exfiltration',
      'policy_violation'
    )
  ),
  severity TEXT NOT NULL CHECK (
    severity IN ('critical', 'high', 'medium', 'low', 'info')
  ),
  summary TEXT NOT NULL,
  raw_payload_summary TEXT NOT NULL,
  host TEXT NOT NULL,
  sensor_id TEXT NOT NULL,
  mitre_tactic TEXT NOT NULL,
  mitre_technique TEXT NOT NULL,
  status TEXT NOT NULL CHECK (
    status IN ('new', 'triaged', 'correlated', 'archived')
  ),
  disposition TEXT NULL CHECK (
    disposition IS NULL OR disposition IN ('allowed', 'blocked', 'flagged')
  ),
  detection_result TEXT NULL,
  direction TEXT NULL CHECK (
    direction IS NULL OR direction IN ('inbound', 'outbound', 'internal', 'unknown')
  ),
  actor_username TEXT NULL,
  auth_outcome TEXT NULL CHECK (
    auth_outcome IS NULL OR auth_outcome IN (
      'failed',
      'succeeded',
      'invalid_user',
      'preauth_disconnect',
      'warning',
      'unknown'
    )
  ),
  dataset_id TEXT NULL,
  import_id TEXT NULL,
  content_fingerprint TEXT NULL,
  content_occurrence_fingerprint TEXT NULL,
  dataset_meta JSONB NULL,
  CONSTRAINT fk_security_events_import
    FOREIGN KEY (import_id)
    REFERENCES dataset_imports (import_id)
    ON DELETE RESTRICT
    DEFERRABLE INITIALLY DEFERRED,
  CONSTRAINT chk_security_events_provenance_consistency
    CHECK (
      (origin = 'SIMULATED' AND is_simulated = TRUE AND import_id IS NULL)
      OR (origin <> 'SIMULATED' AND is_simulated = FALSE)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_security_events_content_fingerprint
  ON security_events (content_fingerprint)
  WHERE content_fingerprint IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_security_events_origin_timestamp
  ON security_events (origin, event_timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_security_events_dataset_id
  ON security_events (dataset_id)
  WHERE dataset_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_security_events_import_id
  ON security_events (import_id)
  WHERE import_id IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_security_events_occurrence_fp
  ON security_events (content_occurrence_fingerprint)
  WHERE content_occurrence_fingerprint IS NOT NULL;

CREATE INDEX IF NOT EXISTS idx_security_events_severity_status
  ON security_events (severity, status);

CREATE INDEX IF NOT EXISTS idx_security_events_created_seq
  ON security_events (created_seq ASC);

-- ---------------------------------------------------------------------------
-- 4. Strictly append-only audit logs
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS audit_logs (
  id TEXT PRIMARY KEY,
  event_timestamp TIMESTAMPTZ NOT NULL,
  actor_analyst_id TEXT NOT NULL,
  actor_name TEXT NOT NULL,
  action TEXT NOT NULL,
  resource_type TEXT NOT NULL CHECK (
    resource_type IN (
      'incident',
      'event',
      'indicator',
      'investigation',
      'sandbox_scan',
      'sandbox_investigation',
      'detection',
      'detection_rule',
      'system_config',
      'report',
      'dataset_import'
    )
  ),
  resource_id TEXT NOT NULL,
  origin TEXT NOT NULL CHECK (
    origin IN (
      'SIMULATED',
      'PUBLIC_DATASET',
      'LOCAL_TELEMETRY',
      'EXTERNAL_THREAT_INTEL',
      'AI_GENERATED'
    )
  ),
  is_simulated BOOLEAN NOT NULL,
  outcome TEXT NOT NULL CHECK (outcome IN ('success', 'denied', 'error')),
  source_context TEXT NOT NULL,
  details TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp
  ON audit_logs (event_timestamp DESC);

CREATE INDEX IF NOT EXISTS idx_audit_logs_origin
  ON audit_logs (origin);

CREATE INDEX IF NOT EXISTS idx_audit_logs_resource
  ON audit_logs (resource_type, resource_id);

CREATE INDEX IF NOT EXISTS idx_audit_logs_action
  ON audit_logs (action);

CREATE INDEX IF NOT EXISTS idx_audit_logs_actor
  ON audit_logs (actor_analyst_id);

CREATE INDEX IF NOT EXISTS idx_audit_logs_outcome
  ON audit_logs (outcome);

CREATE OR REPLACE FUNCTION prevent_audit_log_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION 'audit_logs is strictly append-only; % operations are prohibited', TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_audit_logs_append_only ON audit_logs;
CREATE TRIGGER trg_audit_logs_append_only
  BEFORE UPDATE OR DELETE ON audit_logs
  FOR EACH ROW
  EXECUTE FUNCTION prevent_audit_log_mutation();

-- ---------------------------------------------------------------------------
-- 5. Collision-safe PostgreSQL sequences for runtime ID allocation
-- ---------------------------------------------------------------------------
-- Initial values start safely past all seeded SIMULATED identifiers.
CREATE SEQUENCE IF NOT EXISTS seq_sentinel_incident START WITH 100 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS seq_sentinel_investigation START WITH 400 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS seq_sentinel_audit START WITH 1000 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS seq_sentinel_notification START WITH 100 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS seq_sentinel_note START WITH 100 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS seq_sentinel_task START WITH 100 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS seq_sentinel_timeline START WITH 100 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS seq_sentinel_indicator START WITH 500 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS seq_sentinel_indicator_comment START WITH 100 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS seq_sentinel_indicator_history START WITH 100 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS seq_sentinel_indicator_source START WITH 100 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS seq_sentinel_report START WITH 1 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS seq_sentinel_dataset_import START WITH 1 INCREMENT BY 1;
CREATE SEQUENCE IF NOT EXISTS seq_sentinel_sandbox_investigation START WITH 1002 INCREMENT BY 1;
