-- Querytel Sentinel — Stage 7.4A Operational PostgreSQL Persistence Migration
-- Version: 0003_stage_7_4_operational_persistence
-- Scope:
--   1. Demo analyst roster (analysts)
--   2. Risk assessments (risk_assessments)
--   3. Incidents (incidents)
--   4. Notifications (notifications)
--   5. Strictly append-only report archive (report_history)
--   6. Detection rule configurations & alert overrides (detection_rule_configs, detection_alert_overrides)
--   7. Investigations & normalized child records (investigations, investigation_notes,
--      investigation_tasks, investigation_timeline_entries, investigation_workflow_steps)
--   8. Threat indicators & strictly append-only child records (threat_indicators,
--      indicator_source_evidence, indicator_comments, indicator_history)
--   9. Zero-Day Sandbox scans & investigations (sandbox_scans, sandbox_investigations)
--  10. Shared DB-level BEFORE UPDATE OR DELETE trigger enforcing append-only immutability
--
-- Notes:
--   - Executed transactionally by server/db/migrator.ts (or wrapped in BEGIN/COMMIT
--     in Neon SQL Editor) as role `querytel_migrator`.
--   - Preserves all Stage 7.3 tables, records, triggers, and sequences untouched.
--   - Never persists API keys, credentials, password hashes, raw fetched HTML bodies,
--     uploaded file binary payloads, or HTTP authentication/cookie headers.

-- ---------------------------------------------------------------------------
-- 1. Analysts (demo SOC profiles; no credentials or real PII)
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS analysts (
  id TEXT PRIMARY KEY,
  display_order INTEGER NOT NULL CHECK (display_order >= 0),
  name TEXT NOT NULL,
  email TEXT NOT NULL,
  title TEXT NOT NULL,
  role TEXT NOT NULL CHECK (
    role IN ('tier1_analyst', 'tier2_responder', 'threat_hunter', 'soc_lead')
  ),
  shift TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('on_duty', 'available', 'away')),
  avatar_url TEXT NOT NULL DEFAULT '',
  active_incidents_count INTEGER NOT NULL DEFAULT 0 CHECK (active_incidents_count >= 0),
  is_demo_profile BOOLEAN NOT NULL DEFAULT TRUE,
  is_default_active BOOLEAN NOT NULL DEFAULT FALSE,
  created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_analysts_single_default
  ON analysts (is_default_active)
  WHERE is_default_active = TRUE;

CREATE INDEX IF NOT EXISTS idx_analysts_display_order
  ON analysts (display_order ASC, id ASC);

-- ---------------------------------------------------------------------------
-- 2. Risk assessments
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS risk_assessments (
  id TEXT PRIMARY KEY,
  display_order INTEGER NOT NULL CHECK (display_order >= 0),
  scope_name TEXT NOT NULL,
  asset_group TEXT NOT NULL,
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
  assessed_at TIMESTAMPTZ NOT NULL,
  overall_score INTEGER NOT NULL CHECK (overall_score >= 0 AND overall_score <= 100),
  risk_tier TEXT NOT NULL CHECK (
    risk_tier IN ('critical', 'elevated', 'moderate', 'guarded')
  ),
  open_findings_count INTEGER NOT NULL DEFAULT 0 CHECK (open_findings_count >= 0),
  top_vectors JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(top_vectors) = 'array'),
  recommendations JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(recommendations) = 'array'),
  trend_direction TEXT NOT NULL CHECK (
    trend_direction IN ('increasing', 'stable', 'decreasing')
  ),
  CONSTRAINT chk_risk_assessments_provenance_consistency
    CHECK (
      (origin = 'SIMULATED' AND is_simulated = TRUE)
      OR (origin <> 'SIMULATED' AND is_simulated = FALSE)
    )
);

CREATE INDEX IF NOT EXISTS idx_risk_assessments_display_order
  ON risk_assessments (display_order ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_risk_assessments_origin
  ON risk_assessments (origin);

-- ---------------------------------------------------------------------------
-- 3. Incidents
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS incidents (
  id TEXT PRIMARY KEY,
  created_seq BIGSERIAL NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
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
  severity TEXT NOT NULL CHECK (
    severity IN ('critical', 'high', 'medium', 'low', 'info')
  ),
  priority TEXT NOT NULL CHECK (priority IN ('p1', 'p2', 'p3', 'p4')),
  category TEXT NOT NULL CHECK (
    category IN (
      'intrusion_lateral_movement',
      'data_exfiltration',
      'credential_attack',
      'malware_execution',
      'reconnaissance_scanning',
      'policy_anomaly',
      'multi_stage_attack'
    )
  ),
  status TEXT NOT NULL CHECK (
    status IN (
      'new',
      'open',
      'investigating',
      'containment',
      'eradication',
      'recovery',
      'resolved',
      'closed'
    )
  ),
  assigned_analyst_id TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  resolved_at TIMESTAMPTZ NULL,
  closed_at TIMESTAMPTZ NULL,
  resolution_summary TEXT NULL,
  affected_assets TEXT[] NOT NULL DEFAULT '{}'::text[],
  affected_accounts TEXT[] NOT NULL DEFAULT '{}'::text[],
  related_event_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
  indicator_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
  linked_detection_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
  dataset_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
  import_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
  dataset_meta JSONB NULL CHECK (dataset_meta IS NULL OR jsonb_typeof(dataset_meta) = 'object'),
  risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  sla_minutes_remaining INTEGER NOT NULL CHECK (sla_minutes_remaining >= 0),
  CONSTRAINT fk_incidents_assigned_analyst
    FOREIGN KEY (assigned_analyst_id)
    REFERENCES analysts (id)
    ON DELETE RESTRICT,
  CONSTRAINT chk_incidents_provenance_consistency
    CHECK (
      (origin = 'SIMULATED' AND is_simulated = TRUE)
      OR (origin <> 'SIMULATED' AND is_simulated = FALSE)
    )
);

CREATE INDEX IF NOT EXISTS idx_incidents_updated_at
  ON incidents (updated_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_incidents_status_severity
  ON incidents (status, severity);

CREATE INDEX IF NOT EXISTS idx_incidents_assigned_analyst
  ON incidents (assigned_analyst_id);

CREATE INDEX IF NOT EXISTS idx_incidents_origin
  ON incidents (origin);

CREATE INDEX IF NOT EXISTS idx_incidents_created_seq
  ON incidents (created_seq DESC);

CREATE INDEX IF NOT EXISTS idx_incidents_dataset_ids
  ON incidents USING GIN (dataset_ids);

CREATE INDEX IF NOT EXISTS idx_incidents_import_ids
  ON incidents USING GIN (import_ids);

CREATE INDEX IF NOT EXISTS idx_incidents_related_event_ids
  ON incidents USING GIN (related_event_ids);

CREATE INDEX IF NOT EXISTS idx_incidents_indicator_ids
  ON incidents USING GIN (indicator_ids);

CREATE INDEX IF NOT EXISTS idx_incidents_linked_detection_ids
  ON incidents USING GIN (linked_detection_ids);

-- ---------------------------------------------------------------------------
-- 4. Notifications
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS notifications (
  id TEXT PRIMARY KEY,
  created_seq BIGSERIAL NOT NULL,
  title TEXT NOT NULL,
  message TEXT NOT NULL,
  severity TEXT NOT NULL CHECK (
    severity IN ('critical', 'high', 'medium', 'low', 'info')
  ),
  event_timestamp TIMESTAMPTZ NOT NULL,
  read BOOLEAN NOT NULL DEFAULT FALSE,
  module_id TEXT NOT NULL CHECK (
    module_id IN (
      'dashboard',
      'threat-detection',
      'incident-investigation',
      'threat-intelligence',
      'security-analytics',
      'audit-reporting',
      'zero-day-sandbox',
      'dataset-imports'
    )
  ),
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
  CONSTRAINT chk_notifications_provenance_consistency
    CHECK (
      (origin = 'SIMULATED' AND is_simulated = TRUE)
      OR (origin <> 'SIMULATED' AND is_simulated = FALSE)
    )
);

CREATE INDEX IF NOT EXISTS idx_notifications_order
  ON notifications (created_seq DESC);

CREATE INDEX IF NOT EXISTS idx_notifications_unread
  ON notifications (created_seq DESC)
  WHERE read = FALSE;

CREATE INDEX IF NOT EXISTS idx_notifications_origin
  ON notifications (origin);

-- ---------------------------------------------------------------------------
-- 5. Strictly append-only report history archive
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS report_history (
  id TEXT PRIMARY KEY,
  report_type TEXT NOT NULL CHECK (
    report_type IN (
      'executive_security_summary',
      'security_events',
      'threat_detection',
      'incident_investigation',
      'threat_intelligence',
      'security_audit'
    )
  ),
  title TEXT NOT NULL,
  reporting_period TEXT NOT NULL CHECK (
    reporting_period IN ('6h', '24h', '7d', '30d', 'all')
  ),
  applied_filters_summary TEXT NOT NULL,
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
  generated_at TIMESTAMPTZ NOT NULL,
  generated_by_analyst_id TEXT NOT NULL,
  generated_by_analyst_name TEXT NOT NULL,
  export_format TEXT NOT NULL CHECK (export_format IN ('pdf', 'csv')),
  filename TEXT NOT NULL,
  record_count INTEGER NOT NULL CHECK (record_count >= 0),
  snapshot JSONB NOT NULL CHECK (jsonb_typeof(snapshot) = 'object'),
  CONSTRAINT fk_report_history_analyst
    FOREIGN KEY (generated_by_analyst_id)
    REFERENCES analysts (id)
    ON DELETE RESTRICT,
  CONSTRAINT chk_report_history_provenance_consistency
    CHECK (
      (origin = 'SIMULATED' AND is_simulated = TRUE)
      OR (origin <> 'SIMULATED' AND is_simulated = FALSE)
    )
);

CREATE INDEX IF NOT EXISTS idx_report_history_generated_at
  ON report_history (generated_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_report_history_report_type
  ON report_history (report_type, generated_at DESC);

CREATE INDEX IF NOT EXISTS idx_report_history_origin
  ON report_history (origin);

-- ---------------------------------------------------------------------------
-- 6. Detection rule configurations & alert overrides
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS detection_rule_configs (
  rule_id TEXT PRIMARY KEY,
  enabled BOOLEAN NULL,
  threshold_config JSONB NULL CHECK (
    threshold_config IS NULL OR jsonb_typeof(threshold_config) = 'object'
  ),
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

CREATE TABLE IF NOT EXISTS detection_alert_overrides (
  detection_id TEXT PRIMARY KEY,
  status TEXT NULL CHECK (
    status IS NULL OR status IN ('open', 'acknowledged', 'investigating', 'resolved')
  ),
  linked_incident_id TEXT NULL,
  updated_at TIMESTAMPTZ NOT NULL DEFAULT NOW(),
  CONSTRAINT fk_detection_alert_overrides_incident
    FOREIGN KEY (linked_incident_id)
    REFERENCES incidents (id)
    ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_detection_alert_overrides_incident
  ON detection_alert_overrides (linked_incident_id)
  WHERE linked_incident_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- 7. Investigations & normalized child records
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS investigations (
  id TEXT PRIMARY KEY,
  incident_id TEXT NOT NULL,
  title TEXT NOT NULL,
  lead_analyst_id TEXT NOT NULL,
  status TEXT NOT NULL CHECK (status IN ('active', 'pending_review', 'completed')),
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
  started_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  hypothesis TEXT NOT NULL,
  findings JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(findings) = 'array'),
  evidence_artifacts JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(evidence_artifacts) = 'array'),
  CONSTRAINT uq_investigations_incident_id UNIQUE (incident_id),
  CONSTRAINT uq_investigations_id_incident UNIQUE (id, incident_id),
  CONSTRAINT fk_investigations_incident
    FOREIGN KEY (incident_id)
    REFERENCES incidents (id)
    ON DELETE RESTRICT,
  CONSTRAINT fk_investigations_lead_analyst
    FOREIGN KEY (lead_analyst_id)
    REFERENCES analysts (id)
    ON DELETE RESTRICT,
  CONSTRAINT chk_investigations_provenance_consistency
    CHECK (
      (origin = 'SIMULATED' AND is_simulated = TRUE)
      OR (origin <> 'SIMULATED' AND is_simulated = FALSE)
    )
);

CREATE INDEX IF NOT EXISTS idx_investigations_updated_at
  ON investigations (updated_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_investigations_lead_analyst
  ON investigations (lead_analyst_id);

CREATE INDEX IF NOT EXISTS idx_investigations_status
  ON investigations (status);

CREATE TABLE IF NOT EXISTS investigation_notes (
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL,
  incident_id TEXT NOT NULL,
  author_id TEXT NOT NULL,
  author_name TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  note_type TEXT NOT NULL CHECK (
    note_type IN ('observation', 'finding', 'hypothesis', 'response_decision')
  ),
  content TEXT NOT NULL,
  CONSTRAINT fk_investigation_notes_investigation_incident
    FOREIGN KEY (investigation_id, incident_id)
    REFERENCES investigations (id, incident_id)
    ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_investigation_notes_inv
  ON investigation_notes (investigation_id, created_at ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_investigation_notes_incident
  ON investigation_notes (incident_id);

CREATE TABLE IF NOT EXISTS investigation_tasks (
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL,
  incident_id TEXT NOT NULL,
  title TEXT NOT NULL,
  description TEXT NOT NULL,
  assigned_analyst_id TEXT NOT NULL,
  priority TEXT NOT NULL CHECK (priority IN ('critical', 'high', 'medium', 'low')),
  status TEXT NOT NULL CHECK (status IN ('pending', 'in_progress', 'completed', 'blocked')),
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ NULL,
  created_by_analyst_id TEXT NOT NULL,
  CONSTRAINT fk_investigation_tasks_investigation_incident
    FOREIGN KEY (investigation_id, incident_id)
    REFERENCES investigations (id, incident_id)
    ON DELETE RESTRICT,
  CONSTRAINT fk_investigation_tasks_assigned_analyst
    FOREIGN KEY (assigned_analyst_id)
    REFERENCES analysts (id)
    ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_investigation_tasks_inv
  ON investigation_tasks (investigation_id, created_at ASC, id ASC);

CREATE INDEX IF NOT EXISTS idx_investigation_tasks_assigned
  ON investigation_tasks (assigned_analyst_id, status);

CREATE TABLE IF NOT EXISTS investigation_timeline_entries (
  id TEXT PRIMARY KEY,
  investigation_id TEXT NOT NULL,
  created_seq BIGSERIAL NOT NULL,
  event_timestamp TIMESTAMPTZ NOT NULL,
  author_id TEXT NOT NULL,
  author_name TEXT NOT NULL,
  event_type TEXT NULL CHECK (
    event_type IS NULL OR event_type IN (
      'incident_created',
      'detection_linked',
      'analyst_assigned',
      'status_changed',
      'severity_changed',
      'evidence_added',
      'note_added',
      'task_updated',
      'response_decision',
      'resolved'
    )
  ),
  summary TEXT NOT NULL,
  CONSTRAINT fk_investigation_timeline_investigation
    FOREIGN KEY (investigation_id)
    REFERENCES investigations (id)
    ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_investigation_timeline_inv
  ON investigation_timeline_entries (investigation_id, event_timestamp ASC, created_seq ASC);

CREATE TABLE IF NOT EXISTS investigation_workflow_steps (
  investigation_id TEXT NOT NULL,
  phase TEXT NOT NULL CHECK (
    phase IN (
      'initial_triage',
      'evidence_collection',
      'scope_assessment',
      'containment_planning',
      'eradication_planning',
      'recovery',
      'final_review'
    )
  ),
  step_order SMALLINT NOT NULL CHECK (step_order >= 1 AND step_order <= 7),
  title TEXT NOT NULL,
  recommendation TEXT NOT NULL,
  decision_status TEXT NOT NULL CHECK (
    decision_status IN ('pending', 'recorded', 'completed')
  ),
  decision_note TEXT NULL,
  decided_by_analyst_id TEXT NULL,
  decided_by_analyst_name TEXT NULL,
  decided_at TIMESTAMPTZ NULL,
  is_simulated_decision BOOLEAN NOT NULL DEFAULT TRUE,
  PRIMARY KEY (investigation_id, phase),
  CONSTRAINT uq_investigation_workflow_step_order UNIQUE (investigation_id, step_order),
  CONSTRAINT fk_investigation_workflow_investigation
    FOREIGN KEY (investigation_id)
    REFERENCES investigations (id)
    ON DELETE RESTRICT
);

-- ---------------------------------------------------------------------------
-- 8. Threat indicators & strictly append-only child records
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS threat_indicators (
  id TEXT PRIMARY KEY,
  type TEXT NOT NULL CHECK (
    type IN (
      'ipv4',
      'ipv6',
      'domain',
      'url',
      'hash_md5',
      'hash_sha1',
      'hash_sha256',
      'ip',
      'cve'
    )
  ),
  normalized_type_group TEXT NOT NULL GENERATED ALWAYS AS (
    CASE WHEN type IN ('ip', 'ipv4', 'ipv6') THEN 'ip' ELSE type END
  ) STORED,
  value TEXT NOT NULL,
  normalized_value TEXT NOT NULL GENERATED ALWAYS AS (LOWER(BTRIM(value))) STORED,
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
  reputation TEXT NOT NULL CHECK (
    reputation IN ('malicious', 'suspicious', 'clean', 'unknown')
  ),
  reputation_score INTEGER NULL CHECK (
    reputation_score IS NULL OR (reputation_score >= 0 AND reputation_score <= 100)
  ),
  reputation_rationale TEXT NOT NULL,
  confidence INTEGER NOT NULL CHECK (confidence >= 0 AND confidence <= 100),
  severity TEXT NOT NULL CHECK (
    severity IN ('critical', 'high', 'medium', 'low', 'info')
  ),
  description TEXT NOT NULL,
  threat_actor TEXT NULL,
  campaign TEXT NULL,
  malware_family TEXT NULL,
  first_seen TIMESTAMPTZ NOT NULL,
  last_seen TIMESTAMPTZ NOT NULL,
  tags TEXT[] NOT NULL DEFAULT '{}'::text[],
  source_feed TEXT NOT NULL,
  active BOOLEAN NOT NULL DEFAULT TRUE,
  reviewed BOOLEAN NOT NULL DEFAULT FALSE,
  reviewed_by_analyst_id TEXT NULL,
  reviewed_by_analyst_name TEXT NULL,
  reviewed_at TIMESTAMPTZ NULL,
  CONSTRAINT uq_threat_indicators_normalized UNIQUE (normalized_type_group, normalized_value),
  CONSTRAINT fk_threat_indicators_reviewed_by
    FOREIGN KEY (reviewed_by_analyst_id)
    REFERENCES analysts (id)
    ON DELETE RESTRICT,
  CONSTRAINT chk_threat_indicators_provenance_consistency
    CHECK (
      (origin = 'SIMULATED' AND is_simulated = TRUE)
      OR (origin <> 'SIMULATED' AND is_simulated = FALSE)
    )
);

CREATE INDEX IF NOT EXISTS idx_threat_indicators_reputation_severity
  ON threat_indicators (reputation, severity);

CREATE INDEX IF NOT EXISTS idx_threat_indicators_origin
  ON threat_indicators (origin);

CREATE INDEX IF NOT EXISTS idx_threat_indicators_active_reviewed
  ON threat_indicators (active, reviewed);

CREATE INDEX IF NOT EXISTS idx_threat_indicators_last_seen
  ON threat_indicators (last_seen DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_threat_indicators_tags
  ON threat_indicators USING GIN (tags);

CREATE TABLE IF NOT EXISTS indicator_source_evidence (
  id TEXT PRIMARY KEY,
  indicator_id TEXT NOT NULL,
  source_name TEXT NOT NULL,
  provider_id TEXT NULL CHECK (
    provider_id IS NULL OR provider_id IN (
      'virustotal',
      'abuseipdb',
      'urlhaus',
      'alienvault_otx'
    )
  ),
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
  reputation TEXT NOT NULL CHECK (
    reputation IN ('malicious', 'suspicious', 'clean', 'unknown')
  ),
  reputation_score INTEGER NULL CHECK (
    reputation_score IS NULL OR (reputation_score >= 0 AND reputation_score <= 100)
  ),
  confidence INTEGER NOT NULL CHECK (confidence >= 0 AND confidence <= 100),
  retrieved_at TIMESTAMPTZ NOT NULL,
  summary TEXT NOT NULL,
  metadata JSONB NULL CHECK (metadata IS NULL OR jsonb_typeof(metadata) = 'object'),
  CONSTRAINT fk_indicator_source_evidence_indicator
    FOREIGN KEY (indicator_id)
    REFERENCES threat_indicators (id)
    ON DELETE RESTRICT,
  CONSTRAINT chk_indicator_source_evidence_provenance_consistency
    CHECK (
      (origin = 'SIMULATED' AND is_simulated = TRUE)
      OR (origin <> 'SIMULATED' AND is_simulated = FALSE)
    )
);

CREATE INDEX IF NOT EXISTS idx_indicator_source_evidence_indicator
  ON indicator_source_evidence (indicator_id, retrieved_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS indicator_comments (
  id TEXT PRIMARY KEY,
  indicator_id TEXT NOT NULL,
  author_id TEXT NOT NULL,
  author_name TEXT NOT NULL,
  created_at TIMESTAMPTZ NOT NULL,
  comment TEXT NOT NULL,
  CONSTRAINT fk_indicator_comments_indicator
    FOREIGN KEY (indicator_id)
    REFERENCES threat_indicators (id)
    ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_indicator_comments_indicator
  ON indicator_comments (indicator_id, created_at DESC, id DESC);

CREATE TABLE IF NOT EXISTS indicator_history (
  id TEXT PRIMARY KEY,
  indicator_id TEXT NOT NULL,
  created_seq BIGSERIAL NOT NULL,
  event_timestamp TIMESTAMPTZ NOT NULL,
  actor_id TEXT NOT NULL,
  actor_name TEXT NOT NULL,
  action_type TEXT NOT NULL CHECK (
    action_type IN (
      'created',
      'classification_updated',
      'tags_updated',
      'comment_added',
      'reviewed',
      'provider_checked',
      'incident_linked'
    )
  ),
  summary TEXT NOT NULL,
  CONSTRAINT fk_indicator_history_indicator
    FOREIGN KEY (indicator_id)
    REFERENCES threat_indicators (id)
    ON DELETE RESTRICT
);

CREATE INDEX IF NOT EXISTS idx_indicator_history_indicator
  ON indicator_history (indicator_id, event_timestamp ASC, created_seq ASC);

-- ---------------------------------------------------------------------------
-- 9. Zero-Day Sandbox scans & investigations
-- ---------------------------------------------------------------------------
CREATE TABLE IF NOT EXISTS sandbox_scans (
  id TEXT PRIMARY KEY,
  target_type TEXT NOT NULL CHECK (
    target_type IN ('file_hash', 'url', 'binary_sample', 'script_payload')
  ),
  target_label TEXT NOT NULL,
  submitted_by_analyst_id TEXT NOT NULL,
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
  status TEXT NOT NULL CHECK (
    status IN ('queued', 'analyzing', 'completed', 'failed')
  ),
  verdict TEXT NOT NULL CHECK (
    verdict IN ('malicious', 'suspicious', 'benign', 'pending')
  ),
  risk_score INTEGER NOT NULL CHECK (risk_score >= 0 AND risk_score <= 100),
  submitted_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ NULL,
  environment_profile TEXT NOT NULL,
  behavioral_observations JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (
    jsonb_typeof(behavioral_observations) = 'array'
  ),
  network_artifacts JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (
    jsonb_typeof(network_artifacts) = 'array'
  ),
  static_notes TEXT NOT NULL,
  CONSTRAINT fk_sandbox_scans_analyst
    FOREIGN KEY (submitted_by_analyst_id)
    REFERENCES analysts (id)
    ON DELETE RESTRICT,
  CONSTRAINT chk_sandbox_scans_provenance_consistency
    CHECK (
      (origin = 'SIMULATED' AND is_simulated = TRUE)
      OR (origin <> 'SIMULATED' AND is_simulated = FALSE)
    )
);

CREATE INDEX IF NOT EXISTS idx_sandbox_scans_submitted_at
  ON sandbox_scans (submitted_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_sandbox_scans_origin_verdict_status
  ON sandbox_scans (origin, verdict, status);

CREATE TABLE IF NOT EXISTS sandbox_investigations (
  id TEXT PRIMARY KEY,
  normalized_url TEXT NOT NULL,
  hostname TEXT NOT NULL,
  scheme TEXT NOT NULL CHECK (scheme IN ('http', 'https')),
  port INTEGER NOT NULL CHECK (port >= 1 AND port <= 65535),
  target JSONB NOT NULL CHECK (jsonb_typeof(target) = 'object'),
  status TEXT NOT NULL CHECK (
    status IN ('queued', 'running', 'completed', 'partial', 'blocked', 'failed')
  ),
  verdict TEXT NOT NULL CHECK (
    verdict IN ('malicious', 'suspicious', 'benign', 'inconclusive', 'pending')
  ),
  created_at TIMESTAMPTZ NOT NULL,
  updated_at TIMESTAMPTZ NOT NULL,
  completed_at TIMESTAMPTZ NULL,
  created_by_analyst_id TEXT NOT NULL,
  created_by_analyst_name TEXT NOT NULL,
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
  inspection_mode TEXT NOT NULL CHECK (
    inspection_mode IN ('controlled_live', 'simulated_corpus', 'static_only')
  ),
  modules JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(modules) = 'array'),
  findings JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(findings) = 'array'),
  evidence JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(evidence) = 'array'),
  provider_results JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(provider_results) = 'array'),
  risk_assessment JSONB NULL CHECK (
    risk_assessment IS NULL OR jsonb_typeof(risk_assessment) = 'object'
  ),
  ai_analysis JSONB NULL CHECK (
    ai_analysis IS NULL OR jsonb_typeof(ai_analysis) = 'object'
  ),
  report JSONB NULL CHECK (
    report IS NULL OR jsonb_typeof(report) = 'object'
  ),
  linked_incident_id TEXT NULL,
  linked_event_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
  linked_indicator_ids TEXT[] NOT NULL DEFAULT '{}'::text[],
  notes JSONB NOT NULL DEFAULT '[]'::jsonb CHECK (jsonb_typeof(notes) = 'array'),
  CONSTRAINT fk_sandbox_investigations_analyst
    FOREIGN KEY (created_by_analyst_id)
    REFERENCES analysts (id)
    ON DELETE RESTRICT,
  CONSTRAINT fk_sandbox_investigations_incident
    FOREIGN KEY (linked_incident_id)
    REFERENCES incidents (id)
    ON DELETE RESTRICT,
  CONSTRAINT chk_sandbox_investigations_provenance_consistency
    CHECK (
      (origin = 'SIMULATED' AND is_simulated = TRUE)
      OR (origin <> 'SIMULATED' AND is_simulated = FALSE)
    )
);

CREATE UNIQUE INDEX IF NOT EXISTS uq_sandbox_investigations_active_url
  ON sandbox_investigations (LOWER(normalized_url))
  WHERE status <> 'failed';

CREATE INDEX IF NOT EXISTS idx_sandbox_investigations_updated_at
  ON sandbox_investigations (updated_at DESC, id DESC);

CREATE INDEX IF NOT EXISTS idx_sandbox_investigations_status_verdict
  ON sandbox_investigations (status, verdict);

CREATE INDEX IF NOT EXISTS idx_sandbox_investigations_origin
  ON sandbox_investigations (origin);

CREATE INDEX IF NOT EXISTS idx_sandbox_investigations_hostname
  ON sandbox_investigations (LOWER(hostname));

CREATE INDEX IF NOT EXISTS idx_sandbox_investigations_linked_incident
  ON sandbox_investigations (linked_incident_id)
  WHERE linked_incident_id IS NOT NULL;

-- ---------------------------------------------------------------------------
-- 10. Database-level append-only immutability triggers
-- ---------------------------------------------------------------------------
CREATE OR REPLACE FUNCTION prevent_append_only_record_mutation()
RETURNS TRIGGER AS $$
BEGIN
  RAISE EXCEPTION '% is strictly append-only; % operations are prohibited', TG_TABLE_NAME, TG_OP;
END;
$$ LANGUAGE plpgsql;

DROP TRIGGER IF EXISTS trg_report_history_append_only ON report_history;
CREATE TRIGGER trg_report_history_append_only
  BEFORE UPDATE OR DELETE ON report_history
  FOR EACH ROW
  EXECUTE FUNCTION prevent_append_only_record_mutation();

DROP TRIGGER IF EXISTS trg_investigation_notes_append_only ON investigation_notes;
CREATE TRIGGER trg_investigation_notes_append_only
  BEFORE UPDATE OR DELETE ON investigation_notes
  FOR EACH ROW
  EXECUTE FUNCTION prevent_append_only_record_mutation();

DROP TRIGGER IF EXISTS trg_investigation_timeline_entries_append_only ON investigation_timeline_entries;
CREATE TRIGGER trg_investigation_timeline_entries_append_only
  BEFORE UPDATE OR DELETE ON investigation_timeline_entries
  FOR EACH ROW
  EXECUTE FUNCTION prevent_append_only_record_mutation();

DROP TRIGGER IF EXISTS trg_indicator_source_evidence_append_only ON indicator_source_evidence;
CREATE TRIGGER trg_indicator_source_evidence_append_only
  BEFORE UPDATE OR DELETE ON indicator_source_evidence
  FOR EACH ROW
  EXECUTE FUNCTION prevent_append_only_record_mutation();

DROP TRIGGER IF EXISTS trg_indicator_comments_append_only ON indicator_comments;
CREATE TRIGGER trg_indicator_comments_append_only
  BEFORE UPDATE OR DELETE ON indicator_comments
  FOR EACH ROW
  EXECUTE FUNCTION prevent_append_only_record_mutation();

DROP TRIGGER IF EXISTS trg_indicator_history_append_only ON indicator_history;
CREATE TRIGGER trg_indicator_history_append_only
  BEFORE UPDATE OR DELETE ON indicator_history
  FOR EACH ROW
  EXECUTE FUNCTION prevent_append_only_record_mutation();
