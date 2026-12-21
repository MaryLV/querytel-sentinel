import { type SQL, sql } from 'drizzle-orm';
import {
  bigserial,
  boolean,
  check,
  foreignKey,
  index,
  integer,
  jsonb,
  pgTable,
  primaryKey,
  serial,
  smallint,
  text,
  timestamp,
  unique,
  uniqueIndex,
} from 'drizzle-orm/pg-core';
import type {
  DetectionRuleThresholdConfig,
  EventDatasetMetadata,
  GeneratedReportPayload,
  IncidentDatasetMetadata,
  SandboxAiAnalysis,
  SandboxAnalysisModule,
  SandboxEvidence,
  SandboxFinding,
  SandboxProviderResult,
  SandboxReport,
  SandboxRiskAssessment,
  SandboxTarget,
} from '../../src/shared/types/security.ts';

/**
 * Stage 7.3 & Stage 7.4A PostgreSQL Schema (Drizzle ORM definitions).
 * Mirrors versioned SQL migrations:
 * - `server/db/migrations/0001_stage_7_3_core_persistence.sql`
 * - `server/db/migrations/0003_stage_7_4_operational_persistence.sql`
 */

export const schemaMigrations = pgTable('schema_migrations', {
  version: text('version').primaryKey(),
  name: text('name').notNull(),
  checksumSha256: text('checksum_sha256').notNull(),
  appliedAt: timestamp('applied_at', { withTimezone: true, mode: 'string' })
    .notNull()
    .defaultNow(),
});

export const datasetCatalog = pgTable(
  'dataset_catalog',
  {
    datasetId: text('dataset_id').primaryKey(),
    datasetName: text('dataset_name').notNull(),
    adapterId: text('adapter_id').notNull(),
    origin: text('origin').notNull(),
    sourceUrl: text('source_url').notNull(),
    licenseSummary: text('license_summary').notNull(),
    redistributionNote: text('redistribution_note').notNull(),
    attribution: text('attribution').notNull(),
    requiresUserSuppliedFile: boolean('requires_user_supplied_file').notNull().default(true),
    supportedExtensions: jsonb('supported_extensions').$type<string[]>().notNull().default([]),
    isHistorical: boolean('is_historical').notNull().default(true),
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' })
      .notNull()
      .defaultNow(),
  },
  (table) => [
    check('chk_dataset_catalog_origin', sql`${table.origin} IN ('PUBLIC_DATASET', 'LOCAL_TELEMETRY')`),
  ],
);

export const datasetImports = pgTable(
  'dataset_imports',
  {
    importId: text('import_id').primaryKey(),
    datasetId: text('dataset_id').notNull(),
    datasetName: text('dataset_name').notNull(),
    adapterId: text('adapter_id').notNull(),
    origin: text('origin').notNull(),
    isSimulated: boolean('is_simulated').notNull().default(false),
    isHistorical: boolean('is_historical').notNull().default(true),
    sourceIdentifier: text('source_identifier').notNull(),
    sourceFileName: text('source_file_name').notNull(),
    attribution: text('attribution').notNull(),
    licenseNotice: text('license_notice').notNull(),
    fileSha256: text('file_sha256').notNull(),
    importedAt: timestamp('imported_at', { withTimezone: true, mode: 'string' }).notNull(),
    importedByAnalystId: text('imported_by_analyst_id').notNull(),
    importedByAnalystName: text('imported_by_analyst_name').notNull(),
    hasStableSourceLineNumbers: boolean('has_stable_source_line_numbers').notNull().default(false),
    sourceLineOffset: integer('source_line_offset').notNull().default(0),
    referenceYearUsed: integer('reference_year_used'),
    timestampYearInferredCount: integer('timestamp_year_inferred_count').notNull().default(0),
    totalLinesRead: integer('total_lines_read').notNull().default(0),
    parsedEventsCount: integer('parsed_events_count').notNull().default(0),
    importedEventsCount: integer('imported_events_count').notNull().default(0),
    duplicateEventsSkipped: integer('duplicate_events_skipped').notNull().default(0),
    malformedLinesSkipped: integer('malformed_lines_skipped').notNull().default(0),
    ignoredNoiseLines: integer('ignored_noise_lines').notNull().default(0),
    warnings: jsonb('warnings').$type<string[]>().notNull().default([]),
    timeSpanStart: timestamp('time_span_start', { withTimezone: true, mode: 'string' }),
    timeSpanEnd: timestamp('time_span_end', { withTimezone: true, mode: 'string' }),
    status: text('status').notNull(),
  },
  (table) => [
    check(
      'chk_dataset_imports_origin',
      sql`${table.origin} IN ('PUBLIC_DATASET', 'LOCAL_TELEMETRY')`,
    ),
    check('chk_dataset_imports_not_simulated', sql`${table.isSimulated} = FALSE`),
    check(
      'chk_dataset_imports_status',
      sql`${table.status} IN ('completed', 'completed_with_warnings', 'duplicate_skipped', 'failed')`,
    ),
    uniqueIndex('uq_dataset_imports_active_file_hash')
      .on(table.adapterId, table.datasetId, table.fileSha256)
      .where(sql`${table.status} <> 'failed'`),
    index('idx_dataset_imports_imported_at').on(table.importedAt, table.importId),
    index('idx_dataset_imports_dataset_id').on(table.datasetId),
    index('idx_dataset_imports_status').on(table.status),
    index('idx_dataset_imports_origin').on(table.origin),
  ],
);

export const securityEvents = pgTable(
  'security_events',
  {
    id: text('id').primaryKey(),
    createdSeq: serial('created_seq').notNull(),
    eventTimestamp: timestamp('event_timestamp', { withTimezone: true, mode: 'string' }).notNull(),
    origin: text('origin').notNull(),
    isSimulated: boolean('is_simulated').notNull(),
    sourceIp: text('source_ip').notNull(),
    destinationIp: text('destination_ip').notNull(),
    sourcePort: integer('source_port').notNull(),
    destinationPort: integer('destination_port').notNull(),
    protocol: text('protocol').notNull(),
    eventType: text('event_type').notNull(),
    category: text('category').notNull(),
    severity: text('severity').notNull(),
    summary: text('summary').notNull(),
    rawPayloadSummary: text('raw_payload_summary').notNull(),
    host: text('host').notNull(),
    sensorId: text('sensor_id').notNull(),
    mitreTactic: text('mitre_tactic').notNull(),
    mitreTechnique: text('mitre_technique').notNull(),
    status: text('status').notNull(),
    disposition: text('disposition'),
    detectionResult: text('detection_result'),
    direction: text('direction'),
    actorUsername: text('actor_username'),
    authOutcome: text('auth_outcome'),
    datasetId: text('dataset_id'),
    importId: text('import_id').references(() => datasetImports.importId, {
      onDelete: 'restrict',
    }),
    contentFingerprint: text('content_fingerprint'),
    contentOccurrenceFingerprint: text('content_occurrence_fingerprint'),
    datasetMeta: jsonb('dataset_meta').$type<EventDatasetMetadata | null>(),
  },
  (table) => [
    check(
      'chk_security_events_origin',
      sql`${table.origin} IN ('SIMULATED', 'PUBLIC_DATASET', 'LOCAL_TELEMETRY', 'EXTERNAL_THREAT_INTEL', 'AI_GENERATED')`,
    ),
    check(
      'chk_security_events_provenance_consistency',
      sql`(${table.origin} = 'SIMULATED' AND ${table.isSimulated} = TRUE AND ${table.importId} IS NULL) OR (${table.origin} <> 'SIMULATED' AND ${table.isSimulated} = FALSE)`,
    ),
    uniqueIndex('uq_security_events_content_fingerprint')
      .on(table.contentFingerprint)
      .where(sql`${table.contentFingerprint} IS NOT NULL`),
    index('idx_security_events_origin_timestamp').on(table.origin, table.eventTimestamp),
    index('idx_security_events_dataset_id')
      .on(table.datasetId)
      .where(sql`${table.datasetId} IS NOT NULL`),
    index('idx_security_events_import_id')
      .on(table.importId)
      .where(sql`${table.importId} IS NOT NULL`),
    index('idx_security_events_occurrence_fp')
      .on(table.contentOccurrenceFingerprint)
      .where(sql`${table.contentOccurrenceFingerprint} IS NOT NULL`),
    index('idx_security_events_severity_status').on(table.severity, table.status),
  ],
);

export const auditLogs = pgTable(
  'audit_logs',
  {
    id: text('id').primaryKey(),
    eventTimestamp: timestamp('event_timestamp', { withTimezone: true, mode: 'string' }).notNull(),
    actorAnalystId: text('actor_analyst_id').notNull(),
    actorName: text('actor_name').notNull(),
    action: text('action').notNull(),
    resourceType: text('resource_type').notNull(),
    resourceId: text('resource_id').notNull(),
    origin: text('origin').notNull(),
    isSimulated: boolean('is_simulated').notNull(),
    outcome: text('outcome').notNull(),
    sourceContext: text('source_context').notNull(),
    details: text('details').notNull(),
  },
  (table) => [
    check(
      'chk_audit_logs_origin',
      sql`${table.origin} IN ('SIMULATED', 'PUBLIC_DATASET', 'LOCAL_TELEMETRY', 'EXTERNAL_THREAT_INTEL', 'AI_GENERATED')`,
    ),
    check('chk_audit_logs_outcome', sql`${table.outcome} IN ('success', 'denied', 'error')`),
    index('idx_audit_logs_timestamp').on(table.eventTimestamp),
    index('idx_audit_logs_origin').on(table.origin),
    index('idx_audit_logs_resource').on(table.resourceType, table.resourceId),
    index('idx_audit_logs_action').on(table.action),
    index('idx_audit_logs_actor').on(table.actorAnalystId),
    index('idx_audit_logs_outcome').on(table.outcome),
  ],
);

// ---------------------------------------------------------------------------
// Stage 7.4A Operational Persistence Schema
// Mirrors `server/db/migrations/0003_stage_7_4_operational_persistence.sql`.
// ---------------------------------------------------------------------------

export const analysts = pgTable(
  'analysts',
  {
    id: text('id').primaryKey(),
    displayOrder: integer('display_order').notNull(),
    name: text('name').notNull(),
    email: text('email').notNull(),
    title: text('title').notNull(),
    role: text('role').notNull(),
    shift: text('shift').notNull(),
    status: text('status').notNull(),
    avatarUrl: text('avatar_url').notNull().default(''),
    activeIncidentsCount: integer('active_incidents_count').notNull().default(0),
    isDemoProfile: boolean('is_demo_profile').notNull().default(true),
    isDefaultActive: boolean('is_default_active').notNull().default(false),
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' })
      .notNull()
      .defaultNow(),
  },
  (table) => [
    check('chk_analysts_display_order', sql`${table.displayOrder} >= 0`),
    check(
      'chk_analysts_role',
      sql`${table.role} IN ('tier1_analyst', 'tier2_responder', 'threat_hunter', 'soc_lead')`,
    ),
    check('chk_analysts_status', sql`${table.status} IN ('on_duty', 'available', 'away')`),
    check('chk_analysts_active_incidents_count', sql`${table.activeIncidentsCount} >= 0`),
    uniqueIndex('uq_analysts_single_default')
      .on(table.isDefaultActive)
      .where(sql`${table.isDefaultActive} = TRUE`),
    index('idx_analysts_display_order').on(table.displayOrder, table.id),
  ],
);

export const riskAssessments = pgTable(
  'risk_assessments',
  {
    id: text('id').primaryKey(),
    displayOrder: integer('display_order').notNull(),
    scopeName: text('scope_name').notNull(),
    assetGroup: text('asset_group').notNull(),
    origin: text('origin').notNull(),
    isSimulated: boolean('is_simulated').notNull(),
    assessedAt: timestamp('assessed_at', { withTimezone: true, mode: 'string' }).notNull(),
    overallScore: integer('overall_score').notNull(),
    riskTier: text('risk_tier').notNull(),
    openFindingsCount: integer('open_findings_count').notNull().default(0),
    topVectors: jsonb('top_vectors').$type<string[]>().notNull().default([]),
    recommendations: jsonb('recommendations').$type<string[]>().notNull().default([]),
    trendDirection: text('trend_direction').notNull(),
  },
  (table) => [
    check('chk_risk_assessments_display_order', sql`${table.displayOrder} >= 0`),
    check(
      'chk_risk_assessments_origin',
      sql`${table.origin} IN ('SIMULATED', 'PUBLIC_DATASET', 'LOCAL_TELEMETRY', 'EXTERNAL_THREAT_INTEL', 'AI_GENERATED')`,
    ),
    check(
      'chk_risk_assessments_score',
      sql`${table.overallScore} >= 0 AND ${table.overallScore} <= 100`,
    ),
    check(
      'chk_risk_assessments_tier',
      sql`${table.riskTier} IN ('critical', 'elevated', 'moderate', 'guarded')`,
    ),
    check('chk_risk_assessments_open_findings', sql`${table.openFindingsCount} >= 0`),
    check(
      'chk_risk_assessments_trend',
      sql`${table.trendDirection} IN ('increasing', 'stable', 'decreasing')`,
    ),
    check(
      'chk_risk_assessments_provenance_consistency',
      sql`(${table.origin} = 'SIMULATED' AND ${table.isSimulated} = TRUE) OR (${table.origin} <> 'SIMULATED' AND ${table.isSimulated} = FALSE)`,
    ),
    index('idx_risk_assessments_display_order').on(table.displayOrder, table.id),
    index('idx_risk_assessments_origin').on(table.origin),
  ],
);

export const incidents = pgTable(
  'incidents',
  {
    id: text('id').primaryKey(),
    createdSeq: bigserial('created_seq', { mode: 'number' }).notNull(),
    title: text('title').notNull(),
    description: text('description').notNull(),
    origin: text('origin').notNull(),
    isSimulated: boolean('is_simulated').notNull(),
    severity: text('severity').notNull(),
    priority: text('priority').notNull(),
    category: text('category').notNull(),
    status: text('status').notNull(),
    assignedAnalystId: text('assigned_analyst_id')
      .notNull()
      .references(() => analysts.id, { onDelete: 'restrict' }),
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' }).notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true, mode: 'string' }).notNull(),
    resolvedAt: timestamp('resolved_at', { withTimezone: true, mode: 'string' }),
    closedAt: timestamp('closed_at', { withTimezone: true, mode: 'string' }),
    resolutionSummary: text('resolution_summary'),
    affectedAssets: text('affected_assets').array().notNull().default(sql`'{}'::text[]`),
    affectedAccounts: text('affected_accounts').array().notNull().default(sql`'{}'::text[]`),
    relatedEventIds: text('related_event_ids').array().notNull().default(sql`'{}'::text[]`),
    indicatorIds: text('indicator_ids').array().notNull().default(sql`'{}'::text[]`),
    linkedDetectionIds: text('linked_detection_ids').array().notNull().default(sql`'{}'::text[]`),
    datasetIds: text('dataset_ids').array().notNull().default(sql`'{}'::text[]`),
    importIds: text('import_ids').array().notNull().default(sql`'{}'::text[]`),
    datasetMeta: jsonb('dataset_meta').$type<IncidentDatasetMetadata | null>(),
    riskScore: integer('risk_score').notNull(),
    slaMinutesRemaining: integer('sla_minutes_remaining').notNull(),
  },
  (table) => [
    check(
      'chk_incidents_origin',
      sql`${table.origin} IN ('SIMULATED', 'PUBLIC_DATASET', 'LOCAL_TELEMETRY', 'EXTERNAL_THREAT_INTEL', 'AI_GENERATED')`,
    ),
    check(
      'chk_incidents_severity',
      sql`${table.severity} IN ('critical', 'high', 'medium', 'low', 'info')`,
    ),
    check('chk_incidents_priority', sql`${table.priority} IN ('p1', 'p2', 'p3', 'p4')`),
    check(
      'chk_incidents_category',
      sql`${table.category} IN ('intrusion_lateral_movement', 'data_exfiltration', 'credential_attack', 'malware_execution', 'reconnaissance_scanning', 'policy_anomaly', 'multi_stage_attack')`,
    ),
    check(
      'chk_incidents_status',
      sql`${table.status} IN ('new', 'open', 'investigating', 'containment', 'eradication', 'recovery', 'resolved', 'closed')`,
    ),
    check('chk_incidents_risk_score', sql`${table.riskScore} >= 0 AND ${table.riskScore} <= 100`),
    check('chk_incidents_sla', sql`${table.slaMinutesRemaining} >= 0`),
    check(
      'chk_incidents_provenance_consistency',
      sql`(${table.origin} = 'SIMULATED' AND ${table.isSimulated} = TRUE) OR (${table.origin} <> 'SIMULATED' AND ${table.isSimulated} = FALSE)`,
    ),
    index('idx_incidents_updated_at').on(table.updatedAt, table.id),
    index('idx_incidents_status_severity').on(table.status, table.severity),
    index('idx_incidents_assigned_analyst').on(table.assignedAnalystId),
    index('idx_incidents_origin').on(table.origin),
    index('idx_incidents_created_seq').on(table.createdSeq),
    index('idx_incidents_dataset_ids').using('gin', table.datasetIds),
    index('idx_incidents_import_ids').using('gin', table.importIds),
    index('idx_incidents_related_event_ids').using('gin', table.relatedEventIds),
    index('idx_incidents_indicator_ids').using('gin', table.indicatorIds),
    index('idx_incidents_linked_detection_ids').using('gin', table.linkedDetectionIds),
  ],
);

export const notifications = pgTable(
  'notifications',
  {
    id: text('id').primaryKey(),
    createdSeq: bigserial('created_seq', { mode: 'number' }).notNull(),
    title: text('title').notNull(),
    message: text('message').notNull(),
    severity: text('severity').notNull(),
    eventTimestamp: timestamp('event_timestamp', { withTimezone: true, mode: 'string' }).notNull(),
    read: boolean('read').notNull().default(false),
    moduleId: text('module_id').notNull(),
    origin: text('origin').notNull(),
    isSimulated: boolean('is_simulated').notNull(),
  },
  (table) => [
    check(
      'chk_notifications_severity',
      sql`${table.severity} IN ('critical', 'high', 'medium', 'low', 'info')`,
    ),
    check(
      'chk_notifications_module_id',
      sql`${table.moduleId} IN ('dashboard', 'threat-detection', 'incident-investigation', 'threat-intelligence', 'security-analytics', 'audit-reporting', 'zero-day-sandbox', 'dataset-imports')`,
    ),
    check(
      'chk_notifications_origin',
      sql`${table.origin} IN ('SIMULATED', 'PUBLIC_DATASET', 'LOCAL_TELEMETRY', 'EXTERNAL_THREAT_INTEL', 'AI_GENERATED')`,
    ),
    check(
      'chk_notifications_provenance_consistency',
      sql`(${table.origin} = 'SIMULATED' AND ${table.isSimulated} = TRUE) OR (${table.origin} <> 'SIMULATED' AND ${table.isSimulated} = FALSE)`,
    ),
    index('idx_notifications_order').on(table.createdSeq),
    index('idx_notifications_unread')
      .on(table.createdSeq)
      .where(sql`${table.read} = FALSE`),
    index('idx_notifications_origin').on(table.origin),
  ],
);

export const reportHistory = pgTable(
  'report_history',
  {
    id: text('id').primaryKey(),
    reportType: text('report_type').notNull(),
    title: text('title').notNull(),
    reportingPeriod: text('reporting_period').notNull(),
    appliedFiltersSummary: text('applied_filters_summary').notNull(),
    origin: text('origin').notNull(),
    isSimulated: boolean('is_simulated').notNull(),
    generatedAt: timestamp('generated_at', { withTimezone: true, mode: 'string' }).notNull(),
    generatedByAnalystId: text('generated_by_analyst_id')
      .notNull()
      .references(() => analysts.id, { onDelete: 'restrict' }),
    generatedByAnalystName: text('generated_by_analyst_name').notNull(),
    exportFormat: text('export_format').notNull(),
    filename: text('filename').notNull(),
    recordCount: integer('record_count').notNull(),
    snapshot: jsonb('snapshot').$type<GeneratedReportPayload>().notNull(),
  },
  (table) => [
    check(
      'chk_report_history_report_type',
      sql`${table.reportType} IN ('executive_security_summary', 'security_events', 'threat_detection', 'incident_investigation', 'threat_intelligence', 'security_audit')`,
    ),
    check(
      'chk_report_history_period',
      sql`${table.reportingPeriod} IN ('6h', '24h', '7d', '30d', 'all')`,
    ),
    check(
      'chk_report_history_origin',
      sql`${table.origin} IN ('SIMULATED', 'PUBLIC_DATASET', 'LOCAL_TELEMETRY', 'EXTERNAL_THREAT_INTEL', 'AI_GENERATED')`,
    ),
    check('chk_report_history_export_format', sql`${table.exportFormat} IN ('pdf', 'csv')`),
    check('chk_report_history_record_count', sql`${table.recordCount} >= 0`),
    check(
      'chk_report_history_provenance_consistency',
      sql`(${table.origin} = 'SIMULATED' AND ${table.isSimulated} = TRUE) OR (${table.origin} <> 'SIMULATED' AND ${table.isSimulated} = FALSE)`,
    ),
    index('idx_report_history_generated_at').on(table.generatedAt, table.id),
    index('idx_report_history_report_type').on(table.reportType, table.generatedAt),
    index('idx_report_history_origin').on(table.origin),
  ],
);

export const detectionRuleConfigs = pgTable(
  'detection_rule_configs',
  {
    ruleId: text('rule_id').primaryKey(),
    enabled: boolean('enabled'),
    thresholdConfig: jsonb('threshold_config').$type<DetectionRuleThresholdConfig | null>(),
    updatedAt: timestamp('updated_at', { withTimezone: true, mode: 'string' })
      .notNull()
      .defaultNow(),
  },
  (table) => [
    check(
      'chk_detection_rule_configs_threshold',
      sql`${table.thresholdConfig} IS NULL OR jsonb_typeof(${table.thresholdConfig}) = 'object'`,
    ),
  ],
);

export const detectionAlertOverrides = pgTable(
  'detection_alert_overrides',
  {
    detectionId: text('detection_id').primaryKey(),
    status: text('status'),
    linkedIncidentId: text('linked_incident_id').references(() => incidents.id, {
      onDelete: 'restrict',
    }),
    updatedAt: timestamp('updated_at', { withTimezone: true, mode: 'string' })
      .notNull()
      .defaultNow(),
  },
  (table) => [
    check(
      'chk_detection_alert_overrides_status',
      sql`${table.status} IS NULL OR ${table.status} IN ('open', 'acknowledged', 'investigating', 'resolved')`,
    ),
    index('idx_detection_alert_overrides_incident')
      .on(table.linkedIncidentId)
      .where(sql`${table.linkedIncidentId} IS NOT NULL`),
  ],
);

export const investigations = pgTable(
  'investigations',
  {
    id: text('id').primaryKey(),
    incidentId: text('incident_id')
      .notNull()
      .references(() => incidents.id, { onDelete: 'restrict' }),
    title: text('title').notNull(),
    leadAnalystId: text('lead_analyst_id')
      .notNull()
      .references(() => analysts.id, { onDelete: 'restrict' }),
    status: text('status').notNull(),
    origin: text('origin').notNull(),
    isSimulated: boolean('is_simulated').notNull(),
    startedAt: timestamp('started_at', { withTimezone: true, mode: 'string' }).notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true, mode: 'string' }).notNull(),
    hypothesis: text('hypothesis').notNull(),
    findings: jsonb('findings').$type<string[]>().notNull().default([]),
    evidenceArtifacts: jsonb('evidence_artifacts').$type<string[]>().notNull().default([]),
  },
  (table) => [
    unique('uq_investigations_incident_id').on(table.incidentId),
    unique('uq_investigations_id_incident').on(table.id, table.incidentId),
    check(
      'chk_investigations_status',
      sql`${table.status} IN ('active', 'pending_review', 'completed')`,
    ),
    check(
      'chk_investigations_origin',
      sql`${table.origin} IN ('SIMULATED', 'PUBLIC_DATASET', 'LOCAL_TELEMETRY', 'EXTERNAL_THREAT_INTEL', 'AI_GENERATED')`,
    ),
    check(
      'chk_investigations_provenance_consistency',
      sql`(${table.origin} = 'SIMULATED' AND ${table.isSimulated} = TRUE) OR (${table.origin} <> 'SIMULATED' AND ${table.isSimulated} = FALSE)`,
    ),
    index('idx_investigations_updated_at').on(table.updatedAt, table.id),
    index('idx_investigations_lead_analyst').on(table.leadAnalystId),
    index('idx_investigations_status').on(table.status),
  ],
);

export const investigationNotes = pgTable(
  'investigation_notes',
  {
    id: text('id').primaryKey(),
    investigationId: text('investigation_id').notNull(),
    incidentId: text('incident_id').notNull(),
    authorId: text('author_id').notNull(),
    authorName: text('author_name').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' }).notNull(),
    noteType: text('note_type').notNull(),
    content: text('content').notNull(),
  },
  (table) => [
    foreignKey({
      columns: [table.investigationId, table.incidentId],
      foreignColumns: [investigations.id, investigations.incidentId],
      name: 'fk_investigation_notes_investigation_incident',
    }).onDelete('restrict'),
    check(
      'chk_investigation_notes_type',
      sql`${table.noteType} IN ('observation', 'finding', 'hypothesis', 'response_decision')`,
    ),
    index('idx_investigation_notes_inv').on(table.investigationId, table.createdAt, table.id),
    index('idx_investigation_notes_incident').on(table.incidentId),
  ],
);

export const investigationTasks = pgTable(
  'investigation_tasks',
  {
    id: text('id').primaryKey(),
    investigationId: text('investigation_id').notNull(),
    incidentId: text('incident_id').notNull(),
    title: text('title').notNull(),
    description: text('description').notNull(),
    assignedAnalystId: text('assigned_analyst_id')
      .notNull()
      .references(() => analysts.id, { onDelete: 'restrict' }),
    priority: text('priority').notNull(),
    status: text('status').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' }).notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true, mode: 'string' }).notNull(),
    completedAt: timestamp('completed_at', { withTimezone: true, mode: 'string' }),
    createdByAnalystId: text('created_by_analyst_id').notNull(),
  },
  (table) => [
    foreignKey({
      columns: [table.investigationId, table.incidentId],
      foreignColumns: [investigations.id, investigations.incidentId],
      name: 'fk_investigation_tasks_investigation_incident',
    }).onDelete('restrict'),
    check(
      'chk_investigation_tasks_priority',
      sql`${table.priority} IN ('critical', 'high', 'medium', 'low')`,
    ),
    check(
      'chk_investigation_tasks_status',
      sql`${table.status} IN ('pending', 'in_progress', 'completed', 'blocked')`,
    ),
    index('idx_investigation_tasks_inv').on(table.investigationId, table.createdAt, table.id),
    index('idx_investigation_tasks_assigned').on(table.assignedAnalystId, table.status),
  ],
);

export const investigationTimelineEntries = pgTable(
  'investigation_timeline_entries',
  {
    id: text('id').primaryKey(),
    investigationId: text('investigation_id')
      .notNull()
      .references(() => investigations.id, { onDelete: 'restrict' }),
    createdSeq: bigserial('created_seq', { mode: 'number' }).notNull(),
    eventTimestamp: timestamp('event_timestamp', { withTimezone: true, mode: 'string' }).notNull(),
    authorId: text('author_id').notNull(),
    authorName: text('author_name').notNull(),
    eventType: text('event_type'),
    summary: text('summary').notNull(),
  },
  (table) => [
    check(
      'chk_investigation_timeline_event_type',
      sql`${table.eventType} IS NULL OR ${table.eventType} IN ('incident_created', 'detection_linked', 'analyst_assigned', 'status_changed', 'severity_changed', 'evidence_added', 'note_added', 'task_updated', 'response_decision', 'resolved')`,
    ),
    index('idx_investigation_timeline_inv').on(
      table.investigationId,
      table.eventTimestamp,
      table.createdSeq,
    ),
  ],
);

export const investigationWorkflowSteps = pgTable(
  'investigation_workflow_steps',
  {
    investigationId: text('investigation_id')
      .notNull()
      .references(() => investigations.id, { onDelete: 'restrict' }),
    phase: text('phase').notNull(),
    stepOrder: smallint('step_order').notNull(),
    title: text('title').notNull(),
    recommendation: text('recommendation').notNull(),
    decisionStatus: text('decision_status').notNull(),
    decisionNote: text('decision_note'),
    decidedByAnalystId: text('decided_by_analyst_id'),
    decidedByAnalystName: text('decided_by_analyst_name'),
    decidedAt: timestamp('decided_at', { withTimezone: true, mode: 'string' }),
    isSimulatedDecision: boolean('is_simulated_decision').notNull().default(true),
  },
  (table) => [
    primaryKey({ columns: [table.investigationId, table.phase] }),
    unique('uq_investigation_workflow_step_order').on(table.investigationId, table.stepOrder),
    check(
      'chk_investigation_workflow_phase',
      sql`${table.phase} IN ('initial_triage', 'evidence_collection', 'scope_assessment', 'containment_planning', 'eradication_planning', 'recovery', 'final_review')`,
    ),
    check(
      'chk_investigation_workflow_step_order',
      sql`${table.stepOrder} >= 1 AND ${table.stepOrder} <= 7`,
    ),
    check(
      'chk_investigation_workflow_decision_status',
      sql`${table.decisionStatus} IN ('pending', 'recorded', 'completed')`,
    ),
  ],
);

export const threatIndicators = pgTable(
  'threat_indicators',
  {
    id: text('id').primaryKey(),
    type: text('type').notNull(),
    normalizedTypeGroup: text('normalized_type_group')
      .notNull()
      .generatedAlwaysAs(
        (): SQL => sql`CASE WHEN type IN ('ip', 'ipv4', 'ipv6') THEN 'ip' ELSE type END`,
      ),
    value: text('value').notNull(),
    normalizedValue: text('normalized_value')
      .notNull()
      .generatedAlwaysAs((): SQL => sql`LOWER(BTRIM(value))`),
    origin: text('origin').notNull(),
    isSimulated: boolean('is_simulated').notNull(),
    reputation: text('reputation').notNull(),
    reputationScore: integer('reputation_score'),
    reputationRationale: text('reputation_rationale').notNull(),
    confidence: integer('confidence').notNull(),
    severity: text('severity').notNull(),
    description: text('description').notNull(),
    threatActor: text('threat_actor'),
    campaign: text('campaign'),
    malwareFamily: text('malware_family'),
    firstSeen: timestamp('first_seen', { withTimezone: true, mode: 'string' }).notNull(),
    lastSeen: timestamp('last_seen', { withTimezone: true, mode: 'string' }).notNull(),
    tags: text('tags').array().notNull().default(sql`'{}'::text[]`),
    sourceFeed: text('source_feed').notNull(),
    active: boolean('active').notNull().default(true),
    reviewed: boolean('reviewed').notNull().default(false),
    reviewedByAnalystId: text('reviewed_by_analyst_id').references(() => analysts.id, {
      onDelete: 'restrict',
    }),
    reviewedByAnalystName: text('reviewed_by_analyst_name'),
    reviewedAt: timestamp('reviewed_at', { withTimezone: true, mode: 'string' }),
  },
  (table) => [
    unique('uq_threat_indicators_normalized').on(table.normalizedTypeGroup, table.normalizedValue),
    check(
      'chk_threat_indicators_type',
      sql`${table.type} IN ('ipv4', 'ipv6', 'domain', 'url', 'hash_md5', 'hash_sha1', 'hash_sha256', 'ip', 'cve')`,
    ),
    check(
      'chk_threat_indicators_origin',
      sql`${table.origin} IN ('SIMULATED', 'PUBLIC_DATASET', 'LOCAL_TELEMETRY', 'EXTERNAL_THREAT_INTEL', 'AI_GENERATED')`,
    ),
    check(
      'chk_threat_indicators_reputation',
      sql`${table.reputation} IN ('malicious', 'suspicious', 'clean', 'unknown')`,
    ),
    check(
      'chk_threat_indicators_reputation_score',
      sql`${table.reputationScore} IS NULL OR (${table.reputationScore} >= 0 AND ${table.reputationScore} <= 100)`,
    ),
    check(
      'chk_threat_indicators_confidence',
      sql`${table.confidence} >= 0 AND ${table.confidence} <= 100`,
    ),
    check(
      'chk_threat_indicators_severity',
      sql`${table.severity} IN ('critical', 'high', 'medium', 'low', 'info')`,
    ),
    check(
      'chk_threat_indicators_provenance_consistency',
      sql`(${table.origin} = 'SIMULATED' AND ${table.isSimulated} = TRUE) OR (${table.origin} <> 'SIMULATED' AND ${table.isSimulated} = FALSE)`,
    ),
    index('idx_threat_indicators_reputation_severity').on(table.reputation, table.severity),
    index('idx_threat_indicators_origin').on(table.origin),
    index('idx_threat_indicators_active_reviewed').on(table.active, table.reviewed),
    index('idx_threat_indicators_last_seen').on(table.lastSeen, table.id),
    index('idx_threat_indicators_tags').using('gin', table.tags),
  ],
);

export const indicatorSourceEvidence = pgTable(
  'indicator_source_evidence',
  {
    id: text('id').primaryKey(),
    indicatorId: text('indicator_id')
      .notNull()
      .references(() => threatIndicators.id, { onDelete: 'restrict' }),
    sourceName: text('source_name').notNull(),
    providerId: text('provider_id'),
    origin: text('origin').notNull(),
    isSimulated: boolean('is_simulated').notNull(),
    reputation: text('reputation').notNull(),
    reputationScore: integer('reputation_score'),
    confidence: integer('confidence').notNull(),
    retrievedAt: timestamp('retrieved_at', { withTimezone: true, mode: 'string' }).notNull(),
    summary: text('summary').notNull(),
    metadata: jsonb('metadata').$type<Record<string, string | number | boolean> | null>(),
  },
  (table) => [
    check(
      'chk_indicator_source_evidence_provider',
      sql`${table.providerId} IS NULL OR ${table.providerId} IN ('virustotal', 'abuseipdb', 'urlhaus', 'alienvault_otx')`,
    ),
    check(
      'chk_indicator_source_evidence_origin',
      sql`${table.origin} IN ('SIMULATED', 'PUBLIC_DATASET', 'LOCAL_TELEMETRY', 'EXTERNAL_THREAT_INTEL', 'AI_GENERATED')`,
    ),
    check(
      'chk_indicator_source_evidence_reputation',
      sql`${table.reputation} IN ('malicious', 'suspicious', 'clean', 'unknown')`,
    ),
    check(
      'chk_indicator_source_evidence_score',
      sql`${table.reputationScore} IS NULL OR (${table.reputationScore} >= 0 AND ${table.reputationScore} <= 100)`,
    ),
    check(
      'chk_indicator_source_evidence_confidence',
      sql`${table.confidence} >= 0 AND ${table.confidence} <= 100`,
    ),
    check(
      'chk_indicator_source_evidence_provenance_consistency',
      sql`(${table.origin} = 'SIMULATED' AND ${table.isSimulated} = TRUE) OR (${table.origin} <> 'SIMULATED' AND ${table.isSimulated} = FALSE)`,
    ),
    index('idx_indicator_source_evidence_indicator').on(
      table.indicatorId,
      table.retrievedAt,
      table.id,
    ),
  ],
);

export const indicatorComments = pgTable(
  'indicator_comments',
  {
    id: text('id').primaryKey(),
    indicatorId: text('indicator_id')
      .notNull()
      .references(() => threatIndicators.id, { onDelete: 'restrict' }),
    authorId: text('author_id').notNull(),
    authorName: text('author_name').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' }).notNull(),
    comment: text('comment').notNull(),
  },
  (table) => [
    index('idx_indicator_comments_indicator').on(table.indicatorId, table.createdAt, table.id),
  ],
);

export const indicatorHistory = pgTable(
  'indicator_history',
  {
    id: text('id').primaryKey(),
    indicatorId: text('indicator_id')
      .notNull()
      .references(() => threatIndicators.id, { onDelete: 'restrict' }),
    createdSeq: bigserial('created_seq', { mode: 'number' }).notNull(),
    eventTimestamp: timestamp('event_timestamp', { withTimezone: true, mode: 'string' }).notNull(),
    actorId: text('actor_id').notNull(),
    actorName: text('actor_name').notNull(),
    actionType: text('action_type').notNull(),
    summary: text('summary').notNull(),
  },
  (table) => [
    check(
      'chk_indicator_history_action_type',
      sql`${table.actionType} IN ('created', 'classification_updated', 'tags_updated', 'comment_added', 'reviewed', 'provider_checked', 'incident_linked')`,
    ),
    index('idx_indicator_history_indicator').on(
      table.indicatorId,
      table.eventTimestamp,
      table.createdSeq,
    ),
  ],
);

export const sandboxScans = pgTable(
  'sandbox_scans',
  {
    id: text('id').primaryKey(),
    targetType: text('target_type').notNull(),
    targetLabel: text('target_label').notNull(),
    submittedByAnalystId: text('submitted_by_analyst_id')
      .notNull()
      .references(() => analysts.id, { onDelete: 'restrict' }),
    origin: text('origin').notNull(),
    isSimulated: boolean('is_simulated').notNull(),
    status: text('status').notNull(),
    verdict: text('verdict').notNull(),
    riskScore: integer('risk_score').notNull(),
    submittedAt: timestamp('submitted_at', { withTimezone: true, mode: 'string' }).notNull(),
    completedAt: timestamp('completed_at', { withTimezone: true, mode: 'string' }),
    environmentProfile: text('environment_profile').notNull(),
    behavioralObservations: jsonb('behavioral_observations').$type<string[]>().notNull().default([]),
    networkArtifacts: jsonb('network_artifacts').$type<string[]>().notNull().default([]),
    staticNotes: text('static_notes').notNull(),
  },
  (table) => [
    check(
      'chk_sandbox_scans_target_type',
      sql`${table.targetType} IN ('file_hash', 'url', 'binary_sample', 'script_payload')`,
    ),
    check(
      'chk_sandbox_scans_origin',
      sql`${table.origin} IN ('SIMULATED', 'PUBLIC_DATASET', 'LOCAL_TELEMETRY', 'EXTERNAL_THREAT_INTEL', 'AI_GENERATED')`,
    ),
    check(
      'chk_sandbox_scans_status',
      sql`${table.status} IN ('queued', 'analyzing', 'completed', 'failed')`,
    ),
    check(
      'chk_sandbox_scans_verdict',
      sql`${table.verdict} IN ('malicious', 'suspicious', 'benign', 'pending')`,
    ),
    check('chk_sandbox_scans_risk_score', sql`${table.riskScore} >= 0 AND ${table.riskScore} <= 100`),
    check(
      'chk_sandbox_scans_provenance_consistency',
      sql`(${table.origin} = 'SIMULATED' AND ${table.isSimulated} = TRUE) OR (${table.origin} <> 'SIMULATED' AND ${table.isSimulated} = FALSE)`,
    ),
    index('idx_sandbox_scans_submitted_at').on(table.submittedAt, table.id),
    index('idx_sandbox_scans_origin_verdict_status').on(table.origin, table.verdict, table.status),
  ],
);

export const sandboxInvestigations = pgTable(
  'sandbox_investigations',
  {
    id: text('id').primaryKey(),
    normalizedUrl: text('normalized_url').notNull(),
    hostname: text('hostname').notNull(),
    scheme: text('scheme').notNull(),
    port: integer('port').notNull(),
    target: jsonb('target').$type<SandboxTarget>().notNull(),
    status: text('status').notNull(),
    verdict: text('verdict').notNull(),
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' }).notNull(),
    updatedAt: timestamp('updated_at', { withTimezone: true, mode: 'string' }).notNull(),
    completedAt: timestamp('completed_at', { withTimezone: true, mode: 'string' }),
    createdByAnalystId: text('created_by_analyst_id')
      .notNull()
      .references(() => analysts.id, { onDelete: 'restrict' }),
    createdByAnalystName: text('created_by_analyst_name').notNull(),
    origin: text('origin').notNull(),
    isSimulated: boolean('is_simulated').notNull(),
    inspectionMode: text('inspection_mode').notNull(),
    modules: jsonb('modules').$type<SandboxAnalysisModule[]>().notNull().default([]),
    findings: jsonb('findings').$type<SandboxFinding[]>().notNull().default([]),
    evidence: jsonb('evidence').$type<SandboxEvidence[]>().notNull().default([]),
    providerResults: jsonb('provider_results').$type<SandboxProviderResult[]>().notNull().default([]),
    riskAssessment: jsonb('risk_assessment').$type<SandboxRiskAssessment | null>(),
    aiAnalysis: jsonb('ai_analysis').$type<SandboxAiAnalysis | null>(),
    report: jsonb('report').$type<SandboxReport | null>(),
    linkedIncidentId: text('linked_incident_id').references(() => incidents.id, {
      onDelete: 'restrict',
    }),
    linkedEventIds: text('linked_event_ids').array().notNull().default(sql`'{}'::text[]`),
    linkedIndicatorIds: text('linked_indicator_ids').array().notNull().default(sql`'{}'::text[]`),
    notes: jsonb('notes').$type<string[]>().notNull().default([]),
  },
  (table) => [
    check('chk_sandbox_investigations_scheme', sql`${table.scheme} IN ('http', 'https')`),
    check('chk_sandbox_investigations_port', sql`${table.port} >= 1 AND ${table.port} <= 65535`),
    check(
      'chk_sandbox_investigations_status',
      sql`${table.status} IN ('queued', 'running', 'completed', 'partial', 'blocked', 'failed')`,
    ),
    check(
      'chk_sandbox_investigations_verdict',
      sql`${table.verdict} IN ('malicious', 'suspicious', 'benign', 'inconclusive', 'pending')`,
    ),
    check(
      'chk_sandbox_investigations_origin',
      sql`${table.origin} IN ('SIMULATED', 'PUBLIC_DATASET', 'LOCAL_TELEMETRY', 'EXTERNAL_THREAT_INTEL', 'AI_GENERATED')`,
    ),
    check(
      'chk_sandbox_investigations_inspection_mode',
      sql`${table.inspectionMode} IN ('controlled_live', 'simulated_corpus', 'static_only')`,
    ),
    check(
      'chk_sandbox_investigations_provenance_consistency',
      sql`(${table.origin} = 'SIMULATED' AND ${table.isSimulated} = TRUE) OR (${table.origin} <> 'SIMULATED' AND ${table.isSimulated} = FALSE)`,
    ),
    uniqueIndex('uq_sandbox_investigations_active_url')
      .on(sql`LOWER(${table.normalizedUrl})`)
      .where(sql`${table.status} <> 'failed'`),
    index('idx_sandbox_investigations_updated_at').on(table.updatedAt, table.id),
    index('idx_sandbox_investigations_status_verdict').on(table.status, table.verdict),
    index('idx_sandbox_investigations_origin').on(table.origin),
    index('idx_sandbox_investigations_hostname').on(sql`LOWER(${table.hostname})`),
    index('idx_sandbox_investigations_linked_incident')
      .on(table.linkedIncidentId)
      .where(sql`${table.linkedIncidentId} IS NOT NULL`),
  ],
);

// ---------------------------------------------------------------------------
// Stage 7.5A Authentication Foundation Schema
// Mirrors `server/db/migrations/0005_stage_7_5_auth_foundation.sql`.
// ---------------------------------------------------------------------------

export const authCredentials = pgTable(
  'auth_credentials',
  {
    analystId: text('analyst_id')
      .primaryKey()
      .references(() => analysts.id, { onDelete: 'restrict' }),
    emailNormalized: text('email_normalized').notNull(),
    passwordHash: text('password_hash').notNull(),
    isActive: boolean('is_active').notNull().default(true),
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' })
      .notNull()
      .defaultNow(),
    updatedAt: timestamp('updated_at', { withTimezone: true, mode: 'string' })
      .notNull()
      .defaultNow(),
  },
  (table) => [
    unique('uq_auth_credentials_email_normalized').on(table.emailNormalized),
    check(
      'chk_auth_credentials_email_normalized',
      sql`${table.emailNormalized} = LOWER(BTRIM(${table.emailNormalized})) AND length(${table.emailNormalized}) >= 3 AND length(${table.emailNormalized}) <= 254 AND ${table.emailNormalized} LIKE '%@%'`,
    ),
    check(
      'chk_auth_credentials_password_hash_versioned',
      sql`${table.passwordHash} LIKE 'scrypt$v%' AND length(${table.passwordHash}) >= 64 AND length(${table.passwordHash}) <= 512`,
    ),
    index('idx_auth_credentials_active_email')
      .on(table.emailNormalized)
      .where(sql`${table.isActive} = TRUE`),
  ],
);

export const authSessions = pgTable(
  'auth_sessions',
  {
    tokenHash: text('token_hash').primaryKey(),
    analystId: text('analyst_id')
      .notNull()
      .references(() => analysts.id, { onDelete: 'restrict' }),
    createdAt: timestamp('created_at', { withTimezone: true, mode: 'string' })
      .notNull()
      .defaultNow(),
    expiresAt: timestamp('expires_at', { withTimezone: true, mode: 'string' }).notNull(),
    lastSeenAt: timestamp('last_seen_at', { withTimezone: true, mode: 'string' })
      .notNull()
      .defaultNow(),
    revokedAt: timestamp('revoked_at', { withTimezone: true, mode: 'string' }),
    userAgentSummary: text('user_agent_summary'),
  },
  (table) => [
    check(
      'chk_auth_sessions_token_hash_sha256',
      sql`${table.tokenHash} ~ '^[a-f0-9]{64}$'`,
    ),
    check('chk_auth_sessions_expiry_after_create', sql`${table.expiresAt} > ${table.createdAt}`),
    check(
      'chk_auth_sessions_user_agent_length',
      sql`${table.userAgentSummary} IS NULL OR length(${table.userAgentSummary}) <= 200`,
    ),
    index('idx_auth_sessions_analyst_active')
      .on(table.analystId, table.expiresAt)
      .where(sql`${table.revokedAt} IS NULL`),
    index('idx_auth_sessions_expires_at').on(table.expiresAt),
  ],
);

