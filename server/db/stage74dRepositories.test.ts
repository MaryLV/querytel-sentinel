/**
 * Stage 7.4D — Isolated Mock-Harness Verification Suite.
 *
 * IMPORTANT: These tests run strictly against an in-memory transactional mock
 * pool (`Stage74dMockPool`) with single-client overlap detection, snapshot
 * rollback, SAVEPOINTs, generated-column enforcement, partial unique index
 * enforcement, FK enforcement, and append-only trigger guards. They do NOT
 * connect to Neon and are NOT live PostgreSQL integration tests.
 */
import assert from 'node:assert/strict';
import type { QueryResult, QueryResultRow } from 'pg';
import type {
  ExternalProviderLookupResult,
  Incident,
  SandboxInvestigation,
  SandboxTarget,
  ThreatIndicator,
} from '../../src/shared/types/security.ts';
import type { SqlConnectionPool, SqlTransactionClient } from './client.ts';
import { SecurityDetectionEngine } from '../detection/detectionEngine.ts';
import { DatasetIngestionService } from '../ingestion/datasetIngestionService.ts';
import { ExternalThreatIntelRegistry } from '../intel/providers.ts';
import { PostgresSandboxInvestigationRepository } from '../repositories/postgres/PostgresSandboxInvestigationRepository.ts';
import { PostgresSentinelDataStore } from '../repositories/postgres/PostgresSentinelDataStore.ts';
import { PostgresThreatIndicatorRepository } from '../repositories/postgres/PostgresThreatIndicatorRepository.ts';
import { executeSandboxInvestigation } from '../sandbox/sandboxOrchestrator.ts';
import { buildSandboxGeneratedReportPayload } from '../sandbox/sandboxReportBuilder.ts';
import {
  redactQueryString,
  redactSensitiveQueryParams,
  redactUrlsInText,
  validateAndNormalizeSandboxUrl,
} from '../sandbox/urlValidator.ts';
import { SentinelService, SentinelServiceError } from '../services/sentinelService.ts';

interface RecordedQuery {
  sql: string;
  values: unknown[];
  viaTxClient: boolean;
}

interface PgError extends Error {
  code: string;
  constraint?: string;
}

function makePgError(code: string, message: string, constraint?: string): PgError {
  const err = new Error(message) as PgError;
  err.code = code;
  if (constraint) {
    err.constraint = constraint;
  }
  return err;
}

function resultOf<T extends QueryResultRow>(rows: T[], rowCount?: number): QueryResult<T> {
  return {
    rows,
    command: '',
    rowCount: rowCount ?? rows.length,
    oid: 0,
    fields: [],
  };
}

function escapeRegExp(str: string): string {
  return str.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
}

function likePatternToRegExp(pattern: string): RegExp {
  let out = '^';
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === '\\' && i + 1 < pattern.length) {
      out += escapeRegExp(pattern[i + 1]);
      i += 1;
    } else if (ch === '%') {
      out += '[\\s\\S]*';
    } else if (ch === '_') {
      out += '[\\s\\S]';
    } else {
      out += escapeRegExp(ch);
    }
  }
  out += '$';
  return new RegExp(out, 'i');
}

function normalizeTypeGroup(type: string): string {
  return type === 'ip' || type === 'ipv4' || type === 'ipv6' ? 'ip' : type;
}

function normalizeVal(value: string): string {
  return value.trim().toLowerCase();
}

interface AnalystRow extends QueryResultRow {
  id: string;
  display_order: number;
  name: string;
  email: string;
  title: string;
  role: string;
  shift: string;
  status: string;
  avatar_url: string;
  active_incidents_count: number;
  is_demo_profile: boolean;
  is_default_active: boolean;
}

interface IncidentRow extends QueryResultRow {
  id: string;
  created_seq: number;
  title: string;
  description: string;
  origin: string;
  is_simulated: boolean;
  severity: string;
  priority: string;
  category: string;
  status: string;
  assigned_analyst_id: string;
  created_at: string;
  updated_at: string;
  resolved_at: string | null;
  closed_at: string | null;
  resolution_summary: string | null;
  affected_assets: string[];
  affected_accounts: string[];
  related_event_ids: string[];
  indicator_ids: string[];
  linked_detection_ids: string[];
  dataset_ids: string[];
  import_ids: string[];
  dataset_meta: unknown;
  risk_score: number;
  sla_minutes_remaining: number;
}

interface InvestigationRow extends QueryResultRow {
  id: string;
  incident_id: string;
  title: string;
  lead_analyst_id: string;
  status: string;
  origin: string;
  is_simulated: boolean;
  started_at: string;
  updated_at: string;
  hypothesis: string;
  findings: unknown;
  evidence_artifacts: unknown;
}

interface TimelineRow extends QueryResultRow {
  id: string;
  investigation_id: string;
  created_seq: number;
  event_timestamp: string;
  author_id: string;
  author_name: string;
  event_type: string | null;
  summary: string;
}

interface WorkflowRow extends QueryResultRow {
  investigation_id: string;
  phase: string;
  step_order: number;
  title: string;
  recommendation: string;
  decision_status: string;
  decision_note: string | null;
  decided_by_analyst_id: string | null;
  decided_by_analyst_name: string | null;
  decided_at: string | null;
  is_simulated_decision: boolean;
}

interface ThreatIndicatorRow extends QueryResultRow {
  id: string;
  type: string;
  normalized_type_group: string;
  value: string;
  normalized_value: string;
  origin: string;
  is_simulated: boolean;
  reputation: string;
  reputation_score: number | null;
  reputation_rationale: string;
  confidence: number;
  severity: string;
  description: string;
  threat_actor: string | null;
  campaign: string | null;
  malware_family: string | null;
  first_seen: string;
  last_seen: string;
  tags: string[];
  source_feed: string;
  active: boolean;
  reviewed: boolean;
  reviewed_by_analyst_id: string | null;
  reviewed_by_analyst_name: string | null;
  reviewed_at: string | null;
}

interface IndicatorEvidenceRow extends QueryResultRow {
  id: string;
  indicator_id: string;
  source_name: string;
  provider_id: string | null;
  origin: string;
  is_simulated: boolean;
  reputation: string;
  reputation_score: number | null;
  confidence: number;
  retrieved_at: string;
  summary: string;
  metadata: unknown;
}

interface IndicatorCommentRow extends QueryResultRow {
  id: string;
  indicator_id: string;
  author_id: string;
  author_name: string;
  created_at: string;
  comment: string;
}

interface IndicatorHistoryRow extends QueryResultRow {
  id: string;
  indicator_id: string;
  created_seq: number;
  event_timestamp: string;
  actor_id: string;
  actor_name: string;
  action_type: string;
  summary: string;
}

interface SandboxInvestigationRow extends QueryResultRow {
  id: string;
  normalized_url: string;
  hostname: string;
  scheme: string;
  port: number;
  target: unknown;
  status: string;
  verdict: string;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
  created_by_analyst_id: string;
  created_by_analyst_name: string;
  origin: string;
  is_simulated: boolean;
  inspection_mode: string;
  modules: unknown;
  findings: unknown;
  evidence: unknown;
  provider_results: unknown;
  risk_assessment: unknown;
  ai_analysis: unknown;
  report: unknown;
  linked_incident_id: string | null;
  linked_event_ids: string[];
  linked_indicator_ids: string[];
  notes: unknown;
}

interface AuditRow extends QueryResultRow {
  id: string;
  created_seq: number;
  event_timestamp: string;
  actor_analyst_id: string;
  actor_name: string;
  action: string;
  resource_type: string;
  resource_id: string;
  origin: string;
  is_simulated: boolean;
  outcome: string;
  source_context: string;
  details: string;
}

interface HarnessState {
  analysts: Map<string, AnalystRow>;
  incidents: Map<string, IncidentRow>;
  investigations: Map<string, InvestigationRow>;
  notes: Map<string, QueryResultRow>;
  tasks: Map<string, QueryResultRow>;
  timelineEntries: Map<string, TimelineRow>;
  workflowSteps: Map<string, WorkflowRow>;
  threatIndicators: Map<string, ThreatIndicatorRow>;
  indicatorEvidence: Map<string, IndicatorEvidenceRow>;
  indicatorComments: Map<string, IndicatorCommentRow>;
  indicatorHistory: Map<string, IndicatorHistoryRow>;
  sandboxInvestigations: Map<string, SandboxInvestigationRow>;
  auditLogs: Map<string, AuditRow>;
  sequences: Map<string, number>;
  incidentSeq: number;
  timelineSeq: number;
  indicatorHistorySeq: number;
  auditSeq: number;
}

function cloneState(s: HarnessState): HarnessState {
  return {
    analysts: structuredClone(s.analysts),
    incidents: structuredClone(s.incidents),
    investigations: structuredClone(s.investigations),
    notes: structuredClone(s.notes),
    tasks: structuredClone(s.tasks),
    timelineEntries: structuredClone(s.timelineEntries),
    workflowSteps: structuredClone(s.workflowSteps),
    threatIndicators: structuredClone(s.threatIndicators),
    indicatorEvidence: structuredClone(s.indicatorEvidence),
    indicatorComments: structuredClone(s.indicatorComments),
    indicatorHistory: structuredClone(s.indicatorHistory),
    sandboxInvestigations: structuredClone(s.sandboxInvestigations),
    auditLogs: structuredClone(s.auditLogs),
    sequences: new Map(s.sequences),
    incidentSeq: s.incidentSeq,
    timelineSeq: s.timelineSeq,
    indicatorHistorySeq: s.indicatorHistorySeq,
    auditSeq: s.auditSeq,
  };
}

function parseJsonValue(v: unknown): unknown {
  if (v === null || v === undefined) return null;
  return typeof v === 'string' ? JSON.parse(v) : structuredClone(v);
}

function checkProvenanceConsistency(origin: string, isSimulated: boolean, table: string): void {
  const valid = (origin === 'SIMULATED' && isSimulated) || (origin !== 'SIMULATED' && !isSimulated);
  if (!valid) {
    throw makePgError('23514', `Provenance mismatch in ${table}`, `chk_${table}_provenance_consistency`);
  }
}

class Stage74dMockPool implements SqlConnectionPool {
  public state: HarnessState;
  public queries: RecordedQuery[] = [];
  public poolQueryCount = 0;
  public txClientConnectCount = 0;
  public txClientReleaseCount = 0;
  public inTransaction = false;
  public failOnSqlMatch: ((sql: string, values: unknown[], viaTxClient: boolean) => Error | null) | null = null;
  public onQueryHook: ((sql: string, values: unknown[], viaTxClient: boolean) => void) | null = null;

  constructor(initial?: Partial<HarnessState>) {
    this.state = {
      analysts: initial?.analysts ? structuredClone(initial.analysts) : new Map(),
      incidents: initial?.incidents ? structuredClone(initial.incidents) : new Map(),
      investigations: new Map(),
      notes: new Map(),
      tasks: new Map(),
      timelineEntries: new Map(),
      workflowSteps: new Map(),
      threatIndicators: new Map(),
      indicatorEvidence: new Map(),
      indicatorComments: new Map(),
      indicatorHistory: new Map(),
      sandboxInvestigations: new Map(),
      auditLogs: new Map(),
      sequences: new Map(),
      incidentSeq: 0,
      timelineSeq: 0,
      indicatorHistorySeq: 0,
      auditSeq: 0,
    };
  }

  public async query<T extends QueryResultRow = QueryResultRow>(
    sql: string,
    values: unknown[] = [],
  ): Promise<QueryResult<T>> {
    this.poolQueryCount += 1;
    await Promise.resolve();
    return this.execute(this.state, sql, values, false) as QueryResult<T>;
  }

  public async connect(): Promise<SqlTransactionClient> {
    this.txClientConnectCount += 1;
    let workingState: HarnessState | null = null;
    const savepoints = new Map<string, HarnessState>();
    let inFlight = 0;
    const pool = this;

    return {
      async query<T extends QueryResultRow = QueryResultRow>(
        sql: string,
        values: unknown[] = [],
      ): Promise<QueryResult<T>> {
        if (inFlight > 0) {
          throw new Error(
            `OVERLAPPING_QUERY_ON_TX_CLIENT: Overlapping queries detected on single PoolClient for SQL: ${sql}`,
          );
        }
        inFlight += 1;
        try {
          await Promise.resolve();
          const trimmed = sql.trim();
          const upper = trimmed.toUpperCase();
          if (upper === 'BEGIN') {
            pool.queries.push({ sql: trimmed, values: [], viaTxClient: true });
            workingState = cloneState(pool.state);
            pool.inTransaction = true;
            return resultOf<T>([], 0);
          }
          if (upper === 'COMMIT') {
            pool.queries.push({ sql: trimmed, values: [], viaTxClient: true });
            if (workingState) {
              pool.state = workingState;
              workingState = null;
            }
            savepoints.clear();
            pool.inTransaction = false;
            return resultOf<T>([], 0);
          }
          if (upper === 'ROLLBACK') {
            pool.queries.push({ sql: trimmed, values: [], viaTxClient: true });
            workingState = null;
            savepoints.clear();
            pool.inTransaction = false;
            return resultOf<T>([], 0);
          }
          if (upper.startsWith('SAVEPOINT ')) {
            const spName = trimmed.split(/\s+/)[1];
            pool.queries.push({ sql: trimmed, values: [], viaTxClient: true });
            savepoints.set(spName, cloneState(workingState ?? pool.state));
            return resultOf<T>([], 0);
          }
          if (upper.startsWith('RELEASE SAVEPOINT ')) {
            const spName = trimmed.split(/\s+/)[2];
            pool.queries.push({ sql: trimmed, values: [], viaTxClient: true });
            savepoints.delete(spName);
            return resultOf<T>([], 0);
          }
          if (upper.startsWith('ROLLBACK TO SAVEPOINT ')) {
            const spName = trimmed.split(/\s+/)[3];
            pool.queries.push({ sql: trimmed, values: [], viaTxClient: true });
            const snap = savepoints.get(spName);
            if (snap) {
              workingState = cloneState(snap);
            }
            return resultOf<T>([], 0);
          }
          return pool.execute(workingState ?? pool.state, trimmed, values, true) as QueryResult<T>;
        } finally {
          inFlight -= 1;
        }
      },
      release(): void {
        pool.txClientReleaseCount += 1;
      },
    };
  }

  public async end(): Promise<void> {
    // No-op in mock harness
  }

  private execute(
    state: HarnessState,
    rawSql: string,
    values: unknown[],
    viaTxClient: boolean,
  ): QueryResult<QueryResultRow> {
    const sql = rawSql.replace(/\s+/g, ' ').trim();
    this.queries.push({ sql, values: structuredClone(values), viaTxClient });
    this.onQueryHook?.(sql, values, viaTxClient);

    if (this.failOnSqlMatch) {
      const injected = this.failOnSqlMatch(sql, values, viaTxClient);
      if (injected) {
        throw injected;
      }
    }

    // Sequence ID generator
    if (/^SELECT nextval\(\$1\) AS next_val$/i.test(sql)) {
      const seqName = String(values[0]);
      const next = (state.sequences.get(seqName) ?? 0) + 1;
      state.sequences.set(seqName, next);
      return resultOf([{ next_val: String(next) }]);
    }
    const nextvalMatch = /^SELECT nextval\('([^']+)'\)/i.exec(sql);
    if (nextvalMatch) {
      const seqName = nextvalMatch[1];
      const next = (state.sequences.get(seqName) ?? 0) + 1;
      state.sequences.set(seqName, next);
      return resultOf([{ next_val: String(next), next_id: String(next) }]);
    }

    // Append-only mutation guards
    if (/\b(UPDATE|DELETE\s+FROM)\s+(indicator_source_evidence|indicator_comments|indicator_history|investigation_notes|investigation_timeline_entries|audit_logs|report_history)\b/i.test(sql)) {
      throw makePgError('P0001', `Append-only violation on ${sql}`);
    }

    // Analysts
    if (sql.includes('FROM analysts ORDER BY is_default_active DESC')) {
      const rows = Array.from(state.analysts.values()).sort(
        (a, b) => Number(b.is_default_active) - Number(a.is_default_active) || a.display_order - b.display_order,
      );
      return resultOf(rows[0] ? [structuredClone(rows[0])] : []);
    }
    if (sql.includes('FROM analysts ORDER BY display_order ASC')) {
      const rows = Array.from(state.analysts.values()).sort((a, b) => a.display_order - b.display_order);
      return resultOf(rows.map((r) => structuredClone(r)));
    }

    // Empty read-only helpers for SentinelService workspace calls
    if (sql.includes('FROM security_events') || sql.includes('FROM detection_rule_configs') || sql.includes('FROM detection_alert_overrides') || sql.includes('FROM notifications') || sql.includes('FROM risk_assessments') || sql.includes('FROM report_history')) {
      return resultOf([]);
    }

    // Incidents
    if (sql.startsWith('INSERT INTO incidents (')) {
      const id = String(values[0]);
      if (state.incidents.has(id)) {
        throw makePgError('23505', `duplicate incident ${id}`, 'incidents_pkey');
      }
      const analystId = String(values[9]);
      if (!state.analysts.has(analystId)) {
        throw makePgError('23503', `missing analyst ${analystId}`, 'fk_incidents_assigned_analyst');
      }
      state.incidentSeq += 1;
      const row: IncidentRow = {
        id,
        created_seq: state.incidentSeq,
        title: String(values[1]),
        description: String(values[2]),
        origin: String(values[3]),
        is_simulated: Boolean(values[4]),
        severity: String(values[5]),
        priority: String(values[6]),
        category: String(values[7]),
        status: String(values[8]),
        assigned_analyst_id: analystId,
        created_at: String(values[10]),
        updated_at: String(values[11]),
        resolved_at: values[12] ? String(values[12]) : null,
        closed_at: values[13] ? String(values[13]) : null,
        resolution_summary: values[14] ? String(values[14]) : null,
        affected_assets: [...(values[15] as string[])],
        affected_accounts: [...(values[16] as string[])],
        related_event_ids: [...(values[17] as string[])],
        indicator_ids: [...(values[18] as string[])],
        linked_detection_ids: [...(values[19] as string[])],
        dataset_ids: [...(values[20] as string[])],
        import_ids: [...(values[21] as string[])],
        dataset_meta: parseJsonValue(values[22]),
        risk_score: Number(values[23]),
        sla_minutes_remaining: Number(values[24]),
      };
      state.incidents.set(id, row);
      return resultOf([structuredClone(row)]);
    }
    if (sql.includes('FROM incidents WHERE id = $1 LIMIT 1') || sql.includes('FROM incidents WHERE id = $1 FOR UPDATE')) {
      const row = state.incidents.get(String(values[0]));
      return resultOf(row ? [structuredClone(row)] : []);
    }
    if (sql.includes('FROM incidents')) {
      const rows = Array.from(state.incidents.values()).sort(
        (a, b) => b.created_seq - a.created_seq || b.id.localeCompare(a.id),
      );
      return resultOf(rows.map((r) => structuredClone(r)));
    }
    if (sql.startsWith('UPDATE incidents SET ')) {
      const id = String(values[values.length - 1]);
      const row = state.incidents.get(id);
      if (!row) return resultOf([], 0);
      const setMatch = /^UPDATE incidents SET (.+) WHERE id = \$\d+ RETURNING/i.exec(sql);
      if (setMatch) {
        for (const assign of setMatch[1].split(',').map((s) => s.trim())) {
          const [col, rhs] = assign.split('=').map((s) => s.trim());
          const pIdx = Number(rhs.match(/\$(\d+)/)?.[1]) - 1;
          const val = values[pIdx];
          if (col === 'related_event_ids') row.related_event_ids = [...(val as string[])];
          else if (col === 'indicator_ids') row.indicator_ids = [...(val as string[])];
          else if (col === 'updated_at') row.updated_at = String(val);
        }
      }
      return resultOf([structuredClone(row)], 1);
    }

    // Investigations + child tables
    if (sql.startsWith('INSERT INTO investigations (')) {
      const id = String(values[0]);
      const incidentId = String(values[1]);
      if (state.investigations.has(id)) {
        throw makePgError('23505', `duplicate investigation ${id}`, 'investigations_pkey');
      }
      if (!state.incidents.has(incidentId)) {
        throw makePgError('23503', `missing incident ${incidentId}`, 'fk_investigations_incident');
      }
      for (const existing of state.investigations.values()) {
        if (existing.incident_id === incidentId) {
          throw makePgError('23505', `duplicate incident_id ${incidentId}`, 'uq_investigations_incident_id');
        }
      }
      const row: InvestigationRow = {
        id,
        incident_id: incidentId,
        title: String(values[2]),
        lead_analyst_id: String(values[3]),
        status: String(values[4]),
        origin: String(values[5]),
        is_simulated: Boolean(values[6]),
        started_at: String(values[7]),
        updated_at: String(values[8]),
        hypothesis: String(values[9]),
        findings: parseJsonValue(values[10]) ?? [],
        evidence_artifacts: parseJsonValue(values[11]) ?? [],
      };
      state.investigations.set(id, row);
      return resultOf([structuredClone(row)]);
    }
    if (sql.includes('FROM investigations WHERE incident_id = $1 LIMIT 1') || sql.includes('FROM investigations WHERE incident_id = $1 FOR UPDATE')) {
      const incidentId = String(values[0]);
      const row = Array.from(state.investigations.values()).find((r) => r.incident_id === incidentId);
      return resultOf(row ? [structuredClone(row)] : []);
    }
    if (sql.includes('FROM investigations WHERE id = $1 LIMIT 1')) {
      const row = state.investigations.get(String(values[0]));
      return resultOf(row ? [structuredClone(row)] : []);
    }
    if (sql.includes('FROM investigations')) {
      return resultOf(Array.from(state.investigations.values()).map((r) => structuredClone(r)));
    }
    if (sql.startsWith('UPDATE investigations SET ')) {
      const id = String(values[values.length - 1]);
      const row = state.investigations.get(id);
      if (!row) return resultOf([], 0);
      const setMatch = /^UPDATE investigations SET (.+) WHERE id = \$\d+/i.exec(sql);
      if (setMatch) {
        for (const assign of setMatch[1].split(',').map((s) => s.trim())) {
          const [col, rhs] = assign.split('=').map((s) => s.trim());
          const pIdx = Number(rhs.match(/\$(\d+)/)?.[1]) - 1;
          const val = values[pIdx];
          if (col === 'updated_at') row.updated_at = String(val);
          else if (col === 'findings') row.findings = parseJsonValue(val) ?? [];
          else if (col === 'evidence_artifacts') row.evidence_artifacts = parseJsonValue(val) ?? [];
        }
      }
      return resultOf([structuredClone(row)], 1);
    }
    if (sql.includes('FROM investigation_notes')) return resultOf([]);
    if (sql.includes('FROM investigation_tasks')) return resultOf([]);
    if (sql.startsWith('INSERT INTO investigation_timeline_entries (')) {
      const id = String(values[0]);
      state.timelineSeq += 1;
      const row: TimelineRow = {
        id,
        investigation_id: String(values[1]),
        created_seq: state.timelineSeq,
        event_timestamp: String(values[2]),
        author_id: String(values[3]),
        author_name: String(values[4]),
        event_type: values[5] ? String(values[5]) : null,
        summary: String(values[6]),
      };
      state.timelineEntries.set(id, row);
      return resultOf([structuredClone(row)], 1);
    }
    if (sql.includes('FROM investigation_timeline_entries')) {
      const invIds = new Set(values[0] as string[]);
      const rows = Array.from(state.timelineEntries.values())
        .filter((r) => invIds.has(r.investigation_id))
        .sort((a, b) => Date.parse(a.event_timestamp) - Date.parse(b.event_timestamp) || a.created_seq - b.created_seq);
      return resultOf(rows.map((r) => structuredClone(r)));
    }
    if (sql.startsWith('INSERT INTO investigation_workflow_steps (')) {
      const key = `${values[0]}::${values[1]}`;
      const row: WorkflowRow = {
        investigation_id: String(values[0]),
        phase: String(values[1]),
        step_order: Number(values[2]),
        title: String(values[3]),
        recommendation: String(values[4]),
        decision_status: String(values[5]),
        decision_note: values[6] ? String(values[6]) : null,
        decided_by_analyst_id: values[7] ? String(values[7]) : null,
        decided_by_analyst_name: values[8] ? String(values[8]) : null,
        decided_at: values[9] ? String(values[9]) : null,
        is_simulated_decision: Boolean(values[10]),
      };
      state.workflowSteps.set(key, row);
      return resultOf([structuredClone(row)], 1);
    }
    if (sql.includes('FROM investigation_workflow_steps')) {
      const invIds = new Set(values[0] as string[]);
      const rows = Array.from(state.workflowSteps.values())
        .filter((r) => invIds.has(r.investigation_id))
        .sort((a, b) => a.step_order - b.step_order);
      return resultOf(rows.map((r) => structuredClone(r)));
    }

    // Threat Indicators
    if (sql.startsWith('INSERT INTO threat_indicators (')) {
      if (/\b(normalized_type_group|normalized_value)\b/i.test(sql.split('VALUES')[0])) {
        throw makePgError('428C9', 'Cannot insert into generated column');
      }
      const id = String(values[0]);
      const type = String(values[1]);
      const value = String(values[2]);
      const origin = String(values[3]);
      const isSimulated = Boolean(values[4]);
      const reviewedById = values[20] ? String(values[20]) : null;
      checkProvenanceConsistency(origin, isSimulated, 'threat_indicators');
      if (state.threatIndicators.has(id)) {
        throw makePgError('23505', `duplicate indicator id ${id}`, 'threat_indicators_pkey');
      }
      if (reviewedById && !state.analysts.has(reviewedById)) {
        throw makePgError('23503', `missing analyst ${reviewedById}`, 'fk_threat_indicators_reviewed_by');
      }
      const normGroup = normalizeTypeGroup(type);
      const normVal = normalizeVal(value);
      for (const existing of state.threatIndicators.values()) {
        if (existing.normalized_type_group === normGroup && existing.normalized_value === normVal) {
          throw makePgError('23505', `duplicate normalized indicator`, 'uq_threat_indicators_normalized');
        }
      }
      const row: ThreatIndicatorRow = {
        id,
        type,
        normalized_type_group: normGroup,
        value,
        normalized_value: normVal,
        origin,
        is_simulated: isSimulated,
        reputation: String(values[5]),
        reputation_score: values[6] === null || values[6] === undefined ? null : Number(values[6]),
        reputation_rationale: String(values[7]),
        confidence: Number(values[8]),
        severity: String(values[9]),
        description: String(values[10]),
        threat_actor: values[11] ? String(values[11]) : null,
        campaign: values[12] ? String(values[12]) : null,
        malware_family: values[13] ? String(values[13]) : null,
        first_seen: String(values[14]),
        last_seen: String(values[15]),
        tags: [...(values[16] as string[])],
        source_feed: String(values[17]),
        active: Boolean(values[18]),
        reviewed: Boolean(values[19]),
        reviewed_by_analyst_id: reviewedById,
        reviewed_by_analyst_name: values[21] ? String(values[21]) : null,
        reviewed_at: values[22] ? String(values[22]) : null,
      };
      state.threatIndicators.set(id, row);
      return resultOf([structuredClone(row)], 1);
    }
    if (sql.includes('FROM threat_indicators WHERE id = $1 LIMIT 1') || sql.includes('FROM threat_indicators WHERE id = $1 FOR UPDATE')) {
      const row = state.threatIndicators.get(String(values[0]));
      return resultOf(row ? [structuredClone(row)] : []);
    }
    if (sql.includes('FROM threat_indicators WHERE normalized_type_group = $1 AND normalized_value = $2 LIMIT 1')) {
      const group = String(values[0]);
      const val = String(values[1]);
      const row = Array.from(state.threatIndicators.values()).find(
        (r) => r.normalized_type_group === group && r.normalized_value === val,
      );
      return resultOf(row ? [structuredClone(row)] : []);
    }
    if (sql.includes('FROM threat_indicators')) {
      let rows = Array.from(state.threatIndicators.values());
      const whereMatch = /\bWHERE (.+?) ORDER BY/i.exec(sql);
      if (whereMatch) {
        const clause = whereMatch[1];
        const parts = clause.split(' AND ').map((s) => s.trim());
        for (const part of parts) {
          const pMatch = /^(\w+) = \$(\d+)$/.exec(part);
          if (pMatch) {
            const [, col, pStr] = pMatch;
            const val = values[Number(pStr) - 1];
            rows = rows.filter((r) => r[col] === val);
          } else if (part.includes('ILIKE')) {
            const pIdx = Number(part.match(/\$(\d+)/)?.[1]) - 1;
            const re = likePatternToRegExp(String(values[pIdx]));
            rows = rows.filter((r) =>
              [
                r.id,
                r.value,
                r.description,
                r.threat_actor ?? '',
                r.campaign ?? '',
                r.malware_family ?? '',
                r.source_feed,
                r.tags.join(' '),
              ].some((f) => re.test(f)),
            );
          }
        }
      }
      rows.sort((a, b) => Date.parse(b.last_seen) - Date.parse(a.last_seen) || b.id.localeCompare(a.id));
      return resultOf(rows.map((r) => structuredClone(r)));
    }
    if (sql.startsWith('UPDATE threat_indicators SET ')) {
      if (/\b(normalized_type_group|normalized_value)\b/i.test(sql.split('WHERE')[0])) {
        throw makePgError('428C9', 'Cannot update generated column');
      }
      const id = String(values[values.length - 1]);
      const row = state.threatIndicators.get(id);
      if (!row) return resultOf([], 0);
      const next = structuredClone(row);
      const setMatch = /^UPDATE threat_indicators SET (.+) WHERE id = \$\d+$/i.exec(sql);
      if (setMatch) {
        for (const assign of setMatch[1].split(',').map((s) => s.trim())) {
          const [col, rhs] = assign.split('=').map((s) => s.trim());
          const pIdx = Number(rhs.match(/\$(\d+)/)?.[1]) - 1;
          const val = values[pIdx];
          if (col === 'type') {
            next.type = String(val);
            next.normalized_type_group = normalizeTypeGroup(next.type);
          } else if (col === 'value') {
            next.value = String(val);
            next.normalized_value = normalizeVal(next.value);
          } else if (col === 'tags') {
            next.tags = [...(val as string[])];
          } else if (col === 'reputation_score') {
            next.reputation_score = val === null || val === undefined ? null : Number(val);
          } else if (col === 'confidence') {
            next.confidence = Number(val);
          } else {
            next[col] = val === undefined ? null : val;
          }
        }
      }
      checkProvenanceConsistency(next.origin, Boolean(next.is_simulated), 'threat_indicators');
      if (next.reviewed_by_analyst_id && !state.analysts.has(next.reviewed_by_analyst_id)) {
        throw makePgError('23503', `missing analyst ${next.reviewed_by_analyst_id}`, 'fk_threat_indicators_reviewed_by');
      }
      for (const other of state.threatIndicators.values()) {
        if (
          other.id !== id &&
          other.normalized_type_group === next.normalized_type_group &&
          other.normalized_value === next.normalized_value
        ) {
          throw makePgError('23505', 'duplicate normalized indicator', 'uq_threat_indicators_normalized');
        }
      }
      state.threatIndicators.set(id, next);
      return resultOf([structuredClone(next)], 1);
    }

    // Indicator child tables (append-only)
    if (sql.startsWith('INSERT INTO indicator_source_evidence (')) {
      const id = String(values[0]);
      const indicatorId = String(values[1]);
      if (!state.threatIndicators.has(indicatorId)) {
        throw makePgError('23503', `missing indicator ${indicatorId}`, 'fk_indicator_source_evidence_indicator');
      }
      if (state.indicatorEvidence.has(id)) {
        throw makePgError('23505', `duplicate evidence id ${id}`, 'indicator_source_evidence_pkey');
      }
      checkProvenanceConsistency(String(values[4]), Boolean(values[5]), 'indicator_source_evidence');
      const row: IndicatorEvidenceRow = {
        id,
        indicator_id: indicatorId,
        source_name: String(values[2]),
        provider_id: values[3] ? String(values[3]) : null,
        origin: String(values[4]),
        is_simulated: Boolean(values[5]),
        reputation: String(values[6]),
        reputation_score: values[7] === null || values[7] === undefined ? null : Number(values[7]),
        confidence: Number(values[8]),
        retrieved_at: String(values[9]),
        summary: String(values[10]),
        metadata: parseJsonValue(values[11]),
      };
      state.indicatorEvidence.set(id, row);
      return resultOf([structuredClone(row)], 1);
    }
    if (sql.includes('FROM indicator_source_evidence')) {
      const ids = new Set(values[0] as string[]);
      const rows = Array.from(state.indicatorEvidence.values())
        .filter((r) => ids.has(r.indicator_id))
        .sort((a, b) => Date.parse(b.retrieved_at) - Date.parse(a.retrieved_at) || b.id.localeCompare(a.id));
      return resultOf(rows.map((r) => structuredClone(r)));
    }
    if (sql.startsWith('INSERT INTO indicator_comments (')) {
      const id = String(values[0]);
      const indicatorId = String(values[1]);
      if (!state.threatIndicators.has(indicatorId)) {
        throw makePgError('23503', `missing indicator ${indicatorId}`, 'fk_indicator_comments_indicator');
      }
      if (state.indicatorComments.has(id)) {
        throw makePgError('23505', `duplicate comment id ${id}`, 'indicator_comments_pkey');
      }
      const row: IndicatorCommentRow = {
        id,
        indicator_id: indicatorId,
        author_id: String(values[2]),
        author_name: String(values[3]),
        created_at: String(values[4]),
        comment: String(values[5]),
      };
      state.indicatorComments.set(id, row);
      return resultOf([structuredClone(row)], 1);
    }
    if (sql.includes('FROM indicator_comments')) {
      const ids = new Set(values[0] as string[]);
      const rows = Array.from(state.indicatorComments.values())
        .filter((r) => ids.has(r.indicator_id))
        .sort((a, b) => Date.parse(b.created_at) - Date.parse(a.created_at) || b.id.localeCompare(a.id));
      return resultOf(rows.map((r) => structuredClone(r)));
    }
    if (sql.startsWith('INSERT INTO indicator_history (')) {
      const id = String(values[0]);
      const indicatorId = String(values[1]);
      if (!state.threatIndicators.has(indicatorId)) {
        throw makePgError('23503', `missing indicator ${indicatorId}`, 'fk_indicator_history_indicator');
      }
      if (state.indicatorHistory.has(id)) {
        throw makePgError('23505', `duplicate history id ${id}`, 'indicator_history_pkey');
      }
      state.indicatorHistorySeq += 1;
      const row: IndicatorHistoryRow = {
        id,
        indicator_id: indicatorId,
        created_seq: state.indicatorHistorySeq,
        event_timestamp: String(values[2]),
        actor_id: String(values[3]),
        actor_name: String(values[4]),
        action_type: String(values[5]),
        summary: String(values[6]),
      };
      state.indicatorHistory.set(id, row);
      return resultOf([structuredClone(row)], 1);
    }
    if (sql.includes('FROM indicator_history')) {
      const ids = new Set(values[0] as string[]);
      const rows = Array.from(state.indicatorHistory.values())
        .filter((r) => ids.has(r.indicator_id))
        .sort((a, b) => Date.parse(a.event_timestamp) - Date.parse(b.event_timestamp) || a.created_seq - b.created_seq);
      return resultOf(rows.map((r) => structuredClone(r)));
    }

    // Sandbox Investigations
    if (sql.startsWith('INSERT INTO sandbox_investigations (')) {
      const id = String(values[0]);
      const normUrl = String(values[1]);
      const status = String(values[6]);
      const analystId = String(values[11]);
      const origin = String(values[13]);
      const isSimulated = Boolean(values[14]);
      const linkedIncidentId = values[23] ? String(values[23]) : null;
      checkProvenanceConsistency(origin, isSimulated, 'sandbox_investigations');
      if (state.sandboxInvestigations.has(id)) {
        throw makePgError('23505', `duplicate sandbox investigation ${id}`, 'sandbox_investigations_pkey');
      }
      if (!state.analysts.has(analystId)) {
        throw makePgError('23503', `missing analyst ${analystId}`, 'fk_sandbox_investigations_analyst');
      }
      if (linkedIncidentId && !state.incidents.has(linkedIncidentId)) {
        throw makePgError('23503', `missing incident ${linkedIncidentId}`, 'fk_sandbox_investigations_incident');
      }
      if (status !== 'failed') {
        for (const existing of state.sandboxInvestigations.values()) {
          if (existing.status !== 'failed' && existing.normalized_url.toLowerCase() === normUrl.toLowerCase()) {
            throw makePgError('23505', `duplicate active url ${normUrl}`, 'uq_sandbox_investigations_active_url');
          }
        }
      }
      const row: SandboxInvestigationRow = {
        id,
        normalized_url: normUrl,
        hostname: String(values[2]),
        scheme: String(values[3]),
        port: Number(values[4]),
        target: parseJsonValue(values[5]),
        status,
        verdict: String(values[7]),
        created_at: String(values[8]),
        updated_at: String(values[9]),
        completed_at: values[10] ? String(values[10]) : null,
        created_by_analyst_id: analystId,
        created_by_analyst_name: String(values[12]),
        origin,
        is_simulated: isSimulated,
        inspection_mode: String(values[15]),
        modules: parseJsonValue(values[16]) ?? [],
        findings: parseJsonValue(values[17]) ?? [],
        evidence: parseJsonValue(values[18]) ?? [],
        provider_results: parseJsonValue(values[19]) ?? [],
        risk_assessment: parseJsonValue(values[20]),
        ai_analysis: parseJsonValue(values[21]),
        report: parseJsonValue(values[22]),
        linked_incident_id: linkedIncidentId,
        linked_event_ids: [...(values[24] as string[])],
        linked_indicator_ids: [...(values[25] as string[])],
        notes: parseJsonValue(values[26]) ?? [],
      };
      state.sandboxInvestigations.set(id, row);
      return resultOf([structuredClone(row)], 1);
    }
    if (sql.includes('FROM sandbox_investigations WHERE id = $1 LIMIT 1') || sql.includes('FROM sandbox_investigations WHERE id = $1 FOR UPDATE')) {
      const row = state.sandboxInvestigations.get(String(values[0]));
      return resultOf(row ? [structuredClone(row)] : []);
    }
    if (sql.includes("FROM sandbox_investigations WHERE LOWER(normalized_url) = LOWER($1) AND status <> 'failed'")) {
      const needle = String(values[0]).toLowerCase();
      const rows = Array.from(state.sandboxInvestigations.values())
        .filter((r) => r.status !== 'failed' && r.normalized_url.toLowerCase() === needle)
        .sort((a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at) || b.id.localeCompare(a.id));
      return resultOf(rows[0] ? [structuredClone(rows[0])] : []);
    }
    if (sql.includes('FROM sandbox_investigations')) {
      let rows = Array.from(state.sandboxInvestigations.values());
      const whereMatch = /\bWHERE (.+?) ORDER BY/i.exec(sql);
      if (whereMatch) {
        for (const part of whereMatch[1].split(' AND ').map((s) => s.trim())) {
          const pMatch = /^(\w+) = \$(\d+)$/.exec(part);
          if (pMatch) {
            const [, col, pStr] = pMatch;
            rows = rows.filter((r) => r[col] === values[Number(pStr) - 1]);
          } else if (part.includes('ILIKE')) {
            const pIdx = Number(part.match(/\$(\d+)/)?.[1]) - 1;
            const re = likePatternToRegExp(String(values[pIdx]));
            rows = rows.filter((r) =>
              [
                r.id,
                r.normalized_url,
                r.hostname,
                r.created_by_analyst_name,
                r.linked_incident_id ?? '',
              ].some((f) => re.test(f)),
            );
          }
        }
      }
      rows.sort((a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at) || b.id.localeCompare(a.id));
      return resultOf(rows.map((r) => structuredClone(r)));
    }
    if (sql.startsWith('UPDATE sandbox_investigations SET ')) {
      if (sql.includes("status <> 'running'")) {
        const claimId = String(values[0]);
        const row = state.sandboxInvestigations.get(claimId);
        if (!row) return resultOf([], 0);
        if (row.status === 'running') {
          const staleCutoff = values[2] ? Date.parse(String(values[2])) : NaN;
          const rowUpdated = Date.parse(row.updated_at);
          if (!Number.isFinite(staleCutoff) || !Number.isFinite(rowUpdated) || rowUpdated > staleCutoff) {
            return resultOf([], 0);
          }
        }
        const claimed = structuredClone(row);
        claimed.status = 'running';
        claimed.updated_at = String(values[1]);
        state.sandboxInvestigations.set(claimId, claimed);
        return resultOf([structuredClone(claimed)], 1);
      }
      const id = String(values[values.length - 1]);
      const row = state.sandboxInvestigations.get(id);
      if (!row) return resultOf([], 0);
      const next = structuredClone(row);
      const setMatch = /^UPDATE sandbox_investigations SET (.+) WHERE id = \$\d+ RETURNING/i.exec(sql);
      if (setMatch) {
        for (const assign of setMatch[1].split(',').map((s) => s.trim())) {
          const [col, rhs] = assign.split('=').map((s) => s.trim());
          const pIdx = Number(rhs.match(/\$(\d+)/)?.[1]) - 1;
          const val = values[pIdx];
          if (['target', 'modules', 'findings', 'evidence', 'provider_results', 'risk_assessment', 'ai_analysis', 'report', 'notes'].includes(col)) {
            next[col] = parseJsonValue(val);
          } else if (col === 'linked_event_ids' || col === 'linked_indicator_ids') {
            next[col] = [...(val as string[])];
          } else if (col === 'port') {
            next.port = Number(val);
          } else {
            next[col] = val === undefined ? null : val;
          }
        }
      }
      checkProvenanceConsistency(next.origin, Boolean(next.is_simulated), 'sandbox_investigations');
      if (next.linked_incident_id && !state.incidents.has(next.linked_incident_id)) {
        throw makePgError('23503', `missing incident ${next.linked_incident_id}`, 'fk_sandbox_investigations_incident');
      }
      if (next.status !== 'failed') {
        for (const other of state.sandboxInvestigations.values()) {
          if (other.id !== id && other.status !== 'failed' && other.normalized_url.toLowerCase() === next.normalized_url.toLowerCase()) {
            throw makePgError('23505', `duplicate active url ${next.normalized_url}`, 'uq_sandbox_investigations_active_url');
          }
        }
      }
      state.sandboxInvestigations.set(id, next);
      return resultOf([structuredClone(next)], 1);
    }

    // Audit Logs
    if (sql.startsWith('INSERT INTO audit_logs (')) {
      const id = String(values[0]);
      state.auditSeq += 1;
      const row: AuditRow = {
        id,
        created_seq: state.auditSeq,
        event_timestamp: String(values[1]),
        actor_analyst_id: String(values[2]),
        actor_name: String(values[3]),
        action: String(values[4]),
        resource_type: String(values[5]),
        resource_id: String(values[6]),
        origin: String(values[7]),
        is_simulated: Boolean(values[8]),
        outcome: String(values[9]),
        source_context: String(values[10]),
        details: String(values[11]),
      };
      state.auditLogs.set(id, row);
      return resultOf([structuredClone(row)], 1);
    }
    if (sql.includes('FROM audit_logs')) {
      return resultOf(Array.from(state.auditLogs.values()).map((r) => structuredClone(r)));
    }

    throw new Error(`Unhandled SQL in Stage74dMockPool: ${sql}`);
  }
}

function makeAnalyst(id: string, name: string, isDefault = false, order = 0): AnalystRow {
  return {
    id,
    display_order: order,
    name,
    email: `${id}@example.invalid`,
    title: 'SOC Analyst',
    role: 'soc_lead',
    shift: 'Day Shift',
    status: 'on_duty',
    avatar_url: '',
    active_incidents_count: 0,
    is_demo_profile: true,
    is_default_active: isDefault,
  };
}

function makeIncident(id: string, overrides: Partial<Incident> = {}): Incident {
  return {
    id,
    title: `Incident ${id}`,
    description: 'Stage 7.4D test incident',
    origin: 'SIMULATED',
    isSimulated: true,
    severity: 'high',
    priority: 'p2',
    category: 'credential_attack',
    status: 'open',
    assignedAnalystId: 'analyst-elena-vance',
    createdAt: '2026-02-01T10:00:00.000Z',
    updatedAt: '2026-02-01T10:00:00.000Z',
    resolvedAt: null,
    closedAt: null,
    resolutionSummary: null,
    affectedAssets: ['host-01'],
    affectedAccounts: ['alice'],
    relatedEventIds: [],
    indicatorIds: [],
    linkedDetectionIds: [],
    riskScore: 72,
    slaMinutesRemaining: 120,
    ...overrides,
  };
}

function makeIndicator(id: string, overrides: Partial<ThreatIndicator> = {}): ThreatIndicator {
  return {
    id,
    type: 'ipv4',
    value: '203.0.113.10',
    origin: 'SIMULATED',
    isSimulated: true,
    reputation: 'malicious',
    reputationScore: 90,
    reputationRationale: 'Known simulated brute-force host',
    confidence: 88,
    severity: 'high',
    description: 'Test IOC 100%_match',
    threatActor: 'TA-TEST',
    campaign: 'CAMP-ALPHA',
    malwareFamily: null,
    firstSeen: '2026-02-01T08:00:00.000Z',
    lastSeen: '2026-02-01T10:00:00.000Z',
    tags: ['ssh', 'bruteforce'],
    sourceFeed: 'Sentinel Simulated Feed',
    active: true,
    reviewed: false,
    reviewedByAnalystId: null,
    reviewedByAnalystName: null,
    reviewedAt: null,
    sourceEvidence: [
      {
        id: `${id}-SRC-1`,
        sourceName: 'Sentinel Simulated Feed',
        origin: 'SIMULATED',
        isSimulated: true,
        reputation: 'malicious',
        reputationScore: 90,
        confidence: 88,
        retrievedAt: '2026-02-01T09:00:00.000Z',
        summary: 'Initial observation',
      },
    ],
    comments: [],
    history: [
      {
        id: `${id}-H-1`,
        timestamp: '2026-02-01T08:00:00.000Z',
        actorId: 'analyst-elena-vance',
        actorName: 'Elena Vance',
        actionType: 'created',
        summary: 'Created indicator',
      },
    ],
    ...overrides,
  };
}

function makeTarget(url: string): SandboxTarget {
  const res = validateAndNormalizeSandboxUrl(url, {
    liveInspectionEnabled: false,
    allowedDomains: [],
    allowedPorts: [80, 443],
    maxRedirects: 3,
    maxResponseBytes: 512 * 1024,
    connectTimeoutMs: 4000,
    totalTimeoutMs: 8000,
  });
  assert.ok(res.valid && res.target);
  return res.target;
}

function makeSandboxInvestigation(
  id: string,
  url: string,
  overrides: Partial<SandboxInvestigation> = {},
): SandboxInvestigation {
  return {
    id,
    target: makeTarget(url),
    status: 'queued',
    verdict: 'pending',
    createdAt: '2026-02-01T10:00:00.000Z',
    updatedAt: '2026-02-01T10:00:00.000Z',
    completedAt: null,
    createdByAnalystId: 'analyst-elena-vance',
    createdByAnalystName: 'Elena Vance',
    origin: 'LOCAL_TELEMETRY',
    isSimulated: false,
    inspectionMode: 'static_only',
    modules: [],
    findings: [],
    evidence: [],
    providerResults: [],
    riskAssessment: null,
    aiAnalysis: null,
    report: null,
    linkedIncidentId: null,
    linkedEventIds: [],
    linkedIndicatorIds: [],
    notes: [],
    ...overrides,
  };
}

function createBasePool(): Stage74dMockPool {
  return new Stage74dMockPool({
    analysts: new Map([
      ['analyst-elena-vance', makeAnalyst('analyst-elena-vance', 'Elena Vance', true, 0)],
      ['analyst-marcus-chen', makeAnalyst('analyst-marcus-chen', 'Marcus Chen', false, 1)],
    ]),
  });
}

async function runTests(): Promise<void> {
  const allQueries: RecordedQuery[] = [];
  let passed = 0;

  async function test(name: string, fn: () => Promise<void>): Promise<void> {
    await fn();
    passed += 1;
    console.log(`PASS ${passed}: ${name}`);
  }

  // Test 1: Indicator CRUD, IP-family normalization, filters, ordering, optional/nullable semantics
  await test('PostgresThreatIndicatorRepository supports CRUD, IP-family normalization, escaped search, and field-scoped updates', async () => {
    const pool = createBasePool();
    const repo = new PostgresThreatIndicatorRepository(pool);

    const ioc1 = makeIndicator('SIM-IOC-1', {
      type: 'ipv4',
      value: '203.0.113.10',
      lastSeen: '2026-02-01T09:00:00.000Z',
    });
    const ioc2 = makeIndicator('SIM-IOC-2', {
      type: 'domain',
      value: 'phish.example.invalid',
      description: 'Literal 100%_match domain',
      reputation: 'suspicious',
      reputationScore: 55,
      threatActor: null,
      campaign: null,
      malwareFamily: 'PhishKit',
      tags: ['phishing', 'web'],
      lastSeen: '2026-02-01T12:00:00.000Z',
      sourceEvidence: [
        {
          id: 'SIM-IOC-2-SRC-1',
          sourceName: 'VirusTotal',
          providerId: 'virustotal',
          origin: 'EXTERNAL_THREAT_INTEL',
          isSimulated: false,
          reputation: 'suspicious',
          reputationScore: 55,
          confidence: 70,
          retrievedAt: '2026-02-01T12:00:00.000Z',
          summary: 'Provider check',
          metadata: { engines: 3, verified: true },
        },
      ],
    });

    await repo.create(ioc1);
    await repo.create(ioc2);

    // Ordering: last_seen DESC, id DESC
    const all = await repo.findAll();
    assert.deepEqual(all.map((i) => i.id), ['SIM-IOC-2', 'SIM-IOC-1']);

    // IP-family filtering and normalized lookup
    assert.deepEqual((await repo.findAll({ type: 'ip' })).map((i) => i.id), ['SIM-IOC-1']);
    assert.equal((await repo.findByNormalizedValue('ip', ' 203.0.113.10 '))?.id, 'SIM-IOC-1');
    assert.equal((await repo.findByNormalizedValue('ipv4', '203.0.113.10'))?.id, 'SIM-IOC-1');
    assert.equal((await repo.findByNormalizedValue('ipv6', '203.0.113.10'))?.id, 'SIM-IOC-1');

    // Escaped ILIKE search matches literal 100%_match without wildcard over-matching (ordered last_seen DESC)
    assert.deepEqual((await repo.findAll({ search: '100%_match' })).map((i) => i.id), ['SIM-IOC-2', 'SIM-IOC-1']);
    assert.deepEqual((await repo.findAll({ search: '100X_match' })).length, 0);

    // Optional providerId & metadata omitted when DB column is NULL; cloned when present
    const fetched1 = await repo.findById('SIM-IOC-1');
    assert.equal('providerId' in fetched1!.sourceEvidence[0], false);
    assert.equal('metadata' in fetched1!.sourceEvidence[0], false);

    const fetched2 = await repo.findById('SIM-IOC-2');
    assert.equal(fetched2!.sourceEvidence[0].providerId, 'virustotal');
    fetched2!.sourceEvidence[0].metadata!.engines = 999;
    assert.equal((await repo.findById('SIM-IOC-2'))!.sourceEvidence[0].metadata!.engines, 3);

    // Omitted nullable field stays intact; explicit null clears it
    const updated1 = await repo.update('SIM-IOC-1', { description: 'Updated only description' });
    assert.equal(updated1!.threatActor, 'TA-TEST');
    assert.equal(updated1!.reputationScore, 90);
    const cleared1 = await repo.update('SIM-IOC-1', { threatActor: null, reputationScore: null });
    assert.equal(cleared1!.threatActor, null);
    assert.equal(cleared1!.reputationScore, null);

    // Generated columns never written
    for (const q of pool.queries) {
      if (q.sql.startsWith('INSERT INTO threat_indicators') || q.sql.startsWith('UPDATE threat_indicators')) {
        assert.equal(q.sql.includes('normalized_type_group'), false);
        assert.equal(q.sql.includes('normalized_value'), false);
      }
    }

    allQueries.push(...pool.queries);
  });

  // Test 2: Indicator append-only child records, ownership validation, and constraints
  await test('PostgresThreatIndicatorRepository enforces append-only child ordering, ownership checks, and unique/FK errors', async () => {
    const pool = createBasePool();
    const repo = new PostgresThreatIndicatorRepository(pool);
    const ioc = makeIndicator('SIM-IOC-A');
    await repo.create(ioc);

    // Prepended comments + appended history + appended evidence
    const updated = await repo.update('SIM-IOC-A', {
      comments: [
        {
          id: 'CMT-2',
          indicatorId: 'SIM-IOC-A',
          authorId: 'analyst-elena-vance',
          authorName: 'Elena Vance',
          createdAt: '2026-02-01T14:00:00.000Z',
          comment: 'Newer comment',
        },
        {
          id: 'CMT-1',
          indicatorId: 'SIM-IOC-A',
          authorId: 'analyst-elena-vance',
          authorName: 'Elena Vance',
          createdAt: '2026-02-01T13:00:00.000Z',
          comment: 'Older comment',
        },
      ],
      history: [
        ...ioc.history,
        {
          id: 'SIM-IOC-A-H-2',
          timestamp: '2026-02-01T14:00:00.000Z',
          actorId: 'analyst-elena-vance',
          actorName: 'Elena Vance',
          actionType: 'comment_added',
          summary: 'Comment added',
        },
      ],
      sourceEvidence: [
        ...ioc.sourceEvidence,
        {
          id: 'SIM-IOC-A-SRC-2',
          sourceName: 'AbuseIPDB',
          providerId: 'abuseipdb',
          origin: 'EXTERNAL_THREAT_INTEL',
          isSimulated: false,
          reputation: 'malicious',
          reputationScore: 95,
          confidence: 92,
          retrievedAt: '2026-02-01T15:00:00.000Z',
          summary: 'External confirmation',
        },
      ],
    });
    assert.deepEqual(updated!.comments.map((c) => c.id), ['CMT-2', 'CMT-1']);
    assert.deepEqual(updated!.history.map((h) => h.id), ['SIM-IOC-A-H-1', 'SIM-IOC-A-H-2']);
    assert.deepEqual(updated!.sourceEvidence.map((e) => e.id), ['SIM-IOC-A-SRC-2', 'SIM-IOC-A-SRC-1']);

    // Comment ownership mismatch rejected on create and update
    await assert.rejects(
      () =>
        repo.create(
          makeIndicator('SIM-IOC-BAD-CMT', {
            value: '203.0.113.99',
            comments: [
              {
                id: 'CMT-MISMATCH',
                indicatorId: 'SIM-IOC-OTHER',
                authorId: 'analyst-elena-vance',
                authorName: 'Elena Vance',
                createdAt: '2026-02-01T15:00:00.000Z',
                comment: 'Bad owner',
              },
            ],
          }),
        ),
      /does not match indicator/,
    );
    await assert.rejects(
      () =>
        repo.update('SIM-IOC-A', {
          comments: [
            {
              id: 'CMT-MISMATCH-2',
              indicatorId: 'SIM-IOC-OTHER',
              authorId: 'analyst-elena-vance',
              authorName: 'Elena Vance',
              createdAt: '2026-02-01T15:00:00.000Z',
              comment: 'Bad owner',
            },
          ],
        }),
      /does not match indicator/,
    );

    // Duplicate IP-family indicator raises 23505 on uq_threat_indicators_normalized
    await assert.rejects(
      () => repo.create(makeIndicator('SIM-IOC-DUP-IP', { type: 'ip', value: ' 203.0.113.10 ' })),
      (err: unknown) =>
        (err as PgError).code === '23505' &&
        (err as PgError).constraint === 'uq_threat_indicators_normalized',
    );

    // Duplicate child comment ID across indicators raises 23505 (never swallowed)
    const iocB = makeIndicator('SIM-IOC-B', { value: '203.0.113.20' });
    await repo.create(iocB);
    await assert.rejects(
      () =>
        repo.update('SIM-IOC-B', {
          comments: [
            {
              id: 'CMT-1',
              indicatorId: 'SIM-IOC-B',
              authorId: 'analyst-elena-vance',
              authorName: 'Elena Vance',
              createdAt: '2026-02-01T16:00:00.000Z',
              comment: 'Duplicate ID',
            },
          ],
        }),
      (err: unknown) => (err as PgError).code === '23505',
    );

    // Missing reviewedBy analyst FK raises 23503
    await assert.rejects(
      () => repo.update('SIM-IOC-B', { reviewedByAnalystId: 'analyst-missing' }),
      (err: unknown) => (err as PgError).code === '23503',
    );

    allQueries.push(...pool.queries);
  });

  // Test 3: Sandbox investigation repository CRUD, scalar sync, partial unique index, and cloning
  await test('PostgresSandboxInvestigationRepository syncs scalar columns, enforces partial active-URL uniqueness, and clones JSONB', async () => {
    const pool = createBasePool();
    const repo = new PostgresSandboxInvestigationRepository(pool);
    const incRepo = new PostgresSentinelDataStore(pool).incidents;
    await incRepo.create(makeIncident('INC-SBX-1'));

    const sbx1 = makeSandboxInvestigation('SBX-1', 'https://alpha.example.org/login?next=1', {
      status: 'completed',
      verdict: 'suspicious',
      updatedAt: '2026-02-01T10:00:00.000Z',
      notes: ['Initial note'],
      linkedIncidentId: 'INC-SBX-1',
    });
    const sbx2 = makeSandboxInvestigation('SBX-2', 'https://beta.example.org/page', {
      status: 'failed',
      verdict: 'inconclusive',
      updatedAt: '2026-02-01T11:00:00.000Z',
    });
    await repo.create(sbx1);
    await repo.create(sbx2);

    // Ordering: updated_at DESC, id DESC
    assert.deepEqual((await repo.findAll()).map((r) => r.id), ['SBX-2', 'SBX-1']);
    assert.deepEqual((await repo.findAll({ linkedIncidentId: 'INC-SBX-1' })).map((r) => r.id), ['SBX-1']);
    assert.deepEqual((await repo.findAll({ search: 'alpha.example.org' })).map((r) => r.id), ['SBX-1']);

    // Partial unique index ignores 'failed' status, allows recreating beta.example.org
    assert.equal(await repo.findByNormalizedUrl('https://BETA.example.org/page'), null);
    const sbx2Retry = makeSandboxInvestigation('SBX-2-RETRY', 'https://BETA.example.org/page', {
      status: 'queued',
      updatedAt: '2026-02-01T12:00:00.000Z',
    });
    await repo.create(sbx2Retry);
    assert.equal((await repo.findByNormalizedUrl('https://beta.example.org/page'))?.id, 'SBX-2-RETRY');

    // Active duplicate raises 23505 on uq_sandbox_investigations_active_url
    await assert.rejects(
      () => repo.create(makeSandboxInvestigation('SBX-DUP', 'https://ALPHA.example.org/login?next=1')),
      (err: unknown) =>
        (err as PgError).code === '23505' &&
        (err as PgError).constraint === 'uq_sandbox_investigations_active_url',
    );

    // Scalar columns stay synced when target updates
    const newTarget = makeTarget('http://moved.example.org:80/check');
    await repo.update('SBX-1', { target: newTarget, updatedAt: '2026-02-01T13:00:00.000Z' });
    const row = pool.state.sandboxInvestigations.get('SBX-1')!;
    assert.equal(row.normalized_url, 'http://moved.example.org/check');
    assert.equal(row.hostname, 'moved.example.org');
    assert.equal(row.scheme, 'http');
    assert.equal(row.port, 80);

    // Explicit null clears linkedIncidentId; omitted preserves it
    const afterOmit = await repo.update('SBX-1', { notes: ['Note 2'] });
    assert.equal(afterOmit!.linkedIncidentId, 'INC-SBX-1');
    const afterClear = await repo.update('SBX-1', { linkedIncidentId: null });
    assert.equal(afterClear!.linkedIncidentId, null);

    // Returned JSONB objects are cloned
    afterClear!.notes.push('mutated');
    assert.deepEqual((await repo.findById('SBX-1'))!.notes, ['Note 2']);

    // Missing incident FK raises 23503
    await assert.rejects(
      () => repo.update('SBX-1', { linkedIncidentId: 'INC-MISSING' }),
      (err: unknown) => (err as PgError).code === '23503',
    );

    allQueries.push(...pool.queries);
  });

  // Test 4: Store wiring, overlap guard, and nested SAVEPOINT rollback
  await test('PostgresSentinelDataStore wires indicators and sandboxInvestigations to PG, leaving only sandboxScans in fallback', async () => {
    const pool = createBasePool();
    const store = new PostgresSentinelDataStore(pool);
    assert.equal(store.indicators instanceof PostgresThreatIndicatorRepository, true);
    assert.equal(store.sandboxInvestigations instanceof PostgresSandboxInvestigationRepository, true);
    assert.ok(store.sandboxScans);

    await store.runInTransaction(async (tx) => {
      const ioc = await tx.indicators.create(makeIndicator('SIM-IOC-TX'));
      await tx.sandboxInvestigations.create(makeSandboxInvestigation('SBX-TX', 'https://tx.example.org/'));
      // Hydration inside transaction must pass single-client overlap guard
      assert.equal((await tx.indicators.findAll()).length, 1);

      await assert.rejects(
        () =>
          tx.runInTransaction(async (nested) => {
            await nested.indicators.update(ioc.id, {
              comments: [
                {
                  id: 'CMT-SP-ROLLBACK',
                  indicatorId: ioc.id,
                  authorId: 'analyst-elena-vance',
                  authorName: 'Elena Vance',
                  createdAt: '2026-02-01T14:00:00.000Z',
                  comment: 'Should vanish on savepoint rollback',
                },
              ],
            });
            await nested.sandboxInvestigations.create(
              makeSandboxInvestigation('SBX-SP-ROLLBACK', 'https://sp.example.org/'),
            );
            throw new Error('savepoint rollback');
          }),
        /savepoint rollback/,
      );
    });

    assert.equal(pool.poolQueryCount, 0, 'No pool queries permitted during runInTransaction');
    assert.equal(pool.state.threatIndicators.has('SIM-IOC-TX'), true);
    assert.equal(pool.state.sandboxInvestigations.has('SBX-TX'), true);
    assert.equal(pool.state.indicatorComments.has('CMT-SP-ROLLBACK'), false);
    assert.equal(pool.state.sandboxInvestigations.has('SBX-SP-ROLLBACK'), false);
    assert.equal(pool.txClientConnectCount, 1);
    assert.equal(pool.txClientReleaseCount, 1);

    allQueries.push(...pool.queries);
  });

  // Test 5: Comprehensive URL sensitive query-parameter redaction (submitted, redirected, modules, reports, audit logs)
  await test('Sensitive query parameters are redacted deterministically across submitted URLs, redirects, modules, reports, and audit logs', async () => {
    const secretParams = [
      ['token', 'SEC_TOK_01'],
      ['access_token', 'SEC_AT_02'],
      ['id_token', 'SEC_ID_03'],
      ['refresh_token', 'SEC_RT_04'],
      ['api_key', 'SEC_AK_05'],
      ['apikey', 'SEC_AK_06'],
      ['key', 'SEC_KEY_07'],
      ['secret', 'SEC_SEC_08'],
      ['password', 'SEC_PW_09'],
      ['passwd', 'SEC_PWD_10'],
      ['auth', 'SEC_AUTH_11'],
      ['authorization', 'SEC_AUTZ_12'],
      ['sig', 'SEC_SIG_13=='],
      ['signature', 'SEC_SIGN_14'],
      ['x-amz-signature', 'SEC_AMZ_15'],
      ['x-amz-security-token', 'SEC_AMZ_16'],
      ['code', 'SEC_CODE_17'],
      ['session', 'SEC_SES_18'],
      ['sessionid', 'SEC_SID_19'],
      ['jwt', 'SEC_JWT_20'],
      ['cookie', 'SEC_CK_21'],
    ];

    const mixedCaseQuery = secretParams
      .map(([k, v], idx) => `${idx % 2 === 0 ? k.toUpperCase() : k}=${v}`)
      .join('&');
    const submittedUrl = `https://portal.example.org/login?next=home&${mixedCaseQuery}&safe_flag=1`;
    const redacted = redactSensitiveQueryParams(submittedUrl);

    assert.ok(redacted.includes('next=home'));
    assert.ok(redacted.includes('safe_flag=1'));
    assert.ok(redacted.includes('[REDACTED]'));
    assert.equal(redacted.includes('%5BREDACTED%5D'), false);
    for (const [, secretVal] of secretParams) {
      assert.equal(redacted.includes(secretVal), false, `Secret leaked in redacted URL: ${secretVal}`);
    }

    assert.equal(redactQueryString('?%61%70%69%5f%6b%65%79=ENCODED_SECRET&ok=1'), '?%61%70%69%5f%6b%65%79=[REDACTED]&ok=1');
    assert.equal(
      redactUrlsInText('Redirected to https://evil.example.org/cb?token=TEXT_SECRET&ok=1.'),
      'Redirected to https://evil.example.org/cb?token=[REDACTED]&ok=1.',
    );

    // End-to-end orchestrator test with redirect URL containing a secret token!
    const REDIRECT_SECRET = 'REDIRECT_BEARER_SUPER_SECRET_999';
    const baseInv = makeSandboxInvestigation('SBX-REDACT', submittedUrl);
    const analyzed = await executeSandboxInvestigation({
      investigation: baseInv,
      internalIndicators: [],
      internalEvents: [],
      internalDetections: [],
      internalIncidents: [],
      providerRegistry: new ExternalThreatIntelRegistry(),
      allowExternalProviders: false,
      allowAiAnalysis: false,
      policy: {
        liveInspectionEnabled: true,
        allowedDomains: [],
        allowedPorts: [80, 443],
        maxRedirects: 3,
        maxResponseBytes: 512 * 1024,
        connectTimeoutMs: 4000,
        totalTimeoutMs: 8000,
      },
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      transport: async ({ url }) => {
        if (url.hostname === 'portal.example.org') {
          const headers: Record<string, string> = {
            location: `https://dest.example.org/callback?token=${REDIRECT_SECRET}&safe=yes`,
          };
          return {
            statusCode: 302,
            contentType: 'text/plain',
            headers,
            bodyText: '',
            bytesRead: 0,
            binarySkipped: false,
          };
        }
        const headers: Record<string, string> = { 'content-type': 'text/html' };
        return {
          statusCode: 200,
          contentType: 'text/html',
          headers,
          bodyText: '<html><head><title>OK</title></head><body><a href="https://dl.example.org/dropper.exe?api_key=LINK_SECRET_777">dl</a></body></html>',
          bytesRead: 120,
          binarySkipped: false,
        };
      },
      tlsProbe: async () => ({
        authorized: true,
        authorizationError: null,
        protocol: 'TLSv1.3',
        cipherName: 'TLS_AES_256_GCM_SHA384',
        cipherStandardName: 'TLS_AES_256_GCM_SHA384',
        cipherVersion: 'TLSv1.3',
        subjectCN: 'dest.example.org',
        subjectAltNames: ['dest.example.org'],
        issuerCN: 'Example CA',
        validFrom: '2026-01-01T00:00:00.000Z',
        validTo: '2027-01-01T00:00:00.000Z',
        fingerprint256: 'AA:BB:CC:DD',
        keyType: 'EC',
        keySizeBits: 256,
        ecCurve: 'prime256v1',
        selfSigned: false,
        chain: [],
        cycleDetected: false,
        depthLimitExceeded: false,
      }),
    });

    const pool = createBasePool();
    const store = new PostgresSentinelDataStore(pool);
    await store.sandboxInvestigations.create(analyzed);
    await store.incidents.create(makeIncident('INC-REDACT'));
    const service = new SentinelService(store, new SecurityDetectionEngine(), new DatasetIngestionService(store));
    await service.linkSandboxInvestigationToIncident(analyzed.id, { incidentId: 'INC-REDACT' });

    const exportReport = buildSandboxGeneratedReportPayload({
      investigation: analyzed,
      analyst: {
        id: 'analyst-elena-vance',
        name: 'Elena Vance',
        email: 'elena@example.invalid',
        title: 'SOC Lead',
        role: 'soc_lead',
        shift: 'Day',
        status: 'on_duty',
        avatarUrl: '',
        activeIncidentsCount: 0,
        isDemoProfile: true,
      },
      linkedIncident: null,
      relatedEvents: [],
      relatedIndicators: [],
      relatedDetections: [],
    });

    const serializedAll = JSON.stringify({
      storedSbx: pool.state.sandboxInvestigations.get(analyzed.id),
      report: exportReport,
      audits: Array.from(pool.state.auditLogs.values()),
      timelines: Array.from(pool.state.timelineEntries.values()),
      investigations: Array.from(pool.state.investigations.values()),
    });

    for (const [, secretVal] of secretParams) {
      assert.equal(serializedAll.includes(secretVal), false, `Submitted secret leaked: ${secretVal}`);
    }
    assert.equal(serializedAll.includes(REDIRECT_SECRET), false, 'Redirect secret leaked!');
    assert.equal(serializedAll.includes('LINK_SECRET_777'), false, 'HTML link secret leaked!');
    assert.ok(serializedAll.includes('next=home'));
    assert.ok(serializedAll.includes('safe=yes'));

    allQueries.push(...pool.queries);
  });

  // Test 6: HTTP 409 conflict mapping for duplicate-create constraints
  await test('SentinelService maps uq_threat_indicators_normalized and uq_sandbox_investigations_active_url 23505 conflicts to HTTP 409', async () => {
    const pool = createBasePool();
    const store = new PostgresSentinelDataStore(pool);
    const service = new SentinelService(store, new SecurityDetectionEngine(), new DatasetIngestionService(store));

    // Indicator 23505 race -> 409
    pool.failOnSqlMatch = (sql) =>
      sql.startsWith('INSERT INTO threat_indicators (')
        ? makePgError('23505', 'race conflict', 'uq_threat_indicators_normalized')
        : null;
    await assert.rejects(
      () =>
        service.createThreatIndicator({
          type: 'ipv4',
          value: '203.0.113.55',
          reputation: 'malicious',
          description: 'Concurrent create race',
        }),
      (err: unknown) => err instanceof SentinelServiceError && err.statusCode === 409,
    );

    // Unrelated 23505 constraint must propagate unmasked
    pool.failOnSqlMatch = (sql) =>
      sql.startsWith('INSERT INTO threat_indicators (')
        ? makePgError('23505', 'pk conflict', 'threat_indicators_pkey')
        : null;
    await assert.rejects(
      () =>
        service.createThreatIndicator({
          type: 'ipv4',
          value: '203.0.113.56',
          reputation: 'malicious',
          description: 'Unrelated conflict',
        }),
      (err: unknown) => !(err instanceof SentinelServiceError) && (err as PgError).code === '23505',
    );

    // Sandbox 23505 race -> 409
    pool.failOnSqlMatch = (sql) =>
      sql.startsWith('INSERT INTO sandbox_investigations (')
        ? makePgError('23505', 'active url race', 'uq_sandbox_investigations_active_url')
        : null;
    await assert.rejects(
      () =>
        service.createSandboxInvestigation({
          url: 'https://race.example.org/test',
          runImmediately: false,
        }),
      (err: unknown) => err instanceof SentinelServiceError && err.statusCode === 409,
    );

    pool.failOnSqlMatch = null;
    allQueries.push(...pool.queries);
  });

  // Test 7: Transactional lazy investigation creation and 23505 race recovery
  await test('ensureInvestigationForIncident runs transactionally and recovers strictly from uq_investigations_incident_id 23505 races', async () => {
    const pool = createBasePool();
    const store = new PostgresSentinelDataStore(pool);
    await store.incidents.create(makeIncident('INC-LAZY-TX'));
    const service = new SentinelService(store, new SecurityDetectionEngine(), new DatasetIngestionService(store));

    const queriesBefore = pool.queries.length;
    const detail = await service.getIncidentDetail('INC-LAZY-TX');
    assert.equal(detail.investigation.incidentId, 'INC-LAZY-TX');
    const lazyQueries = pool.queries.slice(queriesBefore);
    assert.ok(lazyQueries.some((q) => q.sql === 'BEGIN'));
    assert.ok(lazyQueries.some((q) => q.sql === 'COMMIT'));
    assert.equal(
      lazyQueries.filter((q) => q.sql.startsWith('INSERT INTO investigations')).every((q) => q.viaTxClient),
      true,
    );

    // Race test: simulate another request committing the winner just before our INSERT fails with 23505
    await store.incidents.create(makeIncident('INC-LAZY-RACE'));
    let injected = false;
    pool.failOnSqlMatch = (sql) => {
      if (!injected && sql.startsWith('INSERT INTO investigations (')) {
        injected = true;
        // Commit the winning investigation directly into committed pool.state so re-read after ROLLBACK sees it
        pool.state.investigations.set('INV-WINNER', {
          id: 'INV-WINNER',
          incident_id: 'INC-LAZY-RACE',
          title: 'Winner Dossier',
          lead_analyst_id: 'analyst-elena-vance',
          status: 'active',
          origin: 'SIMULATED',
          is_simulated: true,
          started_at: '2026-02-01T10:00:00.000Z',
          updated_at: '2026-02-01T10:00:00.000Z',
          hypothesis: 'Won the race',
          findings: [],
          evidence_artifacts: [],
        });
        return makePgError('23505', 'concurrent winner', 'uq_investigations_incident_id');
      }
      return null;
    };

    const raceDetail = await service.getIncidentDetail('INC-LAZY-RACE');
    assert.equal(raceDetail.investigation.id, 'INV-WINNER');
    assert.ok(pool.queries.some((q) => q.sql === 'ROLLBACK'));

    // Unrelated 23505 must be rethrown
    await store.incidents.create(makeIncident('INC-LAZY-OTHER-ERR'));
    pool.failOnSqlMatch = (sql) =>
      sql.startsWith('INSERT INTO investigations (')
        ? makePgError('23505', 'other unique error', 'investigations_pkey')
        : null;
    await assert.rejects(
      () => service.getIncidentDetail('INC-LAZY-OTHER-ERR'),
      (err: unknown) => (err as PgError).constraint === 'investigations_pkey',
    );
    pool.failOnSqlMatch = null;

    allQueries.push(...pool.queries);
  });

  // Test 8: All 9 cross-repository rollback paths + external calls strictly outside transactions
  await test('All 9 Stage 7.4D write paths roll back atomically and keep external calls outside DB transactions', async () => {
    const pool = createBasePool();
    const store = new PostgresSentinelDataStore(pool);

    let externalLookupSawTx = false;
    let externalLookupCalls = 0;
    const registry = new ExternalThreatIntelRegistry({
      apiKeyOverrides: {
        virustotal: 'mock-test-placeholder-value',
      },
      minIntervalOverrides: {
        virustotal: 0,
      },
      fetchFn: async () => {
        externalLookupCalls += 1;
        if (pool.inTransaction) {
          externalLookupSawTx = true;
        }
        return new Response(
          JSON.stringify({
            data: {
              attributes: {
                last_analysis_stats: {
                  malicious: 1,
                  suspicious: 2,
                  harmless: 10,
                  undetected: 5,
                },
              },
            },
          }),
          { status: 200, headers: { 'content-type': 'application/json' } },
        );
      },
    });

    const service = new SentinelService(
      store,
      new SecurityDetectionEngine(),
      new DatasetIngestionService(store),
    );
    (service as unknown as { providerRegistry: ExternalThreatIntelRegistry }).providerRegistry = registry;

    const failOnAudit = (sql: string): Error | null =>
      sql.startsWith('INSERT INTO audit_logs (') ? new Error('forced audit rollback') : null;

    const assertZeroDelta = (
      label: string,
      snap: {
        indicators: number;
        evidence: number;
        comments: number;
        history: number;
        sbx: number;
        incidents: number;
        investigations: number;
        timelines: number;
        audits: number;
      },
    ) => {
      assert.equal(pool.state.threatIndicators.size, snap.indicators, `${label}: threatIndicators leaked`);
      assert.equal(pool.state.indicatorEvidence.size, snap.evidence, `${label}: indicatorEvidence leaked`);
      assert.equal(pool.state.indicatorComments.size, snap.comments, `${label}: indicatorComments leaked`);
      assert.equal(pool.state.indicatorHistory.size, snap.history, `${label}: indicatorHistory leaked`);
      assert.equal(pool.state.sandboxInvestigations.size, snap.sbx, `${label}: sandboxInvestigations leaked`);
      assert.equal(pool.state.incidents.size, snap.incidents, `${label}: incidents leaked`);
      assert.equal(pool.state.investigations.size, snap.investigations, `${label}: investigations leaked`);
      assert.equal(pool.state.timelineEntries.size, snap.timelines, `${label}: timelineEntries leaked`);
      assert.equal(pool.state.auditLogs.size, snap.audits, `${label}: auditLogs leaked`);
    };

    const snapshot = () => ({
      indicators: pool.state.threatIndicators.size,
      evidence: pool.state.indicatorEvidence.size,
      comments: pool.state.indicatorComments.size,
      history: pool.state.indicatorHistory.size,
      sbx: pool.state.sandboxInvestigations.size,
      incidents: pool.state.incidents.size,
      investigations: pool.state.investigations.size,
      timelines: pool.state.timelineEntries.size,
      audits: pool.state.auditLogs.size,
    });

    // Seed baseline records
    const seededIoc = await store.indicators.create(makeIndicator('SIM-IOC-BASE'));
    const seededInc = await store.incidents.create(makeIncident('INC-BASE'));
    const seededSbx = await store.sandboxInvestigations.create(
      makeSandboxInvestigation('SBX-BASE', 'https://base.example.org/'),
    );

    const s0 = snapshot();
    pool.failOnSqlMatch = failOnAudit;

    // 1. createThreatIndicator
    await assert.rejects(
      () =>
        service.createThreatIndicator({
          type: 'domain',
          value: 'rollback.example.invalid',
          reputation: 'suspicious',
          description: 'Should roll back',
        }),
      /forced audit rollback/,
    );
    assertZeroDelta('createThreatIndicator', s0);

    // 2. updateThreatIndicator
    await assert.rejects(
      () =>
        service.updateThreatIndicator(seededIoc.id, {
          tags: ['rolled-back'],
          rationale: 'Forced rollback test',
        }),
      /forced audit rollback/,
    );
    assert.deepEqual((await store.indicators.findById(seededIoc.id))!.tags, ['ssh', 'bruteforce']);
    assertZeroDelta('updateThreatIndicator', s0);

    // 3. addIndicatorComment
    await assert.rejects(
      () => service.addIndicatorComment(seededIoc.id, 'Should roll back'),
      /forced audit rollback/,
    );
    assertZeroDelta('addIndicatorComment', s0);

    // 4. markIndicatorReviewed
    await assert.rejects(
      () => service.markIndicatorReviewed(seededIoc.id),
      /forced audit rollback/,
    );
    assert.equal((await store.indicators.findById(seededIoc.id))!.reviewed, false);
    assertZeroDelta('markIndicatorReviewed', s0);

    // 5. lookupExternalProvider (also checks external call outside tx!)
    await assert.rejects(
      () => service.lookupExternalProvider('virustotal', { indicatorId: seededIoc.id }),
      /forced audit rollback/,
    );
    assert.equal(externalLookupCalls, 1);
    assert.equal(externalLookupSawTx, false, 'External provider lookup must execute outside DB transaction');
    assertZeroDelta('lookupExternalProvider', s0);

    // 6. createSandboxInvestigation
    await assert.rejects(
      () =>
        service.createSandboxInvestigation({
          url: 'https://rollback-sbx.example.org/',
          runImmediately: false,
        }),
      /forced audit rollback/,
    );
    assertZeroDelta('createSandboxInvestigation', s0);

    // 7. analyzeSandboxInvestigation (external analysis runs outside tx!)
    await assert.rejects(
      () =>
        service.analyzeSandboxInvestigation(seededSbx.id, {
          allowExternalProviders: true,
          allowAiAnalysis: false,
        }),
      /forced audit rollback/,
    );
    assert.equal(externalLookupSawTx, false, 'Sandbox analysis must execute outside DB transaction');
    const afterFailedAnalyze = (await store.sandboxInvestigations.findById(seededSbx.id))!;
    assert.equal(afterFailedAnalyze.status, 'running', 'Pre-transaction running status precedes atomic commit');
    assert.equal(afterFailedAnalyze.completedAt, null, 'completedAt must roll back on failed commit');
    assert.equal(afterFailedAnalyze.modules.length, 0, 'modules must roll back on failed commit');
    assert.equal(afterFailedAnalyze.findings.length, 0, 'findings must roll back on failed commit');
    assert.equal(afterFailedAnalyze.evidence.length, 0, 'evidence must roll back on failed commit');
    assert.equal(afterFailedAnalyze.providerResults.length, 0, 'providerResults must roll back on failed commit');
    assert.equal(afterFailedAnalyze.report, null, 'report must roll back on failed commit');
    assertZeroDelta('analyzeSandboxInvestigation', s0);

    // 8. linkSandboxInvestigationToIncident
    await assert.rejects(
      () => service.linkSandboxInvestigationToIncident(seededSbx.id, { incidentId: seededInc.id }),
      /forced audit rollback/,
    );
    assert.equal((await store.sandboxInvestigations.findById(seededSbx.id))!.linkedIncidentId, null);
    assertZeroDelta('linkSandboxInvestigationToIncident', s0);

    // 9. addIncidentEvidence (links indicator, updates incident + dossier timeline + indicator history)
    await assert.rejects(
      () =>
        service.addIncidentEvidence(seededInc.id, {
          indicatorId: seededIoc.id,
        }),
      /forced audit rollback/,
    );
    assert.equal((await store.incidents.findById(seededInc.id))!.indicatorIds.length, 0);
    assertZeroDelta('addIncidentEvidence', s0);

    pool.failOnSqlMatch = null;
    allQueries.push(...pool.queries);
  });

  // Test 9: Least-privilege SQL compliance audit (migration 0004)
  await test('All Stage 7.4D repository SQL adheres strictly to querytel_app least-privilege grants', async () => {
    const forbiddenSql = /\b(DELETE\s+FROM|TRUNCATE|CREATE\s+TABLE|ALTER\s+TABLE|DROP\s+TABLE|schema_migrations)\b/i;
    const forbiddenAppendOnlyUpdate = /\bUPDATE\s+(indicator_source_evidence|indicator_comments|indicator_history|investigation_notes|investigation_timeline_entries|audit_logs|report_history)\b/i;

    for (const q of allQueries) {
      assert.equal(
        forbiddenSql.test(q.sql),
        false,
        `Forbidden privileged SQL executed by Stage 7.4D repo: ${q.sql}`,
      );
      assert.equal(
        forbiddenAppendOnlyUpdate.test(q.sql),
        false,
        `Forbidden UPDATE against append-only table: ${q.sql}`,
      );
    }
  });

  // Test 10: Fragment, SPA hash-route, nested/encoded/bracketed redaction + transient outbound URL separation
  await test('Fragments, SPA hash routes, nested/encoded/bracketed params redact everywhere while outbound HTTP retains original validated URL', async () => {
    const FRAG_SECRET = 'OAUTH_FRAG_SECRET_111';
    const SPA_SECRET = 'SPA_HASH_TOKEN_222';
    const NESTED_SECRET = 'NESTED_URL_TOKEN_333';
    const ENC_NESTED_SECRET = 'ENC_NESTED_TOKEN_444';
    const DBL_ENC_KEY_SECRET = 'DBL_ENC_KEY_SECRET_555';
    const BRACKET_SECRET = 'BRACKET_ARRAY_SECRET_666';
    const USER_PW_SECRET = 'BRACKET_USER_PW_SECRET_777';
    const MALFORMED_KEY_SECRET = 'MALFORMED_KEY_SECRET_888';
    const DEEP_ENC_SECRET = 'DEEP_DOUBLE_ENC_SECRET_999';
    const REDIR_FRAG_SECRET = 'REDIR_FRAGMENT_SECRET_AAA';
    const REDIR_SPA_SECRET = 'REDIR_SPA_SECRET_BBB';
    const META_FRAG_SECRET = 'META_REFRESH_FRAG_SECRET_CCC';
    const OUTBOUND_SIG_SECRET = 'LIVE_SIGNED_URL_REAL_SIG_DDD';
    const REDIR_REAL_TOK_SECRET = 'LIVE_REDIRECT_REAL_TOK_EEE';
    const REL_TEXT_SECRET = 'RELATIVE_TEXT_SECRET_FFF';
    const IOC_URL_SECRET = 'RELATED_IOC_URL_SECRET_GGG';

    const allSecrets = [
      FRAG_SECRET,
      SPA_SECRET,
      NESTED_SECRET,
      ENC_NESTED_SECRET,
      DBL_ENC_KEY_SECRET,
      BRACKET_SECRET,
      USER_PW_SECRET,
      MALFORMED_KEY_SECRET,
      DEEP_ENC_SECRET,
      REDIR_FRAG_SECRET,
      REDIR_SPA_SECRET,
      META_FRAG_SECRET,
      OUTBOUND_SIG_SECRET,
      REDIR_REAL_TOK_SECRET,
      REL_TEXT_SECRET,
      IOC_URL_SECRET,
    ];

    const assertNoSecrets = (payload: unknown, label: string) => {
      const text = typeof payload === 'string' ? payload : JSON.stringify(payload);
      for (const secret of allSecrets) {
        assert.equal(text.includes(secret), false, `${label} leaked secret: ${secret}`);
      }
      assert.equal(text.includes('%5BREDACTED%5D'), false, `${label} double-encoded [REDACTED] sentinel`);
    };

    // 1. OAuth fragment secret (#access_token=SECRET)
    const fragVal = validateAndNormalizeSandboxUrl(
      `https://portal.example.org/callback#access_token=${FRAG_SECRET}&token_type=bearer&state=keep_state`,
    );
    assert.ok(fragVal.valid && fragVal.target);
    assert.equal(fragVal.target.rawInput, 'https://portal.example.org/callback#access_token=[REDACTED]&token_type=bearer&state=keep_state');
    assert.equal(fragVal.target.normalizedUrl, 'https://portal.example.org/callback');
    assertNoSecrets(fragVal.target, 'OAuth fragment target');

    // 2. SPA hash route (#/auth?token=SECRET)
    const spaVal = validateAndNormalizeSandboxUrl(
      `https://portal.example.org/#/auth?token=${SPA_SECRET}&tab=security`,
    );
    assert.ok(spaVal.valid && spaVal.target);
    assert.equal(spaVal.target.rawInput, 'https://portal.example.org/#/auth?token=[REDACTED]&tab=security');
    assert.equal(spaVal.target.normalizedUrl, 'https://portal.example.org/');
    assertNoSecrets(spaVal.target, 'SPA hash route target');

    // 3. Unencoded nested URL, percent-encoded nested URL, double-encoded nested URL,
    //    double-encoded key, bracketed keys, and malformed key encoding
    const encNested = encodeURIComponent(`https://evil.example.org/cb?token=${ENC_NESTED_SECRET}&nested_ok=1`);
    const deepNested = encodeURIComponent(
      `https://mid.example.org/go?redirect=${encodeURIComponent(`https://end.example.org/cb?api_key=${DEEP_ENC_SECRET}&deep_ok=yes`)}`,
    );
    const complexUrl =
      `https://portal.example.org/login?keep=1` +
      `&next=https://other.example.org/cb?token=${NESTED_SECRET}` +
      `&redirect=${encNested}` +
      `&return_to=${deepNested}` +
      `&%2561%2570%2569%255f%256b%2565%2579=${DBL_ENC_KEY_SECRET}` +
      `&token[0]=${BRACKET_SECRET}` +
      `&user[password]=${USER_PW_SECRET}` +
      `&token%ZZ=${MALFORMED_KEY_SECRET}` +
      `&label=hello%20world`;

    const complexVal = validateAndNormalizeSandboxUrl(complexUrl);
    assert.ok(complexVal.valid && complexVal.target);
    assertNoSecrets(complexVal.target, 'Complex nested/encoded/bracketed target');
    assert.ok(complexVal.target.normalizedUrl.includes('keep=1'));
    assert.ok(complexVal.target.normalizedUrl.includes('nested_ok%3D1'));
    assert.ok(complexVal.target.normalizedUrl.includes('label=hello%20world'));
    assert.ok(complexVal.target.query.includes('keep=1'));
    assert.ok(complexVal.target.rawInput.includes('label=hello%20world'));
    // Unrelated percent-encoded values stay untouched
    assert.equal(
      redactSensitiveQueryParams('https://portal.example.org/search?msg=hello%20world&next=%2Fdashboard%3Ftab%3Doverview'),
      'https://portal.example.org/search?msg=hello%20world&next=%2Fdashboard%3Ftab%3Doverview',
    );
    // Non-sensitive bracketed keys and words containing 'key' stay untouched
    assert.equal(
      redactQueryString('?filter[status]=open&keyword=security&monkey=1'),
      '?filter[status]=open&keyword=security&monkey=1',
    );
    // Double-encoded standalone key
    assert.equal(
      redactQueryString(`?%2561%2570%2569%255f%256b%2565%2579=${DBL_ENC_KEY_SECRET}&safe=yes`),
      '?%2561%2570%2569%255f%256b%2565%2579=[REDACTED]&safe=yes',
    );
    // Percent-encoded bracketed key
    assert.equal(
      redactQueryString(`?token%5B0%5D=${BRACKET_SECRET}&ok=1`),
      '?token%5B0%5D=[REDACTED]&ok=1',
    );
    // Relative URL inside error/prose text
    assert.equal(
      redactUrlsInText(`Blocked redirect to /callback#access_token=${REL_TEXT_SECRET}&state=1 and /auth?token=${REL_TEXT_SECRET}.`),
      'Blocked redirect to /callback#access_token=[REDACTED]&state=1 and /auth?token=[REDACTED].',
    );
    // Plain anchor fragment preserved
    assert.equal(
      redactSensitiveQueryParams('https://portal.example.org/docs#/section/overview'),
      'https://portal.example.org/docs#/section/overview',
    );

    // 4. Live outbound URL separation: actual HTTP transport sees REAL tokens while
    //    every persisted DB row, redirect hop, meta-refresh finding, report, and audit log has [REDACTED].
    const observedOutboundUrls: string[] = [];
    const signedUrl = `https://signed.example.org/resource?sig=${OUTBOUND_SIG_SECRET}&safe=yes#/view?token=${SPA_SECRET}&tab=1`;
    const validatedSigned = validateAndNormalizeSandboxUrl(signedUrl);
    assert.ok(validatedSigned.valid && validatedSigned.target && validatedSigned.outboundUrl);
    assert.ok(
      validatedSigned.outboundUrl.includes(`sig=${OUTBOUND_SIG_SECRET}`),
      'Transient outboundUrl must retain original query token for live HTTP request',
    );
    assert.equal(validatedSigned.outboundUrl.includes('#'), false, 'Outbound URL strips fragment');
    assertNoSecrets(validatedSigned.target, 'Signed target persisted object');

    const analyzedSigned = await executeSandboxInvestigation({
      investigation: makeSandboxInvestigation('SBX-OUTBOUND', signedUrl),
      outboundUrl: validatedSigned.outboundUrl,
      internalIndicators: [],
      internalEvents: [],
      internalDetections: [],
      internalIncidents: [],
      providerRegistry: new ExternalThreatIntelRegistry(),
      allowExternalProviders: false,
      allowAiAnalysis: false,
      policy: {
        liveInspectionEnabled: true,
        allowedDomains: [],
        allowedPorts: [80, 443],
        maxRedirects: 3,
        maxResponseBytes: 512 * 1024,
        connectTimeoutMs: 4000,
        totalTimeoutMs: 8000,
      },
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      transport: async ({ url }) => {
        observedOutboundUrls.push(url.toString());
        if (url.hostname === 'signed.example.org') {
          const headers: Record<string, string> = {
            location: `https://hop2.example.org/cb?token=${REDIR_REAL_TOK_SECRET}&keep=hop2#access_token=${REDIR_FRAG_SECRET}&state=s1`,
          };
          return {
            statusCode: 302,
            contentType: 'text/plain',
            headers,
            bodyText: '',
            bytesRead: 0,
            binarySkipped: false,
          };
        }
        if (url.hostname === 'hop2.example.org' && url.pathname === '/cb') {
          const headers: Record<string, string> = {
            location: `/final/#/auth?token=${REDIR_SPA_SECRET}&route=ok`,
          };
          return {
            statusCode: 302,
            contentType: 'text/plain',
            headers,
            bodyText: '',
            bytesRead: 0,
            binarySkipped: false,
          };
        }
        const headers: Record<string, string> = { 'content-type': 'text/html' };
        return {
          statusCode: 200,
          contentType: 'text/html',
          headers,
          bodyText: `<html><head><title>Signed Page</title><meta http-equiv="refresh" content="0;url=https://meta.example.org/done#access_token=${META_FRAG_SECRET}&ok=meta"></head><body>OK</body></html>`,
          bytesRead: 160,
          binarySkipped: false,
        };
      },
      tlsProbe: async () => ({
        authorized: true,
        authorizationError: null,
        protocol: 'TLSv1.3',
        cipherName: 'TLS_AES_256_GCM_SHA384',
        cipherStandardName: 'TLS_AES_256_GCM_SHA384',
        cipherVersion: 'TLSv1.3',
        subjectCN: 'hop2.example.org',
        subjectAltNames: ['hop2.example.org'],
        issuerCN: 'Example CA',
        validFrom: '2026-01-01T00:00:00.000Z',
        validTo: '2027-01-01T00:00:00.000Z',
        fingerprint256: 'AA:BB:CC:DD',
        keyType: 'EC',
        keySizeBits: 256,
        ecCurve: 'prime256v1',
        selfSigned: false,
        chain: [],
        cycleDetected: false,
        depthLimitExceeded: false,
      }),
    });

    assert.equal(observedOutboundUrls.length, 3);
    assert.ok(
      observedOutboundUrls[0].includes(`sig=${OUTBOUND_SIG_SECRET}`),
      'Hop 0 outbound HTTP request must retain original sig token',
    );
    assert.ok(
      observedOutboundUrls[1].includes(`token=${REDIR_REAL_TOK_SECRET}`),
      'Hop 1 outbound HTTP redirect request must retain original Location token',
    );
    assert.equal(observedOutboundUrls[2], 'https://hop2.example.org/final/');
    assertNoSecrets(analyzedSigned, 'Executed sandbox investigation');

    // Verify SentinelService.createSandboxInvestigation({ runImmediately: true }) and report preview audit log
    const pool = createBasePool();
    const store = new PostgresSentinelDataStore(pool);
    const service = new SentinelService(store, new SecurityDetectionEngine(), new DatasetIngestionService(store));
    const createdDetail = await service.createSandboxInvestigation({
      url: complexUrl,
      runImmediately: true,
      allowExternalProviders: false,
      allowAiAnalysis: false,
    });
    const reportPreview = await service.getSandboxInvestigationReport(createdDetail.investigation.id);

    // Also verify buildSandboxGeneratedReportPayload redacts relatedIndicators URL values defensively
    const relatedIocReport = buildSandboxGeneratedReportPayload({
      investigation: analyzedSigned,
      analyst: {
        id: 'analyst-elena-vance',
        name: 'Elena Vance',
        email: 'elena@example.invalid',
        title: 'SOC Lead',
        role: 'soc_lead',
        shift: 'Day',
        status: 'on_duty',
        avatarUrl: '',
        activeIncidentsCount: 0,
        isDemoProfile: true,
      },
      linkedIncident: null,
      relatedEvents: [],
      relatedIndicators: [
        makeIndicator('SIM-IOC-URL-REDACT', {
          type: 'url',
          value: `https://ioc.example.org/login?token=${IOC_URL_SECRET}&safe=ioc`,
          description: `Observed URL https://ioc.example.org/cb#access_token=${IOC_URL_SECRET}`,
        }),
      ],
      relatedDetections: [],
    });

    const persistedBundle = {
      storedInvestigations: Array.from(pool.state.sandboxInvestigations.values()),
      auditLogs: Array.from(pool.state.auditLogs.values()),
      reportPreview,
      relatedIocReport,
      analyzedSigned,
      createdDetail,
    };
    assertNoSecrets(persistedBundle, 'Persisted bundle (DB rows, audits, report preview, IOC report)');
    assert.ok(JSON.stringify(persistedBundle).includes('keep=1'));
    assert.ok(JSON.stringify(persistedBundle).includes('ok=meta'));
    assert.ok(JSON.stringify(persistedBundle).includes('route=ok'));
    assert.ok(JSON.stringify(persistedBundle).includes('safe=ioc'));
    assert.ok(JSON.stringify(persistedBundle).includes('state=s1'));
    assert.ok(JSON.stringify(persistedBundle).includes('tab=1'));

    allQueries.push(...pool.queries);
  });

  console.log(
    `\nStage 7.4D isolated mock-harness tests completed: ${passed}/${passed} passed (NOT live PostgreSQL integration tests).`,
  );
}

runTests().catch((err) => {
  console.error('Stage 7.4D repository tests failed:', err);
  process.exitCode = 1;
});
