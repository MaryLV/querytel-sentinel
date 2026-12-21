/**
 * Stage 7.4C Isolated Unit & Mock-Harness Tests for Incidents and Investigations.
 *
 * NOTE: These tests run against a stateful in-memory PostgreSQL mock harness
 * (NO live Neon/PostgreSQL connection is opened, NO migrations or seeds are
 * executed, and NO secrets are read). The mock enforces single-client query
 * serialization, snapshot-based rollback/SAVEPOINT semantics, key foreign-key
 * and composite-key constraints, and least-privilege SQL checks. It does NOT
 * substitute for live PostgreSQL integration testing against Neon for true
 * MVCC isolation, row-level locking, GIN index planning, CHECK expressions,
 * trigger execution, or real `querytel_app` role enforcement.
 */

import assert from 'node:assert/strict';
import type { QueryResult, QueryResultRow } from 'pg';
import type {
  Incident,
  Investigation,
  ResponseWorkflowItem,
  ResponseWorkflowPhase,
  SecurityEvent,
} from '../../src/shared/types/security.ts';
import { SecurityDetectionEngine } from '../detection/detectionEngine.ts';
import { DatasetIngestionService } from '../ingestion/datasetIngestionService.ts';
import { PostgresIncidentRepository } from '../repositories/postgres/PostgresIncidentRepository.ts';
import {
  PostgresInvestigationRepository,
  WORKFLOW_PHASE_ORDER,
} from '../repositories/postgres/PostgresInvestigationRepository.ts';
import { PostgresSentinelDataStore } from '../repositories/postgres/PostgresSentinelDataStore.ts';
import { SentinelService } from '../services/sentinelService.ts';
import type { SqlConnectionPool, SqlTransactionClient } from './client.ts';

interface AnalystRow {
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

interface IncidentRow {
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
  dataset_meta: Record<string, unknown> | null;
  risk_score: number;
  sla_minutes_remaining: number;
}

interface InvestigationRow {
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
  findings: string[];
  evidence_artifacts: string[];
}

interface NoteRow {
  id: string;
  investigation_id: string;
  incident_id: string;
  author_id: string;
  author_name: string;
  created_at: string;
  note_type: string;
  content: string;
}

interface TaskRow {
  id: string;
  investigation_id: string;
  incident_id: string;
  title: string;
  description: string;
  assigned_analyst_id: string;
  priority: string;
  status: string;
  created_at: string;
  updated_at: string;
  completed_at: string | null;
  created_by_analyst_id: string;
}

interface TimelineRow {
  id: string;
  investigation_id: string;
  created_seq: number;
  event_timestamp: string;
  author_id: string;
  author_name: string;
  event_type: string | null;
  summary: string;
}

interface WorkflowStepRow {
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

interface AlertOverrideRow {
  detection_id: string;
  status: string | null;
  linked_incident_id: string | null;
  updated_at: string;
}

interface RuleConfigRow {
  rule_id: string;
  enabled: boolean | null;
  threshold_config: Record<string, unknown> | null;
  updated_at: string;
}

interface NotificationRow {
  id: string;
  created_seq: number;
  title: string;
  message: string;
  severity: string;
  event_timestamp: string;
  read: boolean;
  module_id: string;
  origin: string;
  is_simulated: boolean;
}

interface AuditLogRow {
  id: string;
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

interface SecurityEventRow {
  id: string;
  event_timestamp: string;
  source_ip: string;
  destination_ip: string;
  source_port: number;
  destination_port: number;
  host: string;
  sensor_id: string;
  protocol: string;
  category: string;
  severity: string;
  origin: string;
  is_simulated: boolean;
  status: string;
  event_type: string;
  summary: string;
  raw_payload_summary: string;
  disposition: string;
  detection_result: string | null;
  direction: string | null;
  mitre_tactic: string;
  mitre_technique: string;
  actor_username: string | null;
  auth_outcome: string | null;
  dataset_id: string | null;
  import_id: string | null;
  content_fingerprint: string | null;
  content_occurrence_fingerprint: string | null;
  dataset_meta: Record<string, unknown> | null;
}

interface HarnessState {
  analysts: Map<string, AnalystRow>;
  incidents: Map<string, IncidentRow>;
  incidentSeq: number;
  investigations: Map<string, InvestigationRow>;
  notes: Map<string, NoteRow>;
  tasks: Map<string, TaskRow>;
  timeline: Map<string, TimelineRow>;
  timelineSeq: number;
  workflowSteps: Map<string, WorkflowStepRow>;
  alertOverrides: Map<string, AlertOverrideRow>;
  ruleConfigs: Map<string, RuleConfigRow>;
  notifications: Map<string, NotificationRow>;
  notificationSeq: number;
  auditLogs: Map<string, AuditLogRow>;
  securityEvents: Map<string, SecurityEventRow>;
}

interface RecordedQuery {
  source: 'pool' | 'tx_client';
  sql: string;
  values: unknown[];
}

function createPgError(
  message: string,
  code: string,
  constraint?: string,
): Error & { code: string; constraint?: string } {
  const err = new Error(message) as Error & { code: string; constraint?: string };
  err.code = code;
  if (constraint) {
    err.constraint = constraint;
  }
  return err;
}

function normalizeSql(sql: string): string {
  return sql.replace(/\s+/g, ' ').trim();
}

function cloneMap<V>(src: Map<string, V>): Map<string, V> {
  const out = new Map<string, V>();
  for (const [k, v] of src.entries()) {
    out.set(k, structuredClone(v));
  }
  return out;
}

function cloneState(s: HarnessState): HarnessState {
  return {
    analysts: cloneMap(s.analysts),
    incidents: cloneMap(s.incidents),
    incidentSeq: s.incidentSeq,
    investigations: cloneMap(s.investigations),
    notes: cloneMap(s.notes),
    tasks: cloneMap(s.tasks),
    timeline: cloneMap(s.timeline),
    timelineSeq: s.timelineSeq,
    workflowSteps: cloneMap(s.workflowSteps),
    alertOverrides: cloneMap(s.alertOverrides),
    ruleConfigs: cloneMap(s.ruleConfigs),
    notifications: cloneMap(s.notifications),
    notificationSeq: s.notificationSeq,
    auditLogs: cloneMap(s.auditLogs),
    securityEvents: cloneMap(s.securityEvents),
  };
}

function likeToRegex(pattern: string): RegExp {
  let regexStr = '^';
  for (let i = 0; i < pattern.length; i += 1) {
    const ch = pattern[i];
    if (ch === '\\' && i + 1 < pattern.length) {
      i += 1;
      regexStr += pattern[i].replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    } else if (ch === '%') {
      regexStr += '[\\s\\S]*';
    } else if (ch === '_') {
      regexStr += '[\\s\\S]';
    } else {
      regexStr += ch.replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    }
  }
  regexStr += '$';
  return new RegExp(regexStr, 'i');
}

function parseSetAssignments(setClause: string): string[] {
  const parts: string[] = [];
  let depth = 0;
  let current = '';
  for (const ch of setClause) {
    if (ch === '(') depth += 1;
    else if (ch === ')') depth -= 1;
    if (ch === ',' && depth === 0) {
      parts.push(current.trim());
      current = '';
    } else {
      current += ch;
    }
  }
  if (current.trim()) parts.push(current.trim());
  return parts;
}

class Stage74cMockPool implements SqlConnectionPool {
  public state: HarnessState;
  public readonly queries: RecordedQuery[] = [];
  public readonly sequences = new Map<string, number>([
    ['seq_sentinel_incident', 1000],
    ['seq_sentinel_investigation', 500],
    ['seq_sentinel_audit', 2000],
    ['seq_sentinel_notification', 500],
    ['seq_sentinel_note', 500],
    ['seq_sentinel_task', 500],
    ['seq_sentinel_timeline', 500],
  ]);
  public poolQueryCount = 0;
  public txQueryCount = 0;
  public txClientConnectCount = 0;
  public txClientReleaseCount = 0;
  public failOnSqlMatch: ((sql: string) => Error | null) | null = null;

  private activeTxSnapshot: HarnessState | null = null;
  private savepoints = new Map<string, HarnessState>();

  constructor(initial?: Partial<HarnessState>) {
    this.state = {
      analysts: initial?.analysts ?? new Map(),
      incidents: initial?.incidents ?? new Map(),
      incidentSeq: initial?.incidentSeq ?? 0,
      investigations: initial?.investigations ?? new Map(),
      notes: initial?.notes ?? new Map(),
      tasks: initial?.tasks ?? new Map(),
      timeline: initial?.timeline ?? new Map(),
      timelineSeq: initial?.timelineSeq ?? 0,
      workflowSteps: initial?.workflowSteps ?? new Map(),
      alertOverrides: initial?.alertOverrides ?? new Map(),
      ruleConfigs: initial?.ruleConfigs ?? new Map(),
      notifications: initial?.notifications ?? new Map(),
      notificationSeq: initial?.notificationSeq ?? 0,
      auditLogs: initial?.auditLogs ?? new Map(),
      securityEvents: initial?.securityEvents ?? new Map(),
    };
  }

  public async query<T extends QueryResultRow = QueryResultRow>(
    sql: string,
    values: readonly unknown[] = [],
  ): Promise<QueryResult<T>> {
    this.poolQueryCount += 1;
    const norm = normalizeSql(sql);
    this.queries.push({ source: 'pool', sql: norm, values: [...values] });
    return this.executeSql<T>(this.state, norm, values);
  }

  public async connect(): Promise<SqlTransactionClient> {
    this.txClientConnectCount += 1;
    const pool = this;
    let released = false;
    let inFlightQuery = false;

    return {
      async query<T extends QueryResultRow = QueryResultRow>(
        sql: string,
        values: readonly unknown[] = [],
      ): Promise<QueryResult<T>> {
        if (released) {
          throw new Error('Transaction client already released.');
        }
        if (inFlightQuery) {
          throw new Error(
            `Overlapping query detected on a single transaction client: ${normalizeSql(sql)}`,
          );
        }
        inFlightQuery = true;
        try {
          await Promise.resolve();
          pool.txQueryCount += 1;
          const norm = normalizeSql(sql);
          pool.queries.push({ source: 'tx_client', sql: norm, values: [...values] });

          if (norm === 'BEGIN') {
            pool.activeTxSnapshot = cloneState(pool.state);
            pool.savepoints.clear();
            return { command: 'BEGIN', oid: 0, fields: [], rows: [], rowCount: 0 };
          }
          if (norm === 'COMMIT') {
            pool.activeTxSnapshot = null;
            pool.savepoints.clear();
            return { command: 'COMMIT', oid: 0, fields: [], rows: [], rowCount: 0 };
          }
          if (norm === 'ROLLBACK') {
            if (pool.activeTxSnapshot) {
              pool.state = pool.activeTxSnapshot;
            }
            pool.activeTxSnapshot = null;
            pool.savepoints.clear();
            return { command: 'ROLLBACK', oid: 0, fields: [], rows: [], rowCount: 0 };
          }
          const spCreate = norm.match(/^SAVEPOINT ([a-zA-Z0-9_]+)$/);
          if (spCreate) {
            pool.savepoints.set(spCreate[1], cloneState(pool.state));
            return { command: 'SAVEPOINT', oid: 0, fields: [], rows: [], rowCount: 0 };
          }
          const spRelease = norm.match(/^RELEASE SAVEPOINT ([a-zA-Z0-9_]+)$/);
          if (spRelease) {
            pool.savepoints.delete(spRelease[1]);
            return { command: 'RELEASE', oid: 0, fields: [], rows: [], rowCount: 0 };
          }
          const spRollback = norm.match(/^ROLLBACK TO SAVEPOINT ([a-zA-Z0-9_]+)$/);
          if (spRollback) {
            const snap = pool.savepoints.get(spRollback[1]);
            if (snap) {
              pool.state = snap;
            }
            return { command: 'ROLLBACK', oid: 0, fields: [], rows: [], rowCount: 0 };
          }

          return pool.executeSql<T>(pool.state, norm, values);
        } finally {
          inFlightQuery = false;
        }
      },
      release(): void {
        released = true;
        pool.txClientReleaseCount += 1;
      },
    };
  }

  public async end(): Promise<void> {}

  private executeSql<T extends QueryResultRow>(
    state: HarnessState,
    sql: string,
    values: readonly unknown[],
  ): QueryResult<T> {
    const resultOf = (rows: unknown[], rowCount = rows.length): QueryResult<T> => ({
      command: 'SELECT',
      oid: 0,
      fields: [],
      rows: rows as T[],
      rowCount,
    });

    if (this.failOnSqlMatch) {
      const injected = this.failOnSqlMatch(sql);
      if (injected) {
        throw injected;
      }
    }

    const nowIso = new Date().toISOString();

    // --- sequences ---
    if (sql === 'SELECT nextval($1) AS next_val') {
      const seqName = String(values[0]);
      const current = this.sequences.get(seqName);
      if (current === undefined) {
        throw new Error(`Unknown sequence: ${seqName}`);
      }
      const next = current + 1;
      this.sequences.set(seqName, next);
      return resultOf([{ next_val: String(next) }]);
    }

    // --- analysts ---
    if (sql.includes('FROM analysts ORDER BY is_default_active DESC, display_order ASC, id ASC LIMIT 1')) {
      const rows = Array.from(state.analysts.values())
        .sort((a, b) => {
          if (a.is_default_active !== b.is_default_active) return a.is_default_active ? -1 : 1;
          return a.display_order - b.display_order || a.id.localeCompare(b.id);
        })
        .slice(0, 1)
        .map((r) => structuredClone(r));
      return resultOf(rows);
    }
    if (sql.includes('FROM analysts ORDER BY display_order ASC, id ASC')) {
      const rows = Array.from(state.analysts.values())
        .sort((a, b) => a.display_order - b.display_order || a.id.localeCompare(b.id))
        .map((r) => structuredClone(r));
      return resultOf(rows);
    }

    // --- security_events (minimal for detection engine smoke check) ---
    if (sql.includes('FROM security_events')) {
      const rows = Array.from(state.securityEvents.values()).map((r) => structuredClone(r));
      return resultOf(rows);
    }

    // --- incidents ---
    if (sql.startsWith('INSERT INTO incidents (')) {
      const analystId = String(values[9]);
      if (!state.analysts.has(analystId)) {
        throw createPgError(
          `fk_incidents_assigned_analyst violation for "${analystId}"`,
          '23503',
          'fk_incidents_assigned_analyst',
        );
      }
      const id = String(values[0]);
      if (state.incidents.has(id)) {
        throw createPgError(`duplicate incident "${id}"`, '23505', 'incidents_pkey');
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
        resolved_at: values[12] !== null ? String(values[12]) : null,
        closed_at: values[13] !== null ? String(values[13]) : null,
        resolution_summary: values[14] !== null ? String(values[14]) : null,
        affected_assets: [...(values[15] as string[])],
        affected_accounts: [...(values[16] as string[])],
        related_event_ids: [...(values[17] as string[])],
        indicator_ids: [...(values[18] as string[])],
        linked_detection_ids: [...(values[19] as string[])],
        dataset_ids: [...(values[20] as string[])],
        import_ids: [...(values[21] as string[])],
        dataset_meta: values[22] !== null ? JSON.parse(String(values[22])) : null,
        risk_score: Number(values[23]),
        sla_minutes_remaining: Number(values[24]),
      };
      state.incidents.set(id, row);
      return resultOf([structuredClone(row)]);
    }

    if (
      sql.includes('FROM incidents WHERE id = $1 LIMIT 1') ||
      sql.includes('FROM incidents WHERE id = $1 FOR UPDATE')
    ) {
      const row = state.incidents.get(String(values[0]));
      return resultOf(row ? [structuredClone(row)] : []);
    }

    if (sql.includes('FROM incidents') && sql.includes('ORDER BY created_seq DESC, id DESC')) {
      let rows = Array.from(state.incidents.values());
      const whereMatch = sql.match(/WHERE (.+) ORDER BY/);
      if (whereMatch) {
        const clauses = whereMatch[1].split(' AND ');
        for (const clause of clauses) {
          const trimmed = clause.trim();
          const eqMatch = trimmed.match(/^([a-z_]+) = \$(\d+)$/);
          if (eqMatch) {
            const col = eqMatch[1] as keyof IncidentRow;
            const val = values[Number(eqMatch[2]) - 1];
            rows = rows.filter((r) => r[col] === val);
            continue;
          }
          const arrMatch = trimmed.match(/^([a-z_]+) @> ARRAY\[\$(\d+)\]::text\[\]$/);
          if (arrMatch) {
            const col = arrMatch[1] as 'dataset_ids' | 'import_ids';
            const val = String(values[Number(arrMatch[2]) - 1]);
            rows = rows.filter((r) => r[col].includes(val));
            continue;
          }
          const searchMatch = trimmed.match(/ILIKE \$(\d+) ESCAPE/);
          if (searchMatch) {
            const rx = likeToRegex(String(values[Number(searchMatch[1]) - 1]));
            rows = rows.filter(
              (r) =>
                rx.test(r.id) ||
                rx.test(r.title) ||
                rx.test(r.description) ||
                rx.test(r.category) ||
                rx.test(r.affected_assets.join(' ')) ||
                rx.test(r.affected_accounts.join(' ')) ||
                rx.test(r.linked_detection_ids.join(' ')),
            );
            continue;
          }
          throw new Error(`Unhandled incident WHERE clause in mock: ${trimmed}`);
        }
      }
      rows.sort((a, b) => b.created_seq - a.created_seq || b.id.localeCompare(a.id));
      return resultOf(rows.map((r) => structuredClone(r)));
    }

    if (sql.startsWith('UPDATE incidents SET ')) {
      const m = sql.match(/^UPDATE incidents SET (.+) WHERE id = \$(\d+) RETURNING /);
      if (!m) throw new Error(`Unrecognized UPDATE incidents SQL: ${sql}`);
      const id = String(values[Number(m[2]) - 1]);
      const row = state.incidents.get(id);
      if (!row) return resultOf([]);

      for (const assign of parseSetAssignments(m[1])) {
        const am = assign.match(/^([a-z_]+) = \$(\d+)(?:::[a-z\[\]]+)?$/);
        if (!am) throw new Error(`Unrecognized assignment in UPDATE incidents: ${assign}`);
        const col = am[1];
        const raw = values[Number(am[2]) - 1];
        if (col === 'assigned_analyst_id' && !state.analysts.has(String(raw))) {
          throw createPgError('fk_incidents_assigned_analyst violation', '23503', 'fk_incidents_assigned_analyst');
        }
        if (col === 'dataset_meta') {
          row.dataset_meta = raw !== null ? JSON.parse(String(raw)) : null;
        } else if (Array.isArray(raw)) {
          (row as unknown as Record<string, unknown>)[col] = [...raw];
        } else {
          (row as unknown as Record<string, unknown>)[col] = raw;
        }
      }
      return resultOf([structuredClone(row)]);
    }

    // --- investigations ---
    if (sql.startsWith('INSERT INTO investigations (')) {
      const id = String(values[0]);
      const incidentId = String(values[1]);
      const analystId = String(values[3]);
      if (!state.incidents.has(incidentId)) {
        throw createPgError(`fk_investigations_incident violation for "${incidentId}"`, '23503', 'fk_investigations_incident');
      }
      if (!state.analysts.has(analystId)) {
        throw createPgError(`fk_investigations_lead_analyst violation for "${analystId}"`, '23503', 'fk_investigations_lead_analyst');
      }
      if (state.investigations.has(id)) {
        throw createPgError(`duplicate investigation "${id}"`, '23505', 'investigations_pkey');
      }
      for (const inv of state.investigations.values()) {
        if (inv.incident_id === incidentId) {
          throw createPgError(`duplicate incident_id "${incidentId}"`, '23505', 'uq_investigations_incident_id');
        }
      }
      const row: InvestigationRow = {
        id,
        incident_id: incidentId,
        title: String(values[2]),
        lead_analyst_id: analystId,
        status: String(values[4]),
        origin: String(values[5]),
        is_simulated: Boolean(values[6]),
        started_at: String(values[7]),
        updated_at: String(values[8]),
        hypothesis: String(values[9]),
        findings: JSON.parse(String(values[10])),
        evidence_artifacts: JSON.parse(String(values[11])),
      };
      state.investigations.set(id, row);
      return resultOf([structuredClone(row)]);
    }

    if (sql.includes('FROM investigations ORDER BY updated_at DESC, id DESC')) {
      const rows = Array.from(state.investigations.values())
        .sort((a, b) => Date.parse(b.updated_at) - Date.parse(a.updated_at) || b.id.localeCompare(a.id))
        .map((r) => structuredClone(r));
      return resultOf(rows);
    }

    if (sql.includes('FROM investigations WHERE id = $1 LIMIT 1')) {
      const row = state.investigations.get(String(values[0]));
      return resultOf(row ? [structuredClone(row)] : []);
    }

    if (
      sql.includes('FROM investigations WHERE incident_id = $1 LIMIT 1') ||
      sql.includes('FROM investigations WHERE incident_id = $1 FOR UPDATE')
    ) {
      const target = String(values[0]);
      const row = Array.from(state.investigations.values()).find((r) => r.incident_id === target);
      return resultOf(row ? [structuredClone(row)] : []);
    }

    if (sql.startsWith('UPDATE investigations SET ')) {
      const m = sql.match(/^UPDATE investigations SET (.+) WHERE id = \$(\d+)$/);
      if (!m) throw new Error(`Unrecognized UPDATE investigations SQL: ${sql}`);
      const id = String(values[Number(m[2]) - 1]);
      const row = state.investigations.get(id);
      if (!row) return resultOf([], 0);
      for (const assign of parseSetAssignments(m[1])) {
        const am = assign.match(/^([a-z_]+) = \$(\d+)(?:::[a-z]+)?$/);
        if (!am) throw new Error(`Unrecognized assignment in UPDATE investigations: ${assign}`);
        const col = am[1];
        const raw = values[Number(am[2]) - 1];
        if (col === 'findings' || col === 'evidence_artifacts') {
          (row as unknown as Record<string, unknown>)[col] = JSON.parse(String(raw));
        } else {
          (row as unknown as Record<string, unknown>)[col] = raw;
        }
      }
      return resultOf([], 1);
    }

    // --- investigation_notes (append-only + composite FK) ---
    if (sql.includes('FROM investigation_notes WHERE investigation_id = ANY($1::text[])')) {
      const ids = new Set(values[0] as string[]);
      const rows = Array.from(state.notes.values())
        .filter((r) => ids.has(r.investigation_id))
        .sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at) || a.id.localeCompare(b.id))
        .map((r) => structuredClone(r));
      return resultOf(rows);
    }

    if (sql.startsWith('INSERT INTO investigation_notes (')) {
      const id = String(values[0]);
      const invId = String(values[1]);
      const incId = String(values[2]);
      const inv = state.investigations.get(invId);
      if (!inv || inv.incident_id !== incId) {
        throw createPgError(
          `fk_investigation_notes_investigation_incident violation (${invId}, ${incId})`,
          '23503',
          'fk_investigation_notes_investigation_incident',
        );
      }
      if (state.notes.has(id)) {
        throw createPgError(`duplicate note "${id}"`, '23505', 'investigation_notes_pkey');
      }
      const row: NoteRow = {
        id,
        investigation_id: invId,
        incident_id: incId,
        author_id: String(values[3]),
        author_name: String(values[4]),
        created_at: String(values[5]),
        note_type: String(values[6]),
        content: String(values[7]),
      };
      state.notes.set(id, row);
      return resultOf([], 1);
    }

    // --- investigation_tasks (mutable + composite FK + analyst FK) ---
    if (sql.includes('FROM investigation_tasks WHERE investigation_id = ANY($1::text[])')) {
      const ids = new Set(values[0] as string[]);
      const rows = Array.from(state.tasks.values())
        .filter((r) => ids.has(r.investigation_id))
        .sort((a, b) => Date.parse(a.created_at) - Date.parse(b.created_at) || a.id.localeCompare(b.id))
        .map((r) => structuredClone(r));
      return resultOf(rows);
    }

    if (sql.startsWith('INSERT INTO investigation_tasks (')) {
      const id = String(values[0]);
      const invId = String(values[1]);
      const incId = String(values[2]);
      const assignedAnalystId = String(values[5]);
      const inv = state.investigations.get(invId);
      if (!inv || inv.incident_id !== incId) {
        throw createPgError(
          `fk_investigation_tasks_investigation_incident violation (${invId}, ${incId})`,
          '23503',
          'fk_investigation_tasks_investigation_incident',
        );
      }
      if (!state.analysts.has(assignedAnalystId)) {
        throw createPgError(`fk_investigation_tasks_assigned_analyst violation`, '23503', 'fk_investigation_tasks_assigned_analyst');
      }
      if (state.tasks.has(id)) {
        throw createPgError(`duplicate task "${id}"`, '23505', 'investigation_tasks_pkey');
      }
      const row: TaskRow = {
        id,
        investigation_id: invId,
        incident_id: incId,
        title: String(values[3]),
        description: String(values[4]),
        assigned_analyst_id: assignedAnalystId,
        priority: String(values[6]),
        status: String(values[7]),
        created_at: String(values[8]),
        updated_at: String(values[9]),
        completed_at: values[10] !== null ? String(values[10]) : null,
        created_by_analyst_id: String(values[11]),
      };
      state.tasks.set(id, row);
      return resultOf([], 1);
    }

    if (sql.startsWith('UPDATE investigation_tasks SET ')) {
      const id = String(values[0]);
      const invId = String(values[1]);
      const incId = String(values[2]);
      const existing = state.tasks.get(id);
      if (!existing || existing.investigation_id !== invId || existing.incident_id !== incId) {
        return resultOf([], 0);
      }
      const assignedAnalystId = String(values[5]);
      if (!state.analysts.has(assignedAnalystId)) {
        throw createPgError(`fk_investigation_tasks_assigned_analyst violation`, '23503', 'fk_investigation_tasks_assigned_analyst');
      }
      existing.title = String(values[3]);
      existing.description = String(values[4]);
      existing.assigned_analyst_id = assignedAnalystId;
      existing.priority = String(values[6]);
      existing.status = String(values[7]);
      existing.updated_at = String(values[8]);
      existing.completed_at = values[9] !== null ? String(values[9]) : null;
      return resultOf([], 1);
    }

    // --- investigation_timeline_entries (append-only) ---
    if (sql.includes('FROM investigation_timeline_entries WHERE investigation_id = ANY($1::text[])')) {
      const ids = new Set(values[0] as string[]);
      const rows = Array.from(state.timeline.values())
        .filter((r) => ids.has(r.investigation_id))
        .sort(
          (a, b) =>
            Date.parse(a.event_timestamp) - Date.parse(b.event_timestamp) ||
            a.created_seq - b.created_seq,
        )
        .map((r) => structuredClone(r));
      return resultOf(rows);
    }

    if (sql.startsWith('INSERT INTO investigation_timeline_entries (')) {
      const id = String(values[0]);
      const invId = String(values[1]);
      if (!state.investigations.has(invId)) {
        throw createPgError(`fk_investigation_timeline_investigation violation`, '23503', 'fk_investigation_timeline_investigation');
      }
      if (state.timeline.has(id)) {
        throw createPgError(`duplicate timeline entry "${id}"`, '23505', 'investigation_timeline_entries_pkey');
      }
      state.timelineSeq += 1;
      state.timeline.set(id, {
        id,
        investigation_id: invId,
        created_seq: state.timelineSeq,
        event_timestamp: String(values[2]),
        author_id: String(values[3]),
        author_name: String(values[4]),
        event_type: values[5] !== null ? String(values[5]) : null,
        summary: String(values[6]),
      });
      return resultOf([], 1);
    }

    // --- investigation_workflow_steps ---
    if (sql.includes('FROM investigation_workflow_steps WHERE investigation_id = ANY($1::text[])')) {
      const ids = new Set(values[0] as string[]);
      const rows = Array.from(state.workflowSteps.values())
        .filter((r) => ids.has(r.investigation_id))
        .sort((a, b) => a.step_order - b.step_order || a.phase.localeCompare(b.phase))
        .map((r) => structuredClone(r));
      return resultOf(rows);
    }

    if (sql.startsWith('INSERT INTO investigation_workflow_steps (')) {
      const invId = String(values[0]);
      const phase = String(values[1]);
      if (!state.investigations.has(invId)) {
        throw createPgError(`fk_investigation_workflow_investigation violation`, '23503', 'fk_investigation_workflow_investigation');
      }
      const key = `${invId}:${phase}`;
      state.workflowSteps.set(key, {
        investigation_id: invId,
        phase,
        step_order: Number(values[2]),
        title: String(values[3]),
        recommendation: String(values[4]),
        decision_status: String(values[5]),
        decision_note: values[6] !== null ? String(values[6]) : null,
        decided_by_analyst_id: values[7] !== null ? String(values[7]) : null,
        decided_by_analyst_name: values[8] !== null ? String(values[8]) : null,
        decided_at: values[9] !== null ? String(values[9]) : null,
        is_simulated_decision: Boolean(values[10]),
      });
      return resultOf([], 1);
    }

    // --- detection_rule_configs & detection_alert_overrides ---
    if (sql.includes('FROM detection_rule_configs ORDER BY rule_id ASC')) {
      return resultOf(Array.from(state.ruleConfigs.values()).map((r) => structuredClone(r)));
    }
    if (sql.includes('FROM detection_alert_overrides ORDER BY detection_id ASC')) {
      return resultOf(Array.from(state.alertOverrides.values()).map((r) => structuredClone(r)));
    }
    if (sql.includes('FROM detection_alert_overrides WHERE detection_id = $1 LIMIT 1')) {
      const row = state.alertOverrides.get(String(values[0]));
      return resultOf(row ? [structuredClone(row)] : []);
    }
    if (sql.startsWith('INSERT INTO detection_alert_overrides (detection_id, linked_incident_id, updated_at)')) {
      const detId = String(values[0]);
      const incId = String(values[1]);
      if (!state.incidents.has(incId)) {
        throw createPgError(
          `fk_detection_alert_overrides_incident violation for "${incId}"`,
          '23503',
          'fk_detection_alert_overrides_incident',
        );
      }
      const existing = state.alertOverrides.get(detId);
      const next: AlertOverrideRow = {
        detection_id: detId,
        status: existing ? existing.status : null,
        linked_incident_id: incId,
        updated_at: nowIso,
      };
      state.alertOverrides.set(detId, next);
      return resultOf([structuredClone(next)]);
    }
    if (sql.startsWith('INSERT INTO detection_alert_overrides (detection_id, status, updated_at)')) {
      const detId = String(values[0]);
      const status = String(values[1]);
      const existing = state.alertOverrides.get(detId);
      const next: AlertOverrideRow = {
        detection_id: detId,
        status,
        linked_incident_id: existing ? existing.linked_incident_id : null,
        updated_at: nowIso,
      };
      state.alertOverrides.set(detId, next);
      return resultOf([structuredClone(next)]);
    }

    // --- notifications ---
    if (sql.startsWith('INSERT INTO notifications (')) {
      state.notificationSeq += 1;
      const row: NotificationRow = {
        id: String(values[0]),
        created_seq: state.notificationSeq,
        title: String(values[1]),
        message: String(values[2]),
        severity: String(values[3]),
        event_timestamp: String(values[4]),
        read: Boolean(values[5]),
        module_id: String(values[6]),
        origin: String(values[7]),
        is_simulated: Boolean(values[8]),
      };
      state.notifications.set(row.id, row);
      return resultOf([structuredClone(row)]);
    }

    // --- audit_logs ---
    if (sql.startsWith('INSERT INTO audit_logs (')) {
      const row: AuditLogRow = {
        id: String(values[0]),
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
      state.auditLogs.set(row.id, row);
      return resultOf([structuredClone(row)]);
    }
    if (sql.includes('FROM audit_logs')) {
      return resultOf(Array.from(state.auditLogs.values()).map((r) => structuredClone(r)));
    }
    if (sql.includes('FROM threat_indicators')) {
      return resultOf([]);
    }
    if (sql.includes('FROM sandbox_investigations')) {
      return resultOf([]);
    }

    throw new Error(`Unhandled SQL in Stage74cMockPool: ${sql}`);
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
    description: `Simulated security incident ${id}`,
    origin: 'SIMULATED',
    isSimulated: true,
    severity: 'high',
    priority: 'p2',
    category: 'credential_attack',
    status: 'new',
    assignedAnalystId: 'analyst-elena-vance',
    createdAt: '2026-02-01T10:00:00.000Z',
    updatedAt: '2026-02-01T10:00:00.000Z',
    resolvedAt: null,
    closedAt: null,
    resolutionSummary: null,
    affectedAssets: ['auth-gw-01'],
    affectedAccounts: ['svc-deploy'],
    relatedEventIds: ['EVT-100'],
    indicatorIds: [],
    linkedDetectionIds: [],
    riskScore: 78,
    slaMinutesRemaining: 120,
    ...overrides,
  };
}

function makeFullWorkflow(): ResponseWorkflowItem[] {
  const phases = Object.keys(WORKFLOW_PHASE_ORDER) as ResponseWorkflowPhase[];
  return phases.map((phase) => ({
    phase,
    title: `Phase: ${phase}`,
    recommendation: `Recommended action for ${phase}`,
    decisionStatus: 'pending',
    decisionNote: null,
    decidedByAnalystId: null,
    decidedByAnalystName: null,
    decidedAt: null,
    isSimulatedDecision: true,
  }));
}

function makeInvestigation(id: string, incidentId: string, overrides: Partial<Investigation> = {}): Investigation {
  return {
    id,
    incidentId,
    title: `Dossier for ${incidentId}`,
    leadAnalystId: 'analyst-elena-vance',
    status: 'active',
    origin: 'SIMULATED',
    isSimulated: true,
    startedAt: '2026-02-01T10:00:00.000Z',
    updatedAt: '2026-02-01T10:05:00.000Z',
    hypothesis: 'Credential stuffing against SSH gateway.',
    findings: ['Repeated failed logins from external IP'],
    evidenceArtifacts: ['EVT-100'],
    notes: [
      {
        id: `${id}-NOTE-1`,
        incidentId,
        authorId: 'analyst-elena-vance',
        authorName: 'Elena Vance',
        createdAt: '2026-02-01T10:01:00.000Z',
        noteType: 'observation',
        content: 'Initial triage note.',
      },
    ],
    tasks: [
      {
        id: `${id}-TASK-1`,
        incidentId,
        title: 'Block offending IP',
        description: 'Apply edge ACL rule.',
        assignedAnalystId: 'analyst-elena-vance',
        priority: 'high',
        status: 'pending',
        createdAt: '2026-02-01T10:02:00.000Z',
        updatedAt: '2026-02-01T10:02:00.000Z',
        completedAt: null,
        createdByAnalystId: 'analyst-elena-vance',
      },
    ],
    timelineEntries: [
      {
        id: `${id}-TL-1`,
        timestamp: '2026-02-01T10:00:00.000Z',
        authorId: 'analyst-elena-vance',
        authorName: 'Elena Vance',
        eventType: 'incident_created',
        summary: `Initialized dossier ${id}.`,
      },
    ],
    responseWorkflow: makeFullWorkflow(),
    ...overrides,
  };
}

function makeBruteForceEvents(): SecurityEventRow[] {
  const rows: SecurityEventRow[] = [];
  const clusters = [
    { prefix: 'PUB-EVT-A', sourceIp: '203.0.113.45', username: 'admin', offsetMinutes: 0, lineOffset: 0 },
    { prefix: 'PUB-EVT-B', sourceIp: '203.0.113.46', username: 'operator', offsetMinutes: 15, lineOffset: 6 },
  ];
  for (const cluster of clusters) {
    for (let i = 0; i < 6; i += 1) {
      const rawLine = `Failed password for invalid user ${cluster.username} from ${cluster.sourceIp} port ${40000 + i} ssh2`;
      rows.push({
        id: `${cluster.prefix}-${i + 1}`,
        event_timestamp: new Date(
          Date.parse('2026-02-05T10:00:00.000Z') +
            cluster.offsetMinutes * 60_000 +
            i * 10_000,
        ).toISOString(),
        source_ip: cluster.sourceIp,
        destination_ip: '10.0.1.10',
        source_port: 40000 + i,
        destination_port: 22,
        host: 'ssh-bastion-01',
        sensor_id: 'dataset-import-openssh',
        protocol: 'SSH',
        category: 'authentication',
        severity: 'high',
        origin: 'PUBLIC_DATASET',
        is_simulated: false,
        status: 'open',
        event_type: 'ssh_failed_login',
        summary: rawLine,
        raw_payload_summary: rawLine,
        disposition: 'logged',
        detection_result: 'auth_failed',
        direction: 'inbound',
        mitre_tactic: 'Credential Access',
        mitre_technique: 'T1110.001',
        actor_username: cluster.username,
        auth_outcome: 'failed',
        dataset_id: 'loghub-openssh',
        import_id: 'DS-IMP-000001',
        content_fingerprint: `fp-${cluster.prefix}-${i}`,
        content_occurrence_fingerprint: `occ-${cluster.prefix}-${i}`,
        dataset_meta: {
          datasetId: 'loghub-openssh',
          datasetName: 'Loghub OpenSSH',
          importId: 'DS-IMP-000001',
          sourceIdentifier: 'openssh.log',
          sourceLineNumber: cluster.lineOffset + i + 1,
          isHistorical: true,
          timestampYearInferred: false,
          contentFingerprint: `fp-${cluster.prefix}-${i}`,
          contentOccurrenceFingerprint: `occ-${cluster.prefix}-${i}`,
        },
      });
    }
  }
  return rows;
}

function createBasePool(): Stage74cMockPool {
  return new Stage74cMockPool({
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

  // Test 1: Incident CRUD, filtering (including GIN dataset/import & escaped search), provenance, and partial update safety
  await test('PostgresIncidentRepository supports CRUD, filtering, dataset_meta sync, and field-scoped updates', async () => {
    const pool = createBasePool();
    const repo = new PostgresIncidentRepository(pool);

    const inc1 = makeIncident('SIM-INC-101', {
      title: 'Credential attack 100%_match',
      origin: 'SIMULATED',
      isSimulated: true,
      severity: 'critical',
      priority: 'p1',
      status: 'open',
    });
    const inc2 = makeIncident('PUB-INC-102', {
      title: 'Imported SSH brute force',
      origin: 'PUBLIC_DATASET',
      isSimulated: false,
      severity: 'high',
      priority: 'p2',
      status: 'investigating',
      assignedAnalystId: 'analyst-marcus-chen',
      datasetMeta: {
        datasetIds: ['loghub-openssh'],
        datasetNames: ['Loghub OpenSSH'],
        importIds: ['DS-IMP-000001'],
        isHistorical: true,
        timestampYearInferred: false,
        historicalDisclosure: 'Historical public dataset sample.',
      },
    });

    await repo.create(inc1);
    await repo.create(inc2);

    // Newest-first ordering (created_seq DESC).
    const all = await repo.findAll();
    assert.deepEqual(all.map((i) => i.id), ['PUB-INC-102', 'SIM-INC-101']);
    assert.equal(all[0].origin, 'PUBLIC_DATASET');
    assert.equal(all[0].isSimulated, false);
    assert.equal('datasetMeta' in all[1], false);

    // Filter parity: datasetId, importId, origin, analyst, and LIKE-escaped search.
    const byDataset = await repo.findAll({ datasetId: 'loghub-openssh', importId: 'DS-IMP-000001' });
    assert.deepEqual(byDataset.map((i) => i.id), ['PUB-INC-102']);
    const byEscaped = await repo.findAll({ search: '100%_match' });
    assert.deepEqual(byEscaped.map((i) => i.id), ['SIM-INC-101']);
    const byAnalyst = await repo.findAll({ assignedAnalystId: 'analyst-marcus-chen' });
    assert.deepEqual(byAnalyst.map((i) => i.id), ['PUB-INC-102']);

    // Partial update must NOT clobber sibling fields or dataset_meta.
    const updated = await repo.update('PUB-INC-102', {
      status: 'resolved',
      resolvedAt: '2026-02-02T12:00:00.000Z',
    });
    assert.equal(updated?.status, 'resolved');
    assert.equal(updated?.title, 'Imported SSH brute force');
    assert.equal(updated?.datasetMeta?.datasetIds[0], 'loghub-openssh');

    // Clearing datasetMeta also clears synced dataset_ids and import_ids.
    const cleared = await repo.update('PUB-INC-102', { datasetMeta: undefined });
    assert.equal('datasetMeta' in (cleared ?? {}), false);
    assert.equal((await repo.findAll({ datasetId: 'loghub-openssh' })).length, 0);

    // Empty patch returns current row safely; missing ID returns null.
    const noop = await repo.update('SIM-INC-101', {});
    assert.equal(noop?.id, 'SIM-INC-101');
    assert.equal(await repo.update('INC-MISSING', { status: 'closed' }), null);

    // Invalid analyst FK propagates 23503.
    await assert.rejects(
      () => repo.create(makeIncident('INC-BAD-FK', { assignedAnalystId: 'analyst-ghost' })),
      (err: unknown) => (err as { code?: string }).code === '23503',
    );

    allQueries.push(...pool.queries);
  });

  // Test 2: Investigation CRUD, all 7 workflow phases, batched non-N+1 hydration, append-only notes/timeline, mutable tasks
  await test('PostgresInvestigationRepository hydrates batched without N+1 and preserves all 7 workflow phases', async () => {
    const pool = createBasePool();
    const incRepo = new PostgresIncidentRepository(pool);
    const invRepo = new PostgresInvestigationRepository(pool);

    await incRepo.create(makeIncident('SIM-INC-1'));
    await incRepo.create(makeIncident('SIM-INC-2'));

    const inv1 = makeInvestigation('SIM-INV-1', 'SIM-INC-1', { updatedAt: '2026-02-01T10:05:00.000Z' });
    const inv2 = makeInvestigation('SIM-INV-2', 'SIM-INC-2', { updatedAt: '2026-02-01T11:05:00.000Z' });
    await invRepo.create(inv1);
    await invRepo.create(inv2);

    // Verify findAll() uses exactly 5 batched queries (1 parent + 4 ANY($1::text[]) child queries).
    const beforeCount = pool.poolQueryCount;
    const listed = await invRepo.findAll();
    const hydrationQueries = pool.poolQueryCount - beforeCount;
    assert.equal(hydrationQueries, 5, `Expected 5 batched queries (zero N+1), got ${hydrationQueries}`);
    assert.deepEqual(listed.map((i) => i.id), ['SIM-INV-2', 'SIM-INV-1']);
    assert.equal(listed[0].responseWorkflow.length, 7);
    assert.deepEqual(
      listed[0].responseWorkflow.map((s) => s.phase),
      [
        'initial_triage',
        'evidence_collection',
        'scope_assessment',
        'containment_planning',
        'eradication_planning',
        'recovery',
        'final_review',
      ],
    );

    // Update: add note, update task, add new task, prepend timeline entry (matching sandbox link pattern), decide workflow phase.
    const existing = await invRepo.findByIncidentId('SIM-INC-1');
    assert.ok(existing);
    const nextWorkflow = existing.responseWorkflow.map((s) =>
      s.phase === 'initial_triage'
        ? {
            ...s,
            decisionStatus: 'completed' as const,
            decisionNote: 'Confirmed malicious source IP.',
            decidedByAnalystId: 'analyst-elena-vance',
            decidedByAnalystName: 'Elena Vance',
            decidedAt: '2026-02-01T12:00:00.000Z',
          }
        : s,
    );
    const updated = await invRepo.update(existing.id, {
      updatedAt: '2026-02-01T12:00:00.000Z',
      findings: [...existing.findings, 'Confirmed SSH brute force'],
      notes: [
        ...existing.notes,
        {
          id: 'SIM-INV-1-NOTE-2',
          incidentId: 'SIM-INC-1',
          authorId: 'analyst-elena-vance',
          authorName: 'Elena Vance',
          createdAt: '2026-02-01T12:00:00.000Z',
          noteType: 'finding',
          content: 'Verified against firewall telemetry.',
        },
      ],
      tasks: [
        {
          ...existing.tasks[0],
          status: 'completed',
          updatedAt: '2026-02-01T12:00:00.000Z',
          completedAt: '2026-02-01T12:00:00.000Z',
        },
        {
          id: 'SIM-INV-1-TASK-2',
          incidentId: 'SIM-INC-1',
          title: 'Rotate SSH keys',
          description: 'Rotate bastion deploy keys.',
          assignedAnalystId: 'analyst-marcus-chen',
          priority: 'medium',
          status: 'pending',
          createdAt: '2026-02-01T12:00:00.000Z',
          updatedAt: '2026-02-01T12:00:00.000Z',
          completedAt: null,
          createdByAnalystId: 'analyst-elena-vance',
        },
      ],
      // Prepend entry to match SentinelService.linkSandboxInvestigationToIncident pattern.
      timelineEntries: [
        {
          id: 'SIM-INV-1-TL-2',
          timestamp: '2026-02-01T12:00:00.000Z',
          authorId: 'analyst-elena-vance',
          authorName: 'Elena Vance',
          eventType: 'response_decision',
          summary: 'Completed initial triage.',
        },
        ...existing.timelineEntries,
      ],
      responseWorkflow: nextWorkflow,
    });

    assert.ok(updated);
    assert.equal(updated.notes.length, 2);
    assert.equal(updated.tasks.length, 2);
    assert.equal(updated.tasks[0].status, 'completed');
    assert.equal(updated.tasks[1].assignedAnalystId, 'analyst-marcus-chen');
    assert.deepEqual(
      updated.timelineEntries.map((t) => t.id),
      ['SIM-INV-1-TL-1', 'SIM-INV-1-TL-2'],
    );
    assert.equal(updated.responseWorkflow[0].decisionStatus, 'completed');
    assert.equal(updated.responseWorkflow[1].decisionStatus, 'pending');

    allQueries.push(...pool.queries);
  });

  // Test 3: Composite FK / cross-incident ownership checks and duplicate-child protection
  await test('Enforces composite incident/investigation ownership for notes, tasks, and reparenting', async () => {
    const pool = createBasePool();
    const incRepo = new PostgresIncidentRepository(pool);
    const invRepo = new PostgresInvestigationRepository(pool);

    await incRepo.create(makeIncident('INC-A'));
    await incRepo.create(makeIncident('INC-B'));
    await invRepo.create(makeInvestigation('INV-A', 'INC-A'));

    // Note with mismatched incidentId rejected on create().
    await assert.rejects(
      () =>
        invRepo.create(
          makeInvestigation('INV-B', 'INC-B', {
            notes: [
              {
                id: 'NOTE-CROSS',
                incidentId: 'INC-A',
                authorId: 'analyst-elena-vance',
                authorName: 'Elena Vance',
                createdAt: '2026-02-01T10:00:00.000Z',
                noteType: 'observation',
                content: 'Cross-incident mismatch',
              },
            ],
          }),
        ),
      /incidentId "INC-A" does not match/,
    );

    // Task with mismatched incidentId rejected on update().
    await assert.rejects(
      () =>
        invRepo.update('INV-A', {
          tasks: [
            {
              id: 'TASK-CROSS',
              incidentId: 'INC-B',
              title: 'Wrong incident task',
              description: '',
              assignedAnalystId: 'analyst-elena-vance',
              priority: 'low',
              status: 'pending',
              createdAt: '2026-02-01T10:00:00.000Z',
              updatedAt: '2026-02-01T10:00:00.000Z',
              completedAt: null,
              createdByAnalystId: 'analyst-elena-vance',
            },
          ],
        }),
      /incidentId "INC-B" does not match/,
    );

    // Reparenting investigation incidentId rejected.
    await assert.rejects(
      () => invRepo.update('INV-A', { incidentId: 'INC-B' }),
      /Cannot reassign investigation/,
    );

    // Missing parent incident FK violation 23503 propagates.
    await assert.rejects(
      () => invRepo.create(makeInvestigation('INV-ORPHAN', 'INC-NONEXISTENT')),
      (err: unknown) => (err as { code?: string }).code === '23503',
    );

    // Duplicate note ID across investigations raises 23505 (never swallowed).
    await invRepo.create(makeInvestigation('INV-B-VALID', 'INC-B'));
    await assert.rejects(
      () =>
        invRepo.update('INV-B-VALID', {
          notes: [
            {
              id: 'INV-A-NOTE-1',
              incidentId: 'INC-B',
              authorId: 'analyst-elena-vance',
              authorName: 'Elena Vance',
              createdAt: '2026-02-01T10:00:00.000Z',
              noteType: 'observation',
              content: 'Duplicate ID across dossiers',
            },
          ],
        }),
      (err: unknown) => (err as { code?: string }).code === '23505',
    );

    allQueries.push(...pool.queries);
  });

  // Test 4: Lazy investigation creation + detection-to-incident linking in ONE transaction + rollback safety
  await test('SentinelService lazily creates dossiers, links detections to new PG incidents atomically, and rolls back cleanly', async () => {
    const pool = createBasePool();
    for (const evt of makeBruteForceEvents()) {
      pool.state.securityEvents.set(evt.id, evt);
    }

    const store = new PostgresSentinelDataStore(pool);
    assert.equal(store.incidents instanceof PostgresIncidentRepository, true);
    assert.equal(store.investigations instanceof PostgresInvestigationRepository, true);

    const service = new SentinelService(
      store,
      new SecurityDetectionEngine(),
      new DatasetIngestionService(store),
    );

    // Lazy investigation creation: insert incident directly without dossier, then add a note.
    await store.incidents.create(makeIncident('SIM-INC-LAZY'));
    assert.equal(await store.investigations.findByIncidentId('SIM-INC-LAZY'), null);

    const detailAfterNote = await service.addInvestigationNote('SIM-INC-LAZY', {
      noteType: 'observation',
      content: 'Lazily initialized dossier in PostgreSQL.',
    });
    assert.equal(detailAfterNote.investigation.incidentId, 'SIM-INC-LAZY');
    assert.equal(detailAfterNote.investigation.responseWorkflow.length, 7);
    assert.equal(detailAfterNote.investigation.notes.length, 1);

    // End-to-end createIncidentFromDetection links newly created PG incident inside ONE transaction!
    const workspace = await service.getDetectionsWorkspace({ origin: 'PUBLIC_DATASET' });
    assert.ok(workspace.detections.length >= 1);
    const detection = workspace.detections[0];

    const created = await service.createIncidentFromDetection(detection.id, {
      title: 'Escalated OpenSSH Attack',
      severity: 'high',
      priority: 'p2',
    });

    assert.equal(created.incident.origin, 'PUBLIC_DATASET');
    assert.equal(created.incident.isSimulated, false);
    assert.equal(created.detail.detection.linkedIncidentId, created.incident.id);
    assert.equal(pool.state.incidents.has(created.incident.id), true);
    assert.equal(
      pool.state.alertOverrides.get(detection.id)?.linked_incident_id,
      created.incident.id,
    );
    assert.equal(
      Array.from(pool.state.investigations.values()).some(
        (inv) => inv.incident_id === created.incident.id,
      ),
      true,
    );

    // Atomic rollback: inject failure on notification insert during a second createIncidentFromDetection.
    const nextWorkspace = await service.getDetectionsWorkspace({ origin: 'PUBLIC_DATASET' });
    assert.ok(
      nextWorkspace.detections.length >= 2,
      'Expected two deterministic SSH brute-force detection clusters',
    );
    const unlinkedDetection = nextWorkspace.detections.find((d) => !d.linkedIncidentId);
    assert.ok(
      unlinkedDetection,
      'Second deterministic detection cluster must be unlinked so forced rollback always runs',
    );

    const incidentCountBefore = pool.state.incidents.size;
    const invCountBefore = pool.state.investigations.size;
    const overrideCountBefore = pool.state.alertOverrides.size;
    const auditCountBefore = pool.state.auditLogs.size;

    pool.failOnSqlMatch = (sql) =>
      sql.startsWith('INSERT INTO notifications (')
        ? new Error('injected notification failure')
        : null;

    await assert.rejects(
      () =>
        service.createIncidentFromDetection(unlinkedDetection.id, {
          title: 'Should Roll Back Completely',
        }),
      /injected notification failure/,
    );
    pool.failOnSqlMatch = null;

    assert.equal(pool.state.incidents.size, incidentCountBefore);
    assert.equal(pool.state.investigations.size, invCountBefore);
    assert.equal(pool.state.alertOverrides.size, overrideCountBefore);
    assert.equal(pool.state.auditLogs.size, auditCountBefore);

    // Explicit rollback check for linkDetectionToIncident with forced mid-tx failure.
    const incForLink = makeIncident('SIM-INC-ROLLBACK-LINK');
    await store.incidents.create(incForLink);
    const invCountBeforeLink = pool.state.investigations.size;
    pool.failOnSqlMatch = (sql) =>
      sql.startsWith('INSERT INTO audit_logs (')
        ? new Error('injected audit failure')
        : null;

    await assert.rejects(
      () => service.linkDetectionToIncident(detection.id, incForLink.id),
      /injected audit failure/,
    );
    pool.failOnSqlMatch = null;

    assert.equal(pool.state.investigations.size, invCountBeforeLink);
    assert.equal(
      pool.state.alertOverrides.get(detection.id)?.linked_incident_id,
      created.incident.id,
      'Original detection link must remain intact after rollback',
    );
    assert.equal(
      (pool.state.incidents.get(incForLink.id)?.linked_detection_ids ?? []).length,
      0,
      'Failed linkDetectionToIncident must leave zero surviving mutations on incident',
    );

    allQueries.push(...pool.queries);
  });

  // Test 5: Shared tx client propagation, single-client non-overlap, and nested SAVEPOINT rollback
  await test('Shared transaction client handles incidents, investigations, detection links, and nested SAVEPOINTs', async () => {
    const pool = createBasePool();
    const store = new PostgresSentinelDataStore(pool);

    await store.runInTransaction(async (tx) => {
      const inc = await tx.incidents.create(makeIncident('SIM-INC-TX'));
      const inv = await tx.investigations.create(makeInvestigation('SIM-INV-TX', inc.id));
      await tx.detectionConfig.upsertAlertIncidentLink('DET-TX-1', inc.id);

      // Hydrate inside transaction (sequential batched queries pass single-client overlap guard).
      const allInvs = await tx.investigations.findAll();
      assert.equal(allInvs.length, 1);

      // Nested savepoint failure rolls back ONLY the nested note.
      await assert.rejects(
        () =>
          tx.runInTransaction(async (nested) => {
            await nested.investigations.update(inv.id, {
              notes: [
                ...inv.notes,
                {
                  id: 'NOTE-SP-FAIL',
                  incidentId: inc.id,
                  authorId: 'analyst-elena-vance',
                  authorName: 'Elena Vance',
                  createdAt: '2026-02-01T13:00:00.000Z',
                  noteType: 'observation',
                  content: 'Must roll back with savepoint.',
                },
              ],
            });
            throw new Error('nested savepoint abort');
          }),
        /nested savepoint abort/,
      );
    });

    assert.equal(pool.poolQueryCount, 0, 'No direct pool queries allowed inside runInTransaction');
    assert.equal(pool.state.incidents.has('SIM-INC-TX'), true);
    assert.equal(pool.state.investigations.has('SIM-INV-TX'), true);
    assert.equal(pool.state.alertOverrides.get('DET-TX-1')?.linked_incident_id, 'SIM-INC-TX');
    assert.equal(pool.state.notes.has('NOTE-SP-FAIL'), false);
    assert.equal(pool.txClientConnectCount, 1);
    assert.equal(pool.txClientReleaseCount, 1);

    allQueries.push(...pool.queries);
  });

  // Test 6: Least-privilege SQL compliance (migration 0004)
  await test('All Stage 7.4C repository SQL adheres strictly to querytel_app least-privilege grants', async () => {
    const forbiddenSql = /\b(DELETE\s+FROM|TRUNCATE|CREATE\s+TABLE|ALTER\s+TABLE|DROP\s+TABLE|schema_migrations)\b/i;
    const forbiddenAppendOnlyUpdate = /\bUPDATE\s+(investigation_notes|investigation_timeline_entries)\b/i;

    for (const q of allQueries) {
      assert.equal(
        forbiddenSql.test(q.sql),
        false,
        `Forbidden privileged SQL executed by Stage 7.4C repo: ${q.sql}`,
      );
      assert.equal(
        forbiddenAppendOnlyUpdate.test(q.sql),
        false,
        `Forbidden UPDATE against append-only table: ${q.sql}`,
      );
    }
  });

  console.log(
    `\nStage 7.4C isolated mock-harness tests completed: ${passed}/${passed} passed (NOT live PostgreSQL integration tests).`,
  );
}

runTests().catch((err) => {
  console.error('Stage 7.4C repository tests failed:', err);
  process.exitCode = 1;
});
