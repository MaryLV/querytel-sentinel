/**
 * Stage 7.4B Isolated Unit & Mock-Harness Tests for PostgreSQL Repositories.
 *
 * NOTE: These tests run against an in-memory transactional PostgreSQL mock
 * harness (NO live Neon/PostgreSQL connection is opened, NO migrations are
 * executed, and NO secrets are read). They verify repository SQL structure,
 * parameter binding, ordering/filtering parity, partial-update atomicity,
 * transaction-client propagation, rollback/SAVEPOINT semantics, provenance
 * preservation, and least-privilege query compliance. Live PostgreSQL
 * integration tests against Neon must still be run separately where authorized.
 */

import assert from 'node:assert/strict';
import type { QueryResult, QueryResultRow } from 'pg';
import type {
  GeneratedReportPayload,
  NotificationItem,
  ReportHistoryEntry,
} from '../../src/shared/types/security.ts';
import type { SqlConnectionPool, SqlTransactionClient } from './client.ts';
import { PostgresAnalystRepository } from '../repositories/postgres/PostgresAnalystRepository.ts';
import { PostgresDetectionConfigRepository } from '../repositories/postgres/PostgresDetectionConfigRepository.ts';
import { PostgresNotificationRepository } from '../repositories/postgres/PostgresNotificationRepository.ts';
import { PostgresReportHistoryRepository } from '../repositories/postgres/PostgresReportHistoryRepository.ts';
import { PostgresRiskAssessmentRepository } from '../repositories/postgres/PostgresRiskAssessmentRepository.ts';
import { PostgresSentinelDataStore } from '../repositories/postgres/PostgresSentinelDataStore.ts';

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
  created_at: string;
}

interface RiskAssessmentRow {
  id: string;
  display_order: number;
  scope_name: string;
  asset_group: string;
  origin: string;
  is_simulated: boolean;
  assessed_at: string;
  overall_score: number;
  risk_tier: string;
  open_findings_count: number;
  top_vectors: unknown;
  recommendations: unknown;
  trend_direction: string;
}

interface RuleConfigRow {
  rule_id: string;
  enabled: boolean | null;
  threshold_config: Record<string, unknown> | null;
  updated_at: string;
}

interface AlertOverrideRow {
  detection_id: string;
  status: string | null;
  linked_incident_id: string | null;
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

interface ReportHistoryRow {
  id: string;
  report_type: string;
  title: string;
  reporting_period: string;
  applied_filters_summary: string;
  origin: string;
  is_simulated: boolean;
  generated_at: string;
  generated_by_analyst_id: string;
  generated_by_analyst_name: string;
  export_format: string;
  filename: string;
  record_count: number;
  snapshot: GeneratedReportPayload;
}

interface HarnessState {
  analysts: Map<string, AnalystRow>;
  riskAssessments: Map<string, RiskAssessmentRow>;
  incidents: Set<string>;
  ruleConfigs: Map<string, RuleConfigRow>;
  alertOverrides: Map<string, AlertOverrideRow>;
  notifications: Map<string, NotificationRow>;
  notificationSeq: number;
  reportHistory: Map<string, ReportHistoryRow>;
}

interface RecordedQuery {
  source: 'pool' | 'tx_client';
  sql: string;
  values: unknown[];
}

function cloneState(state: HarnessState): HarnessState {
  return {
    analysts: new Map(
      Array.from(state.analysts.entries(), ([k, v]) => [k, structuredClone(v)]),
    ),
    riskAssessments: new Map(
      Array.from(state.riskAssessments.entries(), ([k, v]) => [k, structuredClone(v)]),
    ),
    incidents: new Set(state.incidents),
    ruleConfigs: new Map(
      Array.from(state.ruleConfigs.entries(), ([k, v]) => [k, structuredClone(v)]),
    ),
    alertOverrides: new Map(
      Array.from(state.alertOverrides.entries(), ([k, v]) => [k, structuredClone(v)]),
    ),
    notifications: new Map(
      Array.from(state.notifications.entries(), ([k, v]) => [k, structuredClone(v)]),
    ),
    notificationSeq: state.notificationSeq,
    reportHistory: new Map(
      Array.from(state.reportHistory.entries(), ([k, v]) => [k, structuredClone(v)]),
    ),
  };
}

function createPgError(message: string, code: string, constraint?: string): Error & {
  code: string;
  constraint?: string;
} {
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

function projectReportMetadata(row: ReportHistoryRow): Omit<ReportHistoryRow, 'snapshot'> {
  const { snapshot: _omitted, ...metadata } = row;
  void _omitted;
  return structuredClone(metadata);
}

class Stage74bMockPool implements SqlConnectionPool {
  public state: HarnessState;
  public readonly queries: RecordedQuery[] = [];
  public ended = false;
  public txQueryCount = 0;
  public poolQueryCount = 0;
  public txClientConnectCount = 0;
  public txClientReleaseCount = 0;

  private activeTxSnapshot: HarnessState | null = null;
  private savepoints = new Map<string, HarnessState>();

  constructor(initial?: Partial<HarnessState>) {
    this.state = {
      analysts: initial?.analysts ?? new Map(),
      riskAssessments: initial?.riskAssessments ?? new Map(),
      incidents: initial?.incidents ?? new Set(),
      ruleConfigs: initial?.ruleConfigs ?? new Map(),
      alertOverrides: initial?.alertOverrides ?? new Map(),
      notifications: initial?.notifications ?? new Map(),
      notificationSeq: initial?.notificationSeq ?? 0,
      reportHistory: initial?.reportHistory ?? new Map(),
    };
  }

  public async query<T extends QueryResultRow = QueryResultRow>(
    sql: string,
    values: readonly unknown[] = [],
  ): Promise<QueryResult<T>> {
    this.poolQueryCount += 1;
    this.queries.push({ source: 'pool', sql: normalizeSql(sql), values: [...values] });
    return this.executeSql<T>(this.state, sql, values);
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
          // Yield a microtask so overlapping Promise.all() calls on the same tx client trip the guard.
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
            const snapshot = pool.savepoints.get(spRollback[1]);
            if (snapshot) {
              pool.state = snapshot;
            }
            return { command: 'ROLLBACK', oid: 0, fields: [], rows: [], rowCount: 0 };
          }

          return pool.executeSql<T>(pool.state, sql, values);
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

  public async end(): Promise<void> {
    this.ended = true;
  }

  private executeSql<T extends QueryResultRow>(
    state: HarnessState,
    rawSql: string,
    values: readonly unknown[],
  ): QueryResult<T> {
    const resultOf = (rows: unknown[], rowCount = rows.length): QueryResult<T> => ({
      command: 'SELECT',
      oid: 0,
      fields: [],
      rows: rows as T[],
      rowCount,
    });
    const sql = normalizeSql(rawSql);
    const nowIso = new Date().toISOString();

    // --- analysts ---
    if (sql.includes('FROM analysts ORDER BY display_order ASC, id ASC')) {
      const rows = Array.from(state.analysts.values())
        .sort((a, b) => a.display_order - b.display_order || a.id.localeCompare(b.id))
        .map((r) => ({
          id: r.id,
          name: r.name,
          email: r.email,
          title: r.title,
          role: r.role,
          shift: r.shift,
          status: r.status,
          avatar_url: r.avatar_url,
          active_incidents_count: r.active_incidents_count,
          is_demo_profile: r.is_demo_profile,
        }));
      return resultOf(rows);
    }

    if (sql.includes('FROM analysts ORDER BY is_default_active DESC, display_order ASC, id ASC LIMIT 1')) {
      const rows = Array.from(state.analysts.values())
        .sort((a, b) => {
          if (a.is_default_active !== b.is_default_active) {
            return a.is_default_active ? -1 : 1;
          }
          return a.display_order - b.display_order || a.id.localeCompare(b.id);
        })
        .slice(0, 1)
        .map((r) => ({
          id: r.id,
          name: r.name,
          email: r.email,
          title: r.title,
          role: r.role,
          shift: r.shift,
          status: r.status,
          avatar_url: r.avatar_url,
          active_incidents_count: r.active_incidents_count,
          is_demo_profile: r.is_demo_profile,
        }));
      return resultOf(rows);
    }

    // --- risk_assessments ---
    if (sql.includes('FROM risk_assessments ORDER BY display_order ASC, id ASC')) {
      const rows = Array.from(state.riskAssessments.values())
        .sort((a, b) => a.display_order - b.display_order || a.id.localeCompare(b.id))
        .map((r) => ({
          id: r.id,
          scope_name: r.scope_name,
          asset_group: r.asset_group,
          origin: r.origin,
          is_simulated: r.is_simulated,
          assessed_at: r.assessed_at,
          overall_score: r.overall_score,
          risk_tier: r.risk_tier,
          open_findings_count: r.open_findings_count,
          top_vectors: structuredClone(r.top_vectors),
          recommendations: structuredClone(r.recommendations),
          trend_direction: r.trend_direction,
        }));
      return resultOf(rows);
    }

    // --- detection_rule_configs ---
    if (sql.includes('FROM detection_rule_configs ORDER BY rule_id ASC')) {
      const rows = Array.from(state.ruleConfigs.values())
        .sort((a, b) => a.rule_id.localeCompare(b.rule_id))
        .map((r) => structuredClone(r));
      return resultOf(rows);
    }

    if (sql.includes('FROM detection_rule_configs WHERE rule_id = $1 LIMIT 1')) {
      const row = state.ruleConfigs.get(String(values[0]));
      return resultOf(row ? [structuredClone(row)] : []);
    }

    if (sql.startsWith('INSERT INTO detection_rule_configs (rule_id, enabled, updated_at)')) {
      const ruleId = String(values[0]);
      const enabled = Boolean(values[1]);
      const existing = state.ruleConfigs.get(ruleId);
      const next: RuleConfigRow = {
        rule_id: ruleId,
        enabled,
        threshold_config: existing ? structuredClone(existing.threshold_config) : null,
        updated_at: nowIso,
      };
      state.ruleConfigs.set(ruleId, next);
      return resultOf([structuredClone(next)]);
    }

    if (sql.startsWith('INSERT INTO detection_rule_configs (rule_id, threshold_config, updated_at)')) {
      const ruleId = String(values[0]);
      const thresholdConfig = JSON.parse(String(values[1])) as Record<string, unknown>;
      const existing = state.ruleConfigs.get(ruleId);
      const next: RuleConfigRow = {
        rule_id: ruleId,
        enabled: existing ? existing.enabled : null,
        threshold_config: thresholdConfig,
        updated_at: nowIso,
      };
      state.ruleConfigs.set(ruleId, next);
      return resultOf([structuredClone(next)]);
    }

    // --- detection_alert_overrides ---
    if (sql.includes('FROM detection_alert_overrides ORDER BY detection_id ASC')) {
      const rows = Array.from(state.alertOverrides.values())
        .sort((a, b) => a.detection_id.localeCompare(b.detection_id))
        .map((r) => structuredClone(r));
      return resultOf(rows);
    }

    if (sql.includes('FROM detection_alert_overrides WHERE detection_id = $1 LIMIT 1')) {
      const row = state.alertOverrides.get(String(values[0]));
      return resultOf(row ? [structuredClone(row)] : []);
    }

    if (sql.startsWith('INSERT INTO detection_alert_overrides (detection_id, status, updated_at)')) {
      const detectionId = String(values[0]);
      const status = String(values[1]);
      const existing = state.alertOverrides.get(detectionId);
      const next: AlertOverrideRow = {
        detection_id: detectionId,
        status,
        linked_incident_id: existing ? existing.linked_incident_id : null,
        updated_at: nowIso,
      };
      state.alertOverrides.set(detectionId, next);
      return resultOf([structuredClone(next)]);
    }

    if (
      sql.startsWith(
        'INSERT INTO detection_alert_overrides (detection_id, linked_incident_id, updated_at)',
      )
    ) {
      const detectionId = String(values[0]);
      const linkedIncidentId = String(values[1]);
      if (!state.incidents.has(linkedIncidentId)) {
        throw createPgError(
          `insert or update on table "detection_alert_overrides" violates foreign key constraint "detection_alert_overrides_linked_incident_id_fkey"`,
          '23503',
          'detection_alert_overrides_linked_incident_id_fkey',
        );
      }
      const existing = state.alertOverrides.get(detectionId);
      const next: AlertOverrideRow = {
        detection_id: detectionId,
        status: existing ? existing.status : null,
        linked_incident_id: linkedIncidentId,
        updated_at: nowIso,
      };
      state.alertOverrides.set(detectionId, next);
      return resultOf([structuredClone(next)]);
    }

    // --- notifications ---
    if (sql.includes('FROM notifications ORDER BY created_seq DESC')) {
      const rows = Array.from(state.notifications.values())
        .sort((a, b) => b.created_seq - a.created_seq)
        .map((r) => ({
          id: r.id,
          title: r.title,
          message: r.message,
          severity: r.severity,
          event_timestamp: r.event_timestamp,
          read: r.read,
          module_id: r.module_id,
          origin: r.origin,
          is_simulated: r.is_simulated,
        }));
      return resultOf(rows);
    }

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
      return resultOf([
        {
          id: row.id,
          title: row.title,
          message: row.message,
          severity: row.severity,
          event_timestamp: row.event_timestamp,
          read: row.read,
          module_id: row.module_id,
          origin: row.origin,
          is_simulated: row.is_simulated,
        },
      ]);
    }

    if (sql.startsWith('UPDATE notifications SET read = TRUE WHERE id = $1')) {
      const row = state.notifications.get(String(values[0]));
      if (!row) {
        return resultOf([]);
      }
      row.read = true;
      return resultOf([
        {
          id: row.id,
          title: row.title,
          message: row.message,
          severity: row.severity,
          event_timestamp: row.event_timestamp,
          read: row.read,
          module_id: row.module_id,
          origin: row.origin,
          is_simulated: row.is_simulated,
        },
      ]);
    }

    if (sql === 'UPDATE notifications SET read = TRUE WHERE read = FALSE') {
      let updated = 0;
      for (const row of state.notifications.values()) {
        if (!row.read) {
          row.read = true;
          updated += 1;
        }
      }
      return resultOf([], updated);
    }

    // --- report_history ---
    if (sql.includes('FROM report_history ORDER BY generated_at DESC, id DESC')) {
      assert.equal(
        /\bsnapshot\b/i.test(sql),
        false,
        'report_history.findAll() must NOT select the JSONB snapshot column.',
      );
      const rows = Array.from(state.reportHistory.values())
        .sort((a, b) => {
          const tsCmp = Date.parse(b.generated_at) - Date.parse(a.generated_at);
          return tsCmp !== 0 ? tsCmp : b.id.localeCompare(a.id);
        })
        .map(projectReportMetadata);
      return resultOf(rows);
    }

    if (sql.includes('FROM report_history WHERE id = $1 LIMIT 1')) {
      const row = state.reportHistory.get(String(values[0]));
      return resultOf(row ? [structuredClone(row)] : []);
    }

    if (sql.startsWith('INSERT INTO report_history (')) {
      const returningPart = sql.split('RETURNING ')[1] ?? '';
      assert.equal(
        /\bsnapshot\b/i.test(returningPart),
        false,
        'report_history.create() RETURNING clause must NOT return snapshot.',
      );
      const row: ReportHistoryRow = {
        id: String(values[0]),
        report_type: String(values[1]),
        title: String(values[2]),
        reporting_period: String(values[3]),
        applied_filters_summary: String(values[4]),
        origin: String(values[5]),
        is_simulated: Boolean(values[6]),
        generated_at: String(values[7]),
        generated_by_analyst_id: String(values[8]),
        generated_by_analyst_name: String(values[9]),
        export_format: String(values[10]),
        filename: String(values[11]),
        record_count: Number(values[12]),
        snapshot: JSON.parse(String(values[13])) as GeneratedReportPayload,
      };
      if (state.reportHistory.has(row.id)) {
        throw createPgError(`duplicate key value violates unique constraint "report_history_pkey"`, '23505', 'report_history_pkey');
      }
      if (!state.analysts.has(row.generated_by_analyst_id)) {
        throw createPgError(
          `insert on table "report_history" violates foreign key constraint "report_history_generated_by_analyst_id_fkey"`,
          '23503',
          'report_history_generated_by_analyst_id_fkey',
        );
      }
      state.reportHistory.set(row.id, row);
      return resultOf([projectReportMetadata(row)]);
    }

    throw new Error(`Unhandled SQL in Stage74bMockPool: ${sql}`);
  }
}

function sampleAnalyst(overrides: Partial<AnalystRow> = {}): AnalystRow {
  return {
    id: 'analyst-elena-vance',
    display_order: 0,
    name: 'Elena Vance',
    email: 'elena.vance@example.invalid',
    title: 'SOC Lead',
    role: 'soc_lead',
    shift: 'Day Shift',
    status: 'on_duty',
    avatar_url: 'https://example.invalid/elena.png',
    active_incidents_count: 2,
    is_demo_profile: true,
    is_default_active: true,
    created_at: '2026-01-01T00:00:00.000Z',
    ...overrides,
  };
}

function sampleReportRecord(id: string, generatedAt: string): {
  entry: ReportHistoryEntry;
  snapshot: GeneratedReportPayload;
} {
  const entry: ReportHistoryEntry = {
    id,
    reportType: 'executive_security_summary',
    title: `Report ${id}`,
    reportingPeriod: '7d',
    appliedFiltersSummary: 'origin=SIMULATED',
    origin: 'SIMULATED',
    isSimulated: true,
    generatedAt,
    generatedByAnalystId: 'analyst-elena-vance',
    generatedByAnalystName: 'Elena Vance',
    exportFormat: 'pdf',
    filename: `${id}.pdf`,
    recordCount: 12,
  };
  const snapshot: GeneratedReportPayload = {
    reportType: entry.reportType,
    title: entry.title,
    subtitle: 'Executive Security Brief',
    generatedAt,
    generatedByAnalystId: entry.generatedByAnalystId,
    generatedByAnalystName: entry.generatedByAnalystName,
    reportingPeriod: entry.reportingPeriod,
    appliedFilters: { reportingPeriod: '7d', origin: 'SIMULATED' },
    origin: 'SIMULATED',
    isSimulated: true,
    provenanceStatement: 'Simulated baseline telemetry.',
    executiveSummary: 'Summary payload for ' + id,
    keyMetrics: [{ label: 'Events', value: '12' }],
    findings: ['Finding A'],
    tables: [],
    limitations: ['Simulated dataset'],
    recordCount: 12,
  };
  return { entry, snapshot };
}

async function runTests(): Promise<void> {
  const allRecordedQueries: RecordedQuery[] = [];
  let passed = 0;

  async function test(name: string, fn: () => Promise<void>): Promise<void> {
    await fn();
    passed += 1;
    console.log(`PASS ${passed}: ${name}`);
  }

  // Test 1: Analysts ordering, default-active selection, fallback, and empty-table error
  await test('PostgresAnalystRepository orders deterministically and resolves active default analyst', async () => {
    const pool = new Stage74bMockPool({
      analysts: new Map([
        ['analyst-zoe', sampleAnalyst({ id: 'analyst-zoe', display_order: 2, is_default_active: false, name: 'Zoe' })],
        ['analyst-alpha', sampleAnalyst({ id: 'analyst-alpha', display_order: 0, is_default_active: false, name: 'Alpha' })],
        ['analyst-beta', sampleAnalyst({ id: 'analyst-beta', display_order: 1, is_default_active: true, name: 'Beta' })],
      ]),
    });
    const repo = new PostgresAnalystRepository(pool);

    const all = await repo.findAll();
    assert.deepEqual(
      all.map((a) => a.id),
      ['analyst-alpha', 'analyst-beta', 'analyst-zoe'],
    );
    assert.equal(all[0].avatarUrl, 'https://example.invalid/elena.png');
    assert.equal(all[0].activeIncidentsCount, 2);
    assert.equal(all[0].isDemoProfile, true);
    assert.equal('displayOrder' in all[0], false);
    assert.equal('isDefaultActive' in all[0], false);

    // Prefers is_default_active = TRUE even though analyst-alpha has lower display_order.
    const active = await repo.getActiveDemoAnalyst();
    assert.equal(active.id, 'analyst-beta');

    // Falls back to first ordered row when no row is marked default active.
    pool.state.analysts.get('analyst-beta')!.is_default_active = false;
    const fallback = await repo.getActiveDemoAnalyst();
    assert.equal(fallback.id, 'analyst-alpha');

    // Empty table throws explicit error.
    const emptyPool = new Stage74bMockPool();
    await assert.rejects(
      () => new PostgresAnalystRepository(emptyPool).getActiveDemoAnalyst(),
      /No analyst records exist/,
    );

    allRecordedQueries.push(...pool.queries, ...emptyPool.queries);
  });

  // Test 2: Risk assessments ordering, provenance, JSONB array parsing & defensive cloning
  await test('PostgresRiskAssessmentRepository preserves ordering, provenance, and safe JSONB cloning', async () => {
    const pool = new Stage74bMockPool({
      riskAssessments: new Map([
        [
          'ra-2',
          {
            id: 'ra-2',
            display_order: 1,
            scope_name: 'Public Telemetry Scope',
            asset_group: 'Edge Gateways',
            origin: 'PUBLIC_DATASET',
            is_simulated: false,
            assessed_at: '2026-02-02T10:00:00.000Z',
            overall_score: 64,
            risk_tier: 'elevated',
            open_findings_count: 5,
            top_vectors: JSON.stringify(['SSH brute force', 'Port scanning']),
            recommendations: JSON.stringify(['Tighten ACLs']),
            trend_direction: 'stable',
          },
        ],
        [
          'ra-1',
          {
            id: 'ra-1',
            display_order: 0,
            scope_name: 'Enterprise Core',
            asset_group: 'Identity & IAM',
            origin: 'SIMULATED',
            is_simulated: true,
            assessed_at: '2026-02-01T08:00:00.000Z',
            overall_score: 82,
            risk_tier: 'critical',
            open_findings_count: 9,
            top_vectors: ['Credential stuffing'],
            recommendations: ['Enforce MFA'],
            trend_direction: 'increasing',
          },
        ],
      ]),
    });

    const repo = new PostgresRiskAssessmentRepository(pool);
    const items = await repo.findAll();
    assert.deepEqual(
      items.map((r) => r.id),
      ['ra-1', 'ra-2'],
    );
    assert.equal(items[0].origin, 'SIMULATED');
    assert.equal(items[0].isSimulated, true);
    assert.equal(items[1].origin, 'PUBLIC_DATASET');
    assert.equal(items[1].isSimulated, false);
    assert.deepEqual(items[1].topVectors, ['SSH brute force', 'Port scanning']);

    // Mutating returned array must not mutate stored row.
    items[0].topVectors.push('Mutated vector');
    const reRead = await repo.findAll();
    assert.deepEqual(reRead[0].topVectors, ['Credential stuffing']);

    // Corrupt JSONB array throws explicitly.
    pool.state.riskAssessments.get('ra-1')!.top_vectors = { invalid: true };
    await assert.rejects(
      () => repo.findAll(),
      /Invalid JSONB string array in risk_assessments\.top_vectors/,
    );

    allRecordedQueries.push(...pool.queries);
  });

  // Test 3: Detection config partial upserts, concurrent updates, null omission & FK propagation
  await test('PostgresDetectionConfigRepository executes atomic partial upserts without clobbering siblings', async () => {
    const pool = new Stage74bMockPool({
      incidents: new Set(['INC-SEEDED-1']),
    });
    const repo = new PostgresDetectionConfigRepository(pool);

    assert.equal(await repo.getRuleConfig('RULE-1'), null);
    assert.equal(await repo.getAlertOverride('DET-1'), null);

    // Partial rule config upsert preserves absent fields as omitted (not undefined keys).
    const r1 = await repo.upsertRuleEnabled('RULE-1', false);
    assert.equal(r1.enabled, false);
    assert.equal('thresholdConfig' in r1, false);

    // Updating threshold preserves enabled = false.
    const thresholdInput = { minCount: 7, windowMinutes: 15 };
    const r2 = await repo.upsertRuleThreshold('RULE-1', thresholdInput);
    assert.equal(r2.enabled, false);
    assert.deepEqual(r2.thresholdConfig, { minCount: 7, windowMinutes: 15 });

    // Mutating caller input does not affect stored config.
    thresholdInput.minCount = 999;
    const r3 = await repo.upsertRuleEnabled('RULE-1', true);
    assert.equal(r3.enabled, true);
    assert.deepEqual(r3.thresholdConfig, { minCount: 7, windowMinutes: 15 });

    // Concurrent partial rule updates preserve both fields.
    await Promise.all([
      repo.upsertRuleEnabled('RULE-CONCURRENT', false),
      repo.upsertRuleThreshold('RULE-CONCURRENT', { minCount: 4, windowMinutes: 10 }),
    ]);
    const concurrentRule = await repo.getRuleConfig('RULE-CONCURRENT');
    assert.equal(concurrentRule?.enabled, false);
    assert.deepEqual(concurrentRule?.thresholdConfig, { minCount: 4, windowMinutes: 10 });

    // Alert override partial upserts preserve sibling fields.
    const a1 = await repo.upsertAlertStatus('DET-1', 'acknowledged');
    assert.equal(a1.status, 'acknowledged');
    assert.equal('linkedIncidentId' in a1, false);

    const a2 = await repo.upsertAlertIncidentLink('DET-1', 'INC-SEEDED-1');
    assert.equal(a2.status, 'acknowledged');
    assert.equal(a2.linkedIncidentId, 'INC-SEEDED-1');

    const a3 = await repo.upsertAlertStatus('DET-1', 'investigating');
    assert.equal(a3.status, 'investigating');
    assert.equal(a3.linkedIncidentId, 'INC-SEEDED-1');

    // Concurrent partial alert override updates preserve both fields.
    await Promise.all([
      repo.upsertAlertStatus('DET-2', 'resolved'),
      repo.upsertAlertIncidentLink('DET-2', 'INC-SEEDED-1'),
    ]);
    const concurrentAlert = await repo.getAlertOverride('DET-2');
    assert.equal(concurrentAlert?.status, 'resolved');
    assert.equal(concurrentAlert?.linkedIncidentId, 'INC-SEEDED-1');

    // Deterministic snapshot ordering.
    const snapshot = await repo.getSnapshot();
    assert.deepEqual(
      snapshot.ruleConfigs.map((r) => r.ruleId),
      ['RULE-1', 'RULE-CONCURRENT'],
    );
    assert.deepEqual(
      snapshot.alertOverrides.map((a) => a.detectionId),
      ['DET-1', 'DET-2'],
    );

    // Unknown linked_incident_id propagates PostgreSQL FK violation 23503 directly.
    await assert.rejects(
      () => repo.upsertAlertIncidentLink('DET-FK-FAIL', 'INC-NOT-IN-POSTGRES'),
      (err: unknown) => (err as { code?: string }).code === '23503',
    );

    // Verify all upserts use ON CONFLICT DO UPDATE with ONLY the target column + updated_at.
    const upsertSqls = pool.queries.filter((q) => q.sql.includes('ON CONFLICT'));
    assert.ok(upsertSqls.length >= 6);
    for (const q of upsertSqls) {
      if (q.sql.includes('detection_rule_configs (rule_id, enabled,')) {
        assert.equal(q.sql.includes('threshold_config ='), false);
      }
      if (q.sql.includes('detection_rule_configs (rule_id, threshold_config,')) {
        assert.equal(q.sql.includes('enabled ='), false);
      }
      if (q.sql.includes('detection_alert_overrides (detection_id, status,')) {
        assert.equal(q.sql.includes('linked_incident_id ='), false);
      }
      if (q.sql.includes('detection_alert_overrides (detection_id, linked_incident_id,')) {
        assert.equal(q.sql.includes('status ='), false);
      }
    }

    allRecordedQueries.push(...pool.queries);
  });

  // Test 4: Notifications newest-first order, provenance, markAsRead & markAllAsRead
  await test('PostgresNotificationRepository preserves newest-first order, provenance, and read state transitions', async () => {
    const pool = new Stage74bMockPool();
    const repo = new PostgresNotificationRepository(pool);

    const n1: NotificationItem = {
      id: 'NOTIF-1',
      title: 'Simulated Alert',
      message: 'First notification',
      severity: 'high',
      timestamp: '2026-02-01T10:00:00.000Z',
      read: false,
      moduleId: 'threat-detection',
      origin: 'SIMULATED',
      isSimulated: true,
    };
    const n2: NotificationItem = {
      id: 'NOTIF-2',
      title: 'Imported Dataset Alert',
      message: 'Second notification',
      severity: 'critical',
      timestamp: '2026-02-01T10:05:00.000Z',
      read: false,
      moduleId: 'dataset-imports',
      origin: 'PUBLIC_DATASET',
      isSimulated: false,
    };

    await repo.create(n1);
    await repo.create(n2);

    const listed = await repo.findAll();
    assert.deepEqual(
      listed.map((n) => n.id),
      ['NOTIF-2', 'NOTIF-1'],
    );
    assert.equal(listed[0].origin, 'PUBLIC_DATASET');
    assert.equal(listed[0].isSimulated, false);
    assert.equal(listed[1].origin, 'SIMULATED');
    assert.equal(listed[1].isSimulated, true);

    assert.equal(await repo.markAsRead('NOTIF-MISSING'), null);

    const updatedOne = await repo.markAsRead('NOTIF-1');
    assert.equal(updatedOne?.read, true);

    // markAllAsRead marks remaining unread rows and returns ALL notifications newest-first.
    const allRead = await repo.markAllAsRead();
    assert.deepEqual(
      allRead.map((n) => n.id),
      ['NOTIF-2', 'NOTIF-1'],
    );
    assert.equal(
      allRead.every((n) => n.read === true),
      true,
    );

    allRecordedQueries.push(...pool.queries);
  });

  // Test 5: Report history metadata-only findAll(), full findById(), append-only contract
  await test('PostgresReportHistoryRepository omits snapshot in findAll() and stays strictly append-only', async () => {
    const pool = new Stage74bMockPool({
      analysts: new Map([['analyst-elena-vance', sampleAnalyst()]]),
    });
    const repo = new PostgresReportHistoryRepository(pool);

    assert.equal('update' in repo, false);
    assert.equal('delete' in repo, false);

    const r1 = sampleReportRecord('RPT-1', '2026-02-01T08:00:00.000Z');
    const r2 = sampleReportRecord('RPT-2', '2026-02-02T09:00:00.000Z');

    const created1 = await repo.create(r1);
    await repo.create(r2);
    assert.equal('snapshot' in created1, false);

    const list = await repo.findAll();
    assert.deepEqual(
      list.map((e) => e.id),
      ['RPT-2', 'RPT-1'],
    );
    assert.equal('snapshot' in list[0], false);
    assert.equal('snapshot' in list[1], false);

    const fetched = await repo.findById('RPT-1');
    assert.ok(fetched);
    assert.equal(fetched.entry.id, 'RPT-1');
    assert.equal(fetched.snapshot.executiveSummary, 'Summary payload for RPT-1');

    // Mutating returned snapshot must not affect stored row.
    fetched.snapshot.findings.push('Injected finding');
    const reFetched = await repo.findById('RPT-1');
    assert.deepEqual(reFetched?.snapshot.findings, ['Finding A']);

    assert.equal(await repo.findById('RPT-MISSING'), null);

    allRecordedQueries.push(...pool.queries);
  });

  // Test 6: Transaction-client propagation, atomic rollback & nested SAVEPOINT via PostgresSentinelDataStore
  await test('PostgresSentinelDataStore wires all 5 Stage 7.4B repos to PostgreSQL and propagates tx client', async () => {
    const pool = new Stage74bMockPool({
      analysts: new Map([['analyst-elena-vance', sampleAnalyst()]]),
      incidents: new Set(['INC-SEEDED-1']),
    });
    const store = new PostgresSentinelDataStore(pool);

    // Confirm real Postgres adapter instances (no SimulatedSentinelRepository fallback).
    assert.equal(store.analysts instanceof PostgresAnalystRepository, true);
    assert.equal(store.riskAssessments instanceof PostgresRiskAssessmentRepository, true);
    assert.equal(store.detectionConfig instanceof PostgresDetectionConfigRepository, true);
    assert.equal(store.notifications instanceof PostgresNotificationRepository, true);
    assert.equal(store.reports instanceof PostgresReportHistoryRepository, true);

    // Successful transaction uses exclusively tx_client (never pool.query).
    await store.runInTransaction(async (tx) => {
      const analyst = await tx.analysts.getActiveDemoAnalyst();
      assert.equal(analyst.id, 'analyst-elena-vance');
      await tx.riskAssessments.findAll();
      await tx.detectionConfig.upsertRuleEnabled('RULE-TX', false);
      await tx.detectionConfig.upsertAlertIncidentLink('DET-TX', 'INC-SEEDED-1');
      await tx.notifications.create({
        id: 'NOTIF-TX-1',
        title: 'Committed Notification',
        message: 'Saved inside transaction',
        severity: 'medium',
        timestamp: '2026-02-03T12:00:00.000Z',
        read: false,
        moduleId: 'audit-reporting',
        origin: 'SIMULATED',
        isSimulated: true,
      });
      await tx.reports.create(sampleReportRecord('RPT-TX-1', '2026-02-03T12:00:00.000Z'));

      // Nested savepoint failure rolls back ONLY the nested write.
      await assert.rejects(
        () =>
          tx.runInTransaction(async (nested) => {
            await nested.notifications.create({
              id: 'NOTIF-SP-ROLLBACK',
              title: 'Should Roll Back',
              message: 'Inside failing savepoint',
              severity: 'low',
              timestamp: '2026-02-03T12:01:00.000Z',
              read: false,
              moduleId: 'dashboard',
              origin: 'SIMULATED',
              isSimulated: true,
            });
            throw new Error('forced savepoint failure');
          }),
        /forced savepoint failure/,
      );
    });

    assert.equal(pool.poolQueryCount, 0, 'No direct pool queries allowed inside runInTransaction');
    assert.equal(pool.txClientConnectCount, 1);
    assert.equal(pool.txClientReleaseCount, 1);
    assert.equal(pool.state.notifications.has('NOTIF-TX-1'), true);
    assert.equal(pool.state.notifications.has('NOTIF-SP-ROLLBACK'), false);
    assert.equal(pool.state.ruleConfigs.get('RULE-TX')?.enabled, false);
    assert.equal(pool.state.alertOverrides.get('DET-TX')?.linked_incident_id, 'INC-SEEDED-1');
    assert.equal(pool.state.reportHistory.has('RPT-TX-1'), true);

    // Outer transaction rollback discards ALL writes atomically.
    await assert.rejects(
      () =>
        store.runInTransaction(async (tx) => {
          await tx.detectionConfig.upsertRuleEnabled('RULE-ROLLBACK', true);
          await tx.notifications.create({
            id: 'NOTIF-ROLLBACK',
            title: 'Should Roll Back',
            message: 'Outer failure',
            severity: 'high',
            timestamp: '2026-02-03T13:00:00.000Z',
            read: false,
            moduleId: 'threat-detection',
            origin: 'SIMULATED',
            isSimulated: true,
          });
          await tx.reports.create(sampleReportRecord('RPT-ROLLBACK', '2026-02-03T13:00:00.000Z'));
          throw new Error('outer rollback trigger');
        }),
      /outer rollback trigger/,
    );

    assert.equal(pool.state.ruleConfigs.has('RULE-ROLLBACK'), false);
    assert.equal(pool.state.notifications.has('NOTIF-ROLLBACK'), false);
    assert.equal(pool.state.reportHistory.has('RPT-ROLLBACK'), false);
    assert.equal(pool.txClientConnectCount, 2);
    assert.equal(pool.txClientReleaseCount, 2);

    allRecordedQueries.push(...pool.queries);
  });

  // Test 7: Regression — getSnapshot() executes sequentially inside runInTransaction() without overlapping tx client queries
  await test('PostgresDetectionConfigRepository.getSnapshot() avoids overlapping queries on a single tx client', async () => {
    const pool = new Stage74bMockPool({
      incidents: new Set(['INC-SEEDED-1']),
      ruleConfigs: new Map([
        [
          'RULE-B',
          {
            rule_id: 'RULE-B',
            enabled: false,
            threshold_config: { minCount: 5, windowMinutes: 10 },
            updated_at: '2026-02-04T00:00:00.000Z',
          },
        ],
        [
          'RULE-A',
          {
            rule_id: 'RULE-A',
            enabled: true,
            threshold_config: null,
            updated_at: '2026-02-04T00:00:00.000Z',
          },
        ],
      ]),
      alertOverrides: new Map([
        [
          'DET-B',
          {
            detection_id: 'DET-B',
            status: 'investigating',
            linked_incident_id: 'INC-SEEDED-1',
            updated_at: '2026-02-04T00:00:00.000Z',
          },
        ],
        [
          'DET-A',
          {
            detection_id: 'DET-A',
            status: 'acknowledged',
            linked_incident_id: null,
            updated_at: '2026-02-04T00:00:00.000Z',
          },
        ],
      ]),
    });

    // Pool-level concurrent queries remain allowed (independent pool connections).
    const [poolRuleRes, poolOverrideRes] = await Promise.all([
      pool.query('SELECT rule_id, enabled, threshold_config, updated_at FROM detection_rule_configs ORDER BY rule_id ASC'),
      pool.query('SELECT detection_id, status, linked_incident_id, updated_at FROM detection_alert_overrides ORDER BY detection_id ASC'),
    ]);
    assert.equal(poolRuleRes.rows.length, 2);
    assert.equal(poolOverrideRes.rows.length, 2);

    // Sanity-check: the harness guard catches intentional overlapping queries on one tx client.
    const rawClient = await pool.connect();
    try {
      await assert.rejects(
        () =>
          Promise.all([
            rawClient.query('SELECT rule_id, enabled, threshold_config, updated_at FROM detection_rule_configs ORDER BY rule_id ASC'),
            rawClient.query('SELECT detection_id, status, linked_incident_id, updated_at FROM detection_alert_overrides ORDER BY detection_id ASC'),
          ]),
        /Overlapping query detected on a single transaction client/,
      );
    } finally {
      rawClient.release();
    }

    const poolQueriesBeforeTx = pool.poolQueryCount;
    const store = new PostgresSentinelDataStore(pool);

    const snapshot = await store.runInTransaction(async (tx) => tx.detectionConfig.getSnapshot());

    assert.equal(pool.poolQueryCount, poolQueriesBeforeTx);
    assert.deepEqual(
      snapshot.ruleConfigs.map((r) => r.ruleId),
      ['RULE-A', 'RULE-B'],
    );
    assert.equal(snapshot.ruleConfigs[0].enabled, true);
    assert.equal('thresholdConfig' in snapshot.ruleConfigs[0], false);
    assert.equal(snapshot.ruleConfigs[1].enabled, false);
    assert.deepEqual(snapshot.ruleConfigs[1].thresholdConfig, { minCount: 5, windowMinutes: 10 });

    assert.deepEqual(
      snapshot.alertOverrides.map((a) => a.detectionId),
      ['DET-A', 'DET-B'],
    );
    assert.equal(snapshot.alertOverrides[0].status, 'acknowledged');
    assert.equal('linkedIncidentId' in snapshot.alertOverrides[0], false);
    assert.equal(snapshot.alertOverrides[1].status, 'investigating');
    assert.equal(snapshot.alertOverrides[1].linkedIncidentId, 'INC-SEEDED-1');

    allRecordedQueries.push(...pool.queries);
  });

  // Test 8: Least-privilege SQL safety audit across all executed statements
  await test('All Stage 7.4B repository SQL adheres strictly to query_app least-privilege grants', async () => {
    const forbiddenSql = /\b(DELETE\s+FROM|TRUNCATE|CREATE\s+TABLE|ALTER\s+TABLE|DROP\s+TABLE|schema_migrations)\b/i;
    const forbiddenAppendOnlyUpdate = /\bUPDATE\s+(analysts|risk_assessments|report_history)\b/i;

    for (const q of allRecordedQueries) {
      assert.equal(
        forbiddenSql.test(q.sql),
        false,
        `Forbidden privileged SQL executed by Stage 7.4B repo: ${q.sql}`,
      );
      assert.equal(
        forbiddenAppendOnlyUpdate.test(q.sql),
        false,
        `Forbidden UPDATE against read-only/append-only table: ${q.sql}`,
      );
    }
  });

  console.log(
    `\nStage 7.4B isolated mock-harness tests completed: ${passed}/${passed} passed (NOT live PostgreSQL integration tests).`,
  );
}

runTests().catch((err) => {
  console.error('Stage 7.4B repository tests failed:', err);
  process.exitCode = 1;
});
