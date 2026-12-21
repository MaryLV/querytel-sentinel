/**
 * Stage 7.4E — Complete PostgreSQL Convergence & Consistency Hardening
 * Isolated Mock-Harness Verification Suite.
 *
 * IMPORTANT: These tests execute strictly against an in-memory mock
 * transactional pool (`Stage74eMockPool`) with single-client overlap detection,
 * snapshot BEGIN/COMMIT/ROLLBACK, nested SAVEPOINTs, simulated row-level
 * FOR UPDATE locking, and escaped ILIKE evaluation. They do NOT connect to
 * Neon and do NOT establish real PostgreSQL concurrency guarantees (which
 * remain pending live PostgreSQL verification in Stage 7.4F).
 */
import assert from 'node:assert/strict';
import type { QueryResult, QueryResultRow } from 'pg';
import type {
  ExternalProviderLookupResult,
  Incident,
  Investigation,
  SandboxInvestigation,
  SandboxScan,
  ThreatIndicator,
} from '../../src/shared/types/security.ts';
import type { SqlConnectionPool, SqlTransactionClient } from './client.ts';
import { SecurityDetectionEngine } from '../detection/detectionEngine.ts';
import { DatasetIngestionService } from '../ingestion/datasetIngestionService.ts';
import { ExternalThreatIntelRegistry } from '../intel/providers.ts';
import { PostgresSandboxScanRepository } from '../repositories/postgres/PostgresSandboxScanRepository.ts';
import { PostgresSentinelDataStore } from '../repositories/postgres/PostgresSentinelDataStore.ts';
import {
  SIMULATED_ANALYSTS,
  SIMULATED_INCIDENTS,
  SIMULATED_INDICATORS,
  SIMULATED_INVESTIGATIONS,
  SIMULATED_SANDBOX_SCANS,
} from '../repositories/simulated/seedData.ts';
import { runGeminiSandboxAnalysis } from '../sandbox/geminiAnalyst.ts';
import { SafeHttpError, safeFetchStaticWebsite } from '../sandbox/safeHttpClient.ts';
import { buildSandboxGeneratedReportPayload } from '../sandbox/sandboxReportBuilder.ts';
import { getSandboxInspectionPolicy } from '../sandbox/urlValidator.ts';
import { SentinelService, SentinelServiceError } from '../services/sentinelService.ts';

interface RecordedQuery {
  sql: string;
  values: unknown[];
  viaTxClient: boolean;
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

interface MockState {
  analysts: Array<Record<string, unknown>>;
  sandboxScans: Array<Record<string, unknown>>;
  sandboxInvestigations: Array<Record<string, unknown>>;
  incidents: Array<Record<string, unknown>>;
  investigations: Array<Record<string, unknown>>;
  investigationNotes: Array<Record<string, unknown>>;
  investigationTasks: Array<Record<string, unknown>>;
  investigationTimeline: Array<Record<string, unknown>>;
  investigationWorkflow: Array<Record<string, unknown>>;
  threatIndicators: Array<Record<string, unknown>>;
  indicatorEvidence: Array<Record<string, unknown>>;
  indicatorComments: Array<Record<string, unknown>>;
  indicatorHistory: Array<Record<string, unknown>>;
  auditLogs: Array<Record<string, unknown>>;
  sequences: Record<string, number>;
}

function cloneState(s: MockState): MockState {
  return structuredClone(s);
}

class Stage74eMockPool implements SqlConnectionPool {
  public state: MockState;
  public queries: RecordedQuery[] = [];
  public lockOrderByClient = new Map<number, string[]>();
  public activeTxCount = 0;

  private recordLock(clientId: number, key: string): void {
    const list = this.lockOrderByClient.get(clientId) ?? [];
    list.push(key);
    this.lockOrderByClient.set(clientId, list);
  }

  private readonly rowLocks = new Map<string, { owner: number; queue: Array<() => void> }>();
  private nextClientId = 1;
  private nextSeq = 1;

  public onQuery?: (sql: string, values: unknown[], viaTxClient: boolean) => void | Promise<void>;

  constructor(initial?: Partial<MockState>) {
    this.state = {
      analysts: structuredClone(initial?.analysts ?? []),
      sandboxScans: structuredClone(initial?.sandboxScans ?? []),
      sandboxInvestigations: structuredClone(initial?.sandboxInvestigations ?? []),
      incidents: structuredClone(initial?.incidents ?? []),
      investigations: structuredClone(initial?.investigations ?? []),
      investigationNotes: structuredClone(initial?.investigationNotes ?? []),
      investigationTasks: structuredClone(initial?.investigationTasks ?? []),
      investigationTimeline: structuredClone(initial?.investigationTimeline ?? []),
      investigationWorkflow: structuredClone(initial?.investigationWorkflow ?? []),
      threatIndicators: structuredClone(initial?.threatIndicators ?? []),
      indicatorEvidence: structuredClone(initial?.indicatorEvidence ?? []),
      indicatorComments: structuredClone(initial?.indicatorComments ?? []),
      indicatorHistory: structuredClone(initial?.indicatorHistory ?? []),
      auditLogs: structuredClone(initial?.auditLogs ?? []),
      sequences: structuredClone(initial?.sequences ?? {}),
    };
  }

  private async acquireRowLock(lockKey: string, clientId: number): Promise<void> {
    const existing = this.rowLocks.get(lockKey);
    if (!existing) {
      this.rowLocks.set(lockKey, { owner: clientId, queue: [] });
      return;
    }
    if (existing.owner === clientId) {
      return;
    }
    await new Promise<void>((resolve) => {
      existing.queue.push(resolve);
    });
    const entry = this.rowLocks.get(lockKey);
    if (entry) {
      entry.owner = clientId;
    } else {
      this.rowLocks.set(lockKey, { owner: clientId, queue: [] });
    }
  }

  private releaseLocksForClient(clientId: number): void {
    for (const [key, entry] of [...this.rowLocks.entries()]) {
      if (entry.owner !== clientId) continue;
      const next = entry.queue.shift();
      if (next) {
        entry.owner = -1;
        next();
      } else {
        this.rowLocks.delete(key);
      }
    }
  }

  public async query<T extends QueryResultRow = QueryResultRow>(
    text: string,
    values?: readonly unknown[],
  ): Promise<QueryResult<T>> {
    return this.executeQuery<T>(text, values ? [...values] : [], false, 0);
  }

  public async connect(): Promise<SqlTransactionClient> {
    const clientId = this.nextClientId++;
    let inFlight = false;
    let txSnapshot: MockState | null = null;
    const savepoints = new Map<string, MockState>();
    let released = false;

    const client: SqlTransactionClient = {
      query: async <T extends QueryResultRow = QueryResultRow>(
        text: string,
        values?: readonly unknown[],
      ): Promise<QueryResult<T>> => {
        if (released) {
          throw new Error('Mock client already released.');
        }
        if (inFlight) {
          throw new Error(`Overlapping query detected on single transaction client #${clientId}: ${text}`);
        }
        inFlight = true;
        try {
          const sql = text.trim();
          const upper = sql.toUpperCase();
          if (upper === 'BEGIN') {
            txSnapshot = cloneState(this.state);
            savepoints.clear();
            this.activeTxCount += 1;
            return resultOf<T>([]);
          }
          if (upper === 'COMMIT') {
            txSnapshot = null;
            savepoints.clear();
            this.activeTxCount = Math.max(0, this.activeTxCount - 1);
            this.releaseLocksForClient(clientId);
            return resultOf<T>([]);
          }
          if (upper === 'ROLLBACK') {
            if (txSnapshot) {
              this.state = txSnapshot;
            }
            txSnapshot = null;
            savepoints.clear();
            this.activeTxCount = Math.max(0, this.activeTxCount - 1);
            this.releaseLocksForClient(clientId);
            return resultOf<T>([]);
          }
          if (upper.startsWith('SAVEPOINT ')) {
            const name = sql.slice('SAVEPOINT '.length).trim();
            savepoints.set(name, cloneState(this.state));
            return resultOf<T>([]);
          }
          if (upper.startsWith('RELEASE SAVEPOINT ')) {
            const name = sql.slice('RELEASE SAVEPOINT '.length).trim();
            savepoints.delete(name);
            return resultOf<T>([]);
          }
          if (upper.startsWith('ROLLBACK TO SAVEPOINT ')) {
            const name = sql.slice('ROLLBACK TO SAVEPOINT '.length).trim();
            const snap = savepoints.get(name);
            if (snap) {
              this.state = cloneState(snap);
            }
            return resultOf<T>([]);
          }
          return await this.executeQuery<T>(sql, values ? [...values] : [], true, clientId);
        } finally {
          inFlight = false;
        }
      },
      release: () => {
        released = true;
        this.releaseLocksForClient(clientId);
      },
    };
    return client;
  }

  public async end(): Promise<void> {}

  private parseSetAssignments(sql: string, values: unknown[]): Record<string, unknown> {
    const match = sql.match(/\bSET\s+([\s\S]+?)\s+WHERE\b/i);
    if (!match) return {};
    const updates: Record<string, unknown> = {};
    const parts = match[1].split(',').map((p) => p.trim());
    for (const part of parts) {
      const m = part.match(/^([a-z0-9_]+)\s*=\s*(.+)$/i);
      if (!m) continue;
      const col = m[1].toLowerCase();
      const rhs = m[2].trim();
      const paramMatch = rhs.match(/^\$(\d+)(?:::[a-z0-9_\[\]]+)?$/i);
      if (paramMatch) {
        const idx = Number(paramMatch[1]) - 1;
        let val = values[idx];
        if (/::jsonb$/i.test(rhs) && typeof val === 'string') {
          val = JSON.parse(val);
        }
        updates[col] = val;
      } else if (/^'(.*)'$/.test(rhs)) {
        updates[col] = rhs.slice(1, -1);
      } else if (rhs.toUpperCase() === 'NULL') {
        updates[col] = null;
      } else if (rhs.toUpperCase() === 'TRUE') {
        updates[col] = true;
      } else if (rhs.toUpperCase() === 'FALSE') {
        updates[col] = false;
      }
    }
    return updates;
  }

  private async executeQuery<T extends QueryResultRow>(
    rawSql: string,
    values: unknown[],
    viaTxClient: boolean,
    clientId: number,
  ): Promise<QueryResult<T>> {
    const sql = rawSql.trim();
    const norm = sql.replace(/\s+/g, ' ');
    this.queries.push({ sql: norm, values: structuredClone(values), viaTxClient });

    if (this.onQuery) {
      await this.onQuery(norm, values, viaTxClient);
    }

    // Sequence nextval()
    if (/SELECT nextval\(/i.test(norm)) {
      const seqName = String(values[0] ?? 'default');
      const cur = (this.state.sequences[seqName] ?? 1000) + 1;
      this.state.sequences[seqName] = cur;
      return resultOf([{ next_val: cur } as unknown as T]);
    }

    // Analysts
    if (/FROM analysts\b/i.test(norm) && /^SELECT\b/i.test(norm)) {
      const rows = [...this.state.analysts].sort((a, b) => {
        const d = Number(a.display_order ?? 0) - Number(b.display_order ?? 0);
        return d !== 0 ? d : String(a.id).localeCompare(String(b.id));
      });
      if (/WHERE is_default_active = TRUE/i.test(norm)) {
        const def = rows.find((r) => r.is_default_active === true);
        return resultOf((def ? [structuredClone(def)] : []) as unknown as T[]);
      }
      return resultOf(structuredClone(rows) as unknown as T[]);
    }

    // Read-only sandbox_scans
    if (/FROM sandbox_scans\b/i.test(norm)) {
      if (!/^SELECT\b/i.test(norm)) {
        throw new Error(`sandbox_scans is strictly read-only; rejected query: ${norm}`);
      }
      let rows = [...this.state.sandboxScans];
      if (/WHERE id = \$1/i.test(norm)) {
        const hit = rows.find((r) => r.id === values[0]);
        return resultOf((hit ? [structuredClone(hit)] : []) as unknown as T[]);
      }
      const originMatch = norm.match(/\borigin = \$(\d+)/i);
      if (originMatch) {
        const v = values[Number(originMatch[1]) - 1];
        rows = rows.filter((r) => r.origin === v);
      }
      const verdictMatch = norm.match(/\bverdict = \$(\d+)/i);
      if (verdictMatch) {
        const v = values[Number(verdictMatch[1]) - 1];
        rows = rows.filter((r) => r.verdict === v);
      }
      const statusMatch = norm.match(/\bstatus = \$(\d+)/i);
      if (statusMatch) {
        const v = values[Number(statusMatch[1]) - 1];
        rows = rows.filter((r) => r.status === v);
      }
      const ilikeMatch = norm.match(/id ILIKE \$(\d+) ESCAPE '\\'/i);
      if (ilikeMatch) {
        const re = likePatternToRegExp(String(values[Number(ilikeMatch[1]) - 1]));
        rows = rows.filter(
          (r) =>
            re.test(String(r.id)) ||
            re.test(String(r.target_label)) ||
            re.test(String(r.environment_profile)) ||
            re.test(String(r.static_notes)),
        );
      }
      rows.sort((a, b) => {
        const t = Date.parse(String(b.submitted_at)) - Date.parse(String(a.submitted_at));
        return t !== 0 ? t : String(b.id).localeCompare(String(a.id));
      });
      return resultOf(structuredClone(rows) as unknown as T[]);
    }

    // sandbox_investigations
    if (/\bsandbox_investigations\b/i.test(norm)) {
      if (/^SELECT\b/i.test(norm)) {
        if (/WHERE id = \$1/i.test(norm)) {
          const id = String(values[0]);
          if (/\bFOR UPDATE\b/i.test(norm)) {
            this.recordLock(clientId, `sandbox_investigations:${id}`);
            await this.acquireRowLock(`sandbox_investigations:${id}`, clientId);
          }
          const hit = this.state.sandboxInvestigations.find((r) => r.id === id);
          return resultOf((hit ? [structuredClone(hit)] : []) as unknown as T[]);
        }
        const rows = [...this.state.sandboxInvestigations].sort((a, b) => {
          const t = Date.parse(String(b.updated_at)) - Date.parse(String(a.updated_at));
          return t !== 0 ? t : String(b.id).localeCompare(String(a.id));
        });
        return resultOf(structuredClone(rows) as unknown as T[]);
      }
      if (/^UPDATE sandbox_investigations\b/i.test(norm)) {
        const id = String(values[0]);
        if (/status <> 'running'/i.test(norm)) {
          await this.acquireRowLock(`sandbox_investigations:${id}`, clientId);
          const row = this.state.sandboxInvestigations.find((r) => r.id === id);
          if (!row) {
            return resultOf<T>([], 0);
          }
          if (row.status === 'running') {
            const staleCutoff = values[2] ? Date.parse(String(values[2])) : NaN;
            const rowUpdated = Date.parse(String(row.updated_at));
            if (!Number.isFinite(staleCutoff) || !Number.isFinite(rowUpdated) || rowUpdated > staleCutoff) {
              return resultOf<T>([], 0);
            }
          }
          row.status = 'running';
          row.updated_at = values[1];
          return resultOf([structuredClone(row)] as unknown as T[], 1);
        }
        const targetId = String(values[values.length - 1]);
        await this.acquireRowLock(`sandbox_investigations:${targetId}`, clientId);
        const row = this.state.sandboxInvestigations.find((r) => r.id === targetId);
        if (!row) return resultOf<T>([], 0);
        const sets = this.parseSetAssignments(norm, values);
        Object.assign(row, structuredClone(sets));
        return resultOf([structuredClone(row)] as unknown as T[], 1);
      }
    }

    // incidents
    if (/\bFROM incidents\b/i.test(norm) || /^UPDATE incidents\b/i.test(norm)) {
      if (/^SELECT\b/i.test(norm)) {
        if (/WHERE id = \$1/i.test(norm)) {
          const id = String(values[0]);
          if (/\bFOR UPDATE\b/i.test(norm)) {
            this.recordLock(clientId, `incidents:${id}`);
            await this.acquireRowLock(`incidents:${id}`, clientId);
          }
          const hit = this.state.incidents.find((r) => r.id === id);
          return resultOf((hit ? [structuredClone(hit)] : []) as unknown as T[]);
        }
        return resultOf(structuredClone(this.state.incidents) as unknown as T[]);
      }
      if (/^UPDATE incidents\b/i.test(norm)) {
        const targetId = String(values[values.length - 1]);
        await this.acquireRowLock(`incidents:${targetId}`, clientId);
        const row = this.state.incidents.find((r) => r.id === targetId);
        if (!row) return resultOf<T>([], 0);
        Object.assign(row, structuredClone(this.parseSetAssignments(norm, values)));
        return resultOf([structuredClone(row)] as unknown as T[], 1);
      }
    }

    // investigations + child tables
    if (/\bFROM investigations\b/i.test(norm) || /^UPDATE investigations\b/i.test(norm)) {
      if (/^SELECT\b/i.test(norm)) {
        if (/WHERE incident_id = \$1/i.test(norm)) {
          const incidentId = String(values[0]);
          if (/\bFOR UPDATE\b/i.test(norm)) {
            this.recordLock(clientId, `investigations:${incidentId}`);
            await this.acquireRowLock(`investigations:${incidentId}`, clientId);
          }
          const hit = this.state.investigations.find((r) => r.incident_id === incidentId);
          return resultOf((hit ? [structuredClone(hit)] : []) as unknown as T[]);
        }
        if (/WHERE id = \$1/i.test(norm)) {
          const hit = this.state.investigations.find((r) => r.id === values[0]);
          return resultOf((hit ? [structuredClone(hit)] : []) as unknown as T[]);
        }
        return resultOf(structuredClone(this.state.investigations) as unknown as T[]);
      }
      if (/^UPDATE investigations\b/i.test(norm)) {
        const targetId = String(values[values.length - 1]);
        const row = this.state.investigations.find((r) => r.id === targetId);
        if (!row) return resultOf<T>([], 0);
        await this.acquireRowLock(`investigations:${String(row.incident_id)}`, clientId);
        Object.assign(row, structuredClone(this.parseSetAssignments(norm, values)));
        return resultOf([structuredClone(row)] as unknown as T[], 1);
      }
    }
    if (/\bFROM investigation_notes\b/i.test(norm)) {
      const ids = new Set(values[0] as string[]);
      return resultOf(
        structuredClone(
          this.state.investigationNotes.filter((r) => ids.has(String(r.investigation_id))),
        ) as unknown as T[],
      );
    }
    if (/\bFROM investigation_tasks\b/i.test(norm)) {
      const ids = new Set(values[0] as string[]);
      return resultOf(
        structuredClone(
          this.state.investigationTasks.filter((r) => ids.has(String(r.investigation_id))),
        ) as unknown as T[],
      );
    }
    if (/\bFROM investigation_timeline_entries\b/i.test(norm)) {
      const ids = new Set(values[0] as string[]);
      return resultOf(
        structuredClone(
          this.state.investigationTimeline.filter((r) => ids.has(String(r.investigation_id))),
        ) as unknown as T[],
      );
    }
    if (/^INSERT INTO investigation_timeline_entries\b/i.test(norm)) {
      this.state.investigationTimeline.push({
        id: values[0],
        investigation_id: values[1],
        event_timestamp: values[2],
        author_id: values[3],
        author_name: values[4],
        event_type: values[5],
        summary: values[6],
        created_seq: this.nextSeq++,
      });
      return resultOf<T>([], 1);
    }
    if (/\bFROM investigation_workflow_steps\b/i.test(norm)) {
      const ids = new Set(values[0] as string[]);
      return resultOf(
        structuredClone(
          this.state.investigationWorkflow.filter((r) => ids.has(String(r.investigation_id))),
        ) as unknown as T[],
      );
    }

    // threat_indicators + append-only children
    if (/\bFROM threat_indicators\b/i.test(norm) || /^UPDATE threat_indicators\b/i.test(norm)) {
      if (/^SELECT\b/i.test(norm)) {
        if (/WHERE id = \$1/i.test(norm)) {
          const id = String(values[0]);
          if (/\bFOR UPDATE\b/i.test(norm)) {
            this.recordLock(clientId, `threat_indicators:${id}`);
            await this.acquireRowLock(`threat_indicators:${id}`, clientId);
          }
          const hit = this.state.threatIndicators.find((r) => r.id === id);
          return resultOf((hit ? [structuredClone(hit)] : []) as unknown as T[]);
        }
        return resultOf(structuredClone(this.state.threatIndicators) as unknown as T[]);
      }
      if (/^UPDATE threat_indicators\b/i.test(norm)) {
        const targetId = String(values[values.length - 1]);
        await this.acquireRowLock(`threat_indicators:${targetId}`, clientId);
        const row = this.state.threatIndicators.find((r) => r.id === targetId);
        if (!row) return resultOf<T>([], 0);
        Object.assign(row, structuredClone(this.parseSetAssignments(norm, values)));
        return resultOf([structuredClone(row)] as unknown as T[], 1);
      }
    }
    if (/\bFROM indicator_source_evidence\b/i.test(norm)) {
      const ids = new Set(values[0] as string[]);
      return resultOf(
        structuredClone(
          this.state.indicatorEvidence.filter((r) => ids.has(String(r.indicator_id))),
        ) as unknown as T[],
      );
    }
    if (/^INSERT INTO indicator_source_evidence\b/i.test(norm)) {
      this.state.indicatorEvidence.push({
        id: values[0],
        indicator_id: values[1],
        source_name: values[2],
        provider_id: values[3],
        origin: values[4],
        is_simulated: values[5],
        reputation: values[6],
        reputation_score: values[7],
        confidence: values[8],
        retrieved_at: values[9],
        summary: values[10],
        metadata: values[11] ? JSON.parse(String(values[11])) : null,
      });
      return resultOf<T>([], 1);
    }
    if (/\bFROM indicator_comments\b/i.test(norm)) {
      const ids = new Set(values[0] as string[]);
      return resultOf(
        structuredClone(
          this.state.indicatorComments.filter((r) => ids.has(String(r.indicator_id))),
        ) as unknown as T[],
      );
    }
    if (/^INSERT INTO indicator_comments\b/i.test(norm)) {
      this.state.indicatorComments.push({
        id: values[0],
        indicator_id: values[1],
        author_id: values[2],
        author_name: values[3],
        created_at: values[4],
        comment: values[5],
      });
      return resultOf<T>([], 1);
    }
    if (/\bFROM indicator_history\b/i.test(norm)) {
      const ids = new Set(values[0] as string[]);
      const rows = this.state.indicatorHistory
        .filter((r) => ids.has(String(r.indicator_id)))
        .sort((a, b) => {
          const t = Date.parse(String(a.event_timestamp)) - Date.parse(String(b.event_timestamp));
          return t !== 0 ? t : Number(a.created_seq) - Number(b.created_seq);
        });
      return resultOf(structuredClone(rows) as unknown as T[]);
    }
    if (/^INSERT INTO indicator_history\b/i.test(norm)) {
      this.state.indicatorHistory.push({
        id: values[0],
        indicator_id: values[1],
        event_timestamp: values[2],
        actor_id: values[3],
        actor_name: values[4],
        action_type: values[5],
        summary: values[6],
        created_seq: this.nextSeq++,
      });
      return resultOf<T>([], 1);
    }

    // audit_logs
    if (/^INSERT INTO audit_logs\b/i.test(norm)) {
      const row = {
        id: values[0],
        timestamp: values[1],
        actor_analyst_id: values[2],
        actor_name: values[3],
        action: values[4],
        resource_type: values[5],
        resource_id: values[6],
        origin: values[7],
        is_simulated: values[8],
        outcome: values[9],
        source_context: values[10],
        details: values[11],
        created_seq: this.nextSeq++,
      };
      this.state.auditLogs.push(row);
      return resultOf([structuredClone(row)] as unknown as T[], 1);
    }
    if (/\bFROM audit_logs\b/i.test(norm)) {
      let rows = [...this.state.auditLogs];
      const rt = norm.match(/\bresource_type = \$(\d+)/i);
      if (rt) {
        rows = rows.filter((r) => r.resource_type === values[Number(rt[1]) - 1]);
      }
      return resultOf(structuredClone(rows) as unknown as T[]);
    }

    // Detection/read-only support tables returned empty for clean evaluation
    if (
      /\bFROM (security_events|dataset_imports|detection_rule_configs|detection_alert_overrides|risk_assessments|notifications|report_history)\b/i.test(
        norm,
      )
    ) {
      return resultOf<T>([]);
    }

    throw new Error(`Unhandled SQL in Stage74eMockPool: ${norm}`);
  }
}

function analystRows() {
  return SIMULATED_ANALYSTS.map((a, idx) => ({
    id: a.id,
    display_order: idx,
    name: a.name,
    email: a.email,
    title: a.title,
    role: a.role,
    shift: a.shift,
    status: a.status,
    avatar_url: a.avatarUrl,
    active_incidents_count: a.activeIncidentsCount,
    is_demo_profile: true,
    is_default_active: idx === 0,
  }));
}

function scanRow(s: SandboxScan): Record<string, unknown> {
  return {
    id: s.id,
    target_type: s.targetType,
    target_label: s.targetLabel,
    submitted_by_analyst_id: s.submittedByAnalystId,
    origin: s.origin,
    is_simulated: s.isSimulated,
    status: s.status,
    verdict: s.verdict,
    risk_score: s.riskScore,
    submitted_at: s.submittedAt,
    completed_at: s.completedAt,
    environment_profile: s.environmentProfile,
    behavioral_observations: s.behavioralObservations,
    network_artifacts: s.networkArtifacts,
    static_notes: s.staticNotes,
  };
}

function sandboxInvRow(s: SandboxInvestigation): Record<string, unknown> {
  return {
    id: s.id,
    normalized_url: s.target.normalizedUrl,
    hostname: s.target.hostname,
    scheme: s.target.scheme,
    port: s.target.port,
    target: s.target,
    status: s.status,
    verdict: s.verdict,
    created_at: s.createdAt,
    updated_at: s.updatedAt,
    completed_at: s.completedAt,
    created_by_analyst_id: s.createdByAnalystId,
    created_by_analyst_name: s.createdByAnalystName,
    origin: s.origin,
    is_simulated: s.isSimulated,
    inspection_mode: s.inspectionMode,
    modules: s.modules,
    findings: s.findings,
    evidence: s.evidence,
    provider_results: s.providerResults,
    risk_assessment: s.riskAssessment,
    ai_analysis: s.aiAnalysis,
    report: s.report,
    linked_incident_id: s.linkedIncidentId,
    linked_event_ids: s.linkedEventIds,
    linked_indicator_ids: s.linkedIndicatorIds,
    notes: s.notes,
  };
}

function incidentRow(inc: Incident): Record<string, unknown> {
  return {
    id: inc.id,
    created_seq: 1,
    title: inc.title,
    description: inc.description,
    origin: inc.origin,
    is_simulated: inc.isSimulated,
    severity: inc.severity,
    priority: inc.priority,
    category: inc.category,
    status: inc.status,
    assigned_analyst_id: inc.assignedAnalystId,
    created_at: inc.createdAt,
    updated_at: inc.updatedAt,
    resolved_at: inc.resolvedAt,
    closed_at: inc.closedAt,
    resolution_summary: inc.resolutionSummary,
    affected_assets: inc.affectedAssets,
    affected_accounts: inc.affectedAccounts,
    related_event_ids: inc.relatedEventIds,
    indicator_ids: inc.indicatorIds,
    linked_detection_ids: inc.linkedDetectionIds,
    dataset_ids: inc.datasetMeta?.datasetIds ?? [],
    import_ids: inc.datasetMeta?.importIds ?? [],
    dataset_meta: inc.datasetMeta ?? null,
    risk_score: inc.riskScore,
    sla_minutes_remaining: inc.slaMinutesRemaining,
  };
}

function investigationRow(inv: Investigation): Record<string, unknown> {
  return {
    id: inv.id,
    incident_id: inv.incidentId,
    title: inv.title,
    lead_analyst_id: inv.leadAnalystId,
    status: inv.status,
    origin: inv.origin,
    is_simulated: inv.isSimulated,
    started_at: inv.startedAt,
    updated_at: inv.updatedAt,
    hypothesis: inv.hypothesis,
    findings: inv.findings,
    evidence_artifacts: inv.evidenceArtifacts,
  };
}

function indicatorRow(ioc: ThreatIndicator): Record<string, unknown> {
  return {
    id: ioc.id,
    type: ioc.type,
    value: ioc.value,
    origin: ioc.origin,
    is_simulated: ioc.isSimulated,
    reputation: ioc.reputation,
    reputation_score: ioc.reputationScore,
    reputation_rationale: ioc.reputationRationale,
    confidence: ioc.confidence,
    severity: ioc.severity,
    description: ioc.description,
    threat_actor: ioc.threatActor,
    campaign: ioc.campaign,
    malware_family: ioc.malwareFamily,
    first_seen: ioc.firstSeen,
    last_seen: ioc.lastSeen,
    tags: ioc.tags,
    source_feed: ioc.sourceFeed,
    active: ioc.active,
    reviewed: ioc.reviewed,
    reviewed_by_analyst_id: ioc.reviewedByAnalystId,
    reviewed_by_analyst_name: ioc.reviewedByAnalystName,
    reviewed_at: ioc.reviewedAt,
  };
}

function makeSandboxInv(overrides?: Partial<SandboxInvestigation>): SandboxInvestigation {
  return {
    id: 'SBX-INV-9001',
    target: {
      rawInput: 'https://portal.example.test/login?tab=sso',
      normalizedUrl: 'https://portal.example.test/login?tab=sso',
      scheme: 'https',
      hostname: 'portal.example.test',
      port: 443,
      pathname: '/login',
      query: '?tab=sso',
      isIpLiteral: false,
      ipVersion: null,
      resolvedIps: [],
      validationStatus: 'valid',
      validationNotes: [],
    },
    status: 'queued',
    verdict: 'pending',
    createdAt: '2026-12-20T08:00:00.000Z',
    updatedAt: '2026-12-20T08:00:00.000Z',
    completedAt: null,
    createdByAnalystId: SIMULATED_ANALYSTS[0].id,
    createdByAnalystName: SIMULATED_ANALYSTS[0].name,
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
    notes: ['Initial analyst submission note.'],
    ...overrides,
  };
}

function makeService(pool: Stage74eMockPool, registry?: ExternalThreatIntelRegistry) {
  const store = new PostgresSentinelDataStore(pool);
  const service = new SentinelService(
    store,
    new SecurityDetectionEngine(),
    new DatasetIngestionService(store),
  );
  if (registry) {
    (service as unknown as { providerRegistry: ExternalThreatIntelRegistry }).providerRegistry =
      registry;
  }
  return { store, service };
}

function vtOkResponse(): Response {
  return new Response(
    JSON.stringify({
      data: {
        attributes: {
          last_analysis_stats: {
            malicious: 1,
            suspicious: 1,
            harmless: 10,
            undetected: 2,
          },
        },
      },
    }),
    { status: 200, headers: { 'content-type': 'application/json' } },
  );
}

async function runTests(): Promise<void> {
  console.log('=== Stage 7.4E Isolated Mock-Harness Verification Suite ===');

  // Test 1: PostgresSandboxScanRepository ordering, filtering, escaped ILIKE, read-only, tx-safe
  {
    const specialScan: SandboxScan = {
      ...SIMULATED_SANDBOX_SCANS[0],
      id: 'DB-SBX-SPECIAL',
      targetLabel: 'loader_100%\\sample.ps1',
      submittedAt: '2026-12-19T12:00:00Z',
      staticNotes: 'Strictly database-backed row (never from SimulatedSentinelRepository).',
    };
    const pool = new Stage74eMockPool({
      analysts: analystRows(),
      sandboxScans: [...SIMULATED_SANDBOX_SCANS, specialScan].map(scanRow),
    });
    const store = new PostgresSentinelDataStore(pool);
    assert.ok(store.sandboxScans instanceof PostgresSandboxScanRepository);
    assert.equal('stage74Fallback' in store, false);

    const all = await store.sandboxScans.findAll();
    assert.deepEqual(
      all.map((s) => s.id),
      ['DB-SBX-SPECIAL', 'SIM-SBX-109', 'SIM-SBX-108', 'SIM-SBX-107'],
    );
    assert.equal((await store.sandboxScans.findById('DB-SBX-SPECIAL'))?.targetLabel, specialScan.targetLabel);
    assert.equal(await store.sandboxScans.findById('MISSING-ID'), null);

    // Filters
    const suspicious = await store.sandboxScans.findAll({ verdict: 'suspicious', origin: 'SIMULATED', status: 'completed' });
    assert.deepEqual(suspicious.map((s) => s.id), ['SIM-SBX-108']);

    // Escaped ILIKE must match literal %, _, \ and NOT act as wildcard
    const literalPercent = await store.sandboxScans.findAll({ search: '100%\\' });
    assert.deepEqual(literalPercent.map((s) => s.id), ['DB-SBX-SPECIAL']);
    const literalUnderscore = await store.sandboxScans.findAll({ search: 'loader_100' });
    assert.deepEqual(literalUnderscore.map((s) => s.id), ['DB-SBX-SPECIAL']);
    const noWildcard = await store.sandboxScans.findAll({ search: 'loaderX100' });
    assert.equal(noWildcard.length, 0);

    // Transactional read with zero overlapping client queries
    const inTx = await store.runInTransaction(async (tx) => {
      assert.ok(tx.sandboxScans instanceof PostgresSandboxScanRepository);
      const a = await tx.sandboxScans.findAll();
      const b = await tx.sandboxScans.findById('SIM-SBX-109');
      return { count: a.length, found: b?.id };
    });
    assert.equal(inTx.count, 4);
    assert.equal(inTx.found, 'SIM-SBX-109');
    assert.ok(pool.queries.filter((q) => /sandbox_scans/i.test(q.sql)).every((q) => q.sql.startsWith('SELECT')));
    console.log('PASS  1. PostgresSandboxScanRepository ordering, filters, escaped ILIKE, read-only, zero fallback');
  }

  // Test 2: FOR UPDATE guard rejects non-transactional pool calls
  {
    const pool = new Stage74eMockPool({
      analysts: analystRows(),
      incidents: [incidentRow(SIMULATED_INCIDENTS[0])],
      investigations: [investigationRow(SIMULATED_INVESTIGATIONS[0])],
      threatIndicators: [indicatorRow(SIMULATED_INDICATORS[0])],
      sandboxInvestigations: [sandboxInvRow(makeSandboxInv())],
    });
    const store = new PostgresSentinelDataStore(pool);
    await assert.rejects(() => store.incidents.findByIdForUpdate(SIMULATED_INCIDENTS[0].id), /requires an active transaction/i);
    await assert.rejects(() => store.investigations.findByIncidentIdForUpdate(SIMULATED_INCIDENTS[0].id), /requires an active transaction/i);
    await assert.rejects(() => store.indicators.findByIdForUpdate(SIMULATED_INDICATORS[0].id), /requires an active transaction/i);
    await assert.rejects(() => store.sandboxInvestigations.findByIdForUpdate('SBX-INV-9001'), /requires an active transaction/i);
    console.log('PASS  2. FOR UPDATE methods reject non-transactional pool execution');
  }

  // Test 3: Failure recovery transitions running -> failed, redacts secrets, audits, preserves original error even if compensation fails
  {
    const pool = new Stage74eMockPool({
      analysts: analystRows(),
      sandboxInvestigations: [sandboxInvRow(makeSandboxInv({ linkedIncidentId: SIMULATED_INCIDENTS[0].id }))],
    });
    const failingRegistry = new ExternalThreatIntelRegistry({
      apiKeyOverrides: { virustotal: 'mock-test-key' },
      minIntervalOverrides: { virustotal: 0 },
      fetchFn: async () => vtOkResponse(),
    });
    // Override orchestrator failure by forcing final commit transaction failure first
    let failFinalUpdate = true;
    pool.onQuery = (sql) => {
      if (failFinalUpdate && /^UPDATE sandbox_investigations\b/i.test(sql) && !/status <> 'running'/i.test(sql)) {
        failFinalUpdate = false;
        throw new Error('Final DB write failed for https://evil.test/cb?token=FINAL_SECRET_123');
      }
    };

    const { service } = makeService(pool, failingRegistry);
    await assert.rejects(
      () => service.analyzeSandboxInvestigation('SBX-INV-9001'),
      /Final DB write failed/,
    );
    const failedRow = pool.state.sandboxInvestigations[0];
    assert.equal(failedRow.status, 'failed');
    assert.equal(failedRow.linked_incident_id, SIMULATED_INCIDENTS[0].id);
    const serializedNotes = JSON.stringify(failedRow.notes);
    assert.equal(serializedNotes.includes('FINAL_SECRET_123'), false);
    assert.ok(serializedNotes.includes('[REDACTED]'));
    const failAudit = pool.state.auditLogs.find((a) => a.action === 'sandbox.investigation.analysis_failed');
    assert.ok(failAudit);
    assert.equal(failAudit.outcome, 'error');
    assert.equal(String(failAudit.details).includes('FINAL_SECRET_123'), false);

    // Now force BOTH final write AND compensating write to fail — original error must survive!
    let finalThrown = false;
    pool.state.sandboxInvestigations[0].status = 'queued';
    pool.onQuery = (sql) => {
      if (/^UPDATE sandbox_investigations\b/i.test(sql) && !/status <> 'running'/i.test(sql)) {
        if (!finalThrown) {
          finalThrown = true;
          throw new Error('PRIMARY_ORIGINAL_ERROR');
        }
        throw new Error('SECONDARY_COMPENSATION_ERROR');
      }
    };
    const origConsoleErr = console.error;
    console.error = () => {};
    try {
      await assert.rejects(
        () => service.analyzeSandboxInvestigation('SBX-INV-9001'),
        /PRIMARY_ORIGINAL_ERROR/,
      );
    } finally {
      console.error = origConsoleErr;
    }
    console.log('PASS  3. Sandbox failure recovery transitions to failed, redacts secrets, audits, preserves original error');
  }

  // Test 4: Atomic analysis claiming rejects simultaneous analysis with HTTP 409 without duplicate runs
  {
    const inv = makeSandboxInv({ id: 'SBX-INV-RACE' });
    const pool = new Stage74eMockPool({
      analysts: analystRows(),
      sandboxInvestigations: [sandboxInvRow(inv)],
    });
    let releaseExternal!: () => void;
    let externalStarted!: () => void;
    const externalStartedPromise = new Promise<void>((r) => (externalStarted = r));
    const externalHoldPromise = new Promise<void>((r) => (releaseExternal = r));
    let externalCalls = 0;

    const slowRegistry = new ExternalThreatIntelRegistry({
      apiKeyOverrides: { virustotal: 'mock-test-key' },
      minIntervalOverrides: { virustotal: 0 },
      fetchFn: async () => {
        externalCalls += 1;
        if (externalCalls === 1) {
          externalStarted();
          await externalHoldPromise;
        }
        return vtOkResponse();
      },
    });

    const { store, service } = makeService(pool, slowRegistry);
    assert.equal(await store.sandboxInvestigations.claimForAnalysis('MISSING', new Date().toISOString()), null);

    const run1 = service.analyzeSandboxInvestigation('SBX-INV-RACE', {
      allowExternalProviders: true,
      allowAiAnalysis: false,
    });
    await externalStartedPromise;
    assert.equal(pool.activeTxCount, 0, 'External provider call must run outside DB transactions');
    assert.equal(pool.state.sandboxInvestigations[0].status, 'running');

    // Second concurrent call must fail immediately with HTTP 409 and NOT mark row failed
    await assert.rejects(
      () => service.analyzeSandboxInvestigation('SBX-INV-RACE'),
      (err: unknown) => err instanceof SentinelServiceError && err.statusCode === 409,
    );
    assert.equal(pool.state.sandboxInvestigations[0].status, 'running');
    assert.equal(externalCalls, 1);

    releaseExternal();
    const done1 = await run1;
    assert.notEqual(done1.investigation.status, 'running');
    assert.notEqual(done1.investigation.status, 'failed');
    assert.equal(externalCalls, 1);
    console.log('PASS  4. Atomic analysis claim rejects concurrent analysis with HTTP 409 and zero duplicate external calls');
  }

  // Test 5: Concurrent linkSandboxInvestigationToIncident during analysis preserves linkedIncidentId, notes, merged IDs, and fixed lock order
  {
    const inc = { ...SIMULATED_INCIDENTS[0], relatedEventIds: ['EVT-BASE'], indicatorIds: ['IOC-BASE'] };
    const dossier = { ...SIMULATED_INVESTIGATIONS[0], incidentId: inc.id, evidenceArtifacts: ['ART-BASE'] };
    const inv = makeSandboxInv({ id: 'SBX-INV-MERGE', linkedEventIds: ['EVT-SBX'], linkedIndicatorIds: ['IOC-SBX'] });
    const pool = new Stage74eMockPool({
      analysts: analystRows(),
      incidents: [incidentRow(inc)],
      investigations: [investigationRow(dossier)],
      sandboxInvestigations: [sandboxInvRow(inv)],
    });

    let releaseExternal!: () => void;
    let externalStarted!: () => void;
    const started = new Promise<void>((r) => (externalStarted = r));
    const hold = new Promise<void>((r) => (releaseExternal = r));

    let gateSignaled = false;
    const gateRegistry = new ExternalThreatIntelRegistry({
      apiKeyOverrides: { virustotal: 'mock-test-key' },
      minIntervalOverrides: { virustotal: 0 },
      fetchFn: async () => {
        if (!gateSignaled) {
          gateSignaled = true;
          externalStarted();
          await hold;
        }
        return vtOkResponse();
      },
    });

    const { service } = makeService(pool, gateRegistry);
    const analysisPromise = service.analyzeSandboxInvestigation('SBX-INV-MERGE', {
      allowExternalProviders: true,
      allowAiAnalysis: false,
    });
    await started;

    pool.lockOrderByClient.clear();
    // Two concurrent links while analysis is in-flight
    await Promise.all([
      service.linkSandboxInvestigationToIncident('SBX-INV-MERGE', {
        incidentId: inc.id,
        note: 'First analyst note https://x.test/?token=LINK_SECRET',
      }),
      service.linkSandboxInvestigationToIncident('SBX-INV-MERGE', {
        incidentId: inc.id,
        note: 'Second analyst note',
      }),
    ]);

    // Verify consistent lock ordering across BOTH concurrent link transactions
    assert.equal(pool.lockOrderByClient.size, 2);
    for (const order of pool.lockOrderByClient.values()) {
      assert.deepEqual(order, [
        'sandbox_investigations:SBX-INV-MERGE',
        `incidents:${inc.id}`,
        `investigations:${inc.id}`,
      ]);
    }

    releaseExternal();
    const detail = await analysisPromise;

    assert.equal(detail.investigation.linkedIncidentId, inc.id);
    assert.equal(detail.investigation.notes.length, 3);
    assert.ok(detail.investigation.notes.some((n) => n.includes('First analyst note') && n.includes('[REDACTED]') && !n.includes('LINK_SECRET')));
    assert.ok(detail.investigation.notes.some((n) => n.includes('Second analyst note')));
    assert.ok(detail.investigation.linkedEventIds.includes('EVT-SBX'));
    assert.ok(detail.investigation.linkedIndicatorIds.includes('IOC-SBX'));
    assert.ok((pool.state.incidents[0].related_event_ids as string[]).includes('EVT-SBX'));
    assert.ok((pool.state.incidents[0].indicator_ids as string[]).includes('IOC-SBX'));
    assert.equal(pool.state.investigationTimeline.length, 2);
    console.log('PASS  5. Field-scoped updates & FOR UPDATE lock order preserve concurrent links, notes, and dossier entries');
  }

  // Test 6: Concurrent threat indicator scalar updates + review + comment + external lookup serialize cleanly
  {
    const baseIoc = {
      ...SIMULATED_INDICATORS[0],
      id: 'IOC-CONC-1',
      severity: 'medium' as const,
      reputation: 'suspicious' as const,
      reputationScore: 55,
      reviewed: false,
      tags: ['baseline'],
    };
    const pool = new Stage74eMockPool({
      analysts: analystRows(),
      threatIndicators: [indicatorRow(baseIoc)],
    });

    let releaseProvider!: () => void;
    let providerStarted!: () => void;
    const pStarted = new Promise<void>((r) => (providerStarted = r));
    const pHold = new Promise<void>((r) => (releaseProvider = r));

    const extRegistry = new ExternalThreatIntelRegistry({
      apiKeyOverrides: { virustotal: 'mock-test-key' },
      minIntervalOverrides: { virustotal: 0 },
      fetchFn: async () => {
        providerStarted();
        await pHold;
        return vtOkResponse();
      },
    });

    const { service } = makeService(pool, extRegistry);

    const extLookup = service.lookupExternalProvider('virustotal', { indicatorId: 'IOC-CONC-1' });
    await pStarted;
    assert.equal(pool.activeTxCount, 0, 'External indicator provider lookup must run outside DB transactions');

    await Promise.all([
      service.updateThreatIndicator('IOC-CONC-1', {
        severity: 'critical',
        tags: ['baseline', 'escalated'],
        rationale: 'Escalated severity during triage.',
      }),
      service.updateThreatIndicator('IOC-CONC-1', {
        reputation: 'malicious',
        description: 'Confirmed C2 infrastructure.',
        rationale: 'Updated reputation after correlation.',
      }),
      service.markIndicatorReviewed('IOC-CONC-1', true),
      service.addIndicatorComment('IOC-CONC-1', 'Analyst verified telemetry hit.'),
    ]);

    releaseProvider();
    await extLookup;

    const finalDetail = await service.getThreatIndicatorDetail('IOC-CONC-1');
    assert.equal(finalDetail.indicator.severity, 'critical');
    assert.equal(finalDetail.indicator.reputation, 'malicious');
    assert.equal(finalDetail.indicator.description, 'Confirmed C2 infrastructure.');
    assert.deepEqual(finalDetail.indicator.tags, ['baseline', 'escalated']);
    assert.equal(finalDetail.indicator.reviewed, true);
    assert.equal(finalDetail.indicator.comments.length, 1);
    // 4 mutation histories + 1 provider lookup history = 5
    assert.equal(finalDetail.indicator.history.length, 5);
    // 1 analyst assessment evidence (reputation changed) + 1 external provider evidence = 2
    assert.equal(finalDetail.indicator.sourceEvidence.length, 2);
    console.log('PASS  6. Threat indicator scalar updates, review, comment, and external lookup preserve all updates and append-only records');
  }

  // Test 7: Defensive URL-redaction wrappers in report builder, Gemini digest, and SafeHttpError
  {
    const secret = 'DEFENSIVE_WRAP_SECRET_888';
    const inv = makeSandboxInv({
      aiAnalysis: {
        status: 'completed',
        provenance: 'AI_GENERATED',
        model: 'mock-model',
        generatedAt: '2026-12-20T08:20:00.000Z',
        summary: `Model observed callback https://cb.example.test/?access_token=${secret}`,
        correlatedPatterns: [],
        verifiedEvidenceRefs: [],
        hypotheses: [],
        uncertaintyNotes: [],
        recommendedSteps: [`Block https://cb.example.test/#/auth?token=${secret}`],
      },
    });
    const report = buildSandboxGeneratedReportPayload({
      investigation: inv,
      analyst: SIMULATED_ANALYSTS[0],
      linkedIncident: null,
      relatedEvents: [
        {
          id: 'EVT-URL-1',
          timestamp: '2026-12-20T08:00:00.000Z',
          sourceIp: '198.51.100.10',
          destinationIp: '203.0.113.20',
          sourcePort: 5000,
          destinationPort: 443,
          protocol: 'HTTPS',
          eventType: 'network_connection',
          category: 'network_anomaly',
          severity: 'high',
          status: 'new',
          host: 'ws-1',
          origin: 'LOCAL_TELEMETRY',
          isSimulated: false,
          summary: `HTTP GET https://evt.example.test/?api_key=${secret}`,
          rawPayloadSummary: 'GET /',
          sensorId: 'sensor-1',
          mitreTactic: 'Command and Control',
          mitreTechnique: 'T1071',
        },
      ],
      relatedIndicators: [],
      relatedDetections: [
        {
          id: 'DET-URL-1',
          ruleId: 'R-1',
          ruleName: 'Suspicious URL',
          ruleDescription: 'desc',
          detectionCategory: 'suspicious_outbound',
          severity: 'high',
          confidence: 90,
          status: 'open',
          origin: 'LOCAL_TELEMETRY',
          isSimulated: false,
          detectedAt: '2026-12-20T08:00:00.000Z',
          firstEventAt: '2026-12-20T08:00:00.000Z',
          lastEventAt: '2026-12-20T08:00:00.000Z',
          title: `Matched https://det.example.test/?session=${secret}`,
          explanation: 'explanation',
          conditions: [],
          recommendedAction: 'review',
          mitreTechnique: 'T1071',
          sourceIps: [],
          destinationIps: [],
          affectedHosts: [],
          associatedEventIds: [],
          matchedEventCount: 1,
          relatedIndicatorIds: [],
          linkedIncidentId: null,
        },
      ],
    });
    assert.equal(JSON.stringify(report).includes(secret), false);
    assert.ok(JSON.stringify(report).includes('[REDACTED]'));

    let capturedDigest = '';
    await runGeminiSandboxAnalysis(
      {
        target: inv.target,
        modules: [
          {
            moduleId: 'url_scanner',
            name: 'URL',
            status: 'completed',
            provenance: 'LOCAL_TELEMETRY',
            startedAt: '2026-12-20T08:00:00.000Z',
            completedAt: '2026-12-20T08:00:01.000Z',
            summary: `Module saw https://mod.example.test/?token=${secret}`,
            findings: [],
            limitations: [],
          },
        ],
        findings: [
          {
            id: 'F-1',
            moduleId: 'url_scanner',
            title: 'Finding',
            description: `Description with https://fnd.example.test/?password=${secret}`,
            severity: 'low',
            confidence: 70,
            evidence: [],
            source: 'test',
            provenance: 'LOCAL_TELEMETRY',
            timestamp: '2026-12-20T08:00:00.000Z',
            analysisStatus: 'completed',
          },
        ],
        providerResults: [
          {
            providerId: 'virustotal',
            providerName: 'VT',
            indicatorType: 'url',
            queriedValue: 'https://prov.example.test/',
            status: 'available',
            provenance: 'EXTERNAL_THREAT_INTEL',
            reputation: 'clean',
            reputationScore: 0,
            confidence: 90,
            summary: `Provider note https://prov.example.test/?secret=${secret}`,
            retrievedAt: '2026-12-20T08:00:00.000Z',
          },
        ],
        riskAssessment: {
          score: 10,
          classification: 'Low',
          verdict: 'benign',
          verdictRationale: 'Test',
          confidence: 70,
          contributingFindings: [],
          corroboratingSourcesCount: 1,
          conflictingEvidenceNotes: [],
          limitations: [],
          missingEvidence: [],
          calculatedAt: '2026-12-20T08:00:00.000Z',
          methodologyNote: 'Test methodology',
        },
      },
      {
        apiKey: 'mock-key-for-test',
        generateFn: async ({ userInput }) => {
          capturedDigest = userInput;
          return JSON.stringify({
            summary: 'Clean',
            hypotheses: [],
            uncertaintyNotes: [],
            recommendedSteps: [],
          });
        },
      },
    );
    assert.equal(capturedDigest.includes(secret), false);
    assert.ok(capturedDigest.includes('[REDACTED]'));

    const safeErrResult = await safeFetchStaticWebsite('https://example.com/', {
      policy: {
        ...getSandboxInspectionPolicy(),
        liveInspectionEnabled: true,
      },
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      transport: async () => {
        throw new SafeHttpError('NETWORK_ERROR', `Failed fetching https://err.example.test/?token=${secret}`);
      },
    });
    assert.equal(safeErrResult.outcome, 'network_error');
    assert.equal(safeErrResult.reason.includes(secret), false);
    assert.ok(safeErrResult.reason.includes('[REDACTED]'));
    console.log('PASS  7. Defensive URL-redaction wrappers scrub reports, Gemini digests, and SafeHttpError reasons');
  }

  // Test 8: Post-commit getSandboxInvestigationDetail failure must NOT trigger failure compensation
  {
    const pool = new Stage74eMockPool({
      analysts: analystRows(),
      sandboxInvestigations: [sandboxInvRow(makeSandboxInv({ id: 'SBX-INV-POSTCOMMIT' }))],
    });
    const okRegistry = new ExternalThreatIntelRegistry({
      apiKeyOverrides: { virustotal: 'mock-test-key' },
      minIntervalOverrides: { virustotal: 0 },
      fetchFn: async () => vtOkResponse(),
    });

    let completionUpdateSeen = false;
    let postCommitFailureInjected = false;
    pool.onQuery = (sql, _values, viaTxClient) => {
      if (
        /^UPDATE sandbox_investigations\b/i.test(sql) &&
        !/status <> 'running'/i.test(sql)
      ) {
        completionUpdateSeen = true;
      }
      if (
        completionUpdateSeen &&
        !postCommitFailureInjected &&
        !viaTxClient &&
        /^SELECT\b/i.test(sql) &&
        /\bFROM sandbox_investigations\b/i.test(sql)
      ) {
        postCommitFailureInjected = true;
        throw new Error('POST_COMMIT_READ_TRANSIENT_ERROR');
      }
    };

    const { service } = makeService(pool, okRegistry);
    await assert.rejects(
      () =>
        service.analyzeSandboxInvestigation('SBX-INV-POSTCOMMIT', {
          allowExternalProviders: true,
          allowAiAnalysis: false,
        }),
      /POST_COMMIT_READ_TRANSIENT_ERROR/,
    );
    assert.equal(postCommitFailureInjected, true);

    const row = pool.state.sandboxInvestigations[0];
    assert.notEqual(row.status, 'running');
    assert.notEqual(row.status, 'failed');
    assert.ok(row.completed_at !== null && row.completed_at !== undefined);
    assert.ok(row.risk_assessment !== null && row.risk_assessment !== undefined);
    assert.ok(row.report !== null && row.report !== undefined);
    assert.deepEqual(row.notes, ['Initial analyst submission note.']);

    const successAudit = pool.state.auditLogs.find(
      (a) => a.action === 'sandbox.investigation.analyzed',
    );
    const failAudit = pool.state.auditLogs.find(
      (a) => a.action === 'sandbox.investigation.analysis_failed',
    );
    assert.ok(successAudit);
    assert.equal(failAudit, undefined);
    console.log('PASS  8. Post-commit detail read failure leaves committed analysis intact with zero failure compensation');
  }

  // Test 9: Failed re-analysis clears stale completion artifacts while preserving notes, links, evidence, creator metadata, and original error
  {
    const priorEvidence = [
      {
        id: 'EVD-PRIOR-1',
        type: 'url_structure' as const,
        label: 'Prior URL check',
        value: 'https://portal.example.test/login?tab=sso',
        detail: 'Collected on prior run.',
        provenance: 'LOCAL_TELEMETRY' as const,
        reliability: 'medium' as const,
        collectedAt: '2026-12-19T10:00:00.000Z',
      },
    ];
    const priorRisk = {
      score: 72,
      classification: 'High' as const,
      verdict: 'malicious' as const,
      verdictRationale: 'Prior verdict rationale',
      confidence: 80,
      contributingFindings: [],
      corroboratingSourcesCount: 2,
      conflictingEvidenceNotes: [],
      limitations: [],
      missingEvidence: [],
      calculatedAt: '2026-12-19T10:05:00.000Z',
      methodologyNote: 'Prior scoring methodology',
    };
    const priorAi = {
      status: 'completed' as const,
      provenance: 'AI_GENERATED' as const,
      model: 'mock-model',
      generatedAt: '2026-12-19T10:05:10.000Z',
      summary: 'Prior AI summary',
      correlatedPatterns: [],
      verifiedEvidenceRefs: [],
      hypotheses: [],
      uncertaintyNotes: [],
      recommendedSteps: [],
    };
    const priorReport = {
      investigationId: 'SBX-INV-REANALYZE',
      generatedAt: '2026-12-19T10:06:00.000Z',
      targetUrl: 'https://portal.example.test/login?tab=sso',
      status: 'completed' as const,
      overallProvenance: 'LOCAL_TELEMETRY' as const,
      executiveSummary: 'Prior report summary',
      riskAssessment: priorRisk,
      moduleSummaries: [],
      findingsCount: 0,
      limitations: [],
      aiAnalysis: priorAi,
    };

    const previouslyCompleted = makeSandboxInv({
      id: 'SBX-INV-REANALYZE',
      status: 'completed',
      verdict: 'malicious',
      completedAt: '2026-12-19T10:06:00.000Z',
      riskAssessment: priorRisk,
      aiAnalysis: priorAi,
      report: priorReport,
      evidence: priorEvidence,
      linkedIncidentId: SIMULATED_INCIDENTS[0].id,
      linkedEventIds: ['EVT-PRIOR-1'],
      linkedIndicatorIds: ['IOC-PRIOR-1'],
      notes: ['Initial analyst submission note.', 'Linked to INC-PRIOR by SOC analyst.'],
    });

    const pool = new Stage74eMockPool({
      analysts: analystRows(),
      sandboxInvestigations: [sandboxInvRow(previouslyCompleted)],
    });

    let execErrorInjected = false;
    pool.onQuery = (sql) => {
      if (!execErrorInjected && /\bFROM security_events\b/i.test(sql)) {
        execErrorInjected = true;
        throw new Error('EXECUTION_STAGE_BOOM https://evil.test/?token=REANALYZE_SECRET_456');
      }
    };

    const { service } = makeService(pool);
    await assert.rejects(
      () => service.analyzeSandboxInvestigation('SBX-INV-REANALYZE'),
      /EXECUTION_STAGE_BOOM/,
    );
    assert.equal(execErrorInjected, true);

    const row = pool.state.sandboxInvestigations[0];
    assert.equal(row.status, 'failed');
    assert.equal(row.verdict, 'pending');
    assert.equal(row.completed_at, null);
    assert.equal(row.risk_assessment, null);
    assert.equal(row.ai_analysis, null);
    assert.equal(row.report, null);

    // Preserved non-completion fields
    assert.equal(row.linked_incident_id, SIMULATED_INCIDENTS[0].id);
    assert.equal(row.created_by_analyst_id, SIMULATED_ANALYSTS[0].id);
    assert.equal(row.created_by_analyst_name, SIMULATED_ANALYSTS[0].name);
    assert.deepEqual(row.linked_event_ids, ['EVT-PRIOR-1']);
    assert.deepEqual(row.linked_indicator_ids, ['IOC-PRIOR-1']);
    assert.equal((row.evidence as unknown[]).length, 1);

    const notes = row.notes as string[];
    assert.equal(notes.length, 3);
    assert.equal(notes[0], 'Initial analyst submission note.');
    assert.equal(notes[1], 'Linked to INC-PRIOR by SOC analyst.');
    assert.ok(notes[2].includes('EXECUTION_STAGE_BOOM'));
    assert.ok(notes[2].includes('[REDACTED]'));
    assert.equal(notes[2].includes('REANALYZE_SECRET_456'), false);

    const failAudit = pool.state.auditLogs.find(
      (a) => a.action === 'sandbox.investigation.analysis_failed',
    );
    assert.ok(failAudit);
    assert.equal(failAudit.outcome, 'error');
    assert.equal(String(failAudit.details).includes('REANALYZE_SECRET_456'), false);
    console.log('PASS  9. Failed re-analysis clears stale completion artifacts while preserving notes, links, evidence, and creator metadata');
  }

  console.log('\nStage 7.4E Mock-Harness Verification Suite: 9/9 passed, 0 failed.');
}

runTests().catch((err) => {
  console.error('FAIL  Stage 7.4E tests:', err);
  process.exit(1);
});
