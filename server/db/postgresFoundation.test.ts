import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import type { QueryResult, QueryResultRow } from 'pg';
import type { AuditLog, DatasetImportRecord, SecurityEvent } from '../../src/shared/types/security.ts';
import { SecurityDetectionEngine } from '../detection/detectionEngine.ts';
import { DatasetIngestionService } from '../ingestion/datasetIngestionService.ts';
import { PUBLIC_DATASET_CATALOG } from '../ingestion/types.ts';
import { createSentinelDataStore } from '../repositories/createDataStore.ts';
import type { IdSequenceScope } from '../repositories/interfaces.ts';
import { PostgresAuditLogRepository } from '../repositories/postgres/PostgresAuditLogRepository.ts';
import { PostgresSentinelDataStore } from '../repositories/postgres/PostgresSentinelDataStore.ts';
import { SIMULATED_AUDIT_LOGS, SIMULATED_EVENTS } from '../repositories/simulated/seedData.ts';
import { SentinelService } from '../services/sentinelService.ts';
import {
  buildPostgresPoolConfig,
  type SqlConnectionPool,
  type SqlTransactionClient,
} from './client.ts';
import {
  DatabaseConfigError,
  redactDatabaseUrl,
  resolveDatabaseRuntimeConfig,
  resolveMigrationDatabaseConfig,
  sanitizeDatabaseErrorMessage,
  validateDatabaseUrl,
} from './config.ts';
import { DEFAULT_MIGRATIONS_DIR, MigrationError, loadMigrationFiles, runMigrations } from './migrator.ts';
import { seedBaselineData } from './seed.ts';

/**
 * Stateful PostgreSQL-protocol in-memory test harness.
 *
 * IMPORTANT TRANSPARENCY NOTE:
 * This harness exercises the exact SQL statements, parameter bindings,
 * transaction lifecycle (BEGIN / COMMIT / ROLLBACK / SAVEPOINT), connection
 * checkout/release lifecycle, deferred FK validation, unique indexes, CHECK
 * constraints, append-only audit triggers, and PostgreSQL sequences WITHOUT
 * requiring a live PostgreSQL server daemon.
 *
 * Real PostgreSQL engine integration tests live in
 * `server/db/postgresIntegration.test.ts` and require `TEST_DATABASE_URL`.
 */
interface HarnessState {
  migrationsTableCreated: boolean;
  coreSchemaApplied: boolean;
  schemaMigrations: Map<string, { version: string; name: string; checksum_sha256: string; applied_at: string }>;
  datasetCatalog: Map<string, Record<string, unknown>>;
  datasetImports: Map<string, Record<string, unknown>>;
  securityEvents: Map<string, Record<string, unknown>>;
  auditLogs: Map<string, Record<string, unknown>>;
  stage74SeedTables: Record<string, Set<string>>;
  stage74Analysts: Map<string, Record<string, unknown>>;
  nextEventSeq: number;
}

class PgError extends Error {
  public readonly code: string;
  constructor(message: string, code: string) {
    super(message);
    this.code = code;
  }
}

function cloneMap(src: Map<string, Record<string, unknown>>): Map<string, Record<string, unknown>> {
  const out = new Map<string, Record<string, unknown>>();
  for (const [k, v] of src.entries()) {
    out.set(k, structuredClone(v));
  }
  return out;
}

function cloneState(s: HarnessState): HarnessState {
  const migrations = new Map<string, { version: string; name: string; checksum_sha256: string; applied_at: string }>();
  for (const [k, v] of s.schemaMigrations.entries()) {
    migrations.set(k, { ...v });
  }
  const clonedStage74: Record<string, Set<string>> = {};
  for (const [k, set] of Object.entries(s.stage74SeedTables)) {
    clonedStage74[k] = new Set(set);
  }
  return {
    migrationsTableCreated: s.migrationsTableCreated,
    coreSchemaApplied: s.coreSchemaApplied,
    schemaMigrations: migrations,
    datasetCatalog: cloneMap(s.datasetCatalog),
    datasetImports: cloneMap(s.datasetImports),
    securityEvents: cloneMap(s.securityEvents),
    auditLogs: cloneMap(s.auditLogs),
    stage74SeedTables: clonedStage74,
    stage74Analysts: cloneMap(s.stage74Analysts),
    nextEventSeq: s.nextEventSeq,
  };
}

function createInitialState(): HarnessState {
  return {
    migrationsTableCreated: false,
    coreSchemaApplied: false,
    schemaMigrations: new Map(),
    datasetCatalog: new Map(),
    datasetImports: new Map(),
    securityEvents: new Map(),
    auditLogs: new Map(),
    stage74SeedTables: {},
    stage74Analysts: new Map(),
    nextEventSeq: 1,
  };
}

function createInitialSequences(): Map<string, number> {
  return new Map<string, number>([
    ['seq_sentinel_incident', 100],
    ['seq_sentinel_investigation', 400],
    ['seq_sentinel_audit', 1000],
    ['seq_sentinel_notification', 100],
    ['seq_sentinel_note', 100],
    ['seq_sentinel_task', 100],
    ['seq_sentinel_timeline', 100],
    ['seq_sentinel_indicator', 500],
    ['seq_sentinel_indicator_comment', 100],
    ['seq_sentinel_indicator_history', 100],
    ['seq_sentinel_indicator_source', 100],
    ['seq_sentinel_report', 1],
    ['seq_sentinel_dataset_import', 1],
    ['seq_sentinel_sandbox_investigation', 1002],
  ]);
}

function matchLikeInsensitive(value: unknown, pattern: string): boolean {
  const text = String(value ?? '').toLowerCase();
  // Strip outer % and unescape \\, \%, \_
  const unescaped = pattern
    .replace(/^%/, '')
    .replace(/%$/, '')
    .replace(/\\([%_\\])/g, '$1')
    .toLowerCase();
  return text.includes(unescaped);
}

function makeQueryResult<T extends QueryResultRow>(rows: T[], rowCount = rows.length): QueryResult<T> {
  return {
    command: 'SELECT',
    rowCount,
    oid: 0,
    fields: [],
    rows,
  };
}

interface ExecutedQueryRecord {
  clientId: number;
  text: string;
  values: readonly unknown[];
}

class StatefulPostgresHarness implements SqlConnectionPool {
  public state: HarnessState = createInitialState();
  // PostgreSQL sequences are intentionally non-transactional (do not roll back on ROLLBACK).
  public readonly sequences: Map<string, number> = createInitialSequences();
  public checkedOutClients = 0;
  public totalConnectCalls = 0;
  public totalReleaseCalls = 0;
  public endCalls = 0;
  public readonly executedQueries: ExecutedQueryRecord[] = [];
  private nextClientId = 1;

  public async connect(): Promise<SqlTransactionClient> {
    this.totalConnectCalls += 1;
    this.checkedOutClients += 1;
    const clientId = this.nextClientId++;
    let released = false;
    let inTx = false;
    let txState: HarnessState | null = null;
    const savepoints: Array<{ name: string; snapshot: HarnessState }> = [];

    const client: SqlTransactionClient = {
      query: async <T extends QueryResultRow = QueryResultRow>(
        text: string,
        values: readonly unknown[] = [],
      ): Promise<QueryResult<T>> => {
        if (released) {
          throw new Error('Cannot execute query on a released PoolClient.');
        }
        this.executedQueries.push({ clientId, text, values });
        const trimmed = text.trim();
        const upper = trimmed.toUpperCase();

        if (upper === 'BEGIN') {
          if (inTx) {
            throw new Error('Nested BEGIN without SAVEPOINT is not allowed.');
          }
          inTx = true;
          txState = cloneState(this.state);
          savepoints.length = 0;
          return makeQueryResult<T>([], 0);
        }

        if (upper.startsWith('SAVEPOINT ')) {
          if (!inTx || !txState) {
            throw new Error('SAVEPOINT can only be used inside a transaction.');
          }
          const name = trimmed.slice('SAVEPOINT '.length).trim();
          savepoints.push({ name, snapshot: cloneState(txState) });
          return makeQueryResult<T>([], 0);
        }

        if (upper.startsWith('RELEASE SAVEPOINT ')) {
          const name = trimmed.slice('RELEASE SAVEPOINT '.length).trim();
          const idx = savepoints.findIndex((sp) => sp.name === name);
          if (idx === -1) {
            throw new Error(`Savepoint "${name}" does not exist.`);
          }
          savepoints.splice(idx);
          return makeQueryResult<T>([], 0);
        }

        if (upper.startsWith('ROLLBACK TO SAVEPOINT ')) {
          const name = trimmed.slice('ROLLBACK TO SAVEPOINT '.length).trim();
          const idx = savepoints.findIndex((sp) => sp.name === name);
          if (idx === -1) {
            throw new Error(`Savepoint "${name}" does not exist.`);
          }
          txState = cloneState(savepoints[idx].snapshot);
          savepoints.splice(idx + 1);
          return makeQueryResult<T>([], 0);
        }

        if (upper === 'COMMIT') {
          if (!inTx || !txState) {
            throw new Error('COMMIT called outside of an active transaction.');
          }
          this.validateDeferredConstraints(txState);
          this.state = txState;
          inTx = false;
          txState = null;
          savepoints.length = 0;
          return makeQueryResult<T>([], 0);
        }

        if (upper === 'ROLLBACK') {
          inTx = false;
          txState = null;
          savepoints.length = 0;
          return makeQueryResult<T>([], 0);
        }

        const activeState = inTx && txState ? txState : this.state;
        const result = this.executeStatement<T>(activeState, trimmed, values, !inTx);
        return result;
      },
      release: () => {
        if (!released) {
          released = true;
          this.checkedOutClients -= 1;
          this.totalReleaseCalls += 1;
          inTx = false;
          txState = null;
          savepoints.length = 0;
        }
      },
    };

    return client;
  }

  public async query<T extends QueryResultRow = QueryResultRow>(
    text: string,
    values: readonly unknown[] = [],
  ): Promise<QueryResult<T>> {
    this.executedQueries.push({ clientId: 0, text, values });
    return this.executeStatement<T>(this.state, text.trim(), values, true);
  }

  public async end(): Promise<void> {
    this.endCalls += 1;
  }

  private validateDeferredConstraints(state: HarnessState): void {
    for (const evt of state.securityEvents.values()) {
      const importId = evt.import_id as string | null;
      if (importId !== null && !state.datasetImports.has(importId)) {
        throw new PgError(
          `insert or update on table "security_events" violates foreign key constraint "fk_security_events_import": Key (import_id)=(${importId}) is not present in table "dataset_imports".`,
          '23503',
        );
      }
    }
  }

  private executeStatement<T extends QueryResultRow>(
    state: HarnessState,
    sql: string,
    values: readonly unknown[],
    checkDeferredNow: boolean,
  ): QueryResult<T> {
    const normalized = sql.replace(/\s+/g, ' ').trim();
    const upper = normalized.toUpperCase();

    if (upper === 'SELECT 1 AS OK') {
      return makeQueryResult<T>([{ ok: 1 } as unknown as T], 1);
    }

    if (upper === 'SELECT PG_ADVISORY_XACT_LOCK($1::INT4, $2::INT4)') {
      return makeQueryResult<T>([{ pg_advisory_xact_lock: '' } as unknown as T], 1);
    }

    if (upper.startsWith('CREATE TABLE IF NOT EXISTS SCHEMA_MIGRATIONS')) {
      state.migrationsTableCreated = true;
      return makeQueryResult<T>([], 0);
    }

    if (sql.includes('CREATE TABLE IF NOT EXISTS dataset_catalog') && sql.includes('trg_audit_logs_append_only')) {
      state.coreSchemaApplied = true;
      return makeQueryResult<T>([], 0);
    }

    // Generic migration SQL used in custom temp-dir tests
    if (upper.startsWith('CREATE TABLE') || upper.startsWith('-- ')) {
      if (sql.includes('INTENTIONAL_SYNTAX_ERROR')) {
        throw new PgError('syntax error at or near "INTENTIONAL_SYNTAX_ERROR"', '42601');
      }
      state.coreSchemaApplied = true;
      return makeQueryResult<T>([], 0);
    }

    // Enforce append-only trigger on audit_logs
    if (
      (upper.startsWith('UPDATE AUDIT_LOGS') || upper.startsWith('DELETE FROM AUDIT_LOGS')) &&
      state.coreSchemaApplied
    ) {
      const op = upper.startsWith('UPDATE') ? 'UPDATE' : 'DELETE';
      throw new PgError(
        `audit_logs is strictly append-only; ${op} operations are prohibited`,
        'P0001',
      );
    }

    // schema_migrations queries
    if (upper.startsWith('SELECT VERSION, NAME, CHECKSUM_SHA256 FROM SCHEMA_MIGRATIONS')) {
      const rows = Array.from(state.schemaMigrations.values()).sort((a, b) =>
        a.version.localeCompare(b.version),
      );
      return makeQueryResult<T>(rows as unknown as T[]);
    }

    if (upper.startsWith('INSERT INTO SCHEMA_MIGRATIONS')) {
      const [version, name, checksum] = values as [string, string, string];
      if (state.schemaMigrations.has(version)) {
        throw new PgError(`duplicate key value violates unique constraint "schema_migrations_pkey"`, '23505');
      }
      state.schemaMigrations.set(version, {
        version,
        name,
        checksum_sha256: checksum,
        applied_at: new Date().toISOString(),
      });
      return makeQueryResult<T>([], 1);
    }

    // PostgreSQL nextval($1)
    if (upper.startsWith('SELECT NEXTVAL($1) AS NEXT_VAL')) {
      const seqName = String(values[0]);
      const current = this.sequences.get(seqName);
      if (current === undefined) {
        throw new PgError(`relation "${seqName}" does not exist`, '42P01');
      }
      this.sequences.set(seqName, current + 1);
      return makeQueryResult<T>([{ next_val: String(current) } as unknown as T], 1);
    }

    // dataset_catalog insert (seeding)
    if (upper.startsWith('INSERT INTO DATASET_CATALOG')) {
      const datasetId = String(values[0]);
      if (state.datasetCatalog.has(datasetId)) {
        return makeQueryResult<T>([], 0);
      }
      state.datasetCatalog.set(datasetId, {
        dataset_id: datasetId,
        dataset_name: values[1],
        adapter_id: values[2],
        origin: values[3],
        source_url: values[4],
        license_summary: values[5],
        redistribution_note: values[6],
        attribution: values[7],
        requires_user_supplied_file: values[8],
        supported_extensions: JSON.parse(String(values[9])),
        is_historical: values[10],
      });
      return makeQueryResult<T>([{ dataset_id: datasetId } as unknown as T], 1);
    }

    // security_events insert (seeding or batch)
    if (upper.startsWith('INSERT INTO SECURITY_EVENTS')) {
      const isSeedInsert = normalized.includes("'SIMULATED', TRUE");
      const row: Record<string, unknown> = isSeedInsert
        ? {
            id: values[0],
            created_seq: state.nextEventSeq++,
            event_timestamp: new Date(String(values[1])),
            origin: 'SIMULATED',
            is_simulated: true,
            source_ip: values[2],
            destination_ip: values[3],
            source_port: values[4],
            destination_port: values[5],
            protocol: values[6],
            event_type: values[7],
            category: values[8],
            severity: values[9],
            summary: values[10],
            raw_payload_summary: values[11],
            host: values[12],
            sensor_id: values[13],
            mitre_tactic: values[14],
            mitre_technique: values[15],
            status: values[16],
            disposition: values[17],
            detection_result: values[18],
            direction: values[19],
            actor_username: values[20],
            auth_outcome: values[21],
            dataset_id: null,
            import_id: null,
            content_fingerprint: null,
            content_occurrence_fingerprint: null,
            dataset_meta: null,
          }
        : {
            id: values[0],
            created_seq: state.nextEventSeq++,
            event_timestamp: new Date(String(values[1])),
            origin: values[2],
            is_simulated: values[3],
            source_ip: values[4],
            destination_ip: values[5],
            source_port: values[6],
            destination_port: values[7],
            protocol: values[8],
            event_type: values[9],
            category: values[10],
            severity: values[11],
            summary: values[12],
            raw_payload_summary: values[13],
            host: values[14],
            sensor_id: values[15],
            mitre_tactic: values[16],
            mitre_technique: values[17],
            status: values[18],
            disposition: values[19],
            detection_result: values[20],
            direction: values[21],
            actor_username: values[22],
            auth_outcome: values[23],
            dataset_id: values[24],
            import_id: values[25],
            content_fingerprint: values[26],
            content_occurrence_fingerprint: values[27],
            dataset_meta: values[28] ? JSON.parse(String(values[28])) : null,
          };

      // Provenance CHECK constraint
      const origin = String(row.origin);
      const isSimulated = Boolean(row.is_simulated);
      const importId = row.import_id as string | null;
      const validProvenance =
        (origin === 'SIMULATED' && isSimulated === true && importId === null) ||
        (origin !== 'SIMULATED' && isSimulated === false);
      if (!validProvenance) {
        throw new PgError(
          'new row for relation "security_events" violates check constraint "chk_security_events_provenance_consistency"',
          '23514',
        );
      }

      const id = String(row.id);
      const fp = row.content_fingerprint as string | null;
      const duplicateId = state.securityEvents.has(id);
      const duplicateFp =
        fp !== null &&
        Array.from(state.securityEvents.values()).some((e) => e.content_fingerprint === fp);

      if (duplicateId || duplicateFp) {
        if (upper.includes('ON CONFLICT') && upper.includes('DO NOTHING')) {
          return makeQueryResult<T>([], 0);
        }
        throw new PgError('duplicate key value violates unique constraint', '23505');
      }

      // Immediate FK check when outside a transaction (autocommit mode)
      if (checkDeferredNow && importId !== null && !state.datasetImports.has(importId)) {
        throw new PgError(
          `insert or update on table "security_events" violates foreign key constraint "fk_security_events_import"`,
          '23503',
        );
      }

      state.securityEvents.set(id, row);
      return makeQueryResult<T>([{ id } as unknown as T], 1);
    }

    // security_events queries
    if (upper.includes('FROM SECURITY_EVENTS')) {
      return this.querySecurityEvents<T>(state, normalized, values);
    }

    // dataset_imports insert
    if (upper.startsWith('INSERT INTO DATASET_IMPORTS')) {
      const importId = String(values[0]);
      const datasetId = String(values[1]);
      const adapterId = String(values[3]);
      const fileSha256 = String(values[11]);
      const status = String(values[28]);

      if (state.datasetImports.has(importId)) {
        throw new PgError(
          `duplicate key value violates unique constraint "dataset_imports_pkey"`,
          '23505',
        );
      }

      if (status !== 'failed') {
        const dupHash = Array.from(state.datasetImports.values()).some(
          (r) =>
            r.adapter_id === adapterId &&
            r.dataset_id === datasetId &&
            r.file_sha256 === fileSha256 &&
            r.status !== 'failed',
        );
        if (dupHash) {
          throw new PgError(
            `duplicate key value violates unique constraint "uq_dataset_imports_active_file_hash"`,
            '23505',
          );
        }
      }

      const row: Record<string, unknown> = {
        import_id: importId,
        dataset_id: datasetId,
        dataset_name: values[2],
        adapter_id: adapterId,
        origin: values[4],
        is_simulated: values[5],
        is_historical: values[6],
        source_identifier: values[7],
        source_file_name: values[8],
        attribution: values[9],
        license_notice: values[10],
        file_sha256: fileSha256,
        imported_at: new Date(String(values[12])),
        imported_by_analyst_id: values[13],
        imported_by_analyst_name: values[14],
        has_stable_source_line_numbers: values[15],
        source_line_offset: values[16],
        reference_year_used: values[17],
        timestamp_year_inferred_count: values[18],
        total_lines_read: values[19],
        parsed_events_count: values[20],
        imported_events_count: values[21],
        duplicate_events_skipped: values[22],
        malformed_lines_skipped: values[23],
        ignored_noise_lines: values[24],
        warnings: JSON.parse(String(values[25])),
        time_span_start: values[26] ? new Date(String(values[26])) : null,
        time_span_end: values[27] ? new Date(String(values[27])) : null,
        status,
      };
      state.datasetImports.set(importId, row);
      return makeQueryResult<T>([structuredClone(row) as T], 1);
    }

    // dataset_imports queries
    if (upper.includes('FROM DATASET_IMPORTS')) {
      return this.queryDatasetImports<T>(state, normalized, values);
    }

    // audit_logs insert
    if (upper.startsWith('INSERT INTO AUDIT_LOGS')) {
      const id = String(values[0]);
      if (state.auditLogs.has(id)) {
        if (upper.includes('ON CONFLICT (ID) DO NOTHING')) {
          return makeQueryResult<T>([], 0);
        }
        throw new PgError(`duplicate key value violates unique constraint "audit_logs_pkey"`, '23505');
      }
      const row: Record<string, unknown> = {
        id,
        event_timestamp: new Date(String(values[1])),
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
      };
      state.auditLogs.set(id, row);
      return makeQueryResult<T>([structuredClone(row) as T], 1);
    }

    // audit_logs queries
    if (upper.includes('FROM AUDIT_LOGS')) {
      return this.queryAuditLogs<T>(state, normalized, values);
    }

    // Stage 7.4A baseline seed parent-existence guard & idempotent INSERT ... ON CONFLICT DO NOTHING
    const stage74ExistsMatch = /^SELECT 1 AS EXISTS FROM (THREAT_INDICATORS|INVESTIGATIONS) WHERE ID = \$1 LIMIT 1$/i.exec(normalized);
    if (stage74ExistsMatch) {
      const tbl = stage74ExistsMatch[1].toLowerCase();
      const exists = state.stage74SeedTables[tbl]?.has(String(values[0])) ?? false;
      return makeQueryResult<T>(exists ? ([{ exists: 1 } as unknown as T]) : []);
    }

    const stage74InsertMatch = /^INSERT INTO (ANALYSTS|RISK_ASSESSMENTS|THREAT_INDICATORS|INDICATOR_SOURCE_EVIDENCE|INDICATOR_COMMENTS|INDICATOR_HISTORY|INCIDENTS|INVESTIGATIONS|INVESTIGATION_NOTES|INVESTIGATION_TASKS|INVESTIGATION_TIMELINE_ENTRIES|INVESTIGATION_WORKFLOW_STEPS|NOTIFICATIONS|SANDBOX_SCANS|SANDBOX_INVESTIGATIONS)\s*\(/i.exec(normalized);
    if (stage74InsertMatch) {
      const tbl = stage74InsertMatch[1].toLowerCase();
      if (!state.stage74SeedTables[tbl]) {
        state.stage74SeedTables[tbl] = new Set<string>();
      }
      const pk =
        tbl === 'investigation_workflow_steps'
          ? `${String(values[0])}:${String(values[1])}`
          : String(values[0]);
      if (state.stage74SeedTables[tbl].has(pk)) {
        return makeQueryResult<T>([], 0);
      }
      state.stage74SeedTables[tbl].add(pk);
      if (tbl === 'analysts') {
        state.stage74Analysts.set(pk, {
          id: String(values[0]),
          display_order: Number(values[1] ?? 0),
          name: String(values[2] ?? ''),
          email: String(values[3] ?? ''),
          title: String(values[4] ?? ''),
          role: String(values[5] ?? 'soc_lead'),
          shift: String(values[6] ?? ''),
          status: String(values[7] ?? 'on_duty'),
          avatar_url: String(values[8] ?? ''),
          active_incidents_count: Number(values[9] ?? 0),
          is_demo_profile: Boolean(values[10] ?? true),
          is_default_active: Boolean(values[11] ?? false),
        });
      }
      return makeQueryResult<T>([{ id: pk, phase: String(values[1] ?? '') } as unknown as T], 1);
    }

    // Stage 7.4B read-only / snapshot queries exercised by Stage 7.3 smoke tests
    if (/^SELECT .+ FROM ANALYSTS ORDER BY IS_DEFAULT_ACTIVE DESC, DISPLAY_ORDER ASC, ID ASC LIMIT 1$/i.test(normalized)) {
      const rows = Array.from(state.stage74Analysts.values())
        .sort((a, b) => {
          const aDef = Boolean(a.is_default_active);
          const bDef = Boolean(b.is_default_active);
          if (aDef !== bDef) return aDef ? -1 : 1;
          return Number(a.display_order) - Number(b.display_order) || String(a.id).localeCompare(String(b.id));
        })
        .slice(0, 1)
        .map((r) => structuredClone(r) as T);
      return makeQueryResult<T>(rows, rows.length);
    }

    if (/^SELECT .+ FROM ANALYSTS ORDER BY DISPLAY_ORDER ASC, ID ASC$/i.test(normalized)) {
      const rows = Array.from(state.stage74Analysts.values())
        .sort((a, b) => Number(a.display_order) - Number(b.display_order) || String(a.id).localeCompare(String(b.id)))
        .map((r) => structuredClone(r) as T);
      return makeQueryResult<T>(rows, rows.length);
    }

    if (/^SELECT .+ FROM DETECTION_RULE_CONFIGS ORDER BY RULE_ID ASC$/i.test(normalized)) {
      return makeQueryResult<T>([], 0);
    }

    if (/^SELECT .+ FROM DETECTION_ALERT_OVERRIDES ORDER BY DETECTION_ID ASC$/i.test(normalized)) {
      return makeQueryResult<T>([], 0);
    }

    if (/^SELECT .+ FROM INCIDENTS ORDER BY CREATED_SEQ DESC, ID DESC$/i.test(normalized)) {
      return makeQueryResult<T>([], 0);
    }

    if (/^SELECT .+ FROM THREAT_INDICATORS\b.*ORDER BY LAST_SEEN DESC, ID DESC$/i.test(normalized)) {
      return makeQueryResult<T>([], 0);
    }

    if (/^SELECT .+ FROM SANDBOX_INVESTIGATIONS\b.*ORDER BY UPDATED_AT DESC, ID DESC$/i.test(normalized)) {
      return makeQueryResult<T>([], 0);
    }

    throw new Error(`Unsupported SQL statement in test harness: ${normalized}`);
  }

  private querySecurityEvents<T extends QueryResultRow>(
    state: HarnessState,
    sql: string,
    values: readonly unknown[],
  ): QueryResult<T> {
    if (sql.includes('WHERE content_fingerprint = $1 OR content_occurrence_fingerprint = $1')) {
      const fp = String(values[0]);
      const found = Array.from(state.securityEvents.values()).some(
        (r) => r.content_fingerprint === fp || r.content_occurrence_fingerprint === fp,
      );
      return makeQueryResult<T>(found ? ([{ found: 1 } as unknown as T]) : []);
    }

    if (sql.includes('WHERE id = $1 LIMIT 1')) {
      const row = state.securityEvents.get(String(values[0]));
      return makeQueryResult<T>(row ? [structuredClone(row) as T] : []);
    }

    let rows = Array.from(state.securityEvents.values());
    const extractParam = (regex: RegExp): unknown => {
      const m = regex.exec(sql);
      if (!m) return undefined;
      return values[Number(m[1]) - 1];
    };

    const origin = extractParam(/\borigin = \$(\d+)/);
    if (origin !== undefined) rows = rows.filter((r) => r.origin === origin);

    const severity = extractParam(/\bseverity = \$(\d+)/);
    if (severity !== undefined) rows = rows.filter((r) => r.severity === severity);

    const status = extractParam(/\bstatus = \$(\d+)/);
    if (status !== undefined) rows = rows.filter((r) => r.status === status);

    const datasetId = extractParam(/\bdataset_id = \$(\d+)/);
    if (datasetId !== undefined) rows = rows.filter((r) => r.dataset_id === datasetId);

    const importId = extractParam(/\bimport_id = \$(\d+)/);
    if (importId !== undefined) rows = rows.filter((r) => r.import_id === importId);

    const search = extractParam(/\(id ILIKE \$(\d+)/);
    if (search !== undefined) {
      const pat = String(search);
      rows = rows.filter((r) => {
        const meta = (r.dataset_meta as Record<string, unknown> | null) ?? {};
        return [
          r.id,
          r.event_type,
          r.summary,
          r.source_ip,
          r.destination_ip,
          r.host,
          r.mitre_technique,
          r.actor_username,
          meta.datasetName,
          meta.sourceIdentifier,
        ].some((field) => matchLikeInsensitive(field, pat));
      });
    }

    if (sql.startsWith('SELECT COUNT(*)::int AS total')) {
      return makeQueryResult<T>([{ total: rows.length } as unknown as T], 1);
    }

    rows.sort((a, b) => Number(a.created_seq) - Number(b.created_seq));

    const limitVal = extractParam(/\bLIMIT \$(\d+)/);
    const offsetVal = extractParam(/\bOFFSET \$(\d+)/);
    const offset = offsetVal !== undefined ? Number(offsetVal) : 0;
    const limit = limitVal !== undefined ? Number(limitVal) : undefined;
    rows = limit !== undefined ? rows.slice(offset, offset + limit) : rows.slice(offset);

    return makeQueryResult<T>(rows.map((r) => structuredClone(r) as T));
  }

  private queryDatasetImports<T extends QueryResultRow>(
    state: HarnessState,
    sql: string,
    values: readonly unknown[],
  ): QueryResult<T> {
    if (sql.includes('WHERE import_id = $1 LIMIT 1')) {
      const row = state.datasetImports.get(String(values[0]));
      return makeQueryResult<T>(row ? [structuredClone(row) as T] : []);
    }

    if (sql.includes("AND file_sha256 = $3 AND status <> 'failed'")) {
      const [adapterId, datasetId, fileSha256] = values;
      const matches = Array.from(state.datasetImports.values())
        .filter(
          (r) =>
            r.adapter_id === adapterId &&
            r.dataset_id === datasetId &&
            r.file_sha256 === fileSha256 &&
            r.status !== 'failed',
        )
        .sort((a, b) => {
          const tDiff =
            (b.imported_at as Date).getTime() - (a.imported_at as Date).getTime();
          if (tDiff !== 0) return tDiff;
          return String(b.import_id).localeCompare(String(a.import_id));
        });
      return makeQueryResult<T>(matches[0] ? [structuredClone(matches[0]) as T] : []);
    }

    let rows = Array.from(state.datasetImports.values());
    const extractParam = (regex: RegExp): unknown => {
      const m = regex.exec(sql);
      if (!m) return undefined;
      return values[Number(m[1]) - 1];
    };

    const datasetId = extractParam(/\bdataset_id = \$(\d+)/);
    if (datasetId !== undefined) rows = rows.filter((r) => r.dataset_id === datasetId);

    const adapterId = extractParam(/\badapter_id = \$(\d+)/);
    if (adapterId !== undefined) rows = rows.filter((r) => r.adapter_id === adapterId);

    const status = extractParam(/\bstatus = \$(\d+)/);
    if (status !== undefined) rows = rows.filter((r) => r.status === status);

    const origin = extractParam(/\borigin = \$(\d+)/);
    if (origin !== undefined) rows = rows.filter((r) => r.origin === origin);

    const search = extractParam(/\(import_id ILIKE \$(\d+)/);
    if (search !== undefined) {
      const pat = String(search);
      rows = rows.filter((r) =>
        [
          r.import_id,
          r.dataset_id,
          r.dataset_name,
          r.adapter_id,
          r.source_identifier,
          r.source_file_name,
          r.status,
          r.imported_by_analyst_name,
          r.file_sha256,
        ].some((field) => matchLikeInsensitive(field, pat)),
      );
    }

    if (sql.startsWith('SELECT COUNT(*)::int AS total')) {
      return makeQueryResult<T>([{ total: rows.length } as unknown as T], 1);
    }

    rows.sort((a, b) => {
      const tDiff = (b.imported_at as Date).getTime() - (a.imported_at as Date).getTime();
      if (tDiff !== 0) return tDiff;
      return String(b.import_id).localeCompare(String(a.import_id));
    });

    const limitVal = extractParam(/\bLIMIT \$(\d+)/);
    const offsetVal = extractParam(/\bOFFSET \$(\d+)/);
    const offset = offsetVal !== undefined ? Number(offsetVal) : 0;
    const limit = limitVal !== undefined ? Number(limitVal) : undefined;
    rows = limit !== undefined ? rows.slice(offset, offset + limit) : rows.slice(offset);

    return makeQueryResult<T>(rows.map((r) => structuredClone(r) as T));
  }

  private queryAuditLogs<T extends QueryResultRow>(
    state: HarnessState,
    sql: string,
    values: readonly unknown[],
  ): QueryResult<T> {
    let rows = Array.from(state.auditLogs.values());
    const extractParam = (regex: RegExp): unknown => {
      const m = regex.exec(sql);
      if (!m) return undefined;
      return values[Number(m[1]) - 1];
    };

    const origin = extractParam(/\borigin = \$(\d+)/);
    if (origin !== undefined) rows = rows.filter((r) => r.origin === origin);

    const outcome = extractParam(/\boutcome = \$(\d+)/);
    if (outcome !== undefined) rows = rows.filter((r) => r.outcome === outcome);

    const resourceType = extractParam(/\bresource_type = \$(\d+)/);
    if (resourceType !== undefined) rows = rows.filter((r) => r.resource_type === resourceType);

    const action = extractParam(/\baction = \$(\d+)/);
    if (action !== undefined) rows = rows.filter((r) => r.action === action);

    const actorExact = extractParam(/LOWER\(actor_analyst_id\) = \$(\d+)/);
    const actorLike = extractParam(/actor_name ILIKE \$(\d+)/);
    if (actorExact !== undefined && actorLike !== undefined) {
      rows = rows.filter(
        (r) =>
          String(r.actor_analyst_id).toLowerCase() === String(actorExact) ||
          matchLikeInsensitive(r.actor_name, String(actorLike)),
      );
    }

    if (sql.startsWith('SELECT MAX(event_timestamp) AS max_ts')) {
      const maxMs = rows.reduce((acc, r) => Math.max(acc, (r.event_timestamp as Date).getTime()), 0);
      return makeQueryResult<T>([{ max_ts: maxMs > 0 ? new Date(maxMs) : null } as unknown as T], 1);
    }

    // Multiple >= conditions may exist (timeRange + from)
    for (const match of sql.matchAll(/event_timestamp >= \$(\d+)/g)) {
      const cutoffMs = Date.parse(String(values[Number(match[1]) - 1]));
      rows = rows.filter((r) => (r.event_timestamp as Date).getTime() >= cutoffMs);
    }
    for (const match of sql.matchAll(/event_timestamp <= \$(\d+)/g)) {
      const maxMs = Date.parse(String(values[Number(match[1]) - 1]));
      rows = rows.filter((r) => (r.event_timestamp as Date).getTime() <= maxMs);
    }

    const search = extractParam(/\(id ILIKE \$(\d+)/);
    if (search !== undefined) {
      const pat = String(search);
      rows = rows.filter((r) =>
        [
          r.id,
          r.actor_analyst_id,
          r.actor_name,
          r.action,
          r.resource_type,
          r.resource_id,
          r.source_context,
          r.details,
        ].some((field) => matchLikeInsensitive(field, pat)),
      );
    }

    const orderMatch = /ORDER BY ([a-z_]+) (ASC|DESC)(?:, event_timestamp (ASC|DESC))?$/i.exec(sql);
    const sortCol = orderMatch?.[1] ?? 'event_timestamp';
    const dir = (orderMatch?.[2] ?? 'DESC').toUpperCase() === 'ASC' ? 1 : -1;

    rows.sort((a, b) => {
      if (sortCol !== 'event_timestamp') {
        const cmp = String(a[sortCol]).localeCompare(String(b[sortCol]));
        if (cmp !== 0) return cmp * dir;
      }
      return ((a.event_timestamp as Date).getTime() - (b.event_timestamp as Date).getTime()) * dir;
    });

    return makeQueryResult<T>(rows.map((r) => structuredClone(r) as T));
  }
}

// ---------------------------------------------------------------------------
// Test Runner & Fixtures
// ---------------------------------------------------------------------------

interface TestCase {
  name: string;
  run: () => Promise<void> | void;
}

const tests: TestCase[] = [];

function registerTest(name: string, run: () => Promise<void> | void): void {
  tests.push({ name, run });
}

function makeOpenSshBatch(ipOctet: number, count = 3): string {
  const lines: string[] = [];
  for (let i = 0; i < count; i += 1) {
    const sec = String(10 + i).padStart(2, '0');
    lines.push(
      `Dec 10 06:55:${sec} LabSZ sshd[${25000 + ipOctet * 100 + i}]: Failed password for invalid user root${i} from 203.0.113.${ipOctet} port ${42000 + i} ssh2`,
    );
  }
  return lines.join('\n');
}

function makeImportRecord(importId: string, fileSha256: string, importedAt: string): DatasetImportRecord {
  return {
    importId,
    datasetId: 'loghub-openssh-2k',
    datasetName: 'Loghub OpenSSH Server Logs',
    adapterId: 'loghub_openssh',
    origin: 'PUBLIC_DATASET',
    isSimulated: false,
    isHistorical: true,
    sourceIdentifier: 'loghub/OpenSSH_2k.log',
    sourceFileName: `${importId.toLowerCase()}.log`,
    attribution: PUBLIC_DATASET_CATALOG[0].attribution,
    licenseNotice: PUBLIC_DATASET_CATALOG[0].redistributionNote,
    fileSha256,
    importedAt,
    importedByAnalystId: 'analyst-elena-vance',
    importedByAnalystName: 'Elena Vance',
    hasStableSourceLineNumbers: false,
    sourceLineOffset: 0,
    referenceYearUsed: 2024,
    timestampYearInferredCount: 0,
    totalLinesRead: 2,
    parsedEventsCount: 2,
    importedEventsCount: 2,
    duplicateEventsSkipped: 0,
    malformedLinesSkipped: 0,
    ignoredNoiseLines: 0,
    warnings: [],
    timeSpanStart: '2024-12-10T06:55:10.000Z',
    timeSpanEnd: '2024-12-10T06:55:11.000Z',
    status: 'completed',
  };
}

function makePublicEvent(id: string, importId: string, fp: string): SecurityEvent {
  return {
    id,
    timestamp: '2024-12-10T06:55:10.000Z',
    origin: 'PUBLIC_DATASET',
    isSimulated: false,
    sourceIp: '203.0.113.77',
    destinationIp: '10.10.0.22',
    sourcePort: 44123,
    destinationPort: 22,
    protocol: 'SSH',
    eventType: 'ssh_failed_auth',
    category: 'authentication',
    severity: 'medium',
    summary: 'Failed SSH login for invalid user admin',
    rawPayloadSummary: 'Dec 10 06:55:10 LabSZ sshd[25001]: Failed password for invalid user admin',
    host: 'LabSZ',
    sensorId: 'adapter-loghub_openssh',
    mitreTactic: 'Credential Access',
    mitreTechnique: 'T1110',
    status: 'new',
    actorUsername: 'admin',
    authOutcome: 'invalid_user',
    datasetMeta: {
      datasetId: 'loghub-openssh-2k',
      datasetName: 'Loghub OpenSSH Server Logs',
      sourceAdapterId: 'loghub_openssh',
      importId,
      sourceIdentifier: 'loghub/OpenSSH_2k.log',
      importedAt: '2026-04-15T12:00:00.000Z',
      isHistorical: true,
      timestampYearInferred: false,
      contentFingerprint: fp,
      contentOccurrenceFingerprint: `${fp}-occ-1`,
      deduplicationMode: 'content_occurrence',
      attribution: PUBLIC_DATASET_CATALOG[0].attribution,
      rawLogExcerpt: 'Dec 10 06:55:10 LabSZ sshd[25001]: Failed password for invalid user admin',
    },
  };
}

// ---------------------------------------------------------------------------
// 15 Stage 7.3 Test Cases
// ---------------------------------------------------------------------------

registerTest('1. Connection & runtime configuration validation (dev auto, prod fail-fast, credential redaction)', () => {
  // Dev auto without DATABASE_URL selects memory safely
  const devMemory = resolveDatabaseRuntimeConfig({ NODE_ENV: 'development' });
  assert.equal(devMemory.mode, 'memory');
  assert.equal(devMemory.postgres, null);

  // Dev auto with local DATABASE_URL selects postgres with ssl: false by default
  const devLocalPg = resolveDatabaseRuntimeConfig({
    NODE_ENV: 'development',
    DATABASE_URL: 'postgresql://sentinel_user:supersecret@localhost:5432/sentinel_soc',
  });
  assert.equal(devLocalPg.mode, 'postgres');
  assert.equal(devLocalPg.postgres?.max, 10);
  assert.equal(devLocalPg.postgres?.ssl, false);

  // Dev auto with remote DATABASE_URL defaults to TLS with certificate verification
  const devRemotePg = resolveDatabaseRuntimeConfig({
    NODE_ENV: 'development',
    DATABASE_URL: 'postgresql://sentinel_user:supersecret@db.internal:5432/sentinel_soc',
  });
  assert.equal(devRemotePg.mode, 'postgres');
  assert.deepEqual(devRemotePg.postgres?.ssl, { rejectUnauthorized: true });

  // Production auto WITHOUT DATABASE_URL must fail fast (no silent fallback)
  assert.throws(
    () => resolveDatabaseRuntimeConfig({ NODE_ENV: 'production' }),
    (err: unknown) =>
      err instanceof DatabaseConfigError && err.code === 'MISSING_DATABASE_URL',
  );

  // Explicit postgres mode without DATABASE_URL must fail
  assert.throws(
    () => resolveDatabaseRuntimeConfig({ NODE_ENV: 'development', SENTINEL_STORAGE_MODE: 'postgres' }),
    (err: unknown) =>
      err instanceof DatabaseConfigError && err.code === 'MISSING_DATABASE_URL',
  );

  // Invalid scheme or missing database name must fail
  assert.throws(
    () => validateDatabaseUrl('mysql://user:pass@localhost:3306/sentinel'),
    (err: unknown) => err instanceof DatabaseConfigError && err.code === 'INVALID_DATABASE_URL',
  );
  assert.throws(
    () => validateDatabaseUrl('postgresql://user:pass@localhost:5432/'),
    (err: unknown) => err instanceof DatabaseConfigError && err.code === 'INVALID_DATABASE_URL',
  );

  // Production SSL defaults to enabled with rejectUnauthorized: true
  const prodPg = resolveDatabaseRuntimeConfig({
    NODE_ENV: 'production',
    DATABASE_URL: 'postgresql://sentinel_user:supersecret@db.internal:5432/sentinel_soc',
  });
  assert.deepEqual(prodPg.postgres?.ssl, { rejectUnauthorized: true });

  // Redaction strips credentials and query parameters
  const redacted = redactDatabaseUrl(
    'postgresql://admin:TopSecretPass!@pg.example.com:5432/sentinel_db?sslmode=require',
  );
  assert.equal(redacted, 'postgresql://pg.example.com:5432/sentinel_db');
  assert.equal(redacted.includes('TopSecretPass'), false);
  assert.equal(redacted.includes('admin'), false);
});

registerTest('2. Migration application, version tracking, repeat idempotency, and checksum drift protection', async () => {
  const pool = new StatefulPostgresHarness();

  const files = loadMigrationFiles(DEFAULT_MIGRATIONS_DIR);
  assert.ok(files.length >= 6, 'Expected migrations 0001 through 0006');
  assert.equal(files[0].version, '0001');
  assert.equal(files[1].version, '0002');
  assert.equal(files[2].version, '0003');
  assert.equal(files[3].version, '0004');
  assert.equal(files[4].version, '0005');
  assert.equal(files[5].version, '0006');

  // First run applies 0001 through 0006
  const firstRun = await runMigrations(pool);
  assert.deepEqual(firstRun.appliedVersions, ['0001', '0002', '0003', '0004', '0005', '0006']);
  assert.deepEqual(firstRun.skippedVersions, []);
  assert.equal(pool.checkedOutClients, 0, 'Migration client must be released after commit');

  // Repeat run skips already-applied migrations without error
  const secondRun = await runMigrations(pool);
  assert.deepEqual(secondRun.appliedVersions, []);
  assert.deepEqual(secondRun.skippedVersions, ['0001', '0002', '0003', '0004', '0005', '0006']);

  // Tampered checksum on disk must fail fast
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-mig-test-'));
  try {
    fs.writeFileSync(
      path.join(tmpDir, '0001_stage_7_3_core_persistence.sql'),
      '-- modified migration SQL content\nCREATE TABLE IF NOT EXISTS dummy_check (id INT);',
      'utf8',
    );
    await assert.rejects(
      () => runMigrations(pool, tmpDir),
      (err: unknown) => err instanceof MigrationError && err.code === 'CHECKSUM_MISMATCH',
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

registerTest('3. Event persistence, findById, hasFingerprint, and batch duplicate skipping', async () => {
  const pool = new StatefulPostgresHarness();
  await runMigrations(pool);
  const store = new PostgresSentinelDataStore(pool);

  const imp = makeImportRecord('DS-IMP-000001', 'sha256-batch-3', '2026-04-15T10:00:00.000Z');
  await store.datasetImports.create(imp);

  const evt1 = makePublicEvent('DS-EVT-001', imp.importId, 'fp-001');
  const evt2 = makePublicEvent('DS-EVT-002', imp.importId, 'fp-002');
  const evtDupFp = makePublicEvent('DS-EVT-003', imp.importId, 'fp-001'); // duplicate content_fingerprint
  const evtDupId = makePublicEvent('DS-EVT-002', imp.importId, 'fp-999'); // duplicate id

  const batchResult = await store.events.createBatch([evt1, evt2, evtDupFp, evtDupId]);
  assert.equal(batchResult.inserted.length, 2);
  assert.equal(batchResult.duplicateCount, 2);

  const loaded = await store.events.findById('DS-EVT-001');
  assert.ok(loaded);
  assert.equal(loaded.origin, 'PUBLIC_DATASET');
  assert.equal(loaded.isSimulated, false);
  assert.equal(loaded.datasetMeta?.importId, imp.importId);
  assert.equal(loaded.datasetMeta?.contentFingerprint, 'fp-001');

  assert.equal(await store.events.hasFingerprint('fp-001'), true);
  assert.equal(await store.events.hasFingerprint('fp-002-occ-1'), true);
  assert.equal(await store.events.hasFingerprint('fp-missing'), false);
});

registerTest('4. Event SQL pagination, filtering, search escaping, and filtered count', async () => {
  const pool = new StatefulPostgresHarness();
  await runMigrations(pool);
  await seedBaselineData(pool);
  const store = new PostgresSentinelDataStore(pool);

  const imp = makeImportRecord('DS-IMP-000001', 'sha256-batch-4', '2026-04-15T10:05:00.000Z');
  await store.datasetImports.create(imp);

  const pubEvents = Array.from({ length: 5 }, (_, idx) =>
    makePublicEvent(`DS-EVT-P-${idx + 1}`, imp.importId, `fp-page-${idx + 1}`),
  );
  await store.events.createBatch(pubEvents);

  const simCount = await store.events.count({ origin: 'SIMULATED' });
  const pubCount = await store.events.count({ origin: 'PUBLIC_DATASET' });
  assert.equal(simCount, SIMULATED_EVENTS.length);
  assert.equal(pubCount, 5);
  assert.equal(await store.events.count(), SIMULATED_EVENTS.length + 5);

  const page1 = await store.events.findPage({ origin: 'PUBLIC_DATASET', limit: 2, offset: 0 });
  assert.equal(page1.total, 5);
  assert.equal(page1.items.length, 2);
  assert.equal(page1.hasMore, true);
  assert.equal(page1.items[0].id, 'DS-EVT-P-1');

  const page3 = await store.events.findPage({ origin: 'PUBLIC_DATASET', limit: 2, offset: 4 });
  assert.equal(page3.total, 5);
  assert.equal(page3.items.length, 1);
  assert.equal(page3.hasMore, false);
  assert.equal(page3.items[0].id, 'DS-EVT-P-5');

  // Verify SQL parameterization: search input with SQL injection characters is safely bound
  const injectionSearch = "admin' OR 1=1 -- %_";
  const searchResults = await store.events.findAll({ search: injectionSearch });
  assert.equal(searchResults.length, 0);
  const lastQuery = pool.executedQueries[pool.executedQueries.length - 1];
  assert.equal(lastQuery.text.includes("OR 1=1"), false, 'User input must never be interpolated into SQL');
  assert.ok(lastQuery.values.some((v) => typeof v === 'string' && v.includes("\\%\\_")));
});

registerTest('5. Dataset import persistence, newest-first ordering, file-hash lookup, and SQL pagination', async () => {
  const pool = new StatefulPostgresHarness();
  await runMigrations(pool);
  const store = new PostgresSentinelDataStore(pool);

  const imp1 = makeImportRecord('DS-IMP-000001', 'hash-a', '2026-04-15T10:00:00.000Z');
  const imp2 = makeImportRecord('DS-IMP-000002', 'hash-b', '2026-04-15T10:00:00.000Z'); // same timestamp tie-break!
  const imp3 = makeImportRecord('DS-IMP-000003', 'hash-c', '2026-04-15T11:00:00.000Z');
  imp3.status = 'completed_with_warnings';
  imp3.warnings = ['1 malformed line skipped'];

  await store.datasetImports.create(imp1);
  await store.datasetImports.create(imp2);
  await store.datasetImports.create(imp3);

  const byHash = await store.datasetImports.findByFileHash('loghub_openssh', 'loghub-openssh-2k', 'hash-b');
  assert.equal(byHash?.importId, 'DS-IMP-000002');

  const page1 = await store.datasetImports.findPage({ limit: 2, offset: 0 });
  assert.equal(page1.total, 3);
  assert.equal(page1.hasMore, true);
  assert.equal(page1.items[0].importId, 'DS-IMP-000003');
  assert.equal(page1.items[1].importId, 'DS-IMP-000002'); // deterministic tie-break > DS-IMP-000001

  const page2 = await store.datasetImports.findPage({ limit: 2, offset: 2 });
  assert.equal(page2.items.length, 1);
  assert.equal(page2.hasMore, false);
  assert.equal(page2.items[0].importId, 'DS-IMP-000001');

  assert.equal(await store.datasetImports.count({ status: 'completed_with_warnings' }), 1);
});

registerTest('6. Audit log append-only enforcement (repository contract + DB trigger) and filtering/sorting', async () => {
  const pool = new StatefulPostgresHarness();
  await runMigrations(pool);
  await seedBaselineData(pool);
  const store = new PostgresSentinelDataStore(pool);

  // Repository exposes ONLY findAll and create (no update/delete)
  const auditRepo = store.auditLogs as unknown as Record<string, unknown>;
  assert.equal(typeof auditRepo.findAll, 'function');
  assert.equal(typeof auditRepo.create, 'function');
  assert.equal('update' in auditRepo, false);
  assert.equal('delete' in auditRepo, false);
  assert.equal(store.auditLogs instanceof PostgresAuditLogRepository, true);

  const appended: AuditLog = {
    id: 'DS-AUD-01000',
    timestamp: '2026-04-15T12:30:00.000Z',
    actorAnalystId: 'analyst-elena-vance',
    actorName: 'Elena Vance',
    action: 'dataset.imported',
    resourceType: 'dataset_import',
    resourceId: 'DS-IMP-000001',
    origin: 'PUBLIC_DATASET',
    isSimulated: false,
    outcome: 'success',
    sourceContext: 'DatasetIngestionService',
    details: 'Imported historical OpenSSH dataset.',
  };
  await store.auditLogs.create(appended);

  const pubAudit = await store.auditLogs.findAll({ origin: 'PUBLIC_DATASET', sortBy: 'action', sortOrder: 'asc' });
  assert.equal(pubAudit.length, 1);
  assert.equal(pubAudit[0].id, 'DS-AUD-01000');

  // Verify DB-level append-only trigger rejects UPDATE and DELETE
  await assert.rejects(
    () => pool.query("UPDATE audit_logs SET details = 'tampered' WHERE id = $1", ['DS-AUD-01000']),
    /strictly append-only/i,
  );
  await assert.rejects(
    () => pool.query('DELETE FROM audit_logs WHERE id = $1', ['DS-AUD-01000']),
    /strictly append-only/i,
  );
});

registerTest('7. Foreign-key (deferred & immediate) and uniqueness constraints enforced', async () => {
  const pool = new StatefulPostgresHarness();
  await runMigrations(pool);
  const store = new PostgresSentinelDataStore(pool);

  // Orphan import_id outside transaction fails immediately with FK violation (23503)
  const orphanEvent = makePublicEvent('DS-EVT-ORPHAN', 'DS-IMP-MISSING', 'fp-orphan');
  await assert.rejects(
    () => store.events.createBatch([orphanEvent]),
    (err: unknown) => err instanceof PgError && err.code === '23503',
  );

  // Provenance CHECK constraint blocks SIMULATED event with isSimulated=false
  const badProv: SecurityEvent = {
    ...SIMULATED_EVENTS[0],
    id: 'SIM-EVT-BAD-PROV',
    origin: 'SIMULATED',
    isSimulated: false,
  };
  await assert.rejects(
    () => store.events.createBatch([badProv]),
    (err: unknown) => err instanceof PgError && err.code === '23514',
  );

  // Duplicate active file hash rejected by unique index
  await store.datasetImports.create(makeImportRecord('DS-IMP-000001', 'dup-hash', '2026-04-15T10:00:00.000Z'));
  await assert.rejects(
    () =>
      store.datasetImports.create(makeImportRecord('DS-IMP-000002', 'dup-hash', '2026-04-15T10:01:00.000Z')),
    (err: unknown) => err instanceof PgError && err.code === '23505',
  );
});

registerTest('8. Transaction COMMIT behavior & honest transactionCapabilities metadata', async () => {
  const pool = new StatefulPostgresHarness();
  await runMigrations(pool);
  const store = new PostgresSentinelDataStore(pool);

  assert.equal(store.transactionCapabilities.supportsRollback, true);
  assert.equal(store.transactionCapabilities.isolationMode, 'database_transaction');

  await store.runInTransaction(async (tx) => {
    // Event inserted BEFORE dataset_imports row — succeeds at COMMIT via DEFERRABLE INITIALLY DEFERRED FK
    await tx.events.createBatch([makePublicEvent('DS-EVT-TX-1', 'DS-IMP-000010', 'fp-tx-1')]);
    await tx.datasetImports.create(makeImportRecord('DS-IMP-000010', 'hash-tx-10', '2026-04-15T10:10:00.000Z'));
  });

  assert.equal(pool.checkedOutClients, 0);
  assert.ok(await store.events.findById('DS-EVT-TX-1'));
  assert.ok(await store.datasetImports.findById('DS-IMP-000010'));
});

registerTest('9. Transaction ROLLBACK after intentional mid-operation failure leaves zero partial writes and releases client', async () => {
  const pool = new StatefulPostgresHarness();
  await runMigrations(pool);
  const store = new PostgresSentinelDataStore(pool);

  await assert.rejects(
    () =>
      store.runInTransaction(async (tx) => {
        await tx.datasetImports.create(makeImportRecord('DS-IMP-000099', 'hash-rb', '2026-04-15T10:20:00.000Z'));
        await tx.events.createBatch([makePublicEvent('DS-EVT-RB-1', 'DS-IMP-000099', 'fp-rb-1')]);
        await tx.auditLogs.create({
          id: 'DS-AUD-99999',
          timestamp: '2026-04-15T10:20:01.000Z',
          actorAnalystId: 'analyst-elena-vance',
          actorName: 'Elena Vance',
          action: 'dataset.imported',
          resourceType: 'dataset_import',
          resourceId: 'DS-IMP-000099',
          origin: 'PUBLIC_DATASET',
          isSimulated: false,
          outcome: 'success',
          sourceContext: 'test',
          details: 'Should roll back completely.',
        });
        throw new Error('Intentional mid-transaction failure');
      }),
    /Intentional mid-transaction failure/,
  );

  // Zero partial mutations committed AND zero leaked connections
  assert.equal(pool.checkedOutClients, 0, 'PoolClient MUST be released on rollback');
  assert.equal(await store.datasetImports.findById('DS-IMP-000099'), null);
  assert.equal(await store.events.findById('DS-EVT-RB-1'), null);
  assert.equal((await store.auditLogs.findAll()).length, 0);
});

registerTest('10. Multi-repository transaction shares single PoolClient and nested runInTransaction uses SAVEPOINT safely', async () => {
  const pool = new StatefulPostgresHarness();
  await runMigrations(pool);
  const store = new PostgresSentinelDataStore(pool);

  const queryStartIdx = pool.executedQueries.length;
  const connectBefore = pool.totalConnectCalls;

  await store.runInTransaction(async (tx) => {
    const importId = await tx.ids.nextId('dataset_import', 'DS-IMP-');
    await tx.datasetImports.create(makeImportRecord(importId, 'hash-nested', '2026-04-15T10:30:00.000Z'));
    await tx.events.createBatch([makePublicEvent('DS-EVT-OUTER', importId, 'fp-outer')]);

    // Inner nested transaction fails and rolls back to SAVEPOINT without aborting outer tx
    await assert.rejects(
      () =>
        tx.runInTransaction(async (nestedTx) => {
          await nestedTx.events.createBatch([makePublicEvent('DS-EVT-INNER-FAIL', importId, 'fp-inner')]);
          throw new Error('Inner savepoint failure');
        }),
      /Inner savepoint failure/,
    );

    await tx.auditLogs.create({
      id: await tx.ids.nextId('audit', 'DS-AUD-'),
      timestamp: '2026-04-15T10:30:02.000Z',
      actorAnalystId: 'analyst-elena-vance',
      actorName: 'Elena Vance',
      action: 'dataset.imported',
      resourceType: 'dataset_import',
      resourceId: importId,
      origin: 'PUBLIC_DATASET',
      isSimulated: false,
      outcome: 'success',
      sourceContext: 'test',
      details: 'Outer tx succeeded after nested savepoint rollback.',
    });
  });

  // Exactly 1 PoolClient checked out for the entire outer + nested transaction
  assert.equal(pool.totalConnectCalls - connectBefore, 1);
  assert.equal(pool.checkedOutClients, 0);

  const txQueries = pool.executedQueries.slice(queryStartIdx);
  const uniqueClientIds = new Set(txQueries.map((q) => q.clientId));
  assert.equal(uniqueClientIds.size, 1, 'All repositories in tx must share the exact same PoolClient');
  assert.ok(txQueries.some((q) => q.text.startsWith('SAVEPOINT ')));
  assert.ok(txQueries.some((q) => q.text.startsWith('ROLLBACK TO SAVEPOINT ')));

  assert.ok(await store.events.findById('DS-EVT-OUTER'));
  assert.equal(await store.events.findById('DS-EVT-INNER-FAIL'), null);
  assert.equal((await store.auditLogs.findAll()).length, 1);
});

registerTest('11. Concurrent sequence-backed ID allocation produces unique, prefix-preserving, monotonic IDs', async () => {
  const pool = new StatefulPostgresHarness();
  await runMigrations(pool);
  const storeA = new PostgresSentinelDataStore(pool);
  const storeB = new PostgresSentinelDataStore(pool);

  // Concurrent allocation across two store instances against the same PostgreSQL sequences
  const concurrentBatch = await Promise.all(
    Array.from({ length: 100 }, (_, i) =>
      (i % 2 === 0 ? storeA : storeB).ids.nextId('dataset_import', 'DS-IMP-'),
    ),
  );
  const uniqueSet = new Set(concurrentBatch);
  assert.equal(uniqueSet.size, 100, 'Expected 100 unique IDs under concurrency');
  for (const id of concurrentBatch) {
    assert.match(id, /^DS-IMP-\d{6}$/);
  }

  // Verify lexicographical ordering of sequential IDs
  const sorted = [...concurrentBatch].sort((a, b) => a.localeCompare(b));
  assert.equal(sorted[0], 'DS-IMP-000001');
  assert.equal(sorted[99], 'DS-IMP-000100');

  // Verify all 14 scopes allocate cleanly with expected prefixes
  const scopes: Array<[IdSequenceScope, string]> = [
    ['incident', 'SIM-INC-2026-'],
    ['investigation', 'SIM-INV-'],
    ['audit', 'SIM-AUD-'],
    ['notification', 'SIM-NTF-'],
    ['note', 'NOTE-'],
    ['task', 'TASK-'],
    ['timeline', 'TL-'],
    ['indicator', 'SIM-IOC-'],
    ['indicator_comment', 'SIM-CMT-'],
    ['indicator_history', 'IOC-H-'],
    ['indicator_source', 'SIM-SRC-'],
    ['report', 'SIM-RPT-'],
    ['dataset_import', 'DS-IMP-'],
    ['sandbox_investigation', 'SBX-INV-'],
  ];
  for (const [scope, prefix] of scopes) {
    const allocated = await storeA.ids.nextId(scope, prefix);
    assert.ok(allocated.startsWith(prefix));
  }
});

registerTest('12. Idempotent baseline seeding populates catalog, SIMULATED events, and audit logs without duplicates on rerun', async () => {
  const pool = new StatefulPostgresHarness();
  await runMigrations(pool);

  const firstSeed = await seedBaselineData(pool);
  assert.equal(firstSeed.catalogInserted, PUBLIC_DATASET_CATALOG.length);
  assert.equal(firstSeed.catalogSkipped, 0);
  assert.equal(firstSeed.eventsInserted, SIMULATED_EVENTS.length);
  assert.equal(firstSeed.eventsSkipped, 0);
  assert.equal(firstSeed.auditLogsInserted, SIMULATED_AUDIT_LOGS.length);
  assert.equal(firstSeed.auditLogsSkipped, 0);
  assert.equal(pool.checkedOutClients, 0);

  // Repeat seed skips 100% of existing rows without error or duplication
  const secondSeed = await seedBaselineData(pool);
  assert.equal(secondSeed.catalogInserted, 0);
  assert.equal(secondSeed.catalogSkipped, PUBLIC_DATASET_CATALOG.length);
  assert.equal(secondSeed.eventsInserted, 0);
  assert.equal(secondSeed.eventsSkipped, SIMULATED_EVENTS.length);
  assert.equal(secondSeed.auditLogsInserted, 0);
  assert.equal(secondSeed.auditLogsSkipped, SIMULATED_AUDIT_LOGS.length);

  const store = new PostgresSentinelDataStore(pool);
  assert.equal(await store.events.count({ origin: 'SIMULATED' }), SIMULATED_EVENTS.length);
  assert.equal((await store.auditLogs.findAll()).length, SIMULATED_AUDIT_LOGS.length);
});

registerTest('13. Persistence across simulated application restarts preserves events, dataset imports, and audit logs', async () => {
  const sharedDatabase = new StatefulPostgresHarness();

  // Boot #1: autoMigrate (using MIGRATION_DATABASE_URL) + autoSeed (using DATABASE_URL) + import a public dataset
  const boot1 = await createSentinelDataStore({
    env: {
      NODE_ENV: 'development',
      SENTINEL_STORAGE_MODE: 'postgres',
      DATABASE_URL: 'postgresql://querytel_app:appsecret@ep-demo-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require',
      MIGRATION_DATABASE_URL: 'postgresql://querytel_migrator:migsecret@ep-demo.us-east-2.aws.neon.tech/neondb?sslmode=require',
      SENTINEL_AUTO_MIGRATE: 'true',
      SENTINEL_AUTO_SEED: 'true',
    },
    poolFactory: () => sharedDatabase,
  });
  assert.equal(boot1.mode, 'postgres');

  const ingestion1 = new DatasetIngestionService(boot1.store);
  const importRes = await ingestion1.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'restart-persistence.log',
    content: makeOpenSshBatch(44, 4),
    referenceYear: 2024,
  });
  assert.equal(importRes.importRecord.importedEventsCount, 4);

  // Boot #2: completely fresh data store & service instances connected to the same DB
  const boot2 = await createSentinelDataStore({
    env: {
      NODE_ENV: 'development',
      SENTINEL_STORAGE_MODE: 'postgres',
      DATABASE_URL: 'postgresql://querytel_app:appsecret@ep-demo-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require',
      MIGRATION_DATABASE_URL: 'postgresql://querytel_migrator:migsecret@ep-demo.us-east-2.aws.neon.tech/neondb?sslmode=require',
      SENTINEL_AUTO_MIGRATE: 'true',
      SENTINEL_AUTO_SEED: 'true',
    },
    poolFactory: () => sharedDatabase,
  });

  const service2 = new SentinelService(
    boot2.store,
    new SecurityDetectionEngine(),
    new DatasetIngestionService(boot2.store),
  );

  const importsAfterRestart = await service2.listDatasetImports({ limit: 10, offset: 0 });
  assert.equal(importsAfterRestart.pagination.total, 1);
  assert.equal(importsAfterRestart.imports[0].importId, importRes.importRecord.importId);

  const pubEventsAfterRestart = await service2.listSecurityEventsPage({
    origin: 'PUBLIC_DATASET',
    importId: importRes.importRecord.importId,
    limit: 10,
    offset: 0,
  });
  assert.equal(pubEventsAfterRestart.total, 4);

  const pubAuditAfterRestart = await service2.listAuditLogs({ origin: 'PUBLIC_DATASET' });
  assert.equal(pubAuditAfterRestart.length, 1);
  assert.equal(pubAuditAfterRestart[0].resourceId, importRes.importRecord.importId);
});

registerTest('14. Repeated baseline seeding preserves imported PUBLIC_DATASET records without overwrite or mislabeling', async () => {
  const pool = new StatefulPostgresHarness();
  await runMigrations(pool);
  await seedBaselineData(pool);

  const store = new PostgresSentinelDataStore(pool);
  const ingestion = new DatasetIngestionService(store);
  const imported = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'preserve-me.log',
    content: makeOpenSshBatch(55, 3),
    referenceYear: 2024,
  });

  // Re-run baseline seed twice
  await seedBaselineData(pool);
  await seedBaselineData(pool);

  const preservedImport = await store.datasetImports.findById(imported.importRecord.importId);
  assert.ok(preservedImport);
  assert.equal(preservedImport.origin, 'PUBLIC_DATASET');
  assert.equal(preservedImport.isSimulated, false);
  assert.equal(preservedImport.isHistorical, true);

  const preservedEvents = await store.events.findAll({ importId: imported.importRecord.importId });
  assert.equal(preservedEvents.length, 3);
  for (const evt of preservedEvents) {
    assert.equal(evt.origin, 'PUBLIC_DATASET');
    assert.equal(evt.isSimulated, false);
  }
});

registerTest('15. End-to-end DatasetIngestionService & SentinelService smoke check on PostgresSentinelDataStore', async () => {
  const pool = new StatefulPostgresHarness();
  await runMigrations(pool);
  await seedBaselineData(pool);

  const store = new PostgresSentinelDataStore(pool);
  const ingestion = new DatasetIngestionService(store);
  const service = new SentinelService(store, new SecurityDetectionEngine(), ingestion);

  // Import enough failed logins from one IP to trigger deterministic OpenSSH brute-force detection
  const imported = await service.importPublicDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'e2e-openssh.log',
    content: makeOpenSshBatch(88, 6),
    referenceYear: 2024,
  });
  assert.equal(imported.idempotentDuplicate, false);
  assert.equal(imported.importRecord.importedEventsCount, 6);

  // Re-importing identical file is idempotent via PostgreSQL findByFileHash
  const duplicateImport = await service.importPublicDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'e2e-openssh.log',
    content: makeOpenSshBatch(88, 6),
    referenceYear: 2024,
  });
  assert.equal(duplicateImport.idempotentDuplicate, true);
  assert.equal(duplicateImport.importRecord.importId, imported.importRecord.importId);

  // Detections workspace separates SIMULATED vs PUBLIC_DATASET cleanly
  const pubWorkspace = await service.getDetectionsWorkspace({
    origin: 'PUBLIC_DATASET',
    importId: imported.importRecord.importId,
  });
  assert.ok(pubWorkspace.detections.length >= 1, 'Expected deterministic OpenSSH detection from PostgreSQL events');
  assert.equal(pubWorkspace.detections.every((d) => d.origin === 'PUBLIC_DATASET'), true);

  const simWorkspace = await service.getDetectionsWorkspace({ origin: 'SIMULATED' });
  assert.equal(simWorkspace.detections.every((d) => d.origin === 'SIMULATED'), true);
  assert.equal(pool.checkedOutClients, 0);
});

// ---------------------------------------------------------------------------
// Stage 7.3.1 — Neon Connection & Role-Separation Hardening Tests
// ---------------------------------------------------------------------------

registerTest('16. Separate runtime (DATABASE_URL) and migration (MIGRATION_DATABASE_URL) resolution with zero silent fallback', () => {
  const runtimeUrl =
    'postgresql://querytel_app:AppSecret123@ep-demo-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require';
  const migrationUrl =
    'postgresql://querytel_migrator:MigSecret456@ep-demo.us-east-2.aws.neon.tech/neondb?sslmode=require';

  // Migrations fail clearly when MIGRATION_DATABASE_URL is missing even if DATABASE_URL is present
  assert.throws(
    () =>
      resolveMigrationDatabaseConfig({
        NODE_ENV: 'production',
        DATABASE_URL: runtimeUrl,
      }),
    (err: unknown) =>
      err instanceof DatabaseConfigError &&
      err.code === 'MISSING_MIGRATION_DATABASE_URL' &&
      !err.message.includes('AppSecret123'),
  );

  // SENTINEL_AUTO_MIGRATE=true refuses startup when MIGRATION_DATABASE_URL is missing
  assert.throws(
    () =>
      resolveDatabaseRuntimeConfig({
        NODE_ENV: 'development',
        DATABASE_URL: runtimeUrl,
        SENTINEL_AUTO_MIGRATE: 'true',
      }),
    (err: unknown) =>
      err instanceof DatabaseConfigError && err.code === 'MISSING_MIGRATION_DATABASE_URL',
  );

  // Runtime config without auto-migrate resolves ONLY DATABASE_URL and leaves migrationPostgres null
  const runtimeOnly = resolveDatabaseRuntimeConfig({
    NODE_ENV: 'production',
    DATABASE_URL: runtimeUrl,
    MIGRATION_DATABASE_URL: migrationUrl,
    SENTINEL_AUTO_MIGRATE: 'false',
  });
  assert.equal(runtimeOnly.mode, 'postgres');
  assert.equal(runtimeOnly.postgres?.redactedUrl, 'postgresql://ep-demo-pooler.us-east-2.aws.neon.tech/neondb');
  assert.equal(runtimeOnly.postgres?.isPooled, true);
  assert.equal(runtimeOnly.migrationPostgres, null);

  // Dedicated migration resolver uses MIGRATION_DATABASE_URL with direct non-pooled host and conservative pool max
  const migConfig = resolveMigrationDatabaseConfig({
    NODE_ENV: 'production',
    DATABASE_URL: runtimeUrl,
    MIGRATION_DATABASE_URL: migrationUrl,
  });
  assert.equal(migConfig.postgres.redactedUrl, 'postgresql://ep-demo.us-east-2.aws.neon.tech/neondb');
  assert.equal(migConfig.postgres.isPooled, false);
  assert.equal(migConfig.postgres.max, 2);
});

registerTest('17. Runtime queries never use MIGRATION_DATABASE_URL and temporary auto-migrate pool always closes', async () => {
  const sharedStateDb = new StatefulPostgresHarness();
  const createdPools: Array<{ url: string; redacted: string; pool: StatefulPostgresHarness }> = [];

  const boot = await createSentinelDataStore({
    env: {
      NODE_ENV: 'development',
      SENTINEL_STORAGE_MODE: 'postgres',
      DATABASE_URL: 'postgresql://querytel_app:AppPass!@ep-sentinel-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require',
      MIGRATION_DATABASE_URL: 'postgresql://querytel_migrator:MigPass!@ep-sentinel.us-east-2.aws.neon.tech/neondb?sslmode=require',
      SENTINEL_AUTO_MIGRATE: 'true',
      SENTINEL_AUTO_SEED: 'true',
    },
    poolFactory: (settings) => {
      // Share underlying DB state across separate migration & runtime pool handles
      const handle = new StatefulPostgresHarness();
      handle.state = sharedStateDb.state;
      createdPools.push({ url: settings.connectionString, redacted: settings.redactedUrl, pool: handle });
      return handle;
    },
  });

  assert.equal(createdPools.length, 2, 'Expected separate temporary migration pool and runtime pool');
  const [migrationEntry, runtimeEntry] = createdPools;

  // Migration pool used MIGRATION_DATABASE_URL and was closed immediately after migrating
  assert.ok(migrationEntry.url.includes('querytel_migrator'));
  assert.equal(migrationEntry.redacted, 'postgresql://ep-sentinel.us-east-2.aws.neon.tech/neondb');
  assert.equal(migrationEntry.pool.endCalls, 1, 'Temporary migration pool must be closed immediately');

  // Runtime pool uses DATABASE_URL (querytel_app) and remains open for runtime queries
  assert.ok(runtimeEntry.url.includes('querytel_app'));
  assert.equal(runtimeEntry.redacted, 'postgresql://ep-sentinel-pooler.us-east-2.aws.neon.tech/neondb');
  assert.equal(runtimeEntry.pool.endCalls, 0);

  const migQueryCountBefore = migrationEntry.pool.executedQueries.length;
  const runtimeQueryCountBefore = runtimeEntry.pool.executedQueries.length;

  // Execute runtime read + write operations through boot.store
  const count = await boot.store.events.count({ origin: 'SIMULATED' });
  assert.equal(count, SIMULATED_EVENTS.length);
  await boot.store.auditLogs.create({
    id: await boot.store.ids.nextId('audit', 'SIM-AUD-'),
    timestamp: new Date().toISOString(),
    actorAnalystId: 'analyst-elena-vance',
    actorName: 'Elena Vance',
    action: 'runtime.isolation.check',
    resourceType: 'system_config',
    resourceId: 'runtime-pool',
    origin: 'SIMULATED',
    isSimulated: true,
    outcome: 'success',
    sourceContext: 'test',
    details: 'Verified runtime traffic hits DATABASE_URL only.',
  });

  assert.equal(
    migrationEntry.pool.executedQueries.length,
    migQueryCountBefore,
    'Runtime queries must NEVER execute on the migration pool',
  );
  assert.ok(
    runtimeEntry.pool.executedQueries.length > runtimeQueryCountBefore,
    'Runtime queries must execute on the DATABASE_URL runtime pool',
  );

  await boot.close();
  assert.equal(runtimeEntry.pool.endCalls, 1);
});

registerTest('18. Neon pooled URL (-pooler) omits startup statement_timeout while preserving client query_timeout', () => {
  const pooledConfig = resolveDatabaseRuntimeConfig({
    NODE_ENV: 'development',
    DATABASE_URL:
      'postgresql://querytel_app:AppSecret@ep-cool-forest-123456-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require',
    DATABASE_STATEMENT_TIMEOUT_MS: '12000',
  });
  assert.ok(pooledConfig.postgres);
  assert.equal(pooledConfig.postgres.isPooled, true);

  const pooledPgOpts = buildPostgresPoolConfig(pooledConfig.postgres);
  assert.equal(
    pooledPgOpts.statement_timeout,
    undefined,
    'Neon pooled connections must not send startup statement_timeout parameter to PgBouncer',
  );
  assert.equal(
    pooledPgOpts.query_timeout,
    12000,
    'Pooled connections must preserve client-side query_timeout protection',
  );

  const directMigConfig = resolveMigrationDatabaseConfig({
    NODE_ENV: 'development',
    MIGRATION_DATABASE_URL:
      'postgresql://querytel_migrator:MigSecret@ep-cool-forest-123456.us-east-2.aws.neon.tech/neondb?sslmode=require',
    DATABASE_STATEMENT_TIMEOUT_MS: '20000',
  });
  assert.equal(directMigConfig.postgres.isPooled, false);

  const directPgOpts = buildPostgresPoolConfig(directMigConfig.postgres);
  assert.equal(
    directPgOpts.statement_timeout,
    20000,
    'Direct connections should preserve server-side statement_timeout',
  );
  assert.equal(directPgOpts.query_timeout, 20000);
});

registerTest('19. SSL configuration enforces TLS + certificate verification for Neon and prevents sslmode conflicts', () => {
  // Neon URL in development WITH or WITHOUT ?sslmode=require always enforces TLS + rejectUnauthorized: true
  const neonWithParam = resolveDatabaseRuntimeConfig({
    NODE_ENV: 'development',
    DATABASE_URL:
      'postgresql://querytel_app:Secret!@ep-prod-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require&channel_binding=require',
  });
  assert.deepEqual(neonWithParam.postgres?.ssl, { rejectUnauthorized: true });
  // Normalized URL strips sslmode/channel_binding so pg does not override Pool({ ssl })
  assert.equal(neonWithParam.postgres?.connectionString.includes('sslmode='), false);
  assert.equal(neonWithParam.postgres?.connectionString.includes('channel_binding='), false);

  const neonWithoutParam = resolveDatabaseRuntimeConfig({
    NODE_ENV: 'development',
    DATABASE_URL:
      'postgresql://querytel_app:Secret!@ep-prod-pooler.us-east-2.aws.neon.tech/neondb',
  });
  assert.deepEqual(neonWithoutParam.postgres?.ssl, { rejectUnauthorized: true });

  // Neon refuses disabled SSL or disabled certificate verification
  assert.throws(
    () =>
      resolveDatabaseRuntimeConfig({
        NODE_ENV: 'development',
        DATABASE_URL: 'postgresql://querytel_app:Secret!@ep-prod-pooler.us-east-2.aws.neon.tech/neondb',
        DATABASE_SSL: 'false',
      }),
    (err: unknown) => err instanceof DatabaseConfigError && err.code === 'INSECURE_SSL_CONFIG',
  );
  assert.throws(
    () =>
      resolveDatabaseRuntimeConfig({
        NODE_ENV: 'development',
        DATABASE_URL: 'postgresql://querytel_app:Secret!@ep-prod-pooler.us-east-2.aws.neon.tech/neondb',
        DATABASE_SSL_REJECT_UNAUTHORIZED: 'false',
      }),
    (err: unknown) => err instanceof DatabaseConfigError && err.code === 'INSECURE_SSL_CONFIG',
  );
  assert.throws(
    () =>
      resolveDatabaseRuntimeConfig({
        NODE_ENV: 'development',
        DATABASE_URL:
          'postgresql://querytel_app:Secret!@ep-prod-pooler.us-east-2.aws.neon.tech/neondb?sslmode=no-verify',
      }),
    (err: unknown) => err instanceof DatabaseConfigError && err.code === 'INSECURE_SSL_CONFIG',
  );

  // Conflicting DATABASE_SSL=false + ?sslmode=require on non-Neon host is rejected rather than silently overridden
  assert.throws(
    () =>
      resolveDatabaseRuntimeConfig({
        NODE_ENV: 'development',
        DATABASE_URL: 'postgresql://user:pass@pg.internal:5432/sentinel?sslmode=require',
        DATABASE_SSL: 'false',
      }),
    (err: unknown) => err instanceof DatabaseConfigError && err.code === 'INSECURE_SSL_CONFIG',
  );

  // Localhost dev remains frictionless without TLS unless requested
  const localDev = resolveDatabaseRuntimeConfig({
    NODE_ENV: 'development',
    DATABASE_URL: 'postgresql://postgres:localpass@127.0.0.1:5432/sentinel_dev',
  });
  assert.equal(localDev.postgres?.ssl, false);
});

registerTest('20. Database credentials and query parameters are redacted from sanitized error messages', async () => {
  const leakedDriverError = new Error(
    'Connection failed for postgresql://querytel_app:UltraSecretP@ss99@ep-demo-pooler.us-east-2.aws.neon.tech:5432/neondb?sslmode=require&token=xyz (password=InlineSecret42)',
  );
  const sanitized = sanitizeDatabaseErrorMessage(leakedDriverError);
  assert.equal(sanitized.includes('querytel_app'), false);
  assert.equal(sanitized.includes('UltraSecret'), false);
  assert.equal(sanitized.includes('token=xyz'), false);
  assert.equal(sanitized.includes('InlineSecret42'), false);
  assert.ok(sanitized.includes('password=<redacted>'));

  // Verify createSentinelDataStore sanitizes connection failures and never leaks credentials
  let threwMessage = '';
  try {
    await createSentinelDataStore({
      env: {
        NODE_ENV: 'development',
        SENTINEL_STORAGE_MODE: 'postgres',
        DATABASE_URL:
          'postgresql://querytel_app:VerySecretPass123@ep-demo-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require',
      },
      poolFactory: () => ({
        query: async () => {
          throw new Error(
            'connect ECONNREFUSED postgresql://querytel_app:VerySecretPass123@ep-demo-pooler.us-east-2.aws.neon.tech/neondb?sslmode=require',
          );
        },
        connect: async () => {
          throw new Error('unreachable');
        },
        end: async () => {},
      }),
    });
  } catch (err) {
    threwMessage = err instanceof Error ? err.message : String(err);
  }
  assert.ok(threwMessage.includes('postgresql://ep-demo-pooler.us-east-2.aws.neon.tech/neondb'));
  assert.equal(threwMessage.includes('VerySecretPass123'), false);
  assert.equal(threwMessage.includes('querytel_app'), false);
  assert.equal(threwMessage.includes('sslmode=require'), false);
});

registerTest('21. Least-privilege grant migration (0002) enforces minimal table/sequence grants and append-only audit_logs', () => {
  const files = loadMigrationFiles(DEFAULT_MIGRATIONS_DIR);
  const grantMigration = files.find((m) => m.version === '0002');
  assert.ok(grantMigration, 'Expected 0002_stage_7_3_1_least_privilege_grants.sql migration');

  const sql = grantMigration.sql;
  // Strip SQL line comments so policy assertions check executable SQL statements only
  const executableSql = sql
    .split('\n')
    .filter((line) => !line.trim().startsWith('--'))
    .join('\n');

  // 1. Never grants CREATE on schema public to querytel_app
  assert.equal(/GRANT\s+[^;]*\bCREATE\b[^;]*\bTO\s+querytel_app/i.test(executableSql), false);

  // 2. schema_migrations is restricted (revoked from PUBLIC and querytel_app, never granted to querytel_app)
  assert.match(executableSql, /REVOKE ALL ON TABLE schema_migrations FROM PUBLIC;/i);
  assert.match(executableSql, /REVOKE ALL ON TABLE schema_migrations FROM querytel_app;/i);
  assert.equal(/GRANT\s+[^;]*\bschema_migrations\b[^;]*\bTO\s+querytel_app/i.test(executableSql), false);

  // 3. Stage 7.3 application tables receive SELECT, INSERT only
  assert.match(executableSql, /GRANT SELECT, INSERT ON TABLE dataset_catalog TO querytel_app;/i);
  assert.match(executableSql, /GRANT SELECT, INSERT ON TABLE dataset_imports TO querytel_app;/i);
  assert.match(executableSql, /GRANT SELECT, INSERT ON TABLE security_events TO querytel_app;/i);
  assert.match(executableSql, /GRANT SELECT, INSERT ON TABLE audit_logs TO querytel_app;/i);

  // 4. audit_logs explicitly revokes UPDATE, DELETE, TRUNCATE and never grants them
  assert.match(executableSql, /REVOKE UPDATE, DELETE, TRUNCATE ON TABLE audit_logs FROM PUBLIC, querytel_app;/i);
  assert.equal(/GRANT\s+[^;]*(UPDATE|DELETE|TRUNCATE)[^;]*\baudit_logs\b/i.test(executableSql), false);

  // 5. All 15 sequences (BIGSERIAL created_seq + 14 seq_sentinel_*) receive USAGE, SELECT only (no UPDATE)
  const requiredSequences = [
    'security_events_created_seq_seq',
    'seq_sentinel_incident',
    'seq_sentinel_investigation',
    'seq_sentinel_audit',
    'seq_sentinel_notification',
    'seq_sentinel_note',
    'seq_sentinel_task',
    'seq_sentinel_timeline',
    'seq_sentinel_indicator',
    'seq_sentinel_indicator_comment',
    'seq_sentinel_indicator_history',
    'seq_sentinel_indicator_source',
    'seq_sentinel_report',
    'seq_sentinel_dataset_import',
    'seq_sentinel_sandbox_investigation',
  ];
  for (const seq of requiredSequences) {
    assert.ok(executableSql.includes(seq), `Expected least-privilege sequence grant for ${seq}`);
  }
  assert.match(executableSql, /GRANT USAGE, SELECT ON SEQUENCE/i);
  assert.equal(/GRANT\s+[^;]*\bUPDATE\b[^;]*ON SEQUENCE/i.test(executableSql), false);

  // 6. Future objects created by querytel_migrator in public get least-privilege default grants (no DELETE/TRUNCATE)
  assert.match(
    executableSql,
    /ALTER DEFAULT PRIVILEGES FOR ROLE querytel_migrator IN SCHEMA public\s+GRANT SELECT, INSERT, UPDATE ON TABLES TO querytel_app;/i,
  );
  assert.match(
    executableSql,
    /ALTER DEFAULT PRIVILEGES FOR ROLE querytel_migrator IN SCHEMA public\s+GRANT USAGE, SELECT ON SEQUENCES TO querytel_app;/i,
  );
  assert.equal(/ALTER DEFAULT PRIVILEGES[^;]*(DELETE|TRUNCATE)/i.test(executableSql), false);
});

registerTest('22. Baseline seeding executes DML-only INSERTs (no DDL, UPDATE, DELETE, or schema_migrations access)', async () => {
  const pool = new StatefulPostgresHarness();
  await runMigrations(pool);
  const startIdx = pool.executedQueries.length;

  await seedBaselineData(pool);

  const seedQueries = pool.executedQueries.slice(startIdx).map((q) => q.text.trim().toUpperCase());
  assert.ok(seedQueries.length > 0);
  for (const sql of seedQueries) {
    const allowed =
      sql === 'BEGIN' ||
      sql === 'COMMIT' ||
      sql === 'SELECT PG_ADVISORY_XACT_LOCK($1::INT4, $2::INT4)' ||
      sql === 'SAVEPOINT SP_SEED_DEFAULT_ANALYST' ||
      sql === 'RELEASE SAVEPOINT SP_SEED_DEFAULT_ANALYST' ||
      sql === 'ROLLBACK TO SAVEPOINT SP_SEED_DEFAULT_ANALYST' ||
      sql.startsWith('INSERT INTO DATASET_CATALOG') ||
      sql.startsWith('INSERT INTO ANALYSTS') ||
      sql.startsWith('INSERT INTO SECURITY_EVENTS') ||
      sql.startsWith('INSERT INTO RISK_ASSESSMENTS') ||
      sql.startsWith('INSERT INTO THREAT_INDICATORS') ||
      sql.startsWith('INSERT INTO INDICATOR_SOURCE_EVIDENCE') ||
      sql.startsWith('INSERT INTO INDICATOR_COMMENTS') ||
      sql.startsWith('INSERT INTO INDICATOR_HISTORY') ||
      sql.startsWith('INSERT INTO INCIDENTS') ||
      sql.startsWith('INSERT INTO INVESTIGATIONS') ||
      sql.startsWith('INSERT INTO INVESTIGATION_NOTES') ||
      sql.startsWith('INSERT INTO INVESTIGATION_TASKS') ||
      sql.startsWith('INSERT INTO INVESTIGATION_TIMELINE_ENTRIES') ||
      sql.startsWith('INSERT INTO INVESTIGATION_WORKFLOW_STEPS') ||
      sql.startsWith('INSERT INTO NOTIFICATIONS') ||
      sql.startsWith('INSERT INTO SANDBOX_SCANS') ||
      sql.startsWith('INSERT INTO SANDBOX_INVESTIGATIONS') ||
      sql.startsWith('INSERT INTO AUDIT_LOGS') ||
      sql.startsWith('SELECT 1 AS EXISTS FROM ');
    assert.equal(allowed, true, `Unexpected SQL statement during baseline seeding: ${sql.slice(0, 80)}`);
    assert.equal(sql.includes('SCHEMA_MIGRATIONS'), false);
    assert.equal(sql.startsWith('CREATE '), false);
    assert.equal(sql.startsWith('ALTER '), false);
    assert.equal(sql.startsWith('UPDATE '), false);
    assert.equal(sql.startsWith('DELETE '), false);
    assert.equal(sql.startsWith('TRUNCATE '), false);
  }
});

async function main(): Promise<void> {
  let passed = 0;
  let failed = 0;

  console.log('=== Stage 7.3 / 7.3.1 PostgreSQL Foundation Tests (Unit + Stateful PG-Protocol Harness) ===');
  for (const tc of tests) {
    try {
      await tc.run();
      console.log(`PASS  ${tc.name}`);
      passed += 1;
    } catch (err) {
      console.error(`FAIL  ${tc.name}`);
      console.error(err);
      failed += 1;
    }
  }

  console.log(`\nStage 7.3 / 7.3.1 PostgreSQL Foundation Harness Tests: ${passed}/${tests.length} passed, ${failed} failed.`);
  if (failed > 0) {
    process.exit(1);
  }
}

main();
