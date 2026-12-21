import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { getTableColumns, getTableName } from 'drizzle-orm';
import { getTableConfig } from 'drizzle-orm/pg-core';
import type { QueryResult, QueryResultRow } from 'pg';
import { PUBLIC_DATASET_CATALOG } from '../ingestion/types.ts';
import { SimulatedSentinelRepository } from '../repositories/simulated/SimulatedSentinelRepository.ts';
import {
  SIMULATED_ANALYSTS,
  SIMULATED_AUDIT_LOGS,
  SIMULATED_EVENTS,
  SIMULATED_INCIDENTS,
  SIMULATED_INDICATORS,
  SIMULATED_INVESTIGATIONS,
  SIMULATED_NOTIFICATIONS,
  SIMULATED_RISK_ASSESSMENTS,
  SIMULATED_SANDBOX_INVESTIGATIONS,
  SIMULATED_SANDBOX_SCANS,
} from '../repositories/simulated/seedData.ts';
import type { SqlConnectionPool, SqlTransactionClient } from './client.ts';
import { DEFAULT_MIGRATIONS_DIR, MigrationError, loadMigrationFiles, runMigrations } from './migrator.ts';
import * as schema from './schema.ts';
import { SENTINEL_SEED_ADVISORY_LOCK_KEYS, seedBaselineData } from './seed.ts';

/**
 * Stage 7.4A Foundation Unit & Isolated Mock-Harness Tests
 *
 * IMPORTANT TRANSPARENCY NOTE:
 * All tests in this file run exclusively against static SQL/Drizzle metadata
 * and an isolated in-memory mock database harness. They do NOT connect to
 * Neon or any live PostgreSQL server and are NOT real PostgreSQL integration
 * tests. Real PostgreSQL integration tests live in
 * `server/db/postgresIntegration.test.ts` (Phase 7.4E / TEST_DATABASE_URL).
 */

function stripSqlComments(sqlText: string): string {
  return sqlText
    .split('\n')
    .filter((line) => !line.trim().startsWith('--'))
    .join('\n');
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

interface MockSeedState {
  tables: Record<string, Map<string, Record<string, unknown>>>;
  notificationOrder: string[];
}

function createEmptyMockSeedState(): MockSeedState {
  return {
    tables: {
      dataset_catalog: new Map(),
      analysts: new Map(),
      security_events: new Map(),
      risk_assessments: new Map(),
      threat_indicators: new Map(),
      indicator_source_evidence: new Map(),
      indicator_comments: new Map(),
      indicator_history: new Map(),
      incidents: new Map(),
      investigations: new Map(),
      investigation_notes: new Map(),
      investigation_tasks: new Map(),
      investigation_timeline_entries: new Map(),
      investigation_workflow_steps: new Map(),
      notifications: new Map(),
      sandbox_scans: new Map(),
      sandbox_investigations: new Map(),
      audit_logs: new Map(),
    },
    notificationOrder: [],
  };
}

function cloneMockSeedState(src: MockSeedState): MockSeedState {
  const tables: Record<string, Map<string, Record<string, unknown>>> = {};
  for (const [k, map] of Object.entries(src.tables)) {
    const next = new Map<string, Record<string, unknown>>();
    for (const [rowKey, rowVal] of map.entries()) {
      next.set(rowKey, structuredClone(rowVal));
    }
    tables[k] = next;
  }
  return {
    tables,
    notificationOrder: [...src.notificationOrder],
  };
}

interface MockPgError extends Error {
  code: string;
  constraint?: string;
}

function makeMockPgError(message: string, code: string, constraint?: string): MockPgError {
  const err = new Error(message) as MockPgError;
  err.code = code;
  if (constraint) {
    err.constraint = constraint;
  }
  return err;
}

/**
 * Isolated mock SqlConnectionPool enforcing FK ordering, unique constraints,
 * provenance consistency, transaction-scoped advisory locks, savepoints, and
 * BEGIN/COMMIT/ROLLBACK transaction semantics for unit-testing `seedBaselineData`
 * without a database server.
 */
class MockSeedPool implements SqlConnectionPool {
  public state: MockSeedState = createEmptyMockSeedState();
  public executedSql: string[] = [];
  public executedValues: Array<readonly unknown[]> = [];
  public checkedOutClients = 0;
  public failOnTable: string | null = null;
  public insertedTableOrder: string[] = [];
  public advisoryLockAcquisitions = 0;
  public advisoryLockReleases = 0;
  public activeLockHolders = 0;
  public maxConcurrentLockHolders = 0;
  public advisoryLockKeysObserved: Array<readonly unknown[]> = [];
  public injectConcurrentDefaultAnalystRace: { analystId: string; name: string } | null = null;
  public injectAnalystError: MockPgError | null = null;
  private heldLockKey: string | null = null;
  private readonly lockWaiters = new Map<string, Array<() => void>>();
  private readonly concurrentCommittedAnalysts = new Map<string, Record<string, unknown>>();

  private async acquireAdvisoryLock(key: string): Promise<void> {
    if (this.heldLockKey === key) {
      await new Promise<void>((resolve) => {
        const waiters = this.lockWaiters.get(key) ?? [];
        waiters.push(resolve);
        this.lockWaiters.set(key, waiters);
      });
    }
    this.heldLockKey = key;
    this.advisoryLockAcquisitions += 1;
    this.activeLockHolders += 1;
    this.maxConcurrentLockHolders = Math.max(this.maxConcurrentLockHolders, this.activeLockHolders);
  }

  private releaseAdvisoryLock(key: string | null): void {
    if (!key || this.heldLockKey !== key) {
      return;
    }
    this.heldLockKey = null;
    this.activeLockHolders -= 1;
    this.advisoryLockReleases += 1;
    const waiters = this.lockWaiters.get(key);
    if (waiters && waiters.length > 0) {
      const next = waiters.shift();
      if (waiters.length === 0) {
        this.lockWaiters.delete(key);
      }
      if (next) {
        next();
      }
    }
  }

  public async connect(): Promise<SqlTransactionClient> {
    this.checkedOutClients += 1;
    let released = false;
    let inTx = false;
    let txState: MockSeedState | null = null;
    let clientLockKey: string | null = null;
    const savepoints: Array<{ name: string; snapshot: MockSeedState }> = [];

    return {
      query: async <T extends QueryResultRow = QueryResultRow>(
        text: string,
        values: readonly unknown[] = [],
      ): Promise<QueryResult<T>> => {
        if (released) {
          throw new Error('Cannot query a released mock client.');
        }
        const normalized = text.replace(/\s+/g, ' ').trim();
        const upper = normalized.toUpperCase();
        this.executedSql.push(normalized);
        this.executedValues.push([...values]);

        if (upper === 'BEGIN') {
          if (inTx) {
            throw new Error('Nested BEGIN without SAVEPOINT is not allowed.');
          }
          inTx = true;
          txState = cloneMockSeedState(this.state);
          savepoints.length = 0;
          return makeQueryResult<T>([], 0);
        }
        if (upper.startsWith('SAVEPOINT ')) {
          if (!inTx || !txState) {
            throw new Error('SAVEPOINT can only be used inside a transaction.');
          }
          const name = normalized.slice('SAVEPOINT '.length).trim();
          savepoints.push({ name, snapshot: cloneMockSeedState(txState) });
          return makeQueryResult<T>([], 0);
        }
        if (upper.startsWith('RELEASE SAVEPOINT ')) {
          const name = normalized.slice('RELEASE SAVEPOINT '.length).trim();
          const idx = savepoints.findIndex((sp) => sp.name === name);
          if (idx === -1) {
            throw new Error(`Savepoint "${name}" does not exist.`);
          }
          savepoints.splice(idx);
          return makeQueryResult<T>([], 0);
        }
        if (upper.startsWith('ROLLBACK TO SAVEPOINT ')) {
          const name = normalized.slice('ROLLBACK TO SAVEPOINT '.length).trim();
          const idx = savepoints.findIndex((sp) => sp.name === name);
          if (idx === -1) {
            throw new Error(`Savepoint "${name}" does not exist.`);
          }
          txState = cloneMockSeedState(savepoints[idx].snapshot);
          savepoints.splice(idx + 1);
          return makeQueryResult<T>([], 0);
        }
        if (upper === 'COMMIT') {
          if (!inTx || !txState) throw new Error('COMMIT outside tx');
          for (const [id, row] of this.concurrentCommittedAnalysts.entries()) {
            if (!txState.tables.analysts.has(id)) {
              txState.tables.analysts.set(id, structuredClone(row));
            }
          }
          this.concurrentCommittedAnalysts.clear();
          this.state = txState;
          inTx = false;
          txState = null;
          savepoints.length = 0;
          this.releaseAdvisoryLock(clientLockKey);
          clientLockKey = null;
          return makeQueryResult<T>([], 0);
        }
        if (upper === 'ROLLBACK') {
          inTx = false;
          txState = null;
          savepoints.length = 0;
          this.releaseAdvisoryLock(clientLockKey);
          clientLockKey = null;
          return makeQueryResult<T>([], 0);
        }

        if (upper === 'SELECT PG_ADVISORY_XACT_LOCK($1::INT4, $2::INT4)') {
          if (!inTx) {
            throw new Error('pg_advisory_xact_lock should be acquired inside a transaction.');
          }
          const lockKey = `${String(values[0])}:${String(values[1])}`;
          this.advisoryLockKeysObserved.push([...values]);
          if (clientLockKey !== lockKey) {
            await this.acquireAdvisoryLock(lockKey);
            clientLockKey = lockKey;
            // Under PostgreSQL READ COMMITTED, statements after acquiring the lock observe
            // changes committed by earlier lock holders.
            txState = cloneMockSeedState(this.state);
          }
          return makeQueryResult<T>([{ pg_advisory_xact_lock: '' } as unknown as T], 1);
        }

        // Yield once on DML so concurrent Promise.all callers actually interleave in tests
        await Promise.resolve();

        const active = inTx && txState ? txState : this.state;

        const insertMatch = /^INSERT INTO ([a-z_]+)\s*\(/i.exec(normalized);
        if (!insertMatch) {
          throw new Error(`Unexpected SQL in MockSeedPool: ${normalized}`);
        }
        const table = insertMatch[1].toLowerCase();
        if (this.failOnTable === table) {
          throw new Error(`Simulated failure on table ${table}`);
        }
        if (!this.insertedTableOrder.includes(table)) {
          this.insertedTableOrder.push(table);
        }

        const tableMap = active.tables[table];
        if (!tableMap) {
          throw new Error(`Unknown table in MockSeedPool: ${table}`);
        }

        // Validate atomic SELECT / WHERE EXISTS predicates, FK dependencies, & unique constraints
        if (table === 'analysts') {
          const id = String(values[0]);
          const requestedDefault = Boolean(values[11]);

          if (this.injectAnalystError && requestedDefault) {
            const injected = this.injectAnalystError;
            this.injectAnalystError = null;
            throw injected;
          }

          if (this.injectConcurrentDefaultAnalystRace && requestedDefault) {
            const racer = this.injectConcurrentDefaultAnalystRace;
            this.injectConcurrentDefaultAnalystRace = null;
            // Simulate a concurrent non-seed transaction committing a different default analyst
            // between NOT EXISTS evaluation and the unique index check on uq_analysts_single_default.
            const racerRow = {
              id: racer.analystId,
              display_order: 0,
              name: racer.name,
              is_default_active: true,
              customMarker: 'CONCURRENT_RACE_WINNER',
            };
            this.state.tables.analysts.set(racer.analystId, racerRow);
            this.concurrentCommittedAnalysts.set(racer.analystId, structuredClone(racerRow));
            throw makeMockPgError(
              'duplicate key value violates unique constraint "uq_analysts_single_default"',
              '23505',
              'uq_analysts_single_default',
            );
          }

          const guardsDefaultSlotInSql =
            /AND NOT EXISTS\s*\(\s*SELECT 1 FROM ANALYSTS WHERE IS_DEFAULT_ACTIVE = TRUE\s*\)/i.test(
              normalized,
            );
          const usesExplicitIdConflict = /ON CONFLICT \(ID\) DO NOTHING/i.test(normalized);
          const existingDefault =
            Array.from(tableMap.values()).some((r) => Boolean(r.is_default_active) === true) ||
            Array.from(this.state.tables.analysts.values()).some(
              (r) => Boolean(r.is_default_active) === true,
            );
          const effectiveDefault = guardsDefaultSlotInSql
            ? requestedDefault && !existingDefault
            : requestedDefault;

          if (tableMap.has(id)) return makeQueryResult<T>([], 0);
          if (effectiveDefault && existingDefault) {
            if (usesExplicitIdConflict) {
              throw makeMockPgError(
                'Unique violation: duplicate key value violates unique constraint "uq_analysts_single_default"',
                '23505',
                'uq_analysts_single_default',
              );
            }
            return makeQueryResult<T>([], 0);
          }
          tableMap.set(id, {
            id,
            display_order: values[1],
            name: values[2],
            is_default_active: effectiveDefault,
          });
          return makeQueryResult<T>([{ id } as unknown as T], 1);
        }

        if (table === 'threat_indicators') {
          const id = String(values[0]);
          const type = String(values[1]);
          const value = String(values[2]);
          const reviewedBy = values[20] as string | null;
          const guardsReviewerInSql =
            /WHERE \$21::TEXT IS NULL OR EXISTS\s*\(\s*SELECT 1 FROM ANALYSTS A WHERE A\.ID = \$21::TEXT\s*\)/i.test(
              normalized,
            );
          if (reviewedBy && !active.tables.analysts.has(reviewedBy)) {
            if (guardsReviewerInSql) return makeQueryResult<T>([], 0);
            throw new Error(`FK violation: threat_indicators.reviewed_by_analyst_id=${reviewedBy}`);
          }
          const group = ['ip', 'ipv4', 'ipv6'].includes(type) ? 'ip' : type;
          const normVal = value.trim().toLowerCase();
          const dup =
            tableMap.has(id) ||
            Array.from(tableMap.values()).some(
              (r) => r.normalized_type_group === group && r.normalized_value === normVal,
            );
          if (dup) return makeQueryResult<T>([], 0);
          tableMap.set(id, {
            id,
            type,
            value,
            normalized_type_group: group,
            normalized_value: normVal,
            origin: values[3],
            is_simulated: values[4],
          });
          return makeQueryResult<T>([{ id } as unknown as T], 1);
        }

        if (table === 'indicator_source_evidence' || table === 'indicator_comments' || table === 'indicator_history') {
          const id = String(values[0]);
          const indicatorId = String(values[1]);
          const expectedGroup =
            table === 'indicator_source_evidence'
              ? String(values[12])
              : table === 'indicator_comments'
                ? String(values[6])
                : String(values[7]);
          const expectedNormValue =
            table === 'indicator_source_evidence'
              ? String(values[13])
              : table === 'indicator_comments'
                ? String(values[7])
                : String(values[8]);

          const guardsParentInSql =
            /WHERE EXISTS\s*\(\s*SELECT 1 FROM THREAT_INDICATORS TI WHERE TI\.ID = \$2::TEXT AND TI\.ORIGIN = 'SIMULATED' AND TI\.IS_SIMULATED = TRUE AND TI\.NORMALIZED_TYPE_GROUP = \$\d+::TEXT AND TI\.NORMALIZED_VALUE = \$\d+::TEXT\s*\)/i.test(
              normalized,
            );

          if (guardsParentInSql) {
            const parent = active.tables.threat_indicators.get(indicatorId);
            const matches =
              Boolean(parent) &&
              parent?.origin === 'SIMULATED' &&
              parent?.is_simulated === true &&
              parent?.normalized_type_group === expectedGroup &&
              parent?.normalized_value === expectedNormValue;
            if (!matches) return makeQueryResult<T>([], 0);
          }

          if (!active.tables.threat_indicators.has(indicatorId)) {
            throw new Error(`FK violation: ${table}.indicator_id=${indicatorId}`);
          }
          if (tableMap.has(id)) return makeQueryResult<T>([], 0);
          tableMap.set(id, { id, indicator_id: indicatorId });
          return makeQueryResult<T>([{ id } as unknown as T], 1);
        }

        if (table === 'incidents') {
          const id = String(values[0]);
          const assignedAnalystId = String(values[9]);
          const guardsAnalystInSql =
            /WHERE EXISTS\s*\(\s*SELECT 1 FROM ANALYSTS A WHERE A\.ID = \$10::TEXT\s*\)/i.test(
              normalized,
            );
          if (!active.tables.analysts.has(assignedAnalystId)) {
            if (guardsAnalystInSql) return makeQueryResult<T>([], 0);
            throw new Error(`FK violation: incidents.assigned_analyst_id=${assignedAnalystId}`);
          }
          if (tableMap.has(id)) return makeQueryResult<T>([], 0);
          tableMap.set(id, {
            id,
            assigned_analyst_id: assignedAnalystId,
            title: values[1],
            origin: values[3],
            is_simulated: values[4],
          });
          return makeQueryResult<T>([{ id } as unknown as T], 1);
        }

        if (table === 'investigations') {
          const id = String(values[0]);
          const incidentId = String(values[1]);
          const leadAnalystId = String(values[3]);
          const guardsParentsInSql =
            /WHERE EXISTS\s*\(\s*SELECT 1 FROM INCIDENTS INC WHERE INC\.ID = \$2::TEXT AND INC\.ORIGIN = 'SIMULATED' AND INC\.IS_SIMULATED = TRUE\s*\)\s*AND EXISTS\s*\(\s*SELECT 1 FROM ANALYSTS A WHERE A\.ID = \$4::TEXT\s*\)/i.test(
              normalized,
            );
          if (guardsParentsInSql) {
            const inc = active.tables.incidents.get(incidentId);
            const incOk = Boolean(inc) && inc?.origin === 'SIMULATED' && inc?.is_simulated === true;
            const analystOk = active.tables.analysts.has(leadAnalystId);
            if (!incOk || !analystOk) return makeQueryResult<T>([], 0);
          }

          if (!active.tables.incidents.has(incidentId)) {
            throw new Error(`FK violation: investigations.incident_id=${incidentId}`);
          }
          if (!active.tables.analysts.has(leadAnalystId)) {
            throw new Error(`FK violation: investigations.lead_analyst_id=${leadAnalystId}`);
          }
          const dupIncident = Array.from(tableMap.values()).some((r) => r.incident_id === incidentId);
          if (tableMap.has(id) || dupIncident) return makeQueryResult<T>([], 0);
          tableMap.set(id, {
            id,
            incident_id: incidentId,
            title: values[2],
            lead_analyst_id: leadAnalystId,
            origin: values[5],
            is_simulated: values[6],
          });
          return makeQueryResult<T>([{ id } as unknown as T], 1);
        }

        if (table === 'investigation_notes' || table === 'investigation_tasks') {
          const id = String(values[0]);
          const invId = String(values[1]);
          const incId = String(values[2]);
          const guardsInvParentInSql =
            /WHERE EXISTS\s*\(\s*SELECT 1 FROM INVESTIGATIONS INV JOIN INCIDENTS INC ON INC\.ID = INV\.INCIDENT_ID WHERE INV\.ID = \$2::TEXT AND INV\.INCIDENT_ID = \$3::TEXT AND INV\.ORIGIN = 'SIMULATED' AND INV\.IS_SIMULATED = TRUE AND INC\.ORIGIN = 'SIMULATED' AND INC\.IS_SIMULATED = TRUE\s*\)/i.test(
              normalized,
            );
          if (guardsInvParentInSql) {
            const inv = active.tables.investigations.get(invId);
            const inc = inv ? active.tables.incidents.get(String(inv.incident_id)) : undefined;
            const invOk =
              Boolean(inv) &&
              inv?.incident_id === incId &&
              inv?.origin === 'SIMULATED' &&
              inv?.is_simulated === true &&
              Boolean(inc) &&
              inc?.origin === 'SIMULATED' &&
              inc?.is_simulated === true;
            if (!invOk) return makeQueryResult<T>([], 0);
          }

          if (table === 'investigation_tasks') {
            const assignedAnalystId = String(values[5]);
            const guardsTaskAnalystInSql =
              /AND EXISTS\s*\(\s*SELECT 1 FROM ANALYSTS A WHERE A\.ID = \$6::TEXT\s*\)/i.test(
                normalized,
              );
            if (!active.tables.analysts.has(assignedAnalystId)) {
              if (guardsTaskAnalystInSql) return makeQueryResult<T>([], 0);
              throw new Error(`FK violation: investigation_tasks.assigned_analyst_id=${assignedAnalystId}`);
            }
          }

          const parentInv = active.tables.investigations.get(invId);
          if (!parentInv) {
            throw new Error(`FK violation: ${table}.investigation_id=${invId}`);
          }
          if (parentInv.incident_id !== incId) {
            throw new Error(
              `Composite FK violation: ${table}(investigation_id=${invId}, incident_id=${incId}) does not match investigations(id, incident_id=${String(parentInv.incident_id)})`,
            );
          }
          if (tableMap.has(id)) return makeQueryResult<T>([], 0);
          tableMap.set(id, { id, investigation_id: invId, incident_id: incId });
          return makeQueryResult<T>([{ id } as unknown as T], 1);
        }

        if (table === 'investigation_timeline_entries') {
          const id = String(values[0]);
          const invId = String(values[1]);
          const expectedIncidentId = String(values[7]);
          const guardsInvParentInSql =
            /WHERE EXISTS\s*\(\s*SELECT 1 FROM INVESTIGATIONS INV JOIN INCIDENTS INC ON INC\.ID = INV\.INCIDENT_ID WHERE INV\.ID = \$2::TEXT AND INV\.INCIDENT_ID = \$8::TEXT AND INV\.ORIGIN = 'SIMULATED' AND INV\.IS_SIMULATED = TRUE AND INC\.ORIGIN = 'SIMULATED' AND INC\.IS_SIMULATED = TRUE\s*\)/i.test(
              normalized,
            );
          if (guardsInvParentInSql) {
            const inv = active.tables.investigations.get(invId);
            const inc = inv ? active.tables.incidents.get(String(inv.incident_id)) : undefined;
            const invOk =
              Boolean(inv) &&
              inv?.incident_id === expectedIncidentId &&
              inv?.origin === 'SIMULATED' &&
              inv?.is_simulated === true &&
              Boolean(inc) &&
              inc?.origin === 'SIMULATED' &&
              inc?.is_simulated === true;
            if (!invOk) return makeQueryResult<T>([], 0);
          }

          if (!active.tables.investigations.has(invId)) {
            throw new Error(`FK violation: investigation_timeline_entries.investigation_id=${invId}`);
          }
          if (tableMap.has(id)) return makeQueryResult<T>([], 0);
          tableMap.set(id, { id, investigation_id: invId });
          return makeQueryResult<T>([{ id } as unknown as T], 1);
        }

        if (table === 'investigation_workflow_steps') {
          const invId = String(values[0]);
          const phase = String(values[1]);
          const stepOrder = Number(values[2]);
          const expectedIncidentId = String(values[11]);
          const guardsInvParentInSql =
            /WHERE EXISTS\s*\(\s*SELECT 1 FROM INVESTIGATIONS INV JOIN INCIDENTS INC ON INC\.ID = INV\.INCIDENT_ID WHERE INV\.ID = \$1::TEXT AND INV\.INCIDENT_ID = \$12::TEXT AND INV\.ORIGIN = 'SIMULATED' AND INV\.IS_SIMULATED = TRUE AND INC\.ORIGIN = 'SIMULATED' AND INC\.IS_SIMULATED = TRUE\s*\)/i.test(
              normalized,
            );
          if (guardsInvParentInSql) {
            const inv = active.tables.investigations.get(invId);
            const inc = inv ? active.tables.incidents.get(String(inv.incident_id)) : undefined;
            const invOk =
              Boolean(inv) &&
              inv?.incident_id === expectedIncidentId &&
              inv?.origin === 'SIMULATED' &&
              inv?.is_simulated === true &&
              Boolean(inc) &&
              inc?.origin === 'SIMULATED' &&
              inc?.is_simulated === true;
            if (!invOk) return makeQueryResult<T>([], 0);
          }

          if (!active.tables.investigations.has(invId)) {
            throw new Error(`FK violation: investigation_workflow_steps.investigation_id=${invId}`);
          }
          const pk = `${invId}:${phase}`;
          const dupOrder = Array.from(tableMap.values()).some(
            (r) => r.investigation_id === invId && r.step_order === stepOrder,
          );
          if (tableMap.has(pk) || dupOrder) return makeQueryResult<T>([], 0);
          tableMap.set(pk, { investigation_id: invId, phase, step_order: stepOrder });
          return makeQueryResult<T>([{ phase } as unknown as T], 1);
        }

        if (table === 'notifications') {
          const id = String(values[0]);
          if (tableMap.has(id)) return makeQueryResult<T>([], 0);
          tableMap.set(id, { id, title: values[1] });
          active.notificationOrder.push(id);
          return makeQueryResult<T>([{ id } as unknown as T], 1);
        }

        if (table === 'sandbox_scans') {
          const id = String(values[0]);
          const analystId = String(values[3]);
          const guardsAnalystInSql =
            /WHERE EXISTS\s*\(\s*SELECT 1 FROM ANALYSTS A WHERE A\.ID = \$4::TEXT\s*\)/i.test(
              normalized,
            );
          if (!active.tables.analysts.has(analystId)) {
            if (guardsAnalystInSql) return makeQueryResult<T>([], 0);
            throw new Error(`FK violation: sandbox_scans.submitted_by_analyst_id=${analystId}`);
          }
          if (tableMap.has(id)) return makeQueryResult<T>([], 0);
          tableMap.set(id, { id, submitted_by_analyst_id: analystId });
          return makeQueryResult<T>([{ id } as unknown as T], 1);
        }

        if (table === 'sandbox_investigations') {
          const id = String(values[0]);
          const normalizedUrl = String(values[1]).toLowerCase();
          const status = String(values[6]);
          const analystId = String(values[11]);
          const linkedIncidentId = values[23] as string | null;
          const guardsParentsInSql =
            /WHERE EXISTS\s*\(\s*SELECT 1 FROM ANALYSTS A WHERE A\.ID = \$12::TEXT\s*\)\s*AND\s*\(\s*\$24::TEXT IS NULL OR EXISTS\s*\(\s*SELECT 1 FROM INCIDENTS INC WHERE INC\.ID = \$24::TEXT AND INC\.ORIGIN = 'SIMULATED' AND INC\.IS_SIMULATED = TRUE\s*\)\s*\)/i.test(
              normalized,
            );
          if (guardsParentsInSql) {
            const analystOk = active.tables.analysts.has(analystId);
            const inc = linkedIncidentId ? active.tables.incidents.get(linkedIncidentId) : undefined;
            const incOk =
              linkedIncidentId === null ||
              (Boolean(inc) && inc?.origin === 'SIMULATED' && inc?.is_simulated === true);
            if (!analystOk || !incOk) return makeQueryResult<T>([], 0);
          }

          if (!active.tables.analysts.has(analystId)) {
            throw new Error(`FK violation: sandbox_investigations.created_by_analyst_id=${analystId}`);
          }
          if (linkedIncidentId && !active.tables.incidents.has(linkedIncidentId)) {
            throw new Error(`FK violation: sandbox_investigations.linked_incident_id=${linkedIncidentId}`);
          }
          const dupActiveUrl =
            status !== 'failed' &&
            Array.from(tableMap.values()).some(
              (r) => r.status !== 'failed' && String(r.normalized_url).toLowerCase() === normalizedUrl,
            );
          if (tableMap.has(id) || dupActiveUrl) return makeQueryResult<T>([], 0);
          tableMap.set(id, {
            id,
            normalized_url: values[1],
            status,
            linked_incident_id: linkedIncidentId,
            origin: values[13],
            is_simulated: values[14],
          });
          return makeQueryResult<T>([{ id } as unknown as T], 1);
        }

        // dataset_catalog, security_events, risk_assessments, audit_logs
        const pk = String(values[0]);
        if (tableMap.has(pk)) return makeQueryResult<T>([], 0);
        tableMap.set(pk, { id: pk, rawValues: [...values] });
        return makeQueryResult<T>([{ id: pk, dataset_id: pk } as unknown as T], 1);
      },
      release: () => {
        if (!released) {
          released = true;
          this.checkedOutClients -= 1;
          inTx = false;
          txState = null;
          savepoints.length = 0;
          this.releaseAdvisoryLock(clientLockKey);
          clientLockKey = null;
        }
      },
    };
  }

  public async query<T extends QueryResultRow = QueryResultRow>(): Promise<QueryResult<T>> {
    throw new Error('seedBaselineData must run inside a checked-out transaction client.');
  }

  public async end(): Promise<void> {}
}

// ---------------------------------------------------------------------------
// Test Runner
// ---------------------------------------------------------------------------

interface TestCase {
  name: string;
  run: () => Promise<void> | void;
}

const tests: TestCase[] = [];

function registerTest(name: string, run: () => Promise<void> | void): void {
  tests.push({ name, run });
}

const EXPECTED_STAGE_74_TABLES = [
  'analysts',
  'risk_assessments',
  'incidents',
  'notifications',
  'report_history',
  'detection_rule_configs',
  'detection_alert_overrides',
  'investigations',
  'investigation_notes',
  'investigation_tasks',
  'investigation_timeline_entries',
  'investigation_workflow_steps',
  'threat_indicators',
  'indicator_source_evidence',
  'indicator_comments',
  'indicator_history',
  'sandbox_scans',
  'sandbox_investigations',
] as const;

const READ_ONLY_OR_APPEND_ONLY_TABLES = [
  'analysts',
  'risk_assessments',
  'sandbox_scans',
  'report_history',
  'investigation_notes',
  'investigation_timeline_entries',
  'indicator_source_evidence',
  'indicator_comments',
  'indicator_history',
] as const;

const MUTABLE_OPERATIONAL_TABLES = [
  'detection_rule_configs',
  'detection_alert_overrides',
  'notifications',
  'incidents',
  'investigations',
  'investigation_tasks',
  'investigation_workflow_steps',
  'threat_indicators',
  'sandbox_investigations',
] as const;

const APPEND_ONLY_TRIGGER_TABLES = [
  'report_history',
  'investigation_notes',
  'investigation_timeline_entries',
  'indicator_source_evidence',
  'indicator_comments',
  'indicator_history',
] as const;

const PROVENANCE_BEARING_TABLES = [
  'risk_assessments',
  'incidents',
  'notifications',
  'report_history',
  'investigations',
  'threat_indicators',
  'indicator_source_evidence',
  'sandbox_scans',
  'sandbox_investigations',
] as const;

const NEW_STAGE_74_SEQUENCES = [
  'incidents_created_seq_seq',
  'notifications_created_seq_seq',
  'investigation_timeline_entries_created_seq_seq',
  'indicator_history_created_seq_seq',
] as const;

registerTest('1. Migration discovery loads 0001-0006 in deterministic order with verified SHA-256 checksums', async () => {
  const migrations = loadMigrationFiles(DEFAULT_MIGRATIONS_DIR);
  assert.deepEqual(
    migrations.map((m) => m.fileName),
    [
      '0001_stage_7_3_core_persistence.sql',
      '0002_stage_7_3_1_least_privilege_grants.sql',
      '0003_stage_7_4_operational_persistence.sql',
      '0004_stage_7_4_least_privilege_grants.sql',
      '0005_stage_7_5_auth_foundation.sql',
      '0006_stage_7_5_auth_least_privilege_grants.sql',
    ],
  );

  // Verify each checksum matches exact raw UTF-8 file bytes
  for (const mig of migrations) {
    const rawBytes = fs.readFileSync(path.join(DEFAULT_MIGRATIONS_DIR, mig.fileName));
    const expectedSha = crypto.createHash('sha256').update(rawBytes).digest('hex');
    assert.equal(mig.checksumSha256, expectedSha);
    assert.match(mig.checksumSha256, /^[a-f0-9]{64}$/);
  }

  // Verify migrator checksum drift protection on 0003 using an isolated temp dir + mock pool
  const applied = new Map<string, { version: string; name: string; checksum_sha256: string }>();
  const mockMigPool: SqlConnectionPool = {
    query: async <T extends QueryResultRow = QueryResultRow>(text: string): Promise<QueryResult<T>> => {
      if (text.includes('SELECT version, name, checksum_sha256')) {
        return makeQueryResult<T>(Array.from(applied.values()) as unknown as T[]);
      }
      return makeQueryResult<T>([], 0);
    },
    connect: async () => ({
      query: async <T extends QueryResultRow = QueryResultRow>(
        text: string,
        values: readonly unknown[] = [],
      ): Promise<QueryResult<T>> => {
        if (text.startsWith('INSERT INTO schema_migrations')) {
          applied.set(String(values[0]), {
            version: String(values[0]),
            name: String(values[1]),
            checksum_sha256: String(values[2]),
          });
        }
        return makeQueryResult<T>([], 0);
      },
      release: () => {},
    }),
    end: async () => {},
  };

  const r1 = await runMigrations(mockMigPool, DEFAULT_MIGRATIONS_DIR);
  assert.deepEqual(r1.appliedVersions, ['0001', '0002', '0003', '0004', '0005', '0006']);
  const r2 = await runMigrations(mockMigPool, DEFAULT_MIGRATIONS_DIR);
  assert.deepEqual(r2.appliedVersions, []);
  assert.deepEqual(r2.skippedVersions, ['0001', '0002', '0003', '0004', '0005', '0006']);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'sentinel-74a-mig-'));
  try {
    for (const mig of migrations) {
      const content =
        mig.version === '0003' ? `${mig.sql}\n-- drifted comment\n` : mig.sql;
      fs.writeFileSync(path.join(tmpDir, mig.fileName), content, 'utf8');
    }
    await assert.rejects(
      () => runMigrations(mockMigPool, tmpDir),
      (err: unknown) => err instanceof MigrationError && err.code === 'CHECKSUM_MISMATCH',
    );
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});

registerTest('2. Migration 0003 DDL matches Drizzle schema.ts across all 18 Stage 7.4 tables, constraints, and triggers', () => {
  const mig0003 = loadMigrationFiles(DEFAULT_MIGRATIONS_DIR).find((m) => m.version === '0003');
  assert.ok(mig0003);
  const executableSql = stripSqlComments(mig0003.sql);

  // Must not embed BEGIN/COMMIT/ROLLBACK (migrator wraps each file in a transaction)
  assert.equal(/^\s*(BEGIN|COMMIT|ROLLBACK)\s*;/im.test(executableSql), false);

  // Drizzle schema exports all 5 Stage 7.3 tables + all 18 Stage 7.4 tables
  const drizzleTables = [
    schema.schemaMigrations,
    schema.datasetCatalog,
    schema.datasetImports,
    schema.securityEvents,
    schema.auditLogs,
    schema.analysts,
    schema.riskAssessments,
    schema.incidents,
    schema.notifications,
    schema.reportHistory,
    schema.detectionRuleConfigs,
    schema.detectionAlertOverrides,
    schema.investigations,
    schema.investigationNotes,
    schema.investigationTasks,
    schema.investigationTimelineEntries,
    schema.investigationWorkflowSteps,
    schema.threatIndicators,
    schema.indicatorSourceEvidence,
    schema.indicatorComments,
    schema.indicatorHistory,
    schema.sandboxScans,
    schema.sandboxInvestigations,
  ];
  const drizzleByName = new Map(drizzleTables.map((t) => [getTableName(t), t]));

  for (const tableName of EXPECTED_STAGE_74_TABLES) {
    assert.match(
      executableSql,
      new RegExp(`CREATE TABLE IF NOT EXISTS ${tableName}\\b`, 'i'),
      `Missing CREATE TABLE IF NOT EXISTS ${tableName} in 0003`,
    );
    const drizzleTable = drizzleByName.get(tableName);
    assert.ok(drizzleTable, `Missing Drizzle table export for ${tableName} in schema.ts`);

    // Every Drizzle column's SQL column name must appear inside 0003
    const cols = getTableColumns(drizzleTable);
    for (const col of Object.values(cols)) {
      assert.match(
        executableSql,
        new RegExp(`\\b${col.name}\\b`),
        `Column ${tableName}.${col.name} from schema.ts missing in 0003 SQL`,
      );
    }
  }

  // Provenance CHECK consistency on all provenance-bearing tables and children
  for (const tableName of PROVENANCE_BEARING_TABLES) {
    assert.match(
      executableSql,
      new RegExp(`CONSTRAINT chk_${tableName}_provenance_consistency`, 'i'),
      `Missing provenance consistency CHECK on ${tableName}`,
    );
  }

  // Zero ON DELETE CASCADE anywhere; all FKs use ON DELETE RESTRICT
  assert.equal(/ON DELETE CASCADE/i.test(executableSql), false);
  const fkMatches = executableSql.match(/FOREIGN KEY\s*\([^)]+\)\s*REFERENCES/gi) ?? [];
  const restrictMatches = executableSql.match(/ON DELETE RESTRICT/gi) ?? [];
  assert.ok(fkMatches.length >= 14, `Expected >= 14 foreign keys, found ${fkMatches.length}`);
  assert.equal(restrictMatches.length, fkMatches.length, 'Every FK in 0003 must specify ON DELETE RESTRICT');

  // Required uniqueness constraints, partial unique indexes, and composite investigation/incident FKs
  assert.match(executableSql, /CREATE UNIQUE INDEX IF NOT EXISTS uq_analysts_single_default/i);
  assert.match(executableSql, /CONSTRAINT uq_investigations_incident_id UNIQUE \(incident_id\)/i);
  assert.match(executableSql, /CONSTRAINT uq_investigations_id_incident UNIQUE \(id, incident_id\)/i);
  assert.match(
    executableSql,
    /CONSTRAINT fk_investigation_notes_investigation_incident\s+FOREIGN KEY \(investigation_id, incident_id\)\s+REFERENCES investigations \(id, incident_id\)\s+ON DELETE RESTRICT/i,
  );
  assert.match(
    executableSql,
    /CONSTRAINT fk_investigation_tasks_investigation_incident\s+FOREIGN KEY \(investigation_id, incident_id\)\s+REFERENCES investigations \(id, incident_id\)\s+ON DELETE RESTRICT/i,
  );
  assert.equal(/\bfk_investigation_notes_investigation\b/i.test(executableSql), false);
  assert.equal(/\bfk_investigation_notes_incident\b/i.test(executableSql), false);
  assert.equal(/\bfk_investigation_tasks_investigation\b/i.test(executableSql), false);
  assert.equal(/\bfk_investigation_tasks_incident\b/i.test(executableSql), false);
  assert.match(executableSql, /CONSTRAINT uq_investigation_workflow_step_order UNIQUE \(investigation_id, step_order\)/i);
  assert.match(
    executableSql,
    /CONSTRAINT uq_threat_indicators_normalized UNIQUE \(normalized_type_group, normalized_value\)/i,
  );
  assert.match(
    executableSql,
    /CREATE UNIQUE INDEX IF NOT EXISTS uq_sandbox_investigations_active_url\s+ON sandbox_investigations \(LOWER\(normalized_url\)\)\s+WHERE status <> 'failed'/i,
  );

  // Verify Drizzle schema.ts mirrors composite unique and composite FKs without redundant single-column FKs
  const invConfig = getTableConfig(schema.investigations);
  const invCompositeUq = invConfig.uniqueConstraints.find((u) => u.name === 'uq_investigations_id_incident');
  assert.ok(invCompositeUq, 'Missing uq_investigations_id_incident in Drizzle schema.ts');
  assert.deepEqual(
    invCompositeUq.columns.map((c) => c.name),
    ['id', 'incident_id'],
  );

  const notesConfig = getTableConfig(schema.investigationNotes);
  assert.equal(notesConfig.foreignKeys.length, 1);
  const notesCompositeFk = notesConfig.foreignKeys[0];
  assert.equal(notesCompositeFk.getName(), 'fk_investigation_notes_investigation_incident');
  assert.equal(notesCompositeFk.onDelete, 'restrict');
  assert.deepEqual(
    notesCompositeFk.reference().columns.map((c) => c.name),
    ['investigation_id', 'incident_id'],
  );
  assert.deepEqual(
    notesCompositeFk.reference().foreignColumns.map((c) => c.name),
    ['id', 'incident_id'],
  );

  const tasksConfig = getTableConfig(schema.investigationTasks);
  assert.equal(tasksConfig.foreignKeys.length, 2);
  const tasksCompositeFk = tasksConfig.foreignKeys.find(
    (fk) => fk.getName() === 'fk_investigation_tasks_investigation_incident',
  );
  assert.ok(tasksCompositeFk, 'Missing fk_investigation_tasks_investigation_incident in Drizzle schema.ts');
  assert.equal(tasksCompositeFk.onDelete, 'restrict');
  assert.deepEqual(
    tasksCompositeFk.reference().columns.map((c) => c.name),
    ['investigation_id', 'incident_id'],
  );
  assert.deepEqual(
    tasksCompositeFk.reference().foreignColumns.map((c) => c.name),
    ['id', 'incident_id'],
  );

  // Append-only BEFORE UPDATE OR DELETE triggers on all 6 strictly append-only Stage 7.4 tables
  assert.match(executableSql, /CREATE OR REPLACE FUNCTION prevent_append_only_record_mutation\(\)/i);
  for (const tableName of APPEND_ONLY_TRIGGER_TABLES) {
    assert.match(
      executableSql,
      new RegExp(
        `CREATE TRIGGER trg_${tableName}_append_only\\s+BEFORE UPDATE OR DELETE ON ${tableName}`,
        'i',
      ),
      `Missing append-only mutation guard trigger on ${tableName}`,
    );
  }

  // Sensitive data boundary check: never define credential, raw HTML, file binary, or auth header columns
  const forbiddenColumnPatterns = [
    /\bpassword_hash\b/i,
    /\bapi_key\b/i,
    /\bsecret_key\b/i,
    /\braw_html\b/i,
    /\bbody_text\b/i,
    /\bfile_bytes\b/i,
    /\bauth_header\b/i,
    /\bset_cookie\b/i,
  ];
  for (const pattern of forbiddenColumnPatterns) {
    assert.equal(pattern.test(executableSql), false, `Forbidden sensitive column matched: ${pattern}`);
  }
});

registerTest('3. Migration 0004 enforces least-privilege querytel_app grants, querytel_migrator ownership, and zero DELETE/TRUNCATE/CREATE', () => {
  const mig0004 = loadMigrationFiles(DEFAULT_MIGRATIONS_DIR).find((m) => m.version === '0004');
  assert.ok(mig0004);
  const executableSql = stripSqlComments(mig0004.sql);

  // Must not embed standalone BEGIN/COMMIT/ROLLBACK outside PL/pgSQL DO block
  assert.equal(/^\s*(COMMIT|ROLLBACK)\s*;/im.test(executableSql), false);

  // Exact partition of all 18 tables (9 read-only/append-only + 9 mutable = 18)
  assert.equal(
    READ_ONLY_OR_APPEND_ONLY_TABLES.length + MUTABLE_OPERATIONAL_TABLES.length,
    EXPECTED_STAGE_74_TABLES.length,
  );

  // Ownership alignment to querytel_migrator for all 18 tables
  for (const tableName of EXPECTED_STAGE_74_TABLES) {
    assert.match(
      executableSql,
      new RegExp(`ALTER TABLE ${tableName} OWNER TO querytel_migrator;`, 'i'),
      `Missing ownership alignment for ${tableName}`,
    );
  }

  // Never grant DELETE, TRUNCATE, or CREATE to querytel_app; never grant anything to PUBLIC
  assert.equal(/GRANT\s+[^;]*\b(DELETE|TRUNCATE|CREATE)\b[^;]*\bTO\s+querytel_app/i.test(executableSql), false);
  assert.equal(/GRANT\s+[^;]*\bTO\s+PUBLIC\b/i.test(executableSql), false);

  // schema_migrations strictly restricted
  assert.match(executableSql, /REVOKE ALL ON TABLE schema_migrations FROM PUBLIC;/i);
  assert.match(executableSql, /REVOKE ALL ON TABLE schema_migrations FROM querytel_app;/i);
  assert.equal(/GRANT\s+[^;]*\bschema_migrations\b[^;]*\bTO\s+querytel_app/i.test(executableSql), false);

  // Read-only / append-only tables: SELECT, INSERT ONLY + explicit REVOKE UPDATE, DELETE, TRUNCATE
  for (const tableName of READ_ONLY_OR_APPEND_ONLY_TABLES) {
    assert.match(
      executableSql,
      new RegExp(`GRANT SELECT, INSERT ON TABLE ${tableName} TO querytel_app;`, 'i'),
      `Expected SELECT, INSERT only grant on ${tableName}`,
    );
    assert.equal(
      new RegExp(`GRANT\\s+[^;]*\\bUPDATE\\b[^;]*ON TABLE ${tableName}\\b`, 'i').test(executableSql),
      false,
      `Read-only/append-only table ${tableName} must never receive UPDATE grant`,
    );
  }
  assert.match(executableSql, /REVOKE UPDATE, DELETE, TRUNCATE ON TABLE[\s\S]*FROM PUBLIC, querytel_app;/i);

  // Mutable operational tables: SELECT, INSERT, UPDATE ONLY + explicit REVOKE DELETE, TRUNCATE
  for (const tableName of MUTABLE_OPERATIONAL_TABLES) {
    assert.match(
      executableSql,
      new RegExp(`GRANT SELECT, INSERT, UPDATE ON TABLE ${tableName} TO querytel_app;`, 'i'),
      `Expected SELECT, INSERT, UPDATE grant on ${tableName}`,
    );
  }
  assert.match(executableSql, /REVOKE DELETE, TRUNCATE ON TABLE[\s\S]*FROM PUBLIC, querytel_app;/i);

  // New BIGSERIAL sequences: USAGE, SELECT ONLY (never UPDATE)
  for (const seqName of NEW_STAGE_74_SEQUENCES) {
    assert.ok(executableSql.includes(seqName), `Expected sequence grant for ${seqName}`);
  }
  assert.match(executableSql, /GRANT USAGE, SELECT ON SEQUENCE/i);
  assert.equal(/GRANT\s+[^;]*\bUPDATE\b[^;]*ON SEQUENCE/i.test(executableSql), false);

  // Stage 7.3 default privileges preserved (no DELETE/TRUNCATE)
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

registerTest('4. Extracted SBX-INV-1001 fixture in seedData.ts preserves exact values and SimulatedSentinelRepository clones safely', async () => {
  assert.equal(SIMULATED_SANDBOX_INVESTIGATIONS.length, 1);
  const seedSbx = SIMULATED_SANDBOX_INVESTIGATIONS[0];
  assert.equal(seedSbx.id, 'SBX-INV-1001');
  assert.equal(seedSbx.target.normalizedUrl, 'https://telemetry-sync-demo.example/v1/ingest-beacon');
  assert.equal(seedSbx.origin, 'SIMULATED');
  assert.equal(seedSbx.isSimulated, true);
  assert.equal(seedSbx.inspectionMode, 'simulated_corpus');
  assert.equal(seedSbx.status, 'partial');
  assert.equal(seedSbx.verdict, 'inconclusive');
  assert.equal(seedSbx.linkedIncidentId, 'SIM-INC-2026-013');
  assert.deepEqual(seedSbx.linkedIndicatorIds, ['SIM-IOC-404']);
  assert.equal(seedSbx.modules.length, 6);
  assert.equal(seedSbx.findings.length, 2);
  assert.equal(seedSbx.evidence.length, 2);
  assert.equal(seedSbx.riskAssessment?.score, 21);

  // SimulatedSentinelRepository serves identical data and isolates mutations from shared seed fixture
  const repoA = new SimulatedSentinelRepository();
  const loadedA = await repoA.sandboxInvestigations.findById('SBX-INV-1001');
  assert.deepEqual(loadedA, seedSbx);

  await repoA.sandboxInvestigations.update('SBX-INV-1001', {
    status: 'completed',
    notes: ['Mutated inside repoA only'],
  });

  const repoB = new SimulatedSentinelRepository();
  const loadedB = await repoB.sandboxInvestigations.findById('SBX-INV-1001');
  assert.equal(loadedB?.status, 'partial');
  assert.equal(SIMULATED_SANDBOX_INVESTIGATIONS[0].status, 'partial');
  assert.equal(SIMULATED_SANDBOX_INVESTIGATIONS[0].notes.length, 1);
});

registerTest('5. All seeded demo fixtures satisfy provenance consistency and referential integrity', () => {
  const analystIds = new Set(SIMULATED_ANALYSTS.map((a) => a.id));
  const incidentIds = new Set(SIMULATED_INCIDENTS.map((i) => i.id));

  for (const evt of SIMULATED_EVENTS) {
    assert.equal(evt.origin, 'SIMULATED');
    assert.equal(evt.isSimulated, true);
  }
  for (const rsk of SIMULATED_RISK_ASSESSMENTS) {
    assert.equal(rsk.origin, 'SIMULATED');
    assert.equal(rsk.isSimulated, true);
  }
  for (const ind of SIMULATED_INDICATORS) {
    assert.equal(ind.origin, 'SIMULATED');
    assert.equal(ind.isSimulated, true);
    if (ind.reviewedByAnalystId) {
      assert.ok(analystIds.has(ind.reviewedByAnalystId));
    }
    for (const src of ind.sourceEvidence) {
      assert.equal(src.origin, 'SIMULATED');
      assert.equal(src.isSimulated, true);
    }
  }
  for (const inc of SIMULATED_INCIDENTS) {
    assert.equal(inc.origin, 'SIMULATED');
    assert.equal(inc.isSimulated, true);
    assert.ok(analystIds.has(inc.assignedAnalystId));
  }
  for (const inv of SIMULATED_INVESTIGATIONS) {
    assert.equal(inv.origin, 'SIMULATED');
    assert.equal(inv.isSimulated, true);
    assert.ok(incidentIds.has(inv.incidentId));
    assert.ok(analystIds.has(inv.leadAnalystId));
    assert.equal(inv.responseWorkflow.length, 7);
    for (const task of inv.tasks) {
      assert.ok(analystIds.has(task.assignedAnalystId));
      assert.equal(task.incidentId, inv.incidentId);
    }
  }
  for (const ntf of SIMULATED_NOTIFICATIONS) {
    assert.equal(ntf.origin, 'SIMULATED');
    assert.equal(ntf.isSimulated, true);
  }
  for (const scan of SIMULATED_SANDBOX_SCANS) {
    assert.equal(scan.origin, 'SIMULATED');
    assert.equal(scan.isSimulated, true);
    assert.ok(analystIds.has(scan.submittedByAnalystId));
  }
  for (const sbx of SIMULATED_SANDBOX_INVESTIGATIONS) {
    assert.equal(sbx.origin, 'SIMULATED');
    assert.equal(sbx.isSimulated, true);
    assert.ok(analystIds.has(sbx.createdByAnalystId));
    if (sbx.linkedIncidentId) {
      assert.ok(incidentIds.has(sbx.linkedIncidentId));
    }
  }
  for (const log of SIMULATED_AUDIT_LOGS) {
    assert.equal(log.origin, 'SIMULATED');
    assert.equal(log.isSimulated, true);
  }
});

registerTest('6. Mocked baseline seed enforces strict FK ordering, deterministic notification order, and 100% repeat idempotency', async () => {
  const pool = new MockSeedPool();

  const first = await seedBaselineData(pool);
  assert.equal(pool.checkedOutClients, 0);

  // Verify exact inserted counts on fresh state
  assert.equal(first.catalogInserted, PUBLIC_DATASET_CATALOG.length);
  assert.equal(first.analystsInserted, SIMULATED_ANALYSTS.length);
  assert.equal(first.eventsInserted, SIMULATED_EVENTS.length);
  assert.equal(first.riskAssessmentsInserted, SIMULATED_RISK_ASSESSMENTS.length);
  assert.equal(first.indicatorsInserted, SIMULATED_INDICATORS.length);
  assert.equal(
    first.indicatorSourceEvidenceInserted,
    SIMULATED_INDICATORS.reduce((sum, i) => sum + i.sourceEvidence.length, 0),
  );
  assert.equal(
    first.indicatorCommentsInserted,
    SIMULATED_INDICATORS.reduce((sum, i) => sum + i.comments.length, 0),
  );
  assert.equal(
    first.indicatorHistoryInserted,
    SIMULATED_INDICATORS.reduce((sum, i) => sum + i.history.length, 0),
  );
  assert.equal(first.incidentsInserted, SIMULATED_INCIDENTS.length);
  assert.equal(first.investigationsInserted, SIMULATED_INVESTIGATIONS.length);
  assert.equal(
    first.investigationNotesInserted,
    SIMULATED_INVESTIGATIONS.reduce((sum, inv) => sum + inv.notes.length, 0),
  );
  assert.equal(
    first.investigationTasksInserted,
    SIMULATED_INVESTIGATIONS.reduce((sum, inv) => sum + inv.tasks.length, 0),
  );
  assert.equal(
    first.investigationTimelineInserted,
    SIMULATED_INVESTIGATIONS.reduce((sum, inv) => sum + inv.timelineEntries.length, 0),
  );
  assert.equal(
    first.investigationWorkflowStepsInserted,
    SIMULATED_INVESTIGATIONS.reduce((sum, inv) => sum + inv.responseWorkflow.length, 0),
  );
  assert.equal(first.notificationsInserted, SIMULATED_NOTIFICATIONS.length);
  assert.equal(first.sandboxScansInserted, SIMULATED_SANDBOX_SCANS.length);
  assert.equal(first.sandboxInvestigationsInserted, SIMULATED_SANDBOX_INVESTIGATIONS.length);
  assert.equal(first.auditLogsInserted, SIMULATED_AUDIT_LOGS.length);

  // Verify strict FK dependency order
  const order = pool.insertedTableOrder;
  assert.ok(order.indexOf('analysts') < order.indexOf('threat_indicators'));
  assert.ok(order.indexOf('analysts') < order.indexOf('incidents'));
  assert.ok(order.indexOf('analysts') < order.indexOf('sandbox_scans'));
  assert.ok(order.indexOf('incidents') < order.indexOf('investigations'));
  assert.ok(order.indexOf('incidents') < order.indexOf('sandbox_investigations'));
  assert.ok(order.indexOf('investigations') < order.indexOf('investigation_notes'));
  assert.ok(order.indexOf('investigations') < order.indexOf('investigation_tasks'));
  assert.ok(order.indexOf('investigations') < order.indexOf('investigation_timeline_entries'));
  assert.ok(order.indexOf('investigations') < order.indexOf('investigation_workflow_steps'));
  assert.ok(order.indexOf('threat_indicators') < order.indexOf('indicator_source_evidence'));
  assert.ok(order.indexOf('threat_indicators') < order.indexOf('indicator_comments'));
  assert.ok(order.indexOf('threat_indicators') < order.indexOf('indicator_history'));

  // Reverse-inserted notifications ensure ORDER BY created_seq DESC matches [SIM-NTF-01, SIM-NTF-02, SIM-NTF-03]
  assert.deepEqual(
    [...pool.state.notificationOrder].reverse(),
    SIMULATED_NOTIFICATIONS.map((n) => n.id),
  );

  // Repeat seed skips 100% of rows with zero duplicates
  const second = await seedBaselineData(pool);
  assert.equal(second.catalogInserted, 0);
  assert.equal(second.analystsInserted, 0);
  assert.equal(second.eventsInserted, 0);
  assert.equal(second.riskAssessmentsInserted, 0);
  assert.equal(second.indicatorsInserted, 0);
  assert.equal(second.indicatorSourceEvidenceInserted, 0);
  assert.equal(second.indicatorCommentsInserted, 0);
  assert.equal(second.indicatorHistoryInserted, 0);
  assert.equal(second.incidentsInserted, 0);
  assert.equal(second.investigationsInserted, 0);
  assert.equal(second.investigationNotesInserted, 0);
  assert.equal(second.investigationTasksInserted, 0);
  assert.equal(second.investigationTimelineInserted, 0);
  assert.equal(second.investigationWorkflowStepsInserted, 0);
  assert.equal(second.notificationsInserted, 0);
  assert.equal(second.sandboxScansInserted, 0);
  assert.equal(second.sandboxInvestigationsInserted, 0);
  assert.equal(second.auditLogsInserted, 0);
  assert.equal(second.analystsSkipped, SIMULATED_ANALYSTS.length);
  assert.equal(second.sandboxInvestigationsSkipped, SIMULATED_SANDBOX_INVESTIGATIONS.length);

  // Every executed SQL statement is DML-only (no DDL, UPDATE, DELETE, TRUNCATE, or schema_migrations)
  for (const sqlText of pool.executedSql) {
    const upper = sqlText.toUpperCase();
    assert.equal(upper.includes('SCHEMA_MIGRATIONS'), false);
    assert.equal(upper.startsWith('CREATE '), false);
    assert.equal(upper.startsWith('ALTER '), false);
    assert.equal(upper.startsWith('UPDATE '), false);
    assert.equal(upper.startsWith('DELETE '), false);
    assert.equal(upper.startsWith('TRUNCATE '), false);
  }
});

registerTest('7. Mocked baseline seed rolls back atomically on mid-seed error and never overwrites user/imported records', async () => {
  // Part A: Mid-seed error rolls back all preceding inserts cleanly
  const failPool = new MockSeedPool();
  failPool.failOnTable = 'sandbox_investigations';

  await assert.rejects(
    () => seedBaselineData(failPool),
    /Simulated failure on table sandbox_investigations/,
  );
  assert.equal(failPool.checkedOutClients, 0, 'Client must be released after ROLLBACK');
  assert.ok(failPool.executedSql.includes('ROLLBACK'));
  for (const [tableName, rows] of Object.entries(failPool.state.tables)) {
    assert.equal(rows.size, 0, `Expected 0 committed rows in ${tableName} after ROLLBACK`);
  }

  // Part B: Pre-existing user-created records (including colliding normalized IOC & active URL) are preserved untouched
  const existingPool = new MockSeedPool();
  existingPool.state.tables.analysts.set('analyst-elena-vance', {
    id: 'analyst-elena-vance',
    display_order: 1,
    is_default_active: true,
    customMarker: 'PRESERVED_ANALYST',
  });
  existingPool.state.tables.incidents.set('SIM-INC-2026-014', {
    id: 'SIM-INC-2026-014',
    assigned_analyst_id: 'analyst-elena-vance',
    title: 'User-Edited Incident Title (Must Not Be Overwritten)',
    origin: 'SIMULATED',
    is_simulated: true,
  });
  // Pre-existing user IOC with SAME normalized IP as SIM-IOC-401 under a different user ID
  existingPool.state.tables.threat_indicators.set('USR-IOC-999', {
    id: 'USR-IOC-999',
    type: 'ip',
    value: '198.51.100.44',
    normalized_type_group: 'ip',
    normalized_value: '198.51.100.44',
    origin: 'LOCAL_TELEMETRY',
    is_simulated: false,
  });
  // Pre-existing active sandbox investigation on the exact same URL as SBX-INV-1001 under a different ID
  existingPool.state.tables.sandbox_investigations.set('SBX-INV-9999', {
    id: 'SBX-INV-9999',
    normalized_url: 'https://telemetry-sync-demo.example/v1/ingest-beacon',
    status: 'completed',
    linked_incident_id: null,
    origin: 'LOCAL_TELEMETRY',
    is_simulated: false,
  });

  const seeded = await seedBaselineData(existingPool);
  // Colliding user IOC and active sandbox URL were skipped safely without FK errors or overwriting
  assert.equal(seeded.indicatorsSkipped, 1);
  assert.equal(seeded.sandboxInvestigationsInserted, 0);
  assert.equal(seeded.sandboxInvestigationsSkipped, 1);

  assert.equal(
    existingPool.state.tables.analysts.get('analyst-elena-vance')?.customMarker,
    'PRESERVED_ANALYST',
  );
  assert.equal(
    existingPool.state.tables.incidents.get('SIM-INC-2026-014')?.title,
    'User-Edited Incident Title (Must Not Be Overwritten)',
  );
  assert.equal(existingPool.state.tables.threat_indicators.has('USR-IOC-999'), true);
  assert.equal(existingPool.state.tables.threat_indicators.has('SIM-IOC-401'), false);
  assert.equal(existingPool.state.tables.sandbox_investigations.has('SBX-INV-9999'), true);
  assert.equal(existingPool.state.tables.sandbox_investigations.has('SBX-INV-1001'), false);
});

registerTest('8. Regression: same-ID non-simulated or mismatched threat indicator receives zero demo children', async () => {
  const pool = new MockSeedPool();
  const nonSimTarget = SIMULATED_INDICATORS[0];
  const mismatchedValueTarget = SIMULATED_INDICATORS[1];
  assert.ok(nonSimTarget && mismatchedValueTarget);

  // Case A: Same ID & value as demo IOC[0], but non-simulated user record
  pool.state.tables.threat_indicators.set(nonSimTarget.id, {
    id: nonSimTarget.id,
    type: nonSimTarget.type,
    value: nonSimTarget.value,
    normalized_type_group: ['ip', 'ipv4', 'ipv6'].includes(nonSimTarget.type) ? 'ip' : nonSimTarget.type,
    normalized_value: nonSimTarget.value.trim().toLowerCase(),
    origin: 'LOCAL_TELEMETRY',
    is_simulated: false,
    customMarker: 'USER_NON_SIM_IOC',
  });

  // Case B: Same ID & origin='SIMULATED' as demo IOC[1], but different normalized value
  pool.state.tables.threat_indicators.set(mismatchedValueTarget.id, {
    id: mismatchedValueTarget.id,
    type: 'domain',
    value: 'user-custom-different.example',
    normalized_type_group: 'domain',
    normalized_value: 'user-custom-different.example',
    origin: 'SIMULATED',
    is_simulated: true,
    customMarker: 'MISMATCHED_VALUE_IOC',
  });

  const seeded = await seedBaselineData(pool);

  // Existing colliding parent rows are completely untouched
  assert.equal(pool.state.tables.threat_indicators.get(nonSimTarget.id)?.customMarker, 'USER_NON_SIM_IOC');
  assert.equal(pool.state.tables.threat_indicators.get(nonSimTarget.id)?.origin, 'LOCAL_TELEMETRY');
  assert.equal(
    pool.state.tables.threat_indicators.get(mismatchedValueTarget.id)?.customMarker,
    'MISMATCHED_VALUE_IOC',
  );

  // Zero demo evidence, comments, or history attached to either colliding indicator
  for (const childTable of ['indicator_source_evidence', 'indicator_comments', 'indicator_history'] as const) {
    const attachedToNonSim = Array.from(pool.state.tables[childTable].values()).filter(
      (r) => r.indicator_id === nonSimTarget.id,
    );
    const attachedToMismatch = Array.from(pool.state.tables[childTable].values()).filter(
      (r) => r.indicator_id === mismatchedValueTarget.id,
    );
    assert.equal(attachedToNonSim.length, 0, `${childTable} must not attach rows to non-simulated ${nonSimTarget.id}`);
    assert.equal(
      attachedToMismatch.length,
      0,
      `${childTable} must not attach rows to value-mismatched ${mismatchedValueTarget.id}`,
    );
  }

  // Exact skipped counts match the two colliding parents and all of their children
  assert.equal(seeded.indicatorsSkipped, 2);
  assert.equal(seeded.indicatorsInserted, SIMULATED_INDICATORS.length - 2);
  assert.equal(
    seeded.indicatorSourceEvidenceSkipped,
    nonSimTarget.sourceEvidence.length + mismatchedValueTarget.sourceEvidence.length,
  );
  assert.equal(
    seeded.indicatorCommentsSkipped,
    nonSimTarget.comments.length + mismatchedValueTarget.comments.length,
  );
  assert.equal(
    seeded.indicatorHistorySkipped,
    nonSimTarget.history.length + mismatchedValueTarget.history.length,
  );

  // Non-colliding sibling indicators and their children still seeded cleanly
  const untouchedSibling = SIMULATED_INDICATORS[2];
  assert.ok(untouchedSibling);
  assert.equal(pool.state.tables.threat_indicators.has(untouchedSibling.id), true);
  assert.equal(
    Array.from(pool.state.tables.indicator_source_evidence.values()).filter(
      (r) => r.indicator_id === untouchedSibling.id,
    ).length,
    untouchedSibling.sourceEvidence.length,
  );
});

registerTest('9. Regression: same-ID non-simulated or incident-mismatched investigation receives zero demo children', async () => {
  const targetInv = SIMULATED_INVESTIGATIONS[0];
  assert.ok(targetInv);

  // Sub-case A: Same ID & matching incident_id, but non-simulated user investigation
  const nonSimPool = new MockSeedPool();
  nonSimPool.state.tables.analysts.set(targetInv.leadAnalystId, {
    id: targetInv.leadAnalystId,
    display_order: 1,
    is_default_active: true,
  });
  nonSimPool.state.tables.incidents.set(targetInv.incidentId, {
    id: targetInv.incidentId,
    assigned_analyst_id: targetInv.leadAnalystId,
    title: 'Simulated Incident Parent',
    origin: 'SIMULATED',
    is_simulated: true,
  });
  nonSimPool.state.tables.investigations.set(targetInv.id, {
    id: targetInv.id,
    incident_id: targetInv.incidentId,
    lead_analyst_id: targetInv.leadAnalystId,
    title: 'User Non-Simulated Investigation',
    origin: 'LOCAL_TELEMETRY',
    is_simulated: false,
    customMarker: 'PRESERVED_NON_SIM_INV',
  });

  const resA = await seedBaselineData(nonSimPool);
  assert.equal(nonSimPool.state.tables.investigations.get(targetInv.id)?.customMarker, 'PRESERVED_NON_SIM_INV');
  assert.equal(resA.investigationsSkipped >= 1, true);

  for (const childTable of [
    'investigation_notes',
    'investigation_tasks',
    'investigation_timeline_entries',
    'investigation_workflow_steps',
  ] as const) {
    const attached = Array.from(nonSimPool.state.tables[childTable].values()).filter(
      (r) => r.investigation_id === targetInv.id,
    );
    assert.equal(attached.length, 0, `${childTable} must not attach rows to non-simulated ${targetInv.id}`);
  }

  // Sub-case B: Same ID & origin='SIMULATED', but attached to a DIFFERENT incident_id
  const mismatchPool = new MockSeedPool();
  mismatchPool.state.tables.analysts.set(targetInv.leadAnalystId, {
    id: targetInv.leadAnalystId,
    display_order: 1,
    is_default_active: true,
  });
  mismatchPool.state.tables.incidents.set('USR-INC-999', {
    id: 'USR-INC-999',
    assigned_analyst_id: targetInv.leadAnalystId,
    title: 'Separate User Incident',
    origin: 'LOCAL_TELEMETRY',
    is_simulated: false,
  });
  mismatchPool.state.tables.investigations.set(targetInv.id, {
    id: targetInv.id,
    incident_id: 'USR-INC-999',
    lead_analyst_id: targetInv.leadAnalystId,
    title: 'Same-ID Investigation Linked To Different Incident',
    origin: 'SIMULATED',
    is_simulated: true,
    customMarker: 'PRESERVED_MISMATCH_INV',
  });

  const resB = await seedBaselineData(mismatchPool);
  assert.equal(
    mismatchPool.state.tables.investigations.get(targetInv.id)?.customMarker,
    'PRESERVED_MISMATCH_INV',
  );
  assert.equal(
    mismatchPool.state.tables.investigations.get(targetInv.id)?.incident_id,
    'USR-INC-999',
  );
  assert.equal(resB.investigationsSkipped >= 1, true);

  for (const childTable of [
    'investigation_notes',
    'investigation_tasks',
    'investigation_timeline_entries',
    'investigation_workflow_steps',
  ] as const) {
    const attached = Array.from(mismatchPool.state.tables[childTable].values()).filter(
      (r) => r.investigation_id === targetInv.id,
    );
    assert.equal(
      attached.length,
      0,
      `${childTable} must not attach rows to incident-mismatched ${targetInv.id}`,
    );
  }
});

registerTest('10. Regression: same-ID non-simulated incidents block dependent demo investigations and sandbox links', async () => {
  const pool = new MockSeedPool();
  const targetInv = SIMULATED_INVESTIGATIONS[0];
  const targetSbx = SIMULATED_SANDBOX_INVESTIGATIONS[0];
  assert.ok(targetInv && targetSbx && targetSbx.linkedIncidentId);

  pool.state.tables.analysts.set('analyst-custom-owner', {
    id: 'analyst-custom-owner',
    display_order: 99,
    is_default_active: false,
  });

  // Occupy the investigation's target incident ID with a non-simulated user incident
  pool.state.tables.incidents.set(targetInv.incidentId, {
    id: targetInv.incidentId,
    assigned_analyst_id: 'analyst-custom-owner',
    title: 'User Incident Occupying Investigation Parent ID',
    origin: 'LOCAL_TELEMETRY',
    is_simulated: false,
    customMarker: 'USER_INC_INV_PARENT',
  });

  // Occupy SBX-INV-1001's linkedIncidentId with a non-simulated user incident
  pool.state.tables.incidents.set(targetSbx.linkedIncidentId, {
    id: targetSbx.linkedIncidentId,
    assigned_analyst_id: 'analyst-custom-owner',
    title: 'User Incident Occupying Sandbox Linked Incident ID',
    origin: 'PUBLIC_DATASET',
    is_simulated: false,
    customMarker: 'USER_INC_SBX_PARENT',
  });

  const seeded = await seedBaselineData(pool);

  // Both user incidents remain completely intact
  assert.equal(pool.state.tables.incidents.get(targetInv.incidentId)?.customMarker, 'USER_INC_INV_PARENT');
  assert.equal(
    pool.state.tables.incidents.get(targetSbx.linkedIncidentId)?.customMarker,
    'USER_INC_SBX_PARENT',
  );

  // Dependent demo investigation and ALL its child records were NOT created
  assert.equal(pool.state.tables.investigations.has(targetInv.id), false);
  for (const childTable of [
    'investigation_notes',
    'investigation_tasks',
    'investigation_timeline_entries',
    'investigation_workflow_steps',
  ] as const) {
    const attached = Array.from(pool.state.tables[childTable].values()).filter(
      (r) => r.investigation_id === targetInv.id,
    );
    assert.equal(attached.length, 0);
  }

  // Dependent demo sandbox investigation was NOT created or linked to the non-simulated incident
  assert.equal(pool.state.tables.sandbox_investigations.has(targetSbx.id), false);
  assert.equal(seeded.sandboxInvestigationsInserted, 0);
  assert.equal(seeded.sandboxInvestigationsSkipped, 1);

  // Unrelated simulated incidents still seeded cleanly
  const otherSimInc = SIMULATED_INCIDENTS.find(
    (inc) => inc.id !== targetInv.incidentId && inc.id !== targetSbx.linkedIncidentId,
  );
  assert.ok(otherSimInc);
  assert.equal(pool.state.tables.incidents.has(otherSimInc.id), true);
});

registerTest('11. Regression: pre-existing different default analyst is preserved while demo analyst inserts inactive and FKs succeed', async () => {
  const pool = new MockSeedPool();

  // Occupy uq_analysts_single_default with a custom non-demo analyst ID
  pool.state.tables.analysts.set('analyst-custom-soc-lead', {
    id: 'analyst-custom-soc-lead',
    display_order: 0,
    name: 'Custom SOC Lead',
    is_default_active: true,
    customMarker: 'EXISTING_CUSTOM_DEFAULT',
  });

  const first = await seedBaselineData(pool);

  // Seed succeeds cleanly with all demo analysts inserted
  assert.equal(first.analystsInserted, SIMULATED_ANALYSTS.length);
  assert.equal(first.analystsSkipped, 0);

  // Existing custom default analyst remains untouched and sole default active analyst
  const customDefault = pool.state.tables.analysts.get('analyst-custom-soc-lead');
  assert.equal(customDefault?.is_default_active, true);
  assert.equal(customDefault?.customMarker, 'EXISTING_CUSTOM_DEFAULT');

  // Demo analyst `analyst-elena-vance` was inserted INACTIVE so uq_analysts_single_default is respected
  const elena = pool.state.tables.analysts.get('analyst-elena-vance');
  assert.ok(elena, 'analyst-elena-vance must be inserted despite occupied default slot');
  assert.equal(elena.is_default_active, false);

  const defaultAnalysts = Array.from(pool.state.tables.analysts.values()).filter(
    (r) => r.is_default_active === true,
  );
  assert.equal(defaultAnalysts.length, 1);
  assert.equal(defaultAnalysts[0]?.id, 'analyst-custom-soc-lead');

  // All downstream demo fixtures referencing analyst-elena-vance inserted cleanly
  assert.equal(first.incidentsInserted, SIMULATED_INCIDENTS.length);
  assert.equal(first.investigationsInserted, SIMULATED_INVESTIGATIONS.length);
  assert.equal(first.sandboxScansInserted, SIMULATED_SANDBOX_SCANS.length);
  assert.equal(first.sandboxInvestigationsInserted, SIMULATED_SANDBOX_INVESTIGATIONS.length);

  // Re-running seed is 100% idempotent and still preserves both analysts untouched
  const second = await seedBaselineData(pool);
  assert.equal(second.analystsInserted, 0);
  assert.equal(second.analystsSkipped, SIMULATED_ANALYSTS.length);
  assert.equal(pool.state.tables.analysts.get('analyst-custom-soc-lead')?.is_default_active, true);
  assert.equal(pool.state.tables.analysts.get('analyst-elena-vance')?.is_default_active, false);
});

registerTest('12. Regression (mocked): concurrent seed invocations serialize via pg_advisory_xact_lock with zero duplicates', async () => {
  const pool = new MockSeedPool();

  const results = await Promise.all([
    seedBaselineData(pool),
    seedBaselineData(pool),
    seedBaselineData(pool),
  ]);

  assert.equal(pool.checkedOutClients, 0);
  assert.equal(pool.activeLockHolders, 0);
  assert.equal(pool.advisoryLockAcquisitions, 3);
  assert.equal(pool.advisoryLockReleases, 3);
  assert.equal(
    pool.maxConcurrentLockHolders,
    1,
    'Concurrent seed transactions must be serialized by pg_advisory_xact_lock',
  );

  // Every invocation used the exact deterministic advisory lock keys
  for (const keyArgs of pool.advisoryLockKeysObserved) {
    assert.deepEqual(keyArgs, [...SENTINEL_SEED_ADVISORY_LOCK_KEYS]);
  }

  // Advisory lock is acquired strictly inside BEGIN before any INSERT
  const firstBegin = pool.executedSql.indexOf('BEGIN');
  const firstLock = pool.executedSql.findIndex((s) =>
    s.toUpperCase().includes('PG_ADVISORY_XACT_LOCK'),
  );
  const firstInsert = pool.executedSql.findIndex((s) => s.toUpperCase().startsWith('INSERT INTO '));
  assert.ok(firstBegin >= 0 && firstLock > firstBegin && firstInsert > firstLock);

  // Exactly one invocation inserts baseline rows; the other two skip 100% of rows
  const winners = results.filter((r) => r.analystsInserted === SIMULATED_ANALYSTS.length);
  const skippers = results.filter((r) => r.analystsInserted === 0);
  assert.equal(winners.length, 1);
  assert.equal(skippers.length, 2);
  assert.equal(winners[0]?.incidentsInserted, SIMULATED_INCIDENTS.length);
  assert.equal(winners[0]?.sandboxInvestigationsInserted, SIMULATED_SANDBOX_INVESTIGATIONS.length);
  for (const skip of skippers) {
    assert.equal(skip.analystsSkipped, SIMULATED_ANALYSTS.length);
    assert.equal(skip.incidentsInserted, 0);
    assert.equal(skip.indicatorsInserted, 0);
    assert.equal(skip.sandboxInvestigationsInserted, 0);
  }

  // Exactly one default active analyst exists after concurrent seeding
  const defaultAnalysts = Array.from(pool.state.tables.analysts.values()).filter(
    (r) => r.is_default_active === true,
  );
  assert.equal(defaultAnalysts.length, 1);
  assert.equal(defaultAnalysts[0]?.id, 'analyst-elena-vance');
});

registerTest('13. Regression (mocked): savepoint handles 23505 on uq_analysts_single_default by preserving winner and inserting demo analyst inactive', async () => {
  const pool = new MockSeedPool();
  pool.injectConcurrentDefaultAnalystRace = {
    analystId: 'analyst-race-winner',
    name: 'Concurrent Non-Seed SOC Lead',
  };

  const first = await seedBaselineData(pool);
  assert.equal(pool.checkedOutClients, 0);
  assert.equal(pool.activeLockHolders, 0);

  // Savepoint rollback occurred without aborting the outer transaction (no ROLLBACK)
  assert.ok(pool.executedSql.includes('SAVEPOINT sp_seed_default_analyst'));
  assert.ok(pool.executedSql.includes('ROLLBACK TO SAVEPOINT sp_seed_default_analyst'));
  assert.ok(pool.executedSql.includes('RELEASE SAVEPOINT sp_seed_default_analyst'));
  assert.equal(pool.executedSql.includes('ROLLBACK'), false);

  // Verify the retry explicitly forced is_default_active candidate parameter ($12) to false
  const rollbackIdx = pool.executedSql.indexOf('ROLLBACK TO SAVEPOINT sp_seed_default_analyst');
  const retryInsertIdx = pool.executedSql.findIndex(
    (sql, idx) => idx > rollbackIdx && sql.toUpperCase().startsWith('INSERT INTO ANALYSTS'),
  );
  assert.ok(retryInsertIdx > rollbackIdx);
  assert.equal(pool.executedValues[retryInsertIdx]?.[11], false);

  // Preceding dataset_catalog inserts inside the same transaction remained intact after savepoint rollback
  assert.equal(pool.state.tables.dataset_catalog.size, PUBLIC_DATASET_CATALOG.length);
  assert.equal(first.catalogInserted, PUBLIC_DATASET_CATALOG.length);
  assert.equal(first.analystsInserted, SIMULATED_ANALYSTS.length);
  assert.equal(first.incidentsInserted, SIMULATED_INCIDENTS.length);
  assert.equal(first.investigationsInserted, SIMULATED_INVESTIGATIONS.length);
  assert.equal(first.sandboxScansInserted, SIMULATED_SANDBOX_SCANS.length);
  assert.equal(first.sandboxInvestigationsInserted, SIMULATED_SANDBOX_INVESTIGATIONS.length);

  // Verify both the concurrent winner (preserved untouched as sole default) and demo analyst (inactive)
  const winner = pool.state.tables.analysts.get('analyst-race-winner');
  assert.ok(winner);
  assert.equal(winner.is_default_active, true);
  assert.equal(winner.customMarker, 'CONCURRENT_RACE_WINNER');
  assert.equal(pool.state.tables.analysts.get('analyst-elena-vance')?.is_default_active, false);
  const defaultsAfterRace = Array.from(pool.state.tables.analysts.values()).filter(
    (r) => r.is_default_active === true,
  );
  assert.equal(defaultsAfterRace.length, 1);
  assert.equal(defaultsAfterRace[0]?.id, 'analyst-race-winner');

  // Repeat seed skips everything idempotently and keeps both analysts untouched
  const second = await seedBaselineData(pool);
  assert.equal(second.analystsInserted, 0);
  assert.equal(second.analystsSkipped, SIMULATED_ANALYSTS.length);
  assert.equal(pool.state.tables.analysts.get('analyst-race-winner')?.is_default_active, true);
  assert.equal(pool.state.tables.analysts.get('analyst-elena-vance')?.is_default_active, false);
});

registerTest('14. Regression (mocked): unrelated analyst errors are never swallowed and roll back the entire transaction', async () => {
  // Case A: SQLSTATE 23505 on a DIFFERENT constraint (not uq_analysts_single_default)
  const otherUniquePool = new MockSeedPool();
  otherUniquePool.injectAnalystError = makeMockPgError(
    'duplicate key value violates unique constraint "analysts_email_key"',
    '23505',
    'analysts_email_key',
  );
  await assert.rejects(
    () => seedBaselineData(otherUniquePool),
    (err: unknown) =>
      typeof err === 'object' &&
      err !== null &&
      (err as { code?: string }).code === '23505' &&
      (err as { constraint?: string }).constraint === 'analysts_email_key',
  );
  assert.equal(otherUniquePool.checkedOutClients, 0);
  assert.equal(otherUniquePool.activeLockHolders, 0);
  assert.ok(otherUniquePool.executedSql.includes('ROLLBACK'));
  assert.equal(otherUniquePool.executedSql.includes('ROLLBACK TO SAVEPOINT sp_seed_default_analyst'), false);
  for (const [tableName, rows] of Object.entries(otherUniquePool.state.tables)) {
    assert.equal(rows.size, 0, `Expected 0 committed rows in ${tableName} after ROLLBACK`);
  }

  // Case B: Non-23505 database error (e.g. 42501 insufficient privilege)
  const permPool = new MockSeedPool();
  permPool.injectAnalystError = makeMockPgError('permission denied for table analysts', '42501');
  await assert.rejects(
    () => seedBaselineData(permPool),
    (err: unknown) =>
      typeof err === 'object' && err !== null && (err as { code?: string }).code === '42501',
  );
  assert.equal(permPool.checkedOutClients, 0);
  assert.equal(permPool.activeLockHolders, 0);
  assert.ok(permPool.executedSql.includes('ROLLBACK'));
  assert.equal(permPool.executedSql.includes('ROLLBACK TO SAVEPOINT sp_seed_default_analyst'), false);
  for (const [tableName, rows] of Object.entries(permPool.state.tables)) {
    assert.equal(rows.size, 0, `Expected 0 committed rows in ${tableName} after ROLLBACK`);
  }
});

async function main(): Promise<void> {
  let passed = 0;
  let failed = 0;

  console.log('=== Stage 7.4A Foundation Tests (Unit + Isolated Mock Harness — NOT Real PostgreSQL) ===');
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

  console.log(`\nStage 7.4A Isolated Foundation Tests: ${passed}/${tests.length} passed, ${failed} failed.`);
  if (failed > 0) {
    process.exit(1);
  }
}

main();
