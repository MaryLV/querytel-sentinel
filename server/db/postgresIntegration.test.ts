import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import { Pool } from 'pg';
import { SecurityDetectionEngine } from '../detection/detectionEngine.ts';
import { DatasetIngestionService } from '../ingestion/datasetIngestionService.ts';
import { PostgresSentinelDataStore } from '../repositories/postgres/PostgresSentinelDataStore.ts';
import { SIMULATED_AUDIT_LOGS, SIMULATED_EVENTS } from '../repositories/simulated/seedData.ts';
import { SentinelService } from '../services/sentinelService.ts';
import { buildPostgresPoolConfig } from './client.ts';
import {
  resolveMigrationDatabaseConfig,
  sanitizeDatabaseErrorMessage,
} from './config.ts';
import { runMigrations } from './migrator.ts';
import { seedBaselineData } from './seed.ts';

/**
 * Real PostgreSQL Integration Test Suite (Stage 7.3 / 7.3.1)
 *
 * Executes against a REAL PostgreSQL engine ONLY when `TEST_DATABASE_URL` is
 * set in the environment. Uses an isolated temporary schema per run and drops
 * that schema in `finally` so the target database remains clean.
 *
 * When `TEST_DATABASE_URL` is not configured, this script exits cleanly with an
 * explicit SKIPPED message so ordinary local development does not require a
 * local PostgreSQL daemon.
 */
async function main(): Promise<void> {
  const rawTestUrl = process.env.TEST_DATABASE_URL?.trim();
  if (!rawTestUrl) {
    console.log(
      'SKIPPED  Real PostgreSQL integration tests require TEST_DATABASE_URL (no live PostgreSQL server configured in this environment).',
    );
    return;
  }

  // Reuse validated SSL / timeout / URL normalization config without logging raw credentials.
  const { postgres: testPgSettings } = resolveMigrationDatabaseConfig({
    ...process.env,
    MIGRATION_DATABASE_URL: rawTestUrl,
  });
  const redacted = testPgSettings.redactedUrl;
  const schemaName = `sentinel_test_${crypto.randomBytes(6).toString('hex')}`;

  // Admin pool creates & drops the isolated test schema
  const adminPool = new Pool({
    ...buildPostgresPoolConfig(testPgSettings),
    max: 2,
  });
  await adminPool.query(`CREATE SCHEMA ${schemaName}`);

  // Scoped pool pins every checked-out connection's search_path to the isolated schema
  const testPool = new Pool({
    ...buildPostgresPoolConfig(testPgSettings),
    max: 6,
    options: `-c search_path=${schemaName},public`,
  });

  console.log(`=== Stage 7.3.1 REAL PostgreSQL Integration Tests (${redacted} | schema: ${schemaName}) ===`);

  try {
    // 1. Migrations + idempotency
    const mig1 = await runMigrations(testPool);
    assert.deepEqual(mig1.appliedVersions, ['0001', '0002', '0003', '0004', '0005', '0006']);
    const mig2 = await runMigrations(testPool);
    assert.deepEqual(mig2.appliedVersions, []);
    assert.deepEqual(mig2.skippedVersions, ['0001', '0002', '0003', '0004', '0005', '0006']);
    console.log('PASS  Real PG: migrations 0001 through 0006 apply once and skip idempotently');

    // 2. Seeding + idempotency
    const seed1 = await seedBaselineData(testPool);
    assert.equal(seed1.eventsInserted, SIMULATED_EVENTS.length);
    assert.equal(seed1.auditLogsInserted, SIMULATED_AUDIT_LOGS.length);
    const seed2 = await seedBaselineData(testPool);
    assert.equal(seed2.eventsInserted, 0);
    assert.equal(seed2.auditLogsInserted, 0);
    console.log('PASS  Real PG: idempotent baseline seeding');

    // 3. Append-only audit trigger
    const store = new PostgresSentinelDataStore(testPool);
    await assert.rejects(
      () => testPool.query("UPDATE audit_logs SET details = 'tampered' WHERE id = $1", [SIMULATED_AUDIT_LOGS[0].id]),
      /strictly append-only/i,
    );
    await assert.rejects(
      () => testPool.query('DELETE FROM audit_logs WHERE id = $1', [SIMULATED_AUDIT_LOGS[0].id]),
      /strictly append-only/i,
    );
    console.log('PASS  Real PG: audit_logs BEFORE UPDATE OR DELETE trigger enforces immutability');

    // 4. Transaction rollback leaves zero partial rows
    await assert.rejects(
      () =>
        store.runInTransaction(async (tx) => {
          await tx.auditLogs.create({
            id: 'DS-AUD-ROLLBACK-REAL',
            timestamp: new Date().toISOString(),
            actorAnalystId: 'analyst-elena-vance',
            actorName: 'Elena Vance',
            action: 'test.rollback',
            resourceType: 'dataset_import',
            resourceId: 'DS-IMP-NONE',
            origin: 'PUBLIC_DATASET',
            isSimulated: false,
            outcome: 'success',
            sourceContext: 'real-pg-test',
            details: 'Must be rolled back by PostgreSQL',
          });
          throw new Error('Intentional rollback test');
        }),
      /Intentional rollback test/,
    );
    const rollbackCheck = await store.auditLogs.findAll({ search: 'DS-AUD-ROLLBACK-REAL' });
    assert.equal(rollbackCheck.length, 0);
    console.log('PASS  Real PG: ACID transaction rollback');

    // 5. Concurrent sequence allocation
    const ids = await Promise.all(
      Array.from({ length: 50 }, () => store.ids.nextId('dataset_import', 'DS-IMP-')),
    );
    assert.equal(new Set(ids).size, 50);
    console.log('PASS  Real PG: concurrent sequence nextval() ID allocation');

    // 6. End-to-end ingestion + restart persistence + repeated seeding safety
    const service1 = new SentinelService(
      store,
      new SecurityDetectionEngine(),
      new DatasetIngestionService(store),
    );
    const sampleLog = [
      'Dec 10 06:55:10 LabSZ sshd[24200]: Failed password for invalid user admin from 198.51.100.77 port 41001 ssh2',
      'Dec 10 06:55:11 LabSZ sshd[24201]: Failed password for invalid user root from 198.51.100.77 port 41002 ssh2',
      'Dec 10 06:55:12 LabSZ sshd[24202]: Failed password for invalid user test from 198.51.100.77 port 41003 ssh2',
      'Dec 10 06:55:13 LabSZ sshd[24203]: Failed password for invalid user oracle from 198.51.100.77 port 41004 ssh2',
      'Dec 10 06:55:14 LabSZ sshd[24204]: Failed password for invalid user guest from 198.51.100.77 port 41005 ssh2',
    ].join('\n');

    const imported = await service1.importPublicDataset({
      adapterId: 'loghub_openssh',
      sourceFileName: 'real-pg-openssh.log',
      content: sampleLog,
      referenceYear: 2024,
    });
    assert.equal(imported.importRecord.importedEventsCount, 5);

    // Re-seed and verify PUBLIC_DATASET data is untouched across fresh store instance
    await seedBaselineData(testPool);
    const restartedStore = new PostgresSentinelDataStore(testPool);
    const persistedImport = await restartedStore.datasetImports.findById(imported.importRecord.importId);
    assert.ok(persistedImport);
    assert.equal(persistedImport.origin, 'PUBLIC_DATASET');
    assert.equal(await restartedStore.events.count({ importId: imported.importRecord.importId }), 5);
    console.log('PASS  Real PG: end-to-end ingestion, restart persistence, and seed preservation');

    console.log('\nStage 7.3.1 Real PostgreSQL Integration Tests: 6/6 passed, 0 failed.');
  } finally {
    await testPool.end();
    await adminPool.query(`DROP SCHEMA IF EXISTS ${schemaName} CASCADE`);
    await adminPool.end();
  }
}

main().catch((err) => {
  // Never print raw error or connection objects that could expose database credentials.
  console.error('FAIL  Real PostgreSQL Integration Tests:', sanitizeDatabaseErrorMessage(err));
  process.exit(1);
});
