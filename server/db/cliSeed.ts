import 'dotenv/config';
import { closePostgresPool, createPostgresPool, verifyPostgresConnection } from './client.ts';
import {
  resolveDatabaseRuntimeConfig,
  sanitizeDatabaseErrorMessage,
} from './config.ts';
import { seedBaselineData } from './seed.ts';

async function main(): Promise<void> {
  // Baseline seeding executes strictly idempotent INSERT ... ON CONFLICT DO NOTHING
  // DML statements (no DDL), so it safely runs with the runtime DATABASE_URL role.
  const config = resolveDatabaseRuntimeConfig({
    ...process.env,
    SENTINEL_STORAGE_MODE: 'postgres',
    SENTINEL_AUTO_MIGRATE: 'false',
  });

  if (!config.postgres) {
    throw new Error('PostgreSQL DATABASE_URL configuration is required to seed baseline data.');
  }

  const redactedTarget = config.postgres.redactedUrl;
  const pool = createPostgresPool(config.postgres);

  try {
    await verifyPostgresConnection(pool);
    const result = await seedBaselineData(pool);
    console.log(
      `[Querytel Sentinel DB Seed] Target: ${redactedTarget} | Catalog: +${result.catalogInserted} (skipped ${result.catalogSkipped}) | Analysts: +${result.analystsInserted} (skipped ${result.analystsSkipped}) | Events: +${result.eventsInserted} (skipped ${result.eventsSkipped}) | Indicators: +${result.indicatorsInserted} (skipped ${result.indicatorsSkipped}) | Incidents: +${result.incidentsInserted} (skipped ${result.incidentsSkipped}) | Investigations: +${result.investigationsInserted} (skipped ${result.investigationsSkipped}) | Risk: +${result.riskAssessmentsInserted} (skipped ${result.riskAssessmentsSkipped}) | Notifications: +${result.notificationsInserted} (skipped ${result.notificationsSkipped}) | Sandbox Scans: +${result.sandboxScansInserted} (skipped ${result.sandboxScansSkipped}) | Sandbox Investigations: +${result.sandboxInvestigationsInserted} (skipped ${result.sandboxInvestigationsSkipped}) | Audit Logs: +${result.auditLogsInserted} (skipped ${result.auditLogsSkipped})`,
    );
  } finally {
    await closePostgresPool(pool);
  }
}

main().catch((err) => {
  console.error('[Querytel Sentinel DB Seed Failed]', sanitizeDatabaseErrorMessage(err));
  process.exit(1);
});
