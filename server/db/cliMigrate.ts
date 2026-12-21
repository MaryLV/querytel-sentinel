import 'dotenv/config';
import { closePostgresPool, createPostgresPool, verifyPostgresConnection } from './client.ts';
import {
  resolveMigrationDatabaseConfig,
  sanitizeDatabaseErrorMessage,
} from './config.ts';
import { runMigrations } from './migrator.ts';

async function main(): Promise<void> {
  // Migrations strictly require MIGRATION_DATABASE_URL (e.g., direct Neon endpoint
  // with the querytel_migrator role) and never silently fall back to DATABASE_URL.
  const config = resolveMigrationDatabaseConfig(process.env);
  const redactedTarget = config.postgres.redactedUrl;
  const pool = createPostgresPool(config.postgres);

  try {
    await verifyPostgresConnection(pool);
    const result = await runMigrations(pool);
    console.log(
      `[Querytel Sentinel DB Migrate] Target: ${redactedTarget} | Applied: ${result.appliedVersions.length} (${result.appliedVersions.join(', ') || 'none'}) | Skipped: ${result.skippedVersions.length}`,
    );
  } finally {
    await closePostgresPool(pool);
  }
}

main().catch((err) => {
  console.error('[Querytel Sentinel DB Migrate Failed]', sanitizeDatabaseErrorMessage(err));
  process.exit(1);
});
