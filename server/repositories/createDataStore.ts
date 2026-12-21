import {
  closePostgresPool,
  createPostgresPool,
  type SqlConnectionPool,
  verifyPostgresConnection,
} from '../db/client.ts';
import {
  type PostgresPoolSettings,
  resolveDatabaseRuntimeConfig,
  sanitizeDatabaseErrorMessage,
  type StorageMode,
} from '../db/config.ts';
import { runMigrations } from '../db/migrator.ts';
import { seedBaselineData } from '../db/seed.ts';
import type { ISentinelDataStore } from './interfaces.ts';
import { PostgresSentinelDataStore } from './postgres/PostgresSentinelDataStore.ts';
import { SimulatedSentinelRepository } from './simulated/SimulatedSentinelRepository.ts';

export interface DataStoreBootstrapResult {
  store: ISentinelDataStore;
  mode: StorageMode;
  startupLabel: string;
  redactedTarget?: string;
  close: () => Promise<void>;
}

export interface CreateDataStoreOptions {
  env?: Record<string, string | undefined>;
  poolFactory?: (settings: PostgresPoolSettings) => SqlConnectionPool;
}

/**
 * Resolves and initializes the configured backend data store from environment
 * variables.
 *
 * Role separation guarantees:
 * - Runtime application queries ALWAYS use `DATABASE_URL` (`querytel_app`).
 * - When `SENTINEL_AUTO_MIGRATE=true`, migrations run ONLY on a temporary,
 *   short-lived pool created from `MIGRATION_DATABASE_URL` (`querytel_migrator`)
 *   and closed immediately in `finally`. Migrations never run on the runtime pool.
 * - Development/test without DATABASE_URL starts cleanly with
 *   SimulatedSentinelRepository (no local PostgreSQL server required).
 * - Production without DATABASE_URL (unless SENTINEL_STORAGE_MODE=memory)
 *   fails fast with DatabaseConfigError (never silently falls back).
 */
export async function createSentinelDataStore(
  options?: CreateDataStoreOptions,
): Promise<DataStoreBootstrapResult> {
  const config = resolveDatabaseRuntimeConfig(options?.env ?? process.env);

  if (config.mode === 'memory' || !config.postgres) {
    return {
      store: new SimulatedSentinelRepository(),
      mode: 'memory',
      startupLabel: 'SIMULATED_ONLY',
      close: async () => {},
    };
  }

  const createPool = options?.poolFactory ?? createPostgresPool;

  // Step 1: If auto-migrate is explicitly enabled, run pending migrations on an
  // isolated, temporary MIGRATION_DATABASE_URL pool and close it immediately.
  if (config.autoMigrate) {
    if (!config.migrationPostgres) {
      throw new Error(
        'SENTINEL_AUTO_MIGRATE is enabled but MIGRATION_DATABASE_URL configuration is missing.',
      );
    }

    const migrationRedactedTarget = config.migrationPostgres.redactedUrl;
    const migrationPool = createPool(config.migrationPostgres);
    try {
      await verifyPostgresConnection(migrationPool);
      await runMigrations(migrationPool);
    } catch (err) {
      const detail = sanitizeDatabaseErrorMessage(err);
      throw new Error(
        `Failed to apply PostgreSQL migrations (${migrationRedactedTarget}): ${detail}`,
      );
    } finally {
      try {
        await closePostgresPool(migrationPool);
      } catch {
        // Ignore pool close errors after migration completes or fails.
      }
    }
  }

  // Step 2: Open the runtime application pool strictly from DATABASE_URL.
  const redactedTarget = config.postgres.redactedUrl;
  const runtimePool = createPool(config.postgres);

  try {
    await verifyPostgresConnection(runtimePool);
    if (config.autoSeed) {
      await seedBaselineData(runtimePool);
    }
  } catch (err) {
    try {
      await closePostgresPool(runtimePool);
    } catch {
      // Preserve primary startup failure.
    }
    const detail = sanitizeDatabaseErrorMessage(err);
    throw new Error(
      `Failed to initialize PostgreSQL persistence (${redactedTarget}): ${detail}`,
    );
  }

  const store = new PostgresSentinelDataStore(runtimePool);
  return {
    store,
    mode: 'postgres',
    redactedTarget,
    startupLabel: `POSTGRES_CORE_FOUNDATION (${redactedTarget})`,
    close: async () => {
      await store.close();
    },
  };
}
