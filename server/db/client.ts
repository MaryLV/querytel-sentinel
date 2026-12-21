import { Pool, type PoolClient, type PoolConfig, type QueryResult, type QueryResultRow } from 'pg';
import { sanitizeDatabaseErrorMessage, type PostgresPoolSettings } from './config.ts';

/**
 * Minimal query execution interface satisfied by both pg.Pool and pg.PoolClient,
 * allowing repositories to execute identically inside or outside a transaction.
 */
export interface SqlQueryExecutor {
  query<T extends QueryResultRow = QueryResultRow>(
    text: string,
    values?: readonly unknown[],
  ): Promise<QueryResult<T>>;
}

export interface SqlTransactionClient extends SqlQueryExecutor {
  release(err?: Error | boolean): void;
}

export interface SqlConnectionPool extends SqlQueryExecutor {
  connect(): Promise<SqlTransactionClient>;
  end(): Promise<void>;
}

/**
 * Builds the validated node-postgres PoolConfig from resolved settings.
 *
 * Neon PgBouncer transaction pooler compatibility:
 * - Pooled endpoints (`settings.isPooled === true`, such as Neon `-pooler`)
 *   reject `statement_timeout` as a PostgreSQL startup packet parameter.
 *   For pooled connections, we omit `statement_timeout` and enforce
 *   `query_timeout` on the `pg` client instead so timeout protection is
 *   preserved without sending unsupported startup parameters.
 * - Direct connections (`settings.isPooled === false`, e.g., migrations or
 *   direct PostgreSQL endpoints) keep both server-side `statement_timeout`
 *   and client-side `query_timeout`.
 */
export function buildPostgresPoolConfig(settings: PostgresPoolSettings): PoolConfig {
  const poolConfig: PoolConfig = {
    connectionString: settings.connectionString,
    ssl: settings.ssl,
    max: settings.max,
    connectionTimeoutMillis: settings.connectionTimeoutMillis,
    idleTimeoutMillis: settings.idleTimeoutMillis,
    query_timeout: settings.statementTimeoutMillis,
    application_name: 'querytel-sentinel',
  };

  if (!settings.isPooled) {
    poolConfig.statement_timeout = settings.statementTimeoutMillis;
  }

  return poolConfig;
}

/**
 * Creates a standard node-postgres Pool configured strictly from validated
 * environment settings with bounded timeouts and sanitized error logging.
 */
export function createPostgresPool(settings: PostgresPoolSettings): Pool {
  const pool = new Pool(buildPostgresPoolConfig(settings));

  pool.on('error', (err: Error) => {
    console.error('[Querytel Sentinel PostgreSQL Pool Error]', sanitizeDatabaseErrorMessage(err));
  });

  return pool;
}

export async function verifyPostgresConnection(pool: SqlConnectionPool): Promise<void> {
  await pool.query('SELECT 1 AS ok');
}

export async function closePostgresPool(pool: SqlConnectionPool): Promise<void> {
  await pool.end();
}

export type { Pool, PoolClient, PoolConfig };
