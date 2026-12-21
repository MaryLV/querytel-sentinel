export type StorageMode = 'memory' | 'postgres';
export type ConfiguredStorageMode = StorageMode | 'auto';

export interface PostgresPoolSettings {
  /** Validated PostgreSQL connection string (normalized for pg without conflicting sslmode params). */
  connectionString: string;
  /** Redacted connection summary (protocol + host + port + database only; never contains credentials). */
  redactedUrl: string;
  /** Resolved TLS configuration passed explicitly to pg.Pool (single source of truth). */
  ssl: false | { rejectUnauthorized: boolean };
  /** True when connecting through a transaction pooler (e.g., Neon `-pooler` PgBouncer). */
  isPooled: boolean;
  max: number;
  connectionTimeoutMillis: number;
  idleTimeoutMillis: number;
  statementTimeoutMillis: number;
}

export interface DatabaseRuntimeConfig {
  mode: StorageMode;
  requestedMode: ConfiguredStorageMode;
  nodeEnv: string;
  autoMigrate: boolean;
  autoSeed: boolean;
  /** Runtime application connection settings derived strictly from DATABASE_URL. */
  postgres: PostgresPoolSettings | null;
  /**
   * Dedicated migration connection settings derived strictly from MIGRATION_DATABASE_URL.
   * Populated ONLY when SENTINEL_AUTO_MIGRATE=true in postgres mode.
   */
  migrationPostgres: PostgresPoolSettings | null;
}

export interface MigrationDatabaseConfig {
  nodeEnv: string;
  postgres: PostgresPoolSettings;
}

export class DatabaseConfigError extends Error {
  public readonly code:
    | 'INVALID_STORAGE_MODE'
    | 'MISSING_DATABASE_URL'
    | 'MISSING_MIGRATION_DATABASE_URL'
    | 'INVALID_DATABASE_URL'
    | 'INSECURE_SSL_CONFIG'
    | 'INVALID_NUMERIC_SETTING'
    | 'INVALID_BOOLEAN_SETTING';

  constructor(
    message: string,
    code: DatabaseConfigError['code'],
  ) {
    super(message);
    this.name = 'DatabaseConfigError';
    this.code = code;
  }
}

/**
 * Redacts usernames, passwords, and query parameters from a PostgreSQL
 * connection URL so credentials are never leaked into logs or error messages.
 */
export function redactDatabaseUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const host = parsed.hostname || '<host>';
    const port = parsed.port ? `:${parsed.port}` : '';
    const dbName = parsed.pathname && parsed.pathname !== '/' ? parsed.pathname : '/<database>';
    return `${parsed.protocol}//${host}${port}${dbName}`;
  } catch {
    return '<redacted-database-url>';
  }
}

const PG_URI_IN_TEXT_PATTERN = /\bpostgres(?:ql)?:\/\/[^\s'"`,;)}\]]+/gi;
const KV_PASSWORD_PATTERN = /\b(password|passwd|pwd)\s*=\s*[^\s,;'"&)}\]]+/gi;

/**
 * Sanitizes any database or driver error message by redacting embedded
 * PostgreSQL connection URIs (including usernames, passwords, and query strings)
 * and inline `password=...` key-value fragments.
 */
export function sanitizeDatabaseErrorMessage(err: unknown): string {
  const raw = err instanceof Error ? err.message : String(err);
  return raw
    .replace(PG_URI_IN_TEXT_PATTERN, (match) => redactDatabaseUrl(match))
    .replace(KV_PASSWORD_PATTERN, '$1=<redacted>');
}

export function isLocalDatabaseHost(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '');
  return (
    normalized === 'localhost' ||
    normalized === '127.0.0.1' ||
    normalized === '::1' ||
    normalized.endsWith('.localhost')
  );
}

export function isNeonDatabaseHost(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase();
  return normalized === 'neon.tech' || normalized.endsWith('.neon.tech');
}

export function isNeonPooledHost(hostname: string): boolean {
  const normalized = hostname.trim().toLowerCase();
  return /-pooler(?:\.|$)/i.test(normalized);
}

function parseOptionalBoolean(
  rawValue: string | undefined,
  varName: string,
  defaultValue: boolean,
): boolean {
  if (rawValue === undefined || rawValue.trim() === '') {
    return defaultValue;
  }
  const normalized = rawValue.trim().toLowerCase();
  if (normalized === 'true' || normalized === '1' || normalized === 'yes') {
    return true;
  }
  if (normalized === 'false' || normalized === '0' || normalized === 'no') {
    return false;
  }
  throw new DatabaseConfigError(
    `Environment variable ${varName} must be a boolean ("true" or "false").`,
    'INVALID_BOOLEAN_SETTING',
  );
}

function parseExplicitOptionalBoolean(
  rawValue: string | undefined,
  varName: string,
): boolean | undefined {
  if (rawValue === undefined || rawValue.trim() === '') {
    return undefined;
  }
  return parseOptionalBoolean(rawValue, varName, false);
}

function parseBoundedInt(
  rawValue: string | undefined,
  varName: string,
  defaultValue: number,
  min: number,
  max: number,
): number {
  if (rawValue === undefined || rawValue.trim() === '') {
    return defaultValue;
  }
  const trimmed = rawValue.trim();
  if (!/^\d+$/.test(trimmed)) {
    throw new DatabaseConfigError(
      `Environment variable ${varName} must be an integer between ${min} and ${max}.`,
      'INVALID_NUMERIC_SETTING',
    );
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isInteger(parsed) || parsed < min || parsed > max) {
    throw new DatabaseConfigError(
      `Environment variable ${varName} must be an integer between ${min} and ${max}.`,
      'INVALID_NUMERIC_SETTING',
    );
  }
  return parsed;
}

export function validateDatabaseUrl(rawUrl: string, envVarName = 'DATABASE_URL'): string {
  const trimmed = rawUrl.trim();
  if (!trimmed) {
    throw new DatabaseConfigError(
      `${envVarName} is empty. Provide a valid PostgreSQL connection string.`,
      envVarName === 'MIGRATION_DATABASE_URL'
        ? 'MISSING_MIGRATION_DATABASE_URL'
        : 'MISSING_DATABASE_URL',
    );
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    throw new DatabaseConfigError(
      `${envVarName} is not a valid URL. Expected format: postgresql://<user>:<password>@<host>:<port>/<database>.`,
      'INVALID_DATABASE_URL',
    );
  }

  if (parsed.protocol !== 'postgres:' && parsed.protocol !== 'postgresql:') {
    throw new DatabaseConfigError(
      `${envVarName} must use the "postgres:" or "postgresql:" scheme (received "${parsed.protocol}").`,
      'INVALID_DATABASE_URL',
    );
  }

  if (!parsed.hostname) {
    throw new DatabaseConfigError(
      `${envVarName} must include a database hostname.`,
      'INVALID_DATABASE_URL',
    );
  }

  const dbPath = parsed.pathname.replace(/^\/+/, '');
  if (!dbPath) {
    throw new DatabaseConfigError(
      `${envVarName} (${redactDatabaseUrl(trimmed)}) must specify a database name.`,
      'INVALID_DATABASE_URL',
    );
  }

  return trimmed;
}

const SSL_URL_QUERY_KEYS = [
  'sslmode',
  'ssl',
  'uselibpqcompat',
  'channel_binding',
] as const;

const ENABLING_SSL_MODES = new Set(['require', 'verify-ca', 'verify-full', 'prefer']);

/**
 * Resolves TLS configuration reliably across DATABASE_SSL,
 * DATABASE_SSL_REJECT_UNAUTHORIZED, and URL `sslmode` query parameters, then
 * strips conflicting SSL query parameters from the URL passed to `pg.Pool` so
 * the explicit `ssl` object is the single source of truth.
 */
function resolvePostgresPoolSettings(
  rawUrl: string,
  envVarName: 'DATABASE_URL' | 'MIGRATION_DATABASE_URL',
  env: Record<string, string | undefined>,
  nodeEnv: string,
  options?: { defaultPoolMax?: number },
): PostgresPoolSettings {
  const validatedUrl = validateDatabaseUrl(rawUrl, envVarName);
  const parsed = new URL(validatedUrl);
  const redactedUrl = redactDatabaseUrl(validatedUrl);
  const isLocal = isLocalDatabaseHost(parsed.hostname);
  const isNeon = isNeonDatabaseHost(parsed.hostname);

  const rawSslMode = parsed.searchParams.get('sslmode')?.trim().toLowerCase();
  const explicitEnvSsl = parseExplicitOptionalBoolean(env.DATABASE_SSL, 'DATABASE_SSL');
  const rejectUnauthorized = parseOptionalBoolean(
    env.DATABASE_SSL_REJECT_UNAUTHORIZED,
    'DATABASE_SSL_REJECT_UNAUTHORIZED',
    true,
  );

  // Guard against insecure TLS settings on Neon endpoints.
  if (isNeon) {
    if (explicitEnvSsl === false || rawSslMode === 'disable') {
      throw new DatabaseConfigError(
        `${envVarName} (${redactedUrl}) targets Neon PostgreSQL, which requires TLS. Refusing to disable SSL.`,
        'INSECURE_SSL_CONFIG',
      );
    }
    if (rawSslMode === 'no-verify' || !rejectUnauthorized) {
      throw new DatabaseConfigError(
        `${envVarName} (${redactedUrl}) targets Neon PostgreSQL and must preserve TLS certificate verification (rejectUnauthorized=true).`,
        'INSECURE_SSL_CONFIG',
      );
    }
  }

  // Reject contradictory SSL settings between DATABASE_SSL and URL sslmode.
  if (explicitEnvSsl === false && rawSslMode && ENABLING_SSL_MODES.has(rawSslMode)) {
    throw new DatabaseConfigError(
      `Conflicting SSL configuration for ${envVarName} (${redactedUrl}): DATABASE_SSL=false conflicts with URL sslmode=${rawSslMode}.`,
      'INSECURE_SSL_CONFIG',
    );
  }
  if (explicitEnvSsl === true && rawSslMode === 'disable') {
    throw new DatabaseConfigError(
      `Conflicting SSL configuration for ${envVarName} (${redactedUrl}): DATABASE_SSL=true conflicts with URL sslmode=disable.`,
      'INSECURE_SSL_CONFIG',
    );
  }
  if (rawSslMode === 'no-verify') {
    throw new DatabaseConfigError(
      `${envVarName} (${redactedUrl}) specifies sslmode=no-verify, which disables TLS certificate verification.`,
      'INSECURE_SSL_CONFIG',
    );
  }

  let sslEnabled: boolean;
  if (isNeon) {
    sslEnabled = true;
  } else if (explicitEnvSsl !== undefined) {
    sslEnabled = explicitEnvSsl;
  } else if (rawSslMode === 'disable') {
    sslEnabled = false;
  } else if (rawSslMode && ENABLING_SSL_MODES.has(rawSslMode)) {
    sslEnabled = true;
  } else {
    // Remote hosts always default to TLS even in development; localhost defaults to TLS only in production.
    sslEnabled = !isLocal || nodeEnv === 'production';
  }

  const ssl: false | { rejectUnauthorized: boolean } = sslEnabled
    ? { rejectUnauthorized }
    : false;

  // Strip URL SSL query parameters so pg-connection-string cannot silently
  // override `Pool({ ssl })` or emit libpq deprecation warnings.
  const normalizedUrl = new URL(validatedUrl);
  for (const key of SSL_URL_QUERY_KEYS) {
    normalizedUrl.searchParams.delete(key);
  }

  const explicitPooled = parseExplicitOptionalBoolean(env.DATABASE_POOLED, 'DATABASE_POOLED');
  const isPooled =
    envVarName === 'MIGRATION_DATABASE_URL'
      ? isNeonPooledHost(parsed.hostname)
      : (explicitPooled ?? isNeonPooledHost(parsed.hostname));

  const max = parseBoundedInt(
    env.DATABASE_POOL_MAX,
    'DATABASE_POOL_MAX',
    options?.defaultPoolMax ?? 10,
    1,
    100,
  );
  const connectionTimeoutMillis = parseBoundedInt(
    env.DATABASE_CONNECT_TIMEOUT_MS,
    'DATABASE_CONNECT_TIMEOUT_MS',
    5_000,
    500,
    60_000,
  );
  const idleTimeoutMillis = parseBoundedInt(
    env.DATABASE_IDLE_TIMEOUT_MS,
    'DATABASE_IDLE_TIMEOUT_MS',
    30_000,
    1_000,
    300_000,
  );
  const statementTimeoutMillis = parseBoundedInt(
    env.DATABASE_STATEMENT_TIMEOUT_MS,
    'DATABASE_STATEMENT_TIMEOUT_MS',
    15_000,
    1_000,
    120_000,
  );

  return {
    connectionString: normalizedUrl.toString(),
    redactedUrl,
    ssl,
    isPooled,
    max: options?.defaultPoolMax !== undefined ? Math.min(max, options.defaultPoolMax) : max,
    connectionTimeoutMillis,
    idleTimeoutMillis,
    statementTimeoutMillis,
  };
}

/**
 * Resolves the dedicated migration database configuration exclusively from
 * `MIGRATION_DATABASE_URL`. Never falls back to `DATABASE_URL` so runtime
 * least-privilege roles (`querytel_app`) and migration roles (`querytel_migrator`)
 * stay strictly separated.
 */
export function resolveMigrationDatabaseConfig(
  env: Record<string, string | undefined> = process.env,
): MigrationDatabaseConfig {
  const nodeEnv = (env.NODE_ENV ?? 'development').trim().toLowerCase() || 'development';
  const rawMigrationUrl = env.MIGRATION_DATABASE_URL?.trim() ?? '';
  if (!rawMigrationUrl) {
    throw new DatabaseConfigError(
      'MIGRATION_DATABASE_URL is not configured. Database migrations require a dedicated migration connection string (e.g., direct Neon endpoint using the querytel_migrator role) and will not fall back to DATABASE_URL.',
      'MISSING_MIGRATION_DATABASE_URL',
    );
  }

  const postgres = resolvePostgresPoolSettings(
    rawMigrationUrl,
    'MIGRATION_DATABASE_URL',
    env,
    nodeEnv,
    { defaultPoolMax: 2 },
  );

  return {
    nodeEnv,
    postgres,
  };
}

/**
 * Resolves runtime storage configuration exclusively from environment variables.
 *
 * Rules:
 * - Normal runtime queries use DATABASE_URL ONLY (never MIGRATION_DATABASE_URL).
 * - SENTINEL_STORAGE_MODE='postgres': PostgreSQL is mandatory; missing/invalid DATABASE_URL throws.
 * - SENTINEL_STORAGE_MODE='memory': Explicitly selects SimulatedSentinelRepository.
 * - SENTINEL_STORAGE_MODE='auto' (or unset):
 *   - In NODE_ENV=production: PostgreSQL is required (no silent fallback to in-memory).
 *   - In development/test: uses PostgreSQL if DATABASE_URL is configured, otherwise SimulatedSentinelRepository.
 * - If SENTINEL_AUTO_MIGRATE=true in PostgreSQL mode: requires MIGRATION_DATABASE_URL
 *   so migrations never attempt to run on the runtime application pool.
 */
export function resolveDatabaseRuntimeConfig(
  env: Record<string, string | undefined> = process.env,
): DatabaseRuntimeConfig {
  const nodeEnv = (env.NODE_ENV ?? 'development').trim().toLowerCase() || 'development';
  const rawMode = (env.SENTINEL_STORAGE_MODE ?? 'auto').trim().toLowerCase() || 'auto';

  if (rawMode !== 'auto' && rawMode !== 'postgres' && rawMode !== 'memory') {
    throw new DatabaseConfigError(
      `Unsupported SENTINEL_STORAGE_MODE="${rawMode}". Allowed values: "auto", "postgres", "memory".`,
      'INVALID_STORAGE_MODE',
    );
  }

  const requestedMode: ConfiguredStorageMode = rawMode;
  const rawDatabaseUrl = env.DATABASE_URL?.trim() ?? '';
  const hasDatabaseUrl = rawDatabaseUrl.length > 0;

  let resolvedMode: StorageMode;
  if (requestedMode === 'memory') {
    resolvedMode = 'memory';
  } else if (requestedMode === 'postgres') {
    if (!hasDatabaseUrl) {
      throw new DatabaseConfigError(
        'SENTINEL_STORAGE_MODE is set to "postgres" but DATABASE_URL is not configured.',
        'MISSING_DATABASE_URL',
      );
    }
    resolvedMode = 'postgres';
  } else {
    // requestedMode === 'auto'
    if (nodeEnv === 'production') {
      if (!hasDatabaseUrl) {
        throw new DatabaseConfigError(
          'Production startup requires PostgreSQL (DATABASE_URL is missing). Refusing to silently fall back to in-memory storage. Set DATABASE_URL or explicitly set SENTINEL_STORAGE_MODE=memory for non-persistent demo mode.',
          'MISSING_DATABASE_URL',
        );
      }
      resolvedMode = 'postgres';
    } else {
      resolvedMode = hasDatabaseUrl ? 'postgres' : 'memory';
    }
  }

  const autoMigrate = parseOptionalBoolean(env.SENTINEL_AUTO_MIGRATE, 'SENTINEL_AUTO_MIGRATE', false);
  const autoSeed = parseOptionalBoolean(env.SENTINEL_AUTO_SEED, 'SENTINEL_AUTO_SEED', false);

  if (resolvedMode === 'memory') {
    return {
      mode: 'memory',
      requestedMode,
      nodeEnv,
      autoMigrate,
      autoSeed,
      postgres: null,
      migrationPostgres: null,
    };
  }

  const postgres = resolvePostgresPoolSettings(rawDatabaseUrl, 'DATABASE_URL', env, nodeEnv);

  let migrationPostgres: PostgresPoolSettings | null = null;
  if (autoMigrate) {
    // Never run migrations on the runtime DATABASE_URL pool; require dedicated MIGRATION_DATABASE_URL.
    migrationPostgres = resolveMigrationDatabaseConfig(env).postgres;
  }

  return {
    mode: 'postgres',
    requestedMode,
    nodeEnv,
    autoMigrate,
    autoSeed,
    postgres,
    migrationPostgres,
  };
}
