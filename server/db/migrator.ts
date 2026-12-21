import crypto from 'crypto';
import fs from 'fs';
import path from 'path';
import { fileURLToPath } from 'url';
import type { SqlConnectionPool } from './client.ts';
import { sanitizeDatabaseErrorMessage } from './config.ts';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

export const DEFAULT_MIGRATIONS_DIR = path.resolve(__dirname, 'migrations');

const MIGRATION_FILENAME_PATTERN = /^(\d{4})_([a-z0-9_]+)\.sql$/;

export interface MigrationFile {
  version: string;
  name: string;
  fileName: string;
  checksumSha256: string;
  sql: string;
}

export interface AppliedMigrationRow {
  version: string;
  name: string;
  checksum_sha256: string;
}

export interface MigrationRunResult {
  appliedVersions: string[];
  skippedVersions: string[];
  totalKnownMigrations: number;
}

export class MigrationError extends Error {
  public readonly code:
    | 'INVALID_MIGRATIONS_DIR'
    | 'INVALID_MIGRATION_FILE'
    | 'CHECKSUM_MISMATCH'
    | 'MIGRATION_EXECUTION_FAILED';

  constructor(message: string, code: MigrationError['code']) {
    super(message);
    this.name = 'MigrationError';
    this.code = code;
  }
}

/**
 * Loads and validates all versioned `.sql` migrations inside the confined
 * migrations directory in deterministic lexicographical order.
 */
export function loadMigrationFiles(migrationsDir: string = DEFAULT_MIGRATIONS_DIR): MigrationFile[] {
  const resolvedDir = path.resolve(migrationsDir);
  if (!fs.existsSync(resolvedDir) || !fs.statSync(resolvedDir).isDirectory()) {
    throw new MigrationError(
      `Migrations directory does not exist: ${resolvedDir}`,
      'INVALID_MIGRATIONS_DIR',
    );
  }

  const entries = fs
    .readdirSync(resolvedDir)
    .filter((entry) => entry.endsWith('.sql'))
    .sort((a, b) => a.localeCompare(b));

  const migrations: MigrationFile[] = [];
  const seenVersions = new Set<string>();

  for (const fileName of entries) {
    const match = MIGRATION_FILENAME_PATTERN.exec(fileName);
    if (!match) {
      throw new MigrationError(
        `Migration file "${fileName}" does not match required naming pattern "<4-digit-version>_<snake_case_name>.sql".`,
        'INVALID_MIGRATION_FILE',
      );
    }

    const [, version, name] = match;
    if (seenVersions.has(version)) {
      throw new MigrationError(
        `Duplicate migration version "${version}" detected in migrations directory.`,
        'INVALID_MIGRATION_FILE',
      );
    }
    seenVersions.add(version);

    const resolvedFile = path.resolve(resolvedDir, fileName);
    if (!resolvedFile.startsWith(resolvedDir + path.sep)) {
      throw new MigrationError(
        `Migration path "${fileName}" escapes the confined migrations directory.`,
        'INVALID_MIGRATION_FILE',
      );
    }

    const sql = fs.readFileSync(resolvedFile, 'utf8');
    const checksumSha256 = crypto.createHash('sha256').update(sql, 'utf8').digest('hex');

    migrations.push({
      version,
      name,
      fileName,
      checksumSha256,
      sql,
    });
  }

  return migrations;
}

const CREATE_SCHEMA_MIGRATIONS_SQL = `
CREATE TABLE IF NOT EXISTS schema_migrations (
  version TEXT PRIMARY KEY,
  name TEXT NOT NULL,
  checksum_sha256 TEXT NOT NULL,
  applied_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
)
`.trim();

/**
 * Applies all pending SQL migrations transactionally and verifies SHA-256
 * checksums for any previously applied migration version.
 */
export async function runMigrations(
  pool: SqlConnectionPool,
  migrationsDir: string = DEFAULT_MIGRATIONS_DIR,
): Promise<MigrationRunResult> {
  const files = loadMigrationFiles(migrationsDir);

  await pool.query(CREATE_SCHEMA_MIGRATIONS_SQL);

  const existingResult = await pool.query<AppliedMigrationRow>(
    'SELECT version, name, checksum_sha256 FROM schema_migrations ORDER BY version ASC',
  );
  const appliedByVersion = new Map<string, AppliedMigrationRow>();
  for (const row of existingResult.rows) {
    appliedByVersion.set(row.version, row);
  }

  const appliedVersions: string[] = [];
  const skippedVersions: string[] = [];

  for (const migration of files) {
    const existing = appliedByVersion.get(migration.version);
    if (existing) {
      if (existing.checksum_sha256 !== migration.checksumSha256) {
        throw new MigrationError(
          `Migration ${migration.version} (${migration.name}) checksum mismatch. Expected "${existing.checksum_sha256}" from schema_migrations but found "${migration.checksumSha256}" on disk. Never edit an already-applied migration; create a new version instead.`,
          'CHECKSUM_MISMATCH',
        );
      }
      skippedVersions.push(migration.version);
      continue;
    }

    const client = await pool.connect();
    try {
      await client.query('BEGIN');
      await client.query(migration.sql);
      await client.query(
        'INSERT INTO schema_migrations (version, name, checksum_sha256) VALUES ($1, $2, $3)',
        [migration.version, migration.name, migration.checksumSha256],
      );
      await client.query('COMMIT');
      appliedVersions.push(migration.version);
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // Preserve original migration failure rather than masking it with rollback error.
      }
      const message = sanitizeDatabaseErrorMessage(err);
      throw new MigrationError(
        `Failed to apply migration ${migration.version}_${migration.name}: ${message}`,
        'MIGRATION_EXECUTION_FAILED',
      );
    } finally {
      client.release();
    }
  }

  return {
    appliedVersions,
    skippedVersions,
    totalKnownMigrations: files.length,
  };
}
