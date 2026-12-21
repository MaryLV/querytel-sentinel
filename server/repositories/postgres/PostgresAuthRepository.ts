import type { Analyst } from '../../../src/shared/types/security.ts';
import type { SqlQueryExecutor } from '../../db/client.ts';
import type {
  AuthCredentialRecord,
  AuthCredentialSummary,
  AuthSessionRecord,
  AuthSessionWithAnalyst,
  CreateAuthCredentialInput,
  CreateAuthSessionInput,
  IAuthRepository,
} from '../interfaces.ts';

interface AuthCredentialDbRow {
  analyst_id: string;
  email_normalized: string;
  password_hash: string;
  is_active: boolean;
  created_at: Date | string;
  updated_at: Date | string;
}

interface AuthSessionDbRow {
  token_hash: string;
  analyst_id: string;
  created_at: Date | string;
  expires_at: Date | string;
  last_seen_at: Date | string;
  revoked_at: Date | string | null;
  user_agent_summary: string | null;
}

interface AuthSessionJoinedDbRow extends AuthSessionDbRow {
  analyst_name: string;
  analyst_email: string;
  analyst_title: string;
  analyst_role: Analyst['role'];
  analyst_shift: string;
  analyst_status: Analyst['status'];
  analyst_avatar_url: string;
  analyst_active_incidents_count: number | string;
  analyst_is_demo_profile: boolean;
  credential_is_active: boolean;
}

function toIso(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

function mapCredential(row: AuthCredentialDbRow): AuthCredentialRecord {
  return {
    analystId: row.analyst_id,
    emailNormalized: row.email_normalized,
    passwordHash: row.password_hash,
    isActive: Boolean(row.is_active),
    createdAt: toIso(row.created_at),
    updatedAt: toIso(row.updated_at),
  };
}

function mapSession(row: AuthSessionDbRow): AuthSessionRecord {
  return {
    tokenHash: row.token_hash,
    analystId: row.analyst_id,
    createdAt: toIso(row.created_at),
    expiresAt: toIso(row.expires_at),
    lastSeenAt: toIso(row.last_seen_at),
    revokedAt: row.revoked_at ? toIso(row.revoked_at) : null,
    userAgentSummary: row.user_agent_summary,
  };
}

/**
 * PostgreSQL implementation of IAuthRepository using strictly parameterized queries.
 *
 * Least-privilege alignment (migration 0006):
 * - Runtime role `querytel_app` has SELECT only on `auth_credentials`.
 * - `createCredential` runs exclusively under the administrative migration role
 *   (`MIGRATION_DATABASE_URL` / `querytel_migrator`).
 * - Runtime role `querytel_app` has SELECT, INSERT, UPDATE on `auth_sessions`
 *   (soft revocation via `revoked_at`; no DELETE or TRUNCATE).
 */
export class PostgresAuthRepository implements IAuthRepository {
  constructor(private readonly executor: SqlQueryExecutor) {}

  public async findCredentialByEmail(
    emailNormalized: string,
  ): Promise<AuthCredentialRecord | null> {
    const result = await this.executor.query<AuthCredentialDbRow>(
      `SELECT analyst_id, email_normalized, password_hash, is_active, created_at, updated_at
       FROM auth_credentials
       WHERE email_normalized = $1
       LIMIT 1`,
      [emailNormalized.trim().toLowerCase()],
    );
    return result.rows[0] ? mapCredential(result.rows[0]) : null;
  }

  public async findCredentialByAnalystId(
    analystId: string,
  ): Promise<AuthCredentialRecord | null> {
    const result = await this.executor.query<AuthCredentialDbRow>(
      `SELECT analyst_id, email_normalized, password_hash, is_active, created_at, updated_at
       FROM auth_credentials
       WHERE analyst_id = $1
       LIMIT 1`,
      [analystId],
    );
    return result.rows[0] ? mapCredential(result.rows[0]) : null;
  }

  public async createCredential(
    input: CreateAuthCredentialInput,
  ): Promise<AuthCredentialSummary> {
    const normalizedEmail = input.emailNormalized.trim().toLowerCase();
    const isActive = input.isActive ?? true;
    const result = await this.executor.query<
      Omit<AuthCredentialDbRow, 'password_hash'>
    >(
      `INSERT INTO auth_credentials (
         analyst_id,
         email_normalized,
         password_hash,
         is_active
       )
       VALUES ($1, $2, $3, $4)
       RETURNING analyst_id, email_normalized, is_active, created_at, updated_at`,
      [input.analystId, normalizedEmail, input.passwordHash, isActive],
    );
    const row = result.rows[0];
    return {
      analystId: row.analyst_id,
      emailNormalized: row.email_normalized,
      isActive: Boolean(row.is_active),
      createdAt: toIso(row.created_at),
      updatedAt: toIso(row.updated_at),
    };
  }

  public async createSession(
    input: CreateAuthSessionInput,
  ): Promise<AuthSessionRecord> {
    const lastSeenAt = input.lastSeenAt ?? input.createdAt;
    const result = await this.executor.query<AuthSessionDbRow>(
      `INSERT INTO auth_sessions (
         token_hash,
         analyst_id,
         created_at,
         expires_at,
         last_seen_at,
         revoked_at,
         user_agent_summary
       )
       VALUES ($1, $2, $3::timestamptz, $4::timestamptz, $5::timestamptz, NULL, $6)
       RETURNING token_hash, analyst_id, created_at, expires_at, last_seen_at, revoked_at, user_agent_summary`,
      [
        input.tokenHash,
        input.analystId,
        input.createdAt,
        input.expiresAt,
        lastSeenAt,
        input.userAgentSummary ?? null,
      ],
    );
    return mapSession(result.rows[0]);
  }

  public async findSessionByTokenHash(
    tokenHash: string,
  ): Promise<AuthSessionRecord | null> {
    const result = await this.executor.query<AuthSessionDbRow>(
      `SELECT token_hash, analyst_id, created_at, expires_at, last_seen_at, revoked_at, user_agent_summary
       FROM auth_sessions
       WHERE token_hash = $1
       LIMIT 1`,
      [tokenHash],
    );
    return result.rows[0] ? mapSession(result.rows[0]) : null;
  }

  public async findActiveSessionByTokenHash(
    tokenHash: string,
    nowIso: string = new Date().toISOString(),
  ): Promise<AuthSessionWithAnalyst | null> {
    const result = await this.executor.query<AuthSessionJoinedDbRow>(
      `SELECT
         s.token_hash,
         s.analyst_id,
         s.created_at,
         s.expires_at,
         s.last_seen_at,
         s.revoked_at,
         s.user_agent_summary,
         a.name AS analyst_name,
         a.email AS analyst_email,
         a.title AS analyst_title,
         a.role AS analyst_role,
         a.shift AS analyst_shift,
         a.status AS analyst_status,
         a.avatar_url AS analyst_avatar_url,
         a.active_incidents_count AS analyst_active_incidents_count,
         a.is_demo_profile AS analyst_is_demo_profile,
         c.is_active AS credential_is_active
       FROM auth_sessions s
       INNER JOIN auth_credentials c ON c.analyst_id = s.analyst_id
       INNER JOIN analysts a ON a.id = s.analyst_id
       WHERE s.token_hash = $1
         AND s.revoked_at IS NULL
         AND s.expires_at > $2::timestamptz
         AND c.is_active = TRUE
       LIMIT 1`,
      [tokenHash, nowIso],
    );

    const row = result.rows[0];
    if (!row) {
      return null;
    }

    return {
      session: mapSession(row),
      analyst: {
        id: row.analyst_id,
        name: row.analyst_name,
        email: row.analyst_email,
        title: row.analyst_title,
        role: row.analyst_role,
        shift: row.analyst_shift,
        status: row.analyst_status,
        avatarUrl: row.analyst_avatar_url,
        activeIncidentsCount: Number(row.analyst_active_incidents_count),
        isDemoProfile: Boolean(row.analyst_is_demo_profile),
      },
      accountActive: Boolean(row.credential_is_active),
    };
  }

  public async touchSessionActivity(
    tokenHash: string,
    lastSeenAt: string,
  ): Promise<boolean> {
    const result = await this.executor.query<{ token_hash: string }>(
      `UPDATE auth_sessions
       SET last_seen_at = $2::timestamptz
       WHERE token_hash = $1
         AND revoked_at IS NULL
         AND expires_at > $2::timestamptz
       RETURNING token_hash`,
      [tokenHash, lastSeenAt],
    );
    return (result.rowCount ?? result.rows.length) > 0;
  }

  public async revokeSession(
    tokenHash: string,
    revokedAt: string,
  ): Promise<boolean> {
    const result = await this.executor.query<{ token_hash: string }>(
      `UPDATE auth_sessions
       SET revoked_at = COALESCE(revoked_at, $2::timestamptz)
       WHERE token_hash = $1
       RETURNING token_hash`,
      [tokenHash, revokedAt],
    );
    return (result.rowCount ?? result.rows.length) > 0;
  }
}
