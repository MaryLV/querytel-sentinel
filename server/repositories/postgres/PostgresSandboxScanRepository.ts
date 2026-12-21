import type { SandboxScan } from '../../../src/shared/types/security.ts';
import type { SqlQueryExecutor } from '../../db/client.ts';
import type { ISandboxScanRepository, SandboxQueryFilter } from '../interfaces.ts';

interface SandboxScanDbRow {
  id: string;
  target_type: SandboxScan['targetType'];
  target_label: string;
  submitted_by_analyst_id: string;
  origin: SandboxScan['origin'];
  is_simulated: boolean;
  status: SandboxScan['status'];
  verdict: SandboxScan['verdict'];
  risk_score: number | string;
  submitted_at: Date | string;
  completed_at: Date | string | null;
  environment_profile: string;
  behavioral_observations: unknown;
  network_artifacts: unknown;
  static_notes: string;
}

const SELECT_SANDBOX_SCAN_COLUMNS = `
  id,
  target_type,
  target_label,
  submitted_by_analyst_id,
  origin,
  is_simulated,
  status,
  verdict,
  risk_score,
  submitted_at,
  completed_at,
  environment_profile,
  behavioral_observations,
  network_artifacts,
  static_notes
`.trim();

function escapeLikePattern(value: string): string {
  return value.replace(/[\\%_]/g, '\\$&');
}

function toIsoTimestamp(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

function parseJsonStringArray(value: unknown, fieldName: string): string[] {
  const parsed: unknown = typeof value === 'string' ? JSON.parse(value) : value;
  if (!Array.isArray(parsed)) {
    throw new Error(`Invalid JSONB array in sandbox_scans.${fieldName}.`);
  }
  return structuredClone(parsed) as string[];
}

function mapRowToSandboxScan(row: SandboxScanDbRow): SandboxScan {
  return {
    id: row.id,
    targetType: row.target_type,
    targetLabel: row.target_label,
    submittedByAnalystId: row.submitted_by_analyst_id,
    origin: row.origin,
    isSimulated: Boolean(row.is_simulated),
    status: row.status,
    verdict: row.verdict,
    riskScore: Number(row.risk_score),
    submittedAt: toIsoTimestamp(row.submitted_at),
    completedAt: row.completed_at ? toIsoTimestamp(row.completed_at) : null,
    environmentProfile: row.environment_profile,
    behavioralObservations: parseJsonStringArray(
      row.behavioral_observations,
      'behavioral_observations',
    ),
    networkArtifacts: parseJsonStringArray(row.network_artifacts, 'network_artifacts'),
    staticNotes: row.static_notes,
  };
}

/**
 * Read-only PostgreSQL adapter for the seeded sandbox_scans catalog
 * implementing ISandboxScanRepository.
 *
 * Key guarantees:
 * - Strictly read-only (SELECT only; compatible with migration 0004
 *   least-privilege grants for querytel_app).
 * - Parameterized SQL exclusively with escaped ILIKE search matching
 *   SimulatedSentinelRepository fields (id, target_label, environment_profile,
 *   static_notes).
 * - Deterministic newest-first ordering (submitted_at DESC, id DESC) matching
 *   SIMULATED_SANDBOX_SCANS and idx_sandbox_scans_submitted_at.
 */
export class PostgresSandboxScanRepository implements ISandboxScanRepository {
  constructor(private readonly executor: SqlQueryExecutor) {}

  public async findAll(filter?: SandboxQueryFilter): Promise<SandboxScan[]> {
    const conditions: string[] = [];
    const values: unknown[] = [];

    if (filter?.origin) {
      values.push(filter.origin);
      conditions.push(`origin = $${values.length}`);
    }
    if (filter?.verdict) {
      values.push(filter.verdict);
      conditions.push(`verdict = $${values.length}`);
    }
    if (filter?.status) {
      values.push(filter.status);
      conditions.push(`status = $${values.length}`);
    }
    if (filter?.search && filter.search.trim()) {
      values.push(`%${escapeLikePattern(filter.search.trim())}%`);
      const p = `$${values.length}`;
      conditions.push(
        `(id ILIKE ${p} ESCAPE '\\' OR target_label ILIKE ${p} ESCAPE '\\' OR environment_profile ILIKE ${p} ESCAPE '\\' OR static_notes ILIKE ${p} ESCAPE '\\')`,
      );
    }

    const whereSql = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const result = await this.executor.query<SandboxScanDbRow>(
      `SELECT ${SELECT_SANDBOX_SCAN_COLUMNS}
       FROM sandbox_scans
       ${whereSql}
       ORDER BY submitted_at DESC, id DESC`.trim(),
      values,
    );

    return result.rows.map(mapRowToSandboxScan);
  }

  public async findById(id: string): Promise<SandboxScan | null> {
    const result = await this.executor.query<SandboxScanDbRow>(
      `SELECT ${SELECT_SANDBOX_SCAN_COLUMNS}
       FROM sandbox_scans
       WHERE id = $1
       LIMIT 1`,
      [id],
    );

    return result.rows[0] ? mapRowToSandboxScan(result.rows[0]) : null;
  }
}
