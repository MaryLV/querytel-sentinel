import type { Analyst } from '../../../src/shared/types/security.ts';
import type { SqlQueryExecutor } from '../../db/client.ts';
import type { IAnalystRepository } from '../interfaces.ts';

interface AnalystDbRow {
  id: string;
  name: string;
  email: string;
  title: string;
  role: Analyst['role'];
  shift: string;
  status: Analyst['status'];
  avatar_url: string;
  active_incidents_count: number | string;
  is_demo_profile: boolean;
}

const SELECT_ANALYST_COLUMNS = `
  id,
  name,
  email,
  title,
  role,
  shift,
  status,
  avatar_url,
  active_incidents_count,
  is_demo_profile
`.trim();

function mapRowToAnalyst(row: AnalystDbRow): Analyst {
  return {
    id: row.id,
    name: row.name,
    email: row.email,
    title: row.title,
    role: row.role,
    shift: row.shift,
    status: row.status,
    avatarUrl: row.avatar_url,
    activeIncidentsCount: Number(row.active_incidents_count),
    isDemoProfile: Boolean(row.is_demo_profile),
  };
}

/**
 * Read-only PostgreSQL adapter for analysts implementing IAnalystRepository.
 * Preserves deterministic ordering (display_order ASC, id ASC) and resolves the
 * active demo analyst from is_default_active with fallback to the first row.
 */
export class PostgresAnalystRepository implements IAnalystRepository {
  constructor(private readonly executor: SqlQueryExecutor) {}

  public async findAll(): Promise<Analyst[]> {
    const result = await this.executor.query<AnalystDbRow>(
      `SELECT ${SELECT_ANALYST_COLUMNS}
       FROM analysts
       ORDER BY display_order ASC, id ASC`,
    );
    return result.rows.map(mapRowToAnalyst);
  }

  public async getActiveDemoAnalyst(): Promise<Analyst> {
    const result = await this.executor.query<AnalystDbRow>(
      `SELECT ${SELECT_ANALYST_COLUMNS}
       FROM analysts
       ORDER BY is_default_active DESC, display_order ASC, id ASC
       LIMIT 1`,
    );

    const row = result.rows[0];
    if (!row) {
      throw new Error('No analyst records exist in PostgreSQL analysts table.');
    }

    return mapRowToAnalyst(row);
  }
}
