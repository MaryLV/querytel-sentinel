import type {
  AnalyticsTimeRange,
  AuditLog,
  AuditSortField,
} from '../../../src/shared/types/security.ts';
import type { SqlQueryExecutor } from '../../db/client.ts';
import type { AuditQueryFilter, IAuditLogRepository } from '../interfaces.ts';

interface AuditLogDbRow {
  id: string;
  event_timestamp: Date | string;
  actor_analyst_id: string;
  actor_name: string;
  action: string;
  resource_type: AuditLog['resourceType'];
  resource_id: string;
  origin: AuditLog['origin'];
  is_simulated: boolean;
  outcome: AuditLog['outcome'];
  source_context: string;
  details: string;
}

const SELECT_AUDIT_COLUMNS = `
  id,
  event_timestamp,
  actor_analyst_id,
  actor_name,
  action,
  resource_type,
  resource_id,
  origin,
  is_simulated,
  outcome,
  source_context,
  details
`.trim();

/**
 * Closed SQL allowlists for dynamic ORDER BY clauses so untrusted input can
 * never enter SQL structure.
 */
const SORT_COLUMN_ALLOWLIST: Readonly<Record<AuditSortField, string>> = Object.freeze({
  timestamp: 'event_timestamp',
  action: 'action',
  actorName: 'actor_name',
  resourceType: 'resource_type',
  outcome: 'outcome',
});

const SORT_DIRECTION_ALLOWLIST: Readonly<Record<'asc' | 'desc', 'ASC' | 'DESC'>> = Object.freeze({
  asc: 'ASC',
  desc: 'DESC',
});

const HOURS_BY_RANGE: Readonly<Record<Exclude<AnalyticsTimeRange, 'all'>, number>> = Object.freeze({
  '6h': 6,
  '24h': 24,
  '7d': 24 * 7,
  '30d': 24 * 30,
});

function escapeLikePattern(value: string): string {
  return value.replace(/[\\%_]/g, '\\$&');
}

function toIsoTimestamp(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

function mapRowToAuditLog(row: AuditLogDbRow): AuditLog {
  return {
    id: row.id,
    timestamp: toIsoTimestamp(row.event_timestamp),
    actorAnalystId: row.actor_analyst_id,
    actorName: row.actor_name,
    action: row.action,
    resourceType: row.resource_type,
    resourceId: row.resource_id,
    origin: row.origin,
    isSimulated: Boolean(row.is_simulated),
    outcome: row.outcome,
    sourceContext: row.source_context,
    details: row.details,
  };
}

/**
 * Strictly append-only PostgreSQL adapter for audit_logs implementing
 * IAuditLogRepository. Exposes ONLY findAll() and create() — never update or
 * delete. PostgreSQL's BEFORE UPDATE OR DELETE trigger enforces immutability
 * at the database engine level as well.
 */
export class PostgresAuditLogRepository implements IAuditLogRepository {
  constructor(private readonly executor: SqlQueryExecutor) {}

  public async findAll(filter?: AuditQueryFilter): Promise<AuditLog[]> {
    const conditions: string[] = [];
    const values: unknown[] = [];

    if (filter?.origin) {
      values.push(filter.origin);
      conditions.push(`origin = $${values.length}`);
    }
    if (filter?.outcome) {
      values.push(filter.outcome);
      conditions.push(`outcome = $${values.length}`);
    }
    if (filter?.resourceType) {
      values.push(filter.resourceType);
      conditions.push(`resource_type = $${values.length}`);
    }
    if (filter?.action) {
      values.push(filter.action);
      conditions.push(`action = $${values.length}`);
    }
    if (filter?.actor && filter.actor.trim()) {
      const trimmedActor = filter.actor.trim();
      values.push(trimmedActor.toLowerCase());
      const exactParam = `$${values.length}`;
      values.push(`%${escapeLikePattern(trimmedActor)}%`);
      const likeParam = `$${values.length}`;
      conditions.push(
        `(LOWER(actor_analyst_id) = ${exactParam} OR actor_name ILIKE ${likeParam} ESCAPE '\\')`,
      );
    }

    // Preserve SimulatedSentinelRepository timeRange anchor parity by anchoring
    // relative ranges to the MAX(event_timestamp) of the pre-timeRange slice.
    if (filter?.timeRange && filter.timeRange !== 'all') {
      const hours = HOURS_BY_RANGE[filter.timeRange];
      if (hours) {
        const baseWhere = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
        const anchorResult = await this.executor.query<{ max_ts: Date | string | null }>(
          `SELECT MAX(event_timestamp) AS max_ts FROM audit_logs ${baseWhere}`.trim(),
          values,
        );
        const rawMaxTs = anchorResult.rows[0]?.max_ts;
        const parsedMaxMs = rawMaxTs ? Date.parse(toIsoTimestamp(rawMaxTs)) : NaN;
        const resolvedAnchorMs = Number.isFinite(parsedMaxMs) ? parsedMaxMs : Date.now();
        const cutoffIso = new Date(resolvedAnchorMs - hours * 60 * 60 * 1000).toISOString();
        values.push(cutoffIso);
        conditions.push(`event_timestamp >= $${values.length}`);
      }
    }

    if (filter?.from) {
      const fromMs = Date.parse(filter.from);
      if (Number.isFinite(fromMs)) {
        values.push(new Date(fromMs).toISOString());
        conditions.push(`event_timestamp >= $${values.length}`);
      }
    }
    if (filter?.to) {
      const toMs = Date.parse(filter.to);
      if (Number.isFinite(toMs)) {
        values.push(new Date(toMs).toISOString());
        conditions.push(`event_timestamp <= $${values.length}`);
      }
    }
    if (filter?.search && filter.search.trim()) {
      values.push(`%${escapeLikePattern(filter.search.trim())}%`);
      const param = `$${values.length}`;
      conditions.push(
        `(id ILIKE ${param} ESCAPE '\\' OR actor_analyst_id ILIKE ${param} ESCAPE '\\' OR actor_name ILIKE ${param} ESCAPE '\\' OR action ILIKE ${param} ESCAPE '\\' OR resource_type ILIKE ${param} ESCAPE '\\' OR resource_id ILIKE ${param} ESCAPE '\\' OR source_context ILIKE ${param} ESCAPE '\\' OR details ILIKE ${param} ESCAPE '\\')`,
      );
    }

    const whereSql = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const sortColumn =
      SORT_COLUMN_ALLOWLIST[filter?.sortBy ?? 'timestamp'] ?? SORT_COLUMN_ALLOWLIST.timestamp;
    const sortDir =
      SORT_DIRECTION_ALLOWLIST[filter?.sortOrder ?? 'desc'] ?? SORT_DIRECTION_ALLOWLIST.desc;

    const orderBySql =
      sortColumn === 'event_timestamp'
        ? `ORDER BY event_timestamp ${sortDir}`
        : `ORDER BY ${sortColumn} ${sortDir}, event_timestamp ${sortDir}`;

    const sql = `SELECT ${SELECT_AUDIT_COLUMNS} FROM audit_logs ${whereSql} ${orderBySql}`.trim();
    const result = await this.executor.query<AuditLogDbRow>(sql, values);
    return result.rows.map(mapRowToAuditLog);
  }

  public async create(entry: AuditLog): Promise<AuditLog> {
    const result = await this.executor.query<AuditLogDbRow>(
      `INSERT INTO audit_logs (
        id,
        event_timestamp,
        actor_analyst_id,
        actor_name,
        action,
        resource_type,
        resource_id,
        origin,
        is_simulated,
        outcome,
        source_context,
        details
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)
      RETURNING ${SELECT_AUDIT_COLUMNS}`,
      [
        entry.id,
        entry.timestamp,
        entry.actorAnalystId,
        entry.actorName,
        entry.action,
        entry.resourceType,
        entry.resourceId,
        entry.origin,
        entry.isSimulated,
        entry.outcome,
        entry.sourceContext,
        entry.details,
      ],
    );

    if (!result.rows[0]) {
      throw new Error(`Failed to append audit log "${entry.id}".`);
    }

    return mapRowToAuditLog(result.rows[0]);
  }
}
