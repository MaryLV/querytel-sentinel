import type { Incident, IncidentDatasetMetadata } from '../../../src/shared/types/security.ts';
import type { SqlQueryExecutor } from '../../db/client.ts';
import type { IIncidentRepository, IncidentQueryFilter } from '../interfaces.ts';

interface IncidentDbRow {
  id: string;
  title: string;
  description: string;
  origin: Incident['origin'];
  is_simulated: boolean;
  severity: Incident['severity'];
  priority: Incident['priority'];
  category: Incident['category'];
  status: Incident['status'];
  assigned_analyst_id: string;
  created_at: Date | string;
  updated_at: Date | string;
  resolved_at: Date | string | null;
  closed_at: Date | string | null;
  resolution_summary: string | null;
  affected_assets: string[] | null;
  affected_accounts: string[] | null;
  related_event_ids: string[] | null;
  indicator_ids: string[] | null;
  linked_detection_ids: string[] | null;
  dataset_meta: unknown;
  risk_score: number | string;
  sla_minutes_remaining: number | string;
}

const SELECT_INCIDENT_COLUMNS = `
  id,
  title,
  description,
  origin,
  is_simulated,
  severity,
  priority,
  category,
  status,
  assigned_analyst_id,
  created_at,
  updated_at,
  resolved_at,
  closed_at,
  resolution_summary,
  affected_assets,
  affected_accounts,
  related_event_ids,
  indicator_ids,
  linked_detection_ids,
  dataset_meta,
  risk_score,
  sla_minutes_remaining
`.trim();

function escapeLikePattern(value: string): string {
  return value.replace(/[\\%_]/g, '\\$&');
}

function toIsoTimestamp(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

function cloneStringArray(value: string[] | null | undefined): string[] {
  return Array.isArray(value) ? [...value] : [];
}

function parseDatasetMeta(value: unknown): IncidentDatasetMetadata | undefined {
  if (value === null || value === undefined) {
    return undefined;
  }
  const parsed: unknown = typeof value === 'string' ? JSON.parse(value) : value;
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Invalid JSONB dataset_meta object in incidents.');
  }
  return structuredClone(parsed) as IncidentDatasetMetadata;
}

function mapRowToIncident(row: IncidentDbRow): Incident {
  const datasetMeta = parseDatasetMeta(row.dataset_meta);
  const incident: Incident = {
    id: row.id,
    title: row.title,
    description: row.description,
    origin: row.origin,
    isSimulated: Boolean(row.is_simulated),
    severity: row.severity,
    priority: row.priority,
    category: row.category,
    status: row.status,
    assignedAnalystId: row.assigned_analyst_id,
    createdAt: toIsoTimestamp(row.created_at),
    updatedAt: toIsoTimestamp(row.updated_at),
    resolvedAt: row.resolved_at ? toIsoTimestamp(row.resolved_at) : null,
    closedAt: row.closed_at ? toIsoTimestamp(row.closed_at) : null,
    resolutionSummary: row.resolution_summary ?? null,
    affectedAssets: cloneStringArray(row.affected_assets),
    affectedAccounts: cloneStringArray(row.affected_accounts),
    relatedEventIds: cloneStringArray(row.related_event_ids),
    indicatorIds: cloneStringArray(row.indicator_ids),
    linkedDetectionIds: cloneStringArray(row.linked_detection_ids),
    riskScore: Number(row.risk_score),
    slaMinutesRemaining: Number(row.sla_minutes_remaining),
  };

  if (datasetMeta) {
    incident.datasetMeta = datasetMeta;
  }

  return incident;
}

/**
 * PostgreSQL adapter for incidents implementing IIncidentRepository.
 *
 * Uses parameterized SQL exclusively, preserves newest-first ordering
 * (created_seq DESC, id DESC) matching SimulatedSentinelRepository.unshift(),
 * keeps GIN-indexed dataset_ids / import_ids synchronized with dataset_meta,
 * and applies field-scoped partial UPDATEs so unrelated columns are never
 * overwritten. Least-privilege: SELECT, INSERT, UPDATE only (no DELETE).
 */
export class PostgresIncidentRepository implements IIncidentRepository {
  constructor(
    private readonly executor: SqlQueryExecutor,
    private readonly inTransaction = false,
  ) {}

  public async findAll(filter?: IncidentQueryFilter): Promise<Incident[]> {
    const conditions: string[] = [];
    const values: unknown[] = [];

    if (filter?.origin) {
      values.push(filter.origin);
      conditions.push(`origin = $${values.length}`);
    }
    if (filter?.severity) {
      values.push(filter.severity);
      conditions.push(`severity = $${values.length}`);
    }
    if (filter?.priority) {
      values.push(filter.priority);
      conditions.push(`priority = $${values.length}`);
    }
    if (filter?.category) {
      values.push(filter.category);
      conditions.push(`category = $${values.length}`);
    }
    if (filter?.status) {
      values.push(filter.status);
      conditions.push(`status = $${values.length}`);
    }
    if (filter?.assignedAnalystId) {
      values.push(filter.assignedAnalystId);
      conditions.push(`assigned_analyst_id = $${values.length}`);
    }
    if (filter?.datasetId) {
      values.push(filter.datasetId);
      conditions.push(`dataset_ids @> ARRAY[$${values.length}]::text[]`);
    }
    if (filter?.importId) {
      values.push(filter.importId);
      conditions.push(`import_ids @> ARRAY[$${values.length}]::text[]`);
    }
    if (filter?.search && filter.search.trim()) {
      values.push(`%${escapeLikePattern(filter.search.trim())}%`);
      const p = `$${values.length}`;
      conditions.push(
        `(id ILIKE ${p} ESCAPE '\\' OR title ILIKE ${p} ESCAPE '\\' OR description ILIKE ${p} ESCAPE '\\' OR category ILIKE ${p} ESCAPE '\\' OR array_to_string(affected_assets, ' ') ILIKE ${p} ESCAPE '\\' OR array_to_string(affected_accounts, ' ') ILIKE ${p} ESCAPE '\\' OR array_to_string(linked_detection_ids, ' ') ILIKE ${p} ESCAPE '\\')`,
      );
    }

    const whereSql = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const result = await this.executor.query<IncidentDbRow>(
      `SELECT ${SELECT_INCIDENT_COLUMNS}
       FROM incidents
       ${whereSql}
       ORDER BY created_seq DESC, id DESC`.trim(),
      values,
    );

    return result.rows.map(mapRowToIncident);
  }

  public async findById(id: string): Promise<Incident | null> {
    const result = await this.executor.query<IncidentDbRow>(
      `SELECT ${SELECT_INCIDENT_COLUMNS}
       FROM incidents
       WHERE id = $1
       LIMIT 1`,
      [id],
    );

    return result.rows[0] ? mapRowToIncident(result.rows[0]) : null;
  }

  public async findByIdForUpdate(id: string): Promise<Incident | null> {
    if (!this.inTransaction) {
      throw new Error(
        'PostgresIncidentRepository.findByIdForUpdate() requires an active transaction.',
      );
    }
    const result = await this.executor.query<IncidentDbRow>(
      `SELECT ${SELECT_INCIDENT_COLUMNS}
       FROM incidents
       WHERE id = $1
       FOR UPDATE`,
      [id],
    );

    return result.rows[0] ? mapRowToIncident(result.rows[0]) : null;
  }

  public async create(incident: Incident): Promise<Incident> {
    const datasetIds = incident.datasetMeta?.datasetIds ?? [];
    const importIds = incident.datasetMeta?.importIds ?? [];
    const datasetMetaJson = incident.datasetMeta ? JSON.stringify(incident.datasetMeta) : null;

    const result = await this.executor.query<IncidentDbRow>(
      `INSERT INTO incidents (
        id,
        title,
        description,
        origin,
        is_simulated,
        severity,
        priority,
        category,
        status,
        assigned_analyst_id,
        created_at,
        updated_at,
        resolved_at,
        closed_at,
        resolution_summary,
        affected_assets,
        affected_accounts,
        related_event_ids,
        indicator_ids,
        linked_detection_ids,
        dataset_ids,
        import_ids,
        dataset_meta,
        risk_score,
        sla_minutes_remaining
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10,
        $11, $12, $13, $14, $15,
        $16::text[], $17::text[], $18::text[], $19::text[], $20::text[],
        $21::text[], $22::text[], $23::jsonb, $24, $25
      )
      RETURNING ${SELECT_INCIDENT_COLUMNS}`,
      [
        incident.id,
        incident.title,
        incident.description,
        incident.origin,
        incident.isSimulated,
        incident.severity,
        incident.priority,
        incident.category,
        incident.status,
        incident.assignedAnalystId,
        incident.createdAt,
        incident.updatedAt,
        incident.resolvedAt ?? null,
        incident.closedAt ?? null,
        incident.resolutionSummary ?? null,
        incident.affectedAssets,
        incident.affectedAccounts,
        incident.relatedEventIds,
        incident.indicatorIds,
        incident.linkedDetectionIds ?? [],
        datasetIds,
        importIds,
        datasetMetaJson,
        incident.riskScore,
        incident.slaMinutesRemaining,
      ],
    );

    if (!result.rows[0]) {
      throw new Error(`Failed to persist incident "${incident.id}".`);
    }

    return mapRowToIncident(result.rows[0]);
  }

  public async update(id: string, patch: Partial<Incident>): Promise<Incident | null> {
    const sets: string[] = [];
    const values: unknown[] = [];

    const pushSet = (columnSql: string, value: unknown, cast = ''): void => {
      values.push(value);
      sets.push(`${columnSql} = $${values.length}${cast}`);
    };

    if (patch.title !== undefined) pushSet('title', patch.title);
    if (patch.description !== undefined) pushSet('description', patch.description);
    if (patch.origin !== undefined) pushSet('origin', patch.origin);
    if (patch.isSimulated !== undefined) pushSet('is_simulated', patch.isSimulated);
    if (patch.severity !== undefined) pushSet('severity', patch.severity);
    if (patch.priority !== undefined) pushSet('priority', patch.priority);
    if (patch.category !== undefined) pushSet('category', patch.category);
    if (patch.status !== undefined) pushSet('status', patch.status);
    if (patch.assignedAnalystId !== undefined) {
      pushSet('assigned_analyst_id', patch.assignedAnalystId);
    }
    if (patch.createdAt !== undefined) pushSet('created_at', patch.createdAt);
    if (patch.updatedAt !== undefined) pushSet('updated_at', patch.updatedAt);
    if ('resolvedAt' in patch) pushSet('resolved_at', patch.resolvedAt ?? null);
    if ('closedAt' in patch) pushSet('closed_at', patch.closedAt ?? null);
    if ('resolutionSummary' in patch) pushSet('resolution_summary', patch.resolutionSummary ?? null);
    if (patch.affectedAssets !== undefined) {
      pushSet('affected_assets', patch.affectedAssets, '::text[]');
    }
    if (patch.affectedAccounts !== undefined) {
      pushSet('affected_accounts', patch.affectedAccounts, '::text[]');
    }
    if (patch.relatedEventIds !== undefined) {
      pushSet('related_event_ids', patch.relatedEventIds, '::text[]');
    }
    if (patch.indicatorIds !== undefined) {
      pushSet('indicator_ids', patch.indicatorIds, '::text[]');
    }
    if (patch.linkedDetectionIds !== undefined) {
      pushSet('linked_detection_ids', patch.linkedDetectionIds, '::text[]');
    }
    if ('datasetMeta' in patch) {
      const nextMeta = patch.datasetMeta ?? null;
      pushSet('dataset_ids', nextMeta ? nextMeta.datasetIds : [], '::text[]');
      pushSet('import_ids', nextMeta ? nextMeta.importIds : [], '::text[]');
      pushSet('dataset_meta', nextMeta ? JSON.stringify(nextMeta) : null, '::jsonb');
    }
    if (patch.riskScore !== undefined) pushSet('risk_score', patch.riskScore);
    if (patch.slaMinutesRemaining !== undefined) {
      pushSet('sla_minutes_remaining', patch.slaMinutesRemaining);
    }

    if (sets.length === 0) {
      return this.findById(id);
    }

    values.push(id);
    const idParam = `$${values.length}`;

    const result = await this.executor.query<IncidentDbRow>(
      `UPDATE incidents
       SET ${sets.join(', ')}
       WHERE id = ${idParam}
       RETURNING ${SELECT_INCIDENT_COLUMNS}`,
      values,
    );

    return result.rows[0] ? mapRowToIncident(result.rows[0]) : null;
  }
}
