import type {
  EventDatasetMetadata,
  SecurityEvent,
} from '../../../src/shared/types/security.ts';
import type { SqlQueryExecutor } from '../../db/client.ts';
import type {
  EventBatchInsertResult,
  EventQueryFilter,
  ISecurityEventRepository,
  PaginatedResult,
} from '../interfaces.ts';

interface SecurityEventDbRow {
  id: string;
  event_timestamp: Date | string;
  origin: SecurityEvent['origin'];
  is_simulated: boolean;
  source_ip: string;
  destination_ip: string;
  source_port: number;
  destination_port: number;
  protocol: SecurityEvent['protocol'];
  event_type: string;
  category: SecurityEvent['category'];
  severity: SecurityEvent['severity'];
  summary: string;
  raw_payload_summary: string;
  host: string;
  sensor_id: string;
  mitre_tactic: string;
  mitre_technique: string;
  status: SecurityEvent['status'];
  disposition: SecurityEvent['disposition'] | null;
  detection_result: string | null;
  direction: SecurityEvent['direction'] | null;
  actor_username: string | null;
  auth_outcome: SecurityEvent['authOutcome'] | null;
  dataset_id: string | null;
  import_id: string | null;
  content_fingerprint: string | null;
  content_occurrence_fingerprint: string | null;
  dataset_meta: EventDatasetMetadata | string | null;
}

const SELECT_EVENT_COLUMNS = `
  id,
  event_timestamp,
  origin,
  is_simulated,
  source_ip,
  destination_ip,
  source_port,
  destination_port,
  protocol,
  event_type,
  category,
  severity,
  summary,
  raw_payload_summary,
  host,
  sensor_id,
  mitre_tactic,
  mitre_technique,
  status,
  disposition,
  detection_result,
  direction,
  actor_username,
  auth_outcome,
  dataset_id,
  import_id,
  content_fingerprint,
  content_occurrence_fingerprint,
  dataset_meta
`.trim();

function escapeLikePattern(value: string): string {
  return value.replace(/[\\%_]/g, '\\$&');
}

function toIsoTimestamp(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

function parseDatasetMeta(
  value: EventDatasetMetadata | string | null,
): EventDatasetMetadata | undefined {
  if (!value) {
    return undefined;
  }
  if (typeof value === 'string') {
    return JSON.parse(value) as EventDatasetMetadata;
  }
  return { ...value };
}

function mapRowToSecurityEvent(row: SecurityEventDbRow): SecurityEvent {
  const datasetMeta = parseDatasetMeta(row.dataset_meta);
  const event: SecurityEvent = {
    id: row.id,
    timestamp: toIsoTimestamp(row.event_timestamp),
    origin: row.origin,
    isSimulated: Boolean(row.is_simulated),
    sourceIp: row.source_ip,
    destinationIp: row.destination_ip,
    sourcePort: Number(row.source_port),
    destinationPort: Number(row.destination_port),
    protocol: row.protocol,
    eventType: row.event_type,
    category: row.category,
    severity: row.severity,
    summary: row.summary,
    rawPayloadSummary: row.raw_payload_summary,
    host: row.host,
    sensorId: row.sensor_id,
    mitreTactic: row.mitre_tactic,
    mitreTechnique: row.mitre_technique,
    status: row.status,
  };

  if (row.disposition !== null && row.disposition !== undefined) {
    event.disposition = row.disposition;
  }
  if (row.detection_result !== null && row.detection_result !== undefined) {
    event.detectionResult = row.detection_result;
  }
  if (row.direction !== null && row.direction !== undefined) {
    event.direction = row.direction;
  }
  if (row.actor_username !== null && row.actor_username !== undefined) {
    event.actorUsername = row.actor_username;
  }
  if (row.auth_outcome !== null && row.auth_outcome !== undefined) {
    event.authOutcome = row.auth_outcome;
  }
  if (datasetMeta) {
    event.datasetMeta = datasetMeta;
  }

  return event;
}

function buildEventWhereClause(filter?: Omit<EventQueryFilter, 'limit' | 'offset'>): {
  whereSql: string;
  values: unknown[];
} {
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
  if (filter?.status) {
    values.push(filter.status);
    conditions.push(`status = $${values.length}`);
  }
  if (filter?.datasetId) {
    values.push(filter.datasetId);
    conditions.push(`dataset_id = $${values.length}`);
  }
  if (filter?.importId) {
    values.push(filter.importId);
    conditions.push(`import_id = $${values.length}`);
  }
  if (filter?.search && filter.search.trim()) {
    const pattern = `%${escapeLikePattern(filter.search.trim())}%`;
    values.push(pattern);
    const param = `$${values.length}`;
    conditions.push(
      `(id ILIKE ${param} ESCAPE '\\' OR event_type ILIKE ${param} ESCAPE '\\' OR summary ILIKE ${param} ESCAPE '\\' OR source_ip ILIKE ${param} ESCAPE '\\' OR destination_ip ILIKE ${param} ESCAPE '\\' OR host ILIKE ${param} ESCAPE '\\' OR mitre_technique ILIKE ${param} ESCAPE '\\' OR COALESCE(actor_username, '') ILIKE ${param} ESCAPE '\\' OR COALESCE(dataset_meta->>'datasetName', '') ILIKE ${param} ESCAPE '\\' OR COALESCE(dataset_meta->>'sourceIdentifier', '') ILIKE ${param} ESCAPE '\\')`,
    );
  }

  return {
    whereSql: conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '',
    values,
  };
}

/**
 * PostgreSQL adapter for security_events implementing ISecurityEventRepository
 * with parameterized queries, SQL pagination/counts, provenance preservation,
 * and idempotent duplicate-skipping batch insertion.
 */
export class PostgresSecurityEventRepository implements ISecurityEventRepository {
  constructor(private readonly executor: SqlQueryExecutor) {}

  public async findAll(filter?: EventQueryFilter): Promise<SecurityEvent[]> {
    const { whereSql, values } = buildEventWhereClause(filter);
    const queryValues = [...values];
    const paginationParts: string[] = [];

    if (filter?.limit !== undefined && filter.limit > 0) {
      queryValues.push(Math.floor(filter.limit));
      paginationParts.push(`LIMIT $${queryValues.length}`);
    }
    if (filter?.offset !== undefined && filter.offset > 0) {
      queryValues.push(Math.floor(filter.offset));
      paginationParts.push(`OFFSET $${queryValues.length}`);
    }

    const sql = `SELECT ${SELECT_EVENT_COLUMNS} FROM security_events ${whereSql} ORDER BY created_seq ASC ${paginationParts.join(' ')}`.trim();
    const result = await this.executor.query<SecurityEventDbRow>(sql, queryValues);
    return result.rows.map(mapRowToSecurityEvent);
  }

  public async findPage(filter?: EventQueryFilter): Promise<PaginatedResult<SecurityEvent>> {
    const offset = filter?.offset && filter.offset > 0 ? Math.floor(filter.offset) : 0;
    const limit = filter?.limit && filter.limit > 0 ? Math.floor(filter.limit) : 100;

    const { whereSql, values } = buildEventWhereClause(filter);
    const countSql = `SELECT COUNT(*)::int AS total FROM security_events ${whereSql}`.trim();
    const countResult = await this.executor.query<{ total: number | string }>(countSql, values);
    const total = Number(countResult.rows[0]?.total ?? 0);

    const pageValues = [...values, limit, offset];
    const limitParam = `$${values.length + 1}`;
    const offsetParam = `$${values.length + 2}`;
    const pageSql = `SELECT ${SELECT_EVENT_COLUMNS} FROM security_events ${whereSql} ORDER BY created_seq ASC LIMIT ${limitParam} OFFSET ${offsetParam}`.trim();
    const pageResult = await this.executor.query<SecurityEventDbRow>(pageSql, pageValues);
    const items = pageResult.rows.map(mapRowToSecurityEvent);

    return {
      items,
      total,
      limit,
      offset,
      hasMore: offset + items.length < total,
    };
  }

  public async findById(id: string): Promise<SecurityEvent | null> {
    const result = await this.executor.query<SecurityEventDbRow>(
      `SELECT ${SELECT_EVENT_COLUMNS} FROM security_events WHERE id = $1 LIMIT 1`,
      [id],
    );
    return result.rows[0] ? mapRowToSecurityEvent(result.rows[0]) : null;
  }

  public async createBatch(events: SecurityEvent[]): Promise<EventBatchInsertResult> {
    const inserted: SecurityEvent[] = [];
    let duplicateCount = 0;

    for (const evt of events) {
      const result = await this.executor.query<{ id: string }>(
        `INSERT INTO security_events (
          id,
          event_timestamp,
          origin,
          is_simulated,
          source_ip,
          destination_ip,
          source_port,
          destination_port,
          protocol,
          event_type,
          category,
          severity,
          summary,
          raw_payload_summary,
          host,
          sensor_id,
          mitre_tactic,
          mitre_technique,
          status,
          disposition,
          detection_result,
          direction,
          actor_username,
          auth_outcome,
          dataset_id,
          import_id,
          content_fingerprint,
          content_occurrence_fingerprint,
          dataset_meta
        ) VALUES (
          $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14,
          $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, $29::jsonb
        )
        ON CONFLICT DO NOTHING
        RETURNING id`,
        [
          evt.id,
          evt.timestamp,
          evt.origin,
          evt.isSimulated,
          evt.sourceIp,
          evt.destinationIp,
          evt.sourcePort,
          evt.destinationPort,
          evt.protocol,
          evt.eventType,
          evt.category,
          evt.severity,
          evt.summary,
          evt.rawPayloadSummary,
          evt.host,
          evt.sensorId,
          evt.mitreTactic,
          evt.mitreTechnique,
          evt.status,
          evt.disposition ?? null,
          evt.detectionResult ?? null,
          evt.direction ?? null,
          evt.actorUsername ?? null,
          evt.authOutcome ?? null,
          evt.datasetMeta?.datasetId ?? null,
          evt.datasetMeta?.importId ?? null,
          evt.datasetMeta?.contentFingerprint ?? null,
          evt.datasetMeta?.contentOccurrenceFingerprint ?? null,
          evt.datasetMeta ? JSON.stringify(evt.datasetMeta) : null,
        ],
      );

      if ((result.rowCount ?? result.rows.length) > 0) {
        inserted.push(evt);
      } else {
        duplicateCount += 1;
      }
    }

    return { inserted, duplicateCount };
  }

  public async hasFingerprint(fingerprint: string): Promise<boolean> {
    const result = await this.executor.query<{ found: number }>(
      `SELECT 1 AS found
       FROM security_events
       WHERE content_fingerprint = $1 OR content_occurrence_fingerprint = $1
       LIMIT 1`,
      [fingerprint],
    );
    return result.rows.length > 0;
  }

  public async count(filter?: Omit<EventQueryFilter, 'limit' | 'offset'>): Promise<number> {
    const { whereSql, values } = buildEventWhereClause(filter);
    const sql = `SELECT COUNT(*)::int AS total FROM security_events ${whereSql}`.trim();
    const result = await this.executor.query<{ total: number | string }>(sql, values);
    return Number(result.rows[0]?.total ?? 0);
  }
}
