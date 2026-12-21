import type { DatasetImportRecord } from '../../../src/shared/types/security.ts';
import type { SqlQueryExecutor } from '../../db/client.ts';
import type {
  DatasetImportQueryFilter,
  IDatasetImportRepository,
  PaginatedResult,
} from '../interfaces.ts';

interface DatasetImportDbRow {
  import_id: string;
  dataset_id: string;
  dataset_name: string;
  adapter_id: string;
  origin: DatasetImportRecord['origin'];
  is_simulated: boolean;
  is_historical: boolean;
  source_identifier: string;
  source_file_name: string;
  attribution: string;
  license_notice: string;
  file_sha256: string;
  imported_at: Date | string;
  imported_by_analyst_id: string;
  imported_by_analyst_name: string;
  has_stable_source_line_numbers: boolean;
  source_line_offset: number;
  reference_year_used: number | null;
  timestamp_year_inferred_count: number;
  total_lines_read: number;
  parsed_events_count: number;
  imported_events_count: number;
  duplicate_events_skipped: number;
  malformed_lines_skipped: number;
  ignored_noise_lines: number;
  warnings: string[] | string;
  time_span_start: Date | string | null;
  time_span_end: Date | string | null;
  status: DatasetImportRecord['status'];
}

const SELECT_IMPORT_COLUMNS = `
  import_id,
  dataset_id,
  dataset_name,
  adapter_id,
  origin,
  is_simulated,
  is_historical,
  source_identifier,
  source_file_name,
  attribution,
  license_notice,
  file_sha256,
  imported_at,
  imported_by_analyst_id,
  imported_by_analyst_name,
  has_stable_source_line_numbers,
  source_line_offset,
  reference_year_used,
  timestamp_year_inferred_count,
  total_lines_read,
  parsed_events_count,
  imported_events_count,
  duplicate_events_skipped,
  malformed_lines_skipped,
  ignored_noise_lines,
  warnings,
  time_span_start,
  time_span_end,
  status
`.trim();

function escapeLikePattern(value: string): string {
  return value.replace(/[\\%_]/g, '\\$&');
}

function toIsoTimestamp(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

function parseWarnings(value: string[] | string | null | undefined): string[] {
  if (!value) {
    return [];
  }
  if (Array.isArray(value)) {
    return [...value];
  }
  if (typeof value === 'string') {
    const parsed = JSON.parse(value);
    return Array.isArray(parsed) ? parsed.map(String) : [];
  }
  return [];
}

function mapRowToDatasetImportRecord(row: DatasetImportDbRow): DatasetImportRecord {
  return {
    importId: row.import_id,
    datasetId: row.dataset_id,
    datasetName: row.dataset_name,
    adapterId: row.adapter_id,
    origin: row.origin,
    isSimulated: false,
    isHistorical: Boolean(row.is_historical),
    sourceIdentifier: row.source_identifier,
    sourceFileName: row.source_file_name,
    attribution: row.attribution,
    licenseNotice: row.license_notice,
    fileSha256: row.file_sha256,
    importedAt: toIsoTimestamp(row.imported_at),
    importedByAnalystId: row.imported_by_analyst_id,
    importedByAnalystName: row.imported_by_analyst_name,
    hasStableSourceLineNumbers: Boolean(row.has_stable_source_line_numbers),
    sourceLineOffset: Number(row.source_line_offset),
    referenceYearUsed:
      row.reference_year_used === null || row.reference_year_used === undefined
        ? null
        : Number(row.reference_year_used),
    timestampYearInferredCount: Number(row.timestamp_year_inferred_count),
    totalLinesRead: Number(row.total_lines_read),
    parsedEventsCount: Number(row.parsed_events_count),
    importedEventsCount: Number(row.imported_events_count),
    duplicateEventsSkipped: Number(row.duplicate_events_skipped),
    malformedLinesSkipped: Number(row.malformed_lines_skipped),
    ignoredNoiseLines: Number(row.ignored_noise_lines),
    warnings: parseWarnings(row.warnings),
    timeSpanStart:
      row.time_span_start === null || row.time_span_start === undefined
        ? null
        : toIsoTimestamp(row.time_span_start),
    timeSpanEnd:
      row.time_span_end === null || row.time_span_end === undefined
        ? null
        : toIsoTimestamp(row.time_span_end),
    status: row.status,
  };
}

function buildImportWhereClause(filter?: Omit<DatasetImportQueryFilter, 'limit' | 'offset'>): {
  whereSql: string;
  values: unknown[];
} {
  const conditions: string[] = [];
  const values: unknown[] = [];

  if (filter?.datasetId) {
    values.push(filter.datasetId);
    conditions.push(`dataset_id = $${values.length}`);
  }
  if (filter?.adapterId) {
    values.push(filter.adapterId);
    conditions.push(`adapter_id = $${values.length}`);
  }
  if (filter?.status) {
    values.push(filter.status);
    conditions.push(`status = $${values.length}`);
  }
  if (filter?.origin) {
    values.push(filter.origin);
    conditions.push(`origin = $${values.length}`);
  }
  if (filter?.search && filter.search.trim()) {
    const pattern = `%${escapeLikePattern(filter.search.trim())}%`;
    values.push(pattern);
    const param = `$${values.length}`;
    conditions.push(
      `(import_id ILIKE ${param} ESCAPE '\\' OR dataset_id ILIKE ${param} ESCAPE '\\' OR dataset_name ILIKE ${param} ESCAPE '\\' OR adapter_id ILIKE ${param} ESCAPE '\\' OR source_identifier ILIKE ${param} ESCAPE '\\' OR source_file_name ILIKE ${param} ESCAPE '\\' OR status ILIKE ${param} ESCAPE '\\' OR imported_by_analyst_name ILIKE ${param} ESCAPE '\\' OR file_sha256 ILIKE ${param} ESCAPE '\\')`,
    );
  }

  return {
    whereSql: conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '',
    values,
  };
}

/**
 * PostgreSQL adapter for dataset_imports implementing IDatasetImportRepository
 * with deterministic newest-first ordering, SQL pagination, and active file-hash deduplication.
 */
export class PostgresDatasetImportRepository implements IDatasetImportRepository {
  constructor(private readonly executor: SqlQueryExecutor) {}

  public async findAll(filter?: DatasetImportQueryFilter): Promise<DatasetImportRecord[]> {
    const { whereSql, values } = buildImportWhereClause(filter);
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

    const sql = `SELECT ${SELECT_IMPORT_COLUMNS} FROM dataset_imports ${whereSql} ORDER BY imported_at DESC, import_id DESC ${paginationParts.join(' ')}`.trim();
    const result = await this.executor.query<DatasetImportDbRow>(sql, queryValues);
    return result.rows.map(mapRowToDatasetImportRecord);
  }

  public async findPage(
    filter?: DatasetImportQueryFilter,
  ): Promise<PaginatedResult<DatasetImportRecord>> {
    const offset = filter?.offset && filter.offset > 0 ? Math.floor(filter.offset) : 0;
    const limit = filter?.limit && filter.limit > 0 ? Math.floor(filter.limit) : 25;

    const { whereSql, values } = buildImportWhereClause(filter);
    const countSql = `SELECT COUNT(*)::int AS total FROM dataset_imports ${whereSql}`.trim();
    const countResult = await this.executor.query<{ total: number | string }>(countSql, values);
    const total = Number(countResult.rows[0]?.total ?? 0);

    const pageValues = [...values, limit, offset];
    const limitParam = `$${values.length + 1}`;
    const offsetParam = `$${values.length + 2}`;
    const pageSql = `SELECT ${SELECT_IMPORT_COLUMNS} FROM dataset_imports ${whereSql} ORDER BY imported_at DESC, import_id DESC LIMIT ${limitParam} OFFSET ${offsetParam}`.trim();
    const pageResult = await this.executor.query<DatasetImportDbRow>(pageSql, pageValues);
    const items = pageResult.rows.map(mapRowToDatasetImportRecord);

    return {
      items,
      total,
      limit,
      offset,
      hasMore: offset + items.length < total,
    };
  }

  public async findById(importId: string): Promise<DatasetImportRecord | null> {
    const result = await this.executor.query<DatasetImportDbRow>(
      `SELECT ${SELECT_IMPORT_COLUMNS} FROM dataset_imports WHERE import_id = $1 LIMIT 1`,
      [importId],
    );
    return result.rows[0] ? mapRowToDatasetImportRecord(result.rows[0]) : null;
  }

  public async findByFileHash(
    adapterId: string,
    datasetId: string,
    fileSha256: string,
  ): Promise<DatasetImportRecord | null> {
    const result = await this.executor.query<DatasetImportDbRow>(
      `SELECT ${SELECT_IMPORT_COLUMNS}
       FROM dataset_imports
       WHERE adapter_id = $1
         AND dataset_id = $2
         AND file_sha256 = $3
         AND status <> 'failed'
       ORDER BY imported_at DESC, import_id DESC
       LIMIT 1`,
      [adapterId, datasetId, fileSha256],
    );
    return result.rows[0] ? mapRowToDatasetImportRecord(result.rows[0]) : null;
  }

  public async create(record: DatasetImportRecord): Promise<DatasetImportRecord> {
    const result = await this.executor.query<DatasetImportDbRow>(
      `INSERT INTO dataset_imports (
        import_id,
        dataset_id,
        dataset_name,
        adapter_id,
        origin,
        is_simulated,
        is_historical,
        source_identifier,
        source_file_name,
        attribution,
        license_notice,
        file_sha256,
        imported_at,
        imported_by_analyst_id,
        imported_by_analyst_name,
        has_stable_source_line_numbers,
        source_line_offset,
        reference_year_used,
        timestamp_year_inferred_count,
        total_lines_read,
        parsed_events_count,
        imported_events_count,
        duplicate_events_skipped,
        malformed_lines_skipped,
        ignored_noise_lines,
        warnings,
        time_span_start,
        time_span_end,
        status
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15,
        $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26::jsonb, $27, $28, $29
      )
      RETURNING ${SELECT_IMPORT_COLUMNS}`,
      [
        record.importId,
        record.datasetId,
        record.datasetName,
        record.adapterId,
        record.origin,
        record.isSimulated,
        record.isHistorical,
        record.sourceIdentifier,
        record.sourceFileName,
        record.attribution,
        record.licenseNotice,
        record.fileSha256,
        record.importedAt,
        record.importedByAnalystId,
        record.importedByAnalystName,
        record.hasStableSourceLineNumbers,
        record.sourceLineOffset,
        record.referenceYearUsed,
        record.timestampYearInferredCount,
        record.totalLinesRead,
        record.parsedEventsCount,
        record.importedEventsCount,
        record.duplicateEventsSkipped,
        record.malformedLinesSkipped,
        record.ignoredNoiseLines,
        JSON.stringify(record.warnings),
        record.timeSpanStart,
        record.timeSpanEnd,
        record.status,
      ],
    );

    if (!result.rows[0]) {
      throw new Error(`Failed to persist dataset import record "${record.importId}".`);
    }

    return mapRowToDatasetImportRecord(result.rows[0]);
  }

  public async count(filter?: Omit<DatasetImportQueryFilter, 'limit' | 'offset'>): Promise<number> {
    const { whereSql, values } = buildImportWhereClause(filter);
    const sql = `SELECT COUNT(*)::int AS total FROM dataset_imports ${whereSql}`.trim();
    const result = await this.executor.query<{ total: number | string }>(sql, values);
    return Number(result.rows[0]?.total ?? 0);
  }
}
