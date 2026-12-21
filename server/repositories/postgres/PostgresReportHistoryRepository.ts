import type {
  GeneratedReportPayload,
  ReportHistoryEntry,
} from '../../../src/shared/types/security.ts';
import type { SqlQueryExecutor } from '../../db/client.ts';
import type { IReportHistoryRepository, StoredReportRecord } from '../interfaces.ts';

interface ReportHistoryMetadataDbRow {
  id: string;
  report_type: ReportHistoryEntry['reportType'];
  title: string;
  reporting_period: ReportHistoryEntry['reportingPeriod'];
  applied_filters_summary: string;
  origin: ReportHistoryEntry['origin'];
  is_simulated: boolean;
  generated_at: Date | string;
  generated_by_analyst_id: string;
  generated_by_analyst_name: string;
  export_format: ReportHistoryEntry['exportFormat'];
  filename: string;
  record_count: number | string;
}

interface ReportHistoryFullDbRow extends ReportHistoryMetadataDbRow {
  snapshot: unknown;
}

const SELECT_REPORT_METADATA_COLUMNS = `
  id,
  report_type,
  title,
  reporting_period,
  applied_filters_summary,
  origin,
  is_simulated,
  generated_at,
  generated_by_analyst_id,
  generated_by_analyst_name,
  export_format,
  filename,
  record_count
`.trim();

function toIsoTimestamp(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

function mapRowToReportHistoryEntry(row: ReportHistoryMetadataDbRow): ReportHistoryEntry {
  return {
    id: row.id,
    reportType: row.report_type,
    title: row.title,
    reportingPeriod: row.reporting_period,
    appliedFiltersSummary: row.applied_filters_summary,
    origin: row.origin,
    isSimulated: Boolean(row.is_simulated),
    generatedAt: toIsoTimestamp(row.generated_at),
    generatedByAnalystId: row.generated_by_analyst_id,
    generatedByAnalystName: row.generated_by_analyst_name,
    exportFormat: row.export_format,
    filename: row.filename,
    recordCount: Number(row.record_count),
  };
}

function parseSnapshot(value: unknown): GeneratedReportPayload {
  const parsed: unknown = typeof value === 'string' ? JSON.parse(value) : value;
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Invalid JSONB snapshot object in report_history.');
  }
  return structuredClone(parsed) as GeneratedReportPayload;
}

/**
 * Strictly append-only PostgreSQL adapter for report_history implementing
 * IReportHistoryRepository. Exposes ONLY findAll(), findById(), and create() —
 * never update or delete. PostgreSQL's BEFORE UPDATE OR DELETE trigger enforces
 * immutability at the database engine level.
 *
 * findAll() explicitly omits the JSONB snapshot column so list queries stay
 * lightweight; findById() fetches both metadata and full snapshot.
 */
export class PostgresReportHistoryRepository implements IReportHistoryRepository {
  constructor(private readonly executor: SqlQueryExecutor) {}

  public async findAll(): Promise<ReportHistoryEntry[]> {
    const result = await this.executor.query<ReportHistoryMetadataDbRow>(
      `SELECT ${SELECT_REPORT_METADATA_COLUMNS}
       FROM report_history
       ORDER BY generated_at DESC, id DESC`,
    );
    return result.rows.map(mapRowToReportHistoryEntry);
  }

  public async findById(id: string): Promise<StoredReportRecord | null> {
    const result = await this.executor.query<ReportHistoryFullDbRow>(
      `SELECT ${SELECT_REPORT_METADATA_COLUMNS}, snapshot
       FROM report_history
       WHERE id = $1
       LIMIT 1`,
      [id],
    );

    const row = result.rows[0];
    if (!row) {
      return null;
    }

    return {
      entry: mapRowToReportHistoryEntry(row),
      snapshot: parseSnapshot(row.snapshot),
    };
  }

  public async create(record: StoredReportRecord): Promise<ReportHistoryEntry> {
    const { entry, snapshot } = record;
    const result = await this.executor.query<ReportHistoryMetadataDbRow>(
      `INSERT INTO report_history (
        id,
        report_type,
        title,
        reporting_period,
        applied_filters_summary,
        origin,
        is_simulated,
        generated_at,
        generated_by_analyst_id,
        generated_by_analyst_name,
        export_format,
        filename,
        record_count,
        snapshot
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14::jsonb)
      RETURNING ${SELECT_REPORT_METADATA_COLUMNS}`,
      [
        entry.id,
        entry.reportType,
        entry.title,
        entry.reportingPeriod,
        entry.appliedFiltersSummary,
        entry.origin,
        entry.isSimulated,
        entry.generatedAt,
        entry.generatedByAnalystId,
        entry.generatedByAnalystName,
        entry.exportFormat,
        entry.filename,
        entry.recordCount,
        JSON.stringify(snapshot),
      ],
    );

    if (!result.rows[0]) {
      throw new Error(`Failed to append report history entry "${entry.id}".`);
    }

    return mapRowToReportHistoryEntry(result.rows[0]);
  }
}
