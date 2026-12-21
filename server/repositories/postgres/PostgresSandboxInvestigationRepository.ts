import type {
  SandboxAiAnalysis,
  SandboxAnalysisModule,
  SandboxEvidence,
  SandboxFinding,
  SandboxInvestigation,
  SandboxProviderResult,
  SandboxReport,
  SandboxRiskAssessment,
  SandboxTarget,
} from '../../../src/shared/types/security.ts';
import type { SqlQueryExecutor } from '../../db/client.ts';
import type {
  ISandboxInvestigationRepository,
  SandboxInvestigationQueryFilter,
} from '../interfaces.ts';

interface SandboxInvestigationDbRow {
  id: string;
  normalized_url: string;
  hostname: string;
  scheme: SandboxTarget['scheme'];
  port: number | string;
  target: unknown;
  status: SandboxInvestigation['status'];
  verdict: SandboxInvestigation['verdict'];
  created_at: Date | string;
  updated_at: Date | string;
  completed_at: Date | string | null;
  created_by_analyst_id: string;
  created_by_analyst_name: string;
  origin: SandboxInvestigation['origin'];
  is_simulated: boolean;
  inspection_mode: SandboxInvestigation['inspectionMode'];
  modules: unknown;
  findings: unknown;
  evidence: unknown;
  provider_results: unknown;
  risk_assessment: unknown;
  ai_analysis: unknown;
  report: unknown;
  linked_incident_id: string | null;
  linked_event_ids: string[] | null;
  linked_indicator_ids: string[] | null;
  notes: unknown;
}

const SELECT_SANDBOX_INVESTIGATION_COLUMNS = `
  id,
  normalized_url,
  hostname,
  scheme,
  port,
  target,
  status,
  verdict,
  created_at,
  updated_at,
  completed_at,
  created_by_analyst_id,
  created_by_analyst_name,
  origin,
  is_simulated,
  inspection_mode,
  modules,
  findings,
  evidence,
  provider_results,
  risk_assessment,
  ai_analysis,
  report,
  linked_incident_id,
  linked_event_ids,
  linked_indicator_ids,
  notes
`.trim();

function escapeLikePattern(value: string): string {
  return value.replace(/[\\%_]/g, '\\$&');
}

function toIsoTimestamp(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

function parseJsonObject<T>(value: unknown, fieldName: string): T {
  const parsed: unknown = typeof value === 'string' ? JSON.parse(value) : value;
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error(`Invalid JSONB object in sandbox_investigations.${fieldName}.`);
  }
  return structuredClone(parsed) as T;
}

function parseNullableJsonObject<T>(value: unknown, fieldName: string): T | null {
  if (value === null || value === undefined) {
    return null;
  }
  return parseJsonObject<T>(value, fieldName);
}

function parseJsonArray<T>(value: unknown, fieldName: string): T[] {
  const parsed: unknown = typeof value === 'string' ? JSON.parse(value) : value;
  if (!Array.isArray(parsed)) {
    throw new Error(`Invalid JSONB array in sandbox_investigations.${fieldName}.`);
  }
  return structuredClone(parsed) as T[];
}

function mapRowToSandboxInvestigation(row: SandboxInvestigationDbRow): SandboxInvestigation {
  return {
    id: row.id,
    target: parseJsonObject<SandboxTarget>(row.target, 'target'),
    status: row.status,
    verdict: row.verdict,
    createdAt: toIsoTimestamp(row.created_at),
    updatedAt: toIsoTimestamp(row.updated_at),
    completedAt: row.completed_at ? toIsoTimestamp(row.completed_at) : null,
    createdByAnalystId: row.created_by_analyst_id,
    createdByAnalystName: row.created_by_analyst_name,
    origin: row.origin,
    isSimulated: Boolean(row.is_simulated),
    inspectionMode: row.inspection_mode,
    modules: parseJsonArray<SandboxAnalysisModule>(row.modules, 'modules'),
    findings: parseJsonArray<SandboxFinding>(row.findings, 'findings'),
    evidence: parseJsonArray<SandboxEvidence>(row.evidence, 'evidence'),
    providerResults: parseJsonArray<SandboxProviderResult>(row.provider_results, 'provider_results'),
    riskAssessment: parseNullableJsonObject<SandboxRiskAssessment>(
      row.risk_assessment,
      'risk_assessment',
    ),
    aiAnalysis: parseNullableJsonObject<SandboxAiAnalysis>(row.ai_analysis, 'ai_analysis'),
    report: parseNullableJsonObject<SandboxReport>(row.report, 'report'),
    linkedIncidentId: row.linked_incident_id ?? null,
    linkedEventIds: Array.isArray(row.linked_event_ids) ? [...row.linked_event_ids] : [],
    linkedIndicatorIds: Array.isArray(row.linked_indicator_ids)
      ? [...row.linked_indicator_ids]
      : [],
    notes: parseJsonArray<string>(row.notes, 'notes'),
  };
}

/**
 * PostgreSQL adapter for Zero-Day Sandbox investigations implementing
 * ISandboxInvestigationRepository.
 *
 * Key guarantees:
 * - Parameterized SQL exclusively with escaped ILIKE search.
 * - Keeps indexed scalar columns (normalized_url, hostname, scheme, port)
 *   strictly synchronized with target JSONB on both create() and update().
 * - findByNormalizedUrl() matches uq_sandbox_investigations_active_url
 *   (case-insensitive, status <> 'failed').
 * - Field-scoped partial UPDATEs using `'field' in patch` for nullable fields.
 * - Least-privilege: SELECT, INSERT, UPDATE only (no DELETE or TRUNCATE).
 */
export class PostgresSandboxInvestigationRepository
  implements ISandboxInvestigationRepository
{
  constructor(
    private readonly executor: SqlQueryExecutor,
    private readonly inTransaction = false,
  ) {}

  public async findAll(
    filter?: SandboxInvestigationQueryFilter,
  ): Promise<SandboxInvestigation[]> {
    const conditions: string[] = [];
    const values: unknown[] = [];

    if (filter?.status) {
      values.push(filter.status);
      conditions.push(`status = $${values.length}`);
    }
    if (filter?.verdict) {
      values.push(filter.verdict);
      conditions.push(`verdict = $${values.length}`);
    }
    if (filter?.origin) {
      values.push(filter.origin);
      conditions.push(`origin = $${values.length}`);
    }
    if (filter?.linkedIncidentId) {
      values.push(filter.linkedIncidentId);
      conditions.push(`linked_incident_id = $${values.length}`);
    }
    if (filter?.search && filter.search.trim()) {
      values.push(`%${escapeLikePattern(filter.search.trim())}%`);
      const p = `$${values.length}`;
      conditions.push(
        `(id ILIKE ${p} ESCAPE '\\' OR normalized_url ILIKE ${p} ESCAPE '\\' OR hostname ILIKE ${p} ESCAPE '\\' OR created_by_analyst_name ILIKE ${p} ESCAPE '\\' OR COALESCE(linked_incident_id, '') ILIKE ${p} ESCAPE '\\')`,
      );
    }

    const whereSql = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const result = await this.executor.query<SandboxInvestigationDbRow>(
      `SELECT ${SELECT_SANDBOX_INVESTIGATION_COLUMNS}
       FROM sandbox_investigations
       ${whereSql}
       ORDER BY updated_at DESC, id DESC`.trim(),
      values,
    );

    return result.rows.map(mapRowToSandboxInvestigation);
  }

  public async findById(id: string): Promise<SandboxInvestigation | null> {
    const result = await this.executor.query<SandboxInvestigationDbRow>(
      `SELECT ${SELECT_SANDBOX_INVESTIGATION_COLUMNS}
       FROM sandbox_investigations
       WHERE id = $1
       LIMIT 1`,
      [id],
    );

    return result.rows[0] ? mapRowToSandboxInvestigation(result.rows[0]) : null;
  }

  public async findByIdForUpdate(id: string): Promise<SandboxInvestigation | null> {
    if (!this.inTransaction) {
      throw new Error(
        'PostgresSandboxInvestigationRepository.findByIdForUpdate() requires an active transaction.',
      );
    }
    const result = await this.executor.query<SandboxInvestigationDbRow>(
      `SELECT ${SELECT_SANDBOX_INVESTIGATION_COLUMNS}
       FROM sandbox_investigations
       WHERE id = $1
       FOR UPDATE`,
      [id],
    );

    return result.rows[0] ? mapRowToSandboxInvestigation(result.rows[0]) : null;
  }

  public async claimForAnalysis(
    id: string,
    updatedAt: string,
    staleBeforeIso?: string,
  ): Promise<SandboxInvestigation | null> {
    const result = await this.executor.query<SandboxInvestigationDbRow>(
      `UPDATE sandbox_investigations
       SET status = 'running', updated_at = $2
       WHERE id = $1
         AND (
           status <> 'running'
           OR ($3::timestamptz IS NOT NULL AND updated_at <= $3::timestamptz)
         )
       RETURNING ${SELECT_SANDBOX_INVESTIGATION_COLUMNS}`,
      [id, updatedAt, staleBeforeIso ?? null],
    );

    return result.rows[0] ? mapRowToSandboxInvestigation(result.rows[0]) : null;
  }

  public async renewAnalysisLease(
    id: string,
    expectedUpdatedAt: string,
    nextUpdatedAt: string,
  ): Promise<SandboxInvestigation | null> {
    const result = await this.executor.query<SandboxInvestigationDbRow>(
      `UPDATE sandbox_investigations
       SET updated_at = $3::timestamptz
       WHERE id = $1
         AND status = 'running'
         AND updated_at = $2::timestamptz
       RETURNING ${SELECT_SANDBOX_INVESTIGATION_COLUMNS}`,
      [id, expectedUpdatedAt, nextUpdatedAt],
    );

    return result.rows[0] ? mapRowToSandboxInvestigation(result.rows[0]) : null;
  }

  public async findByNormalizedUrl(
    normalizedUrl: string,
  ): Promise<SandboxInvestigation | null> {
    const result = await this.executor.query<SandboxInvestigationDbRow>(
      `SELECT ${SELECT_SANDBOX_INVESTIGATION_COLUMNS}
       FROM sandbox_investigations
       WHERE LOWER(normalized_url) = LOWER($1)
         AND status <> 'failed'
       ORDER BY updated_at DESC, id DESC
       LIMIT 1`,
      [normalizedUrl.trim()],
    );

    return result.rows[0] ? mapRowToSandboxInvestigation(result.rows[0]) : null;
  }

  public async create(
    investigation: SandboxInvestigation,
  ): Promise<SandboxInvestigation> {
    const inserted = await this.executor.query<SandboxInvestigationDbRow>(
      `INSERT INTO sandbox_investigations (
        id,
        normalized_url,
        hostname,
        scheme,
        port,
        target,
        status,
        verdict,
        created_at,
        updated_at,
        completed_at,
        created_by_analyst_id,
        created_by_analyst_name,
        origin,
        is_simulated,
        inspection_mode,
        modules,
        findings,
        evidence,
        provider_results,
        risk_assessment,
        ai_analysis,
        report,
        linked_incident_id,
        linked_event_ids,
        linked_indicator_ids,
        notes
      ) VALUES (
        $1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11,
        $12, $13, $14, $15, $16,
        $17::jsonb, $18::jsonb, $19::jsonb, $20::jsonb,
        $21::jsonb, $22::jsonb, $23::jsonb,
        $24, $25::text[], $26::text[], $27::jsonb
      )
      RETURNING ${SELECT_SANDBOX_INVESTIGATION_COLUMNS}`,
      [
        investigation.id,
        investigation.target.normalizedUrl,
        investigation.target.hostname,
        investigation.target.scheme,
        investigation.target.port,
        JSON.stringify(investigation.target),
        investigation.status,
        investigation.verdict,
        investigation.createdAt,
        investigation.updatedAt,
        investigation.completedAt ?? null,
        investigation.createdByAnalystId,
        investigation.createdByAnalystName,
        investigation.origin,
        investigation.isSimulated,
        investigation.inspectionMode,
        JSON.stringify(investigation.modules),
        JSON.stringify(investigation.findings),
        JSON.stringify(investigation.evidence),
        JSON.stringify(investigation.providerResults),
        investigation.riskAssessment ? JSON.stringify(investigation.riskAssessment) : null,
        investigation.aiAnalysis ? JSON.stringify(investigation.aiAnalysis) : null,
        investigation.report ? JSON.stringify(investigation.report) : null,
        investigation.linkedIncidentId ?? null,
        investigation.linkedEventIds,
        investigation.linkedIndicatorIds,
        JSON.stringify(investigation.notes),
      ],
    );

    if (!inserted.rows[0]) {
      throw new Error(`Failed to persist sandbox investigation "${investigation.id}".`);
    }

    return mapRowToSandboxInvestigation(inserted.rows[0]);
  }

  public async update(
    id: string,
    patch: Partial<SandboxInvestigation>,
  ): Promise<SandboxInvestigation | null> {
    const sets: string[] = [];
    const values: unknown[] = [];

    const pushSet = (columnSql: string, value: unknown, cast = ''): void => {
      values.push(value);
      sets.push(`${columnSql} = $${values.length}${cast}`);
    };

    if (patch.target !== undefined) {
      pushSet('normalized_url', patch.target.normalizedUrl);
      pushSet('hostname', patch.target.hostname);
      pushSet('scheme', patch.target.scheme);
      pushSet('port', patch.target.port);
      pushSet('target', JSON.stringify(patch.target), '::jsonb');
    }
    if (patch.status !== undefined) pushSet('status', patch.status);
    if (patch.verdict !== undefined) pushSet('verdict', patch.verdict);
    if (patch.createdAt !== undefined) pushSet('created_at', patch.createdAt);
    if (patch.updatedAt !== undefined) pushSet('updated_at', patch.updatedAt);
    if ('completedAt' in patch) pushSet('completed_at', patch.completedAt ?? null);
    if (patch.createdByAnalystId !== undefined) {
      pushSet('created_by_analyst_id', patch.createdByAnalystId);
    }
    if (patch.createdByAnalystName !== undefined) {
      pushSet('created_by_analyst_name', patch.createdByAnalystName);
    }
    if (patch.origin !== undefined) pushSet('origin', patch.origin);
    if (patch.isSimulated !== undefined) pushSet('is_simulated', patch.isSimulated);
    if (patch.inspectionMode !== undefined) {
      pushSet('inspection_mode', patch.inspectionMode);
    }
    if (patch.modules !== undefined) {
      pushSet('modules', JSON.stringify(patch.modules), '::jsonb');
    }
    if (patch.findings !== undefined) {
      pushSet('findings', JSON.stringify(patch.findings), '::jsonb');
    }
    if (patch.evidence !== undefined) {
      pushSet('evidence', JSON.stringify(patch.evidence), '::jsonb');
    }
    if (patch.providerResults !== undefined) {
      pushSet('provider_results', JSON.stringify(patch.providerResults), '::jsonb');
    }
    if ('riskAssessment' in patch) {
      pushSet(
        'risk_assessment',
        patch.riskAssessment ? JSON.stringify(patch.riskAssessment) : null,
        '::jsonb',
      );
    }
    if ('aiAnalysis' in patch) {
      pushSet(
        'ai_analysis',
        patch.aiAnalysis ? JSON.stringify(patch.aiAnalysis) : null,
        '::jsonb',
      );
    }
    if ('report' in patch) {
      pushSet('report', patch.report ? JSON.stringify(patch.report) : null, '::jsonb');
    }
    if ('linkedIncidentId' in patch) {
      pushSet('linked_incident_id', patch.linkedIncidentId ?? null);
    }
    if (patch.linkedEventIds !== undefined) {
      pushSet('linked_event_ids', patch.linkedEventIds, '::text[]');
    }
    if (patch.linkedIndicatorIds !== undefined) {
      pushSet('linked_indicator_ids', patch.linkedIndicatorIds, '::text[]');
    }
    if (patch.notes !== undefined) {
      pushSet('notes', JSON.stringify(patch.notes), '::jsonb');
    }

    if (sets.length === 0) {
      return this.findById(id);
    }

    values.push(id);
    const result = await this.executor.query<SandboxInvestigationDbRow>(
      `UPDATE sandbox_investigations
       SET ${sets.join(', ')}
       WHERE id = $${values.length}
       RETURNING ${SELECT_SANDBOX_INVESTIGATION_COLUMNS}`,
      values,
    );

    return result.rows[0] ? mapRowToSandboxInvestigation(result.rows[0]) : null;
  }
}
