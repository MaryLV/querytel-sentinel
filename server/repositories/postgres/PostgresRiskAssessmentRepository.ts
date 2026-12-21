import type { RiskAssessment } from '../../../src/shared/types/security.ts';
import type { SqlQueryExecutor } from '../../db/client.ts';
import type { IRiskAssessmentRepository } from '../interfaces.ts';

interface RiskAssessmentDbRow {
  id: string;
  scope_name: string;
  asset_group: string;
  origin: RiskAssessment['origin'];
  is_simulated: boolean;
  assessed_at: Date | string;
  overall_score: number | string;
  risk_tier: RiskAssessment['riskTier'];
  open_findings_count: number | string;
  top_vectors: unknown;
  recommendations: unknown;
  trend_direction: RiskAssessment['trendDirection'];
}

const SELECT_RISK_ASSESSMENT_COLUMNS = `
  id,
  scope_name,
  asset_group,
  origin,
  is_simulated,
  assessed_at,
  overall_score,
  risk_tier,
  open_findings_count,
  top_vectors,
  recommendations,
  trend_direction
`.trim();

function toIsoTimestamp(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

function parseStringArrayJson(value: unknown, fieldName: string): string[] {
  const parsed: unknown = typeof value === 'string' ? JSON.parse(value) : value;
  if (!Array.isArray(parsed) || !parsed.every((item) => typeof item === 'string')) {
    throw new Error(`Invalid JSONB string array in risk_assessments.${fieldName}.`);
  }
  return [...parsed];
}

function mapRowToRiskAssessment(row: RiskAssessmentDbRow): RiskAssessment {
  return {
    id: row.id,
    scopeName: row.scope_name,
    assetGroup: row.asset_group,
    origin: row.origin,
    isSimulated: Boolean(row.is_simulated),
    assessedAt: toIsoTimestamp(row.assessed_at),
    overallScore: Number(row.overall_score),
    riskTier: row.risk_tier,
    openFindingsCount: Number(row.open_findings_count),
    topVectors: parseStringArrayJson(row.top_vectors, 'top_vectors'),
    recommendations: parseStringArrayJson(row.recommendations, 'recommendations'),
    trendDirection: row.trend_direction,
  };
}

/**
 * Read-only PostgreSQL adapter for risk_assessments implementing
 * IRiskAssessmentRepository. Preserves deterministic ordering and provenance.
 */
export class PostgresRiskAssessmentRepository implements IRiskAssessmentRepository {
  constructor(private readonly executor: SqlQueryExecutor) {}

  public async findAll(): Promise<RiskAssessment[]> {
    const result = await this.executor.query<RiskAssessmentDbRow>(
      `SELECT ${SELECT_RISK_ASSESSMENT_COLUMNS}
       FROM risk_assessments
       ORDER BY display_order ASC, id ASC`,
    );
    return result.rows.map(mapRowToRiskAssessment);
  }
}
