import type {
  DetectionAlertStatus,
  DetectionRuleThresholdConfig,
} from '../../../src/shared/types/security.ts';
import type { SqlQueryExecutor } from '../../db/client.ts';
import type {
  DetectionAlertOverrideRecord,
  DetectionConfigSnapshot,
  DetectionRuleConfigRecord,
  IDetectionConfigRepository,
} from '../interfaces.ts';

interface DetectionRuleConfigDbRow {
  rule_id: string;
  enabled: boolean | null;
  threshold_config: unknown;
  updated_at: Date | string;
}

interface DetectionAlertOverrideDbRow {
  detection_id: string;
  status: DetectionAlertStatus | null;
  linked_incident_id: string | null;
  updated_at: Date | string;
}

const SELECT_RULE_CONFIG_COLUMNS = 'rule_id, enabled, threshold_config, updated_at';
const SELECT_ALERT_OVERRIDE_COLUMNS = 'detection_id, status, linked_incident_id, updated_at';

function toIsoTimestamp(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

function parseThresholdConfig(value: unknown): DetectionRuleThresholdConfig | undefined {
  if (value === null || value === undefined) {
    return undefined;
  }
  const parsed: unknown = typeof value === 'string' ? JSON.parse(value) : value;
  if (
    typeof parsed !== 'object' ||
    parsed === null ||
    typeof (parsed as Record<string, unknown>).minCount !== 'number' ||
    typeof (parsed as Record<string, unknown>).windowMinutes !== 'number'
  ) {
    throw new Error('Invalid JSONB threshold_config in detection_rule_configs.');
  }
  return {
    minCount: (parsed as DetectionRuleThresholdConfig).minCount,
    windowMinutes: (parsed as DetectionRuleThresholdConfig).windowMinutes,
  };
}

function mapRowToRuleConfig(row: DetectionRuleConfigDbRow): DetectionRuleConfigRecord {
  const record: DetectionRuleConfigRecord = {
    ruleId: row.rule_id,
    updatedAt: toIsoTimestamp(row.updated_at),
  };

  if (row.enabled !== null && row.enabled !== undefined) {
    record.enabled = Boolean(row.enabled);
  }

  const thresholdConfig = parseThresholdConfig(row.threshold_config);
  if (thresholdConfig) {
    record.thresholdConfig = thresholdConfig;
  }

  return record;
}

function mapRowToAlertOverride(row: DetectionAlertOverrideDbRow): DetectionAlertOverrideRecord {
  const record: DetectionAlertOverrideRecord = {
    detectionId: row.detection_id,
    updatedAt: toIsoTimestamp(row.updated_at),
  };

  if (row.status !== null && row.status !== undefined) {
    record.status = row.status;
  }

  if (row.linked_incident_id !== null && row.linked_incident_id !== undefined) {
    record.linkedIncidentId = row.linked_incident_id;
  }

  return record;
}

/**
 * PostgreSQL adapter for detection_rule_configs and detection_alert_overrides
 * implementing IDetectionConfigRepository.
 *
 * Uses atomic field-scoped INSERT ... ON CONFLICT (...) DO UPDATE statements
 * so concurrent partial updates (e.g., enabled vs. threshold_config, or status
 * vs. linked_incident_id) never overwrite or null out unrelated columns.
 *
 * Note: detection_alert_overrides.linked_incident_id enforces a strict FK to
 * incidents(id) ON DELETE RESTRICT. Any FK violation (23503) propagates
 * unaltered.
 */
export class PostgresDetectionConfigRepository implements IDetectionConfigRepository {
  constructor(private readonly executor: SqlQueryExecutor) {}

  public async getSnapshot(): Promise<DetectionConfigSnapshot> {
    const ruleResult = await this.executor.query<DetectionRuleConfigDbRow>(
      `SELECT ${SELECT_RULE_CONFIG_COLUMNS}
       FROM detection_rule_configs
       ORDER BY rule_id ASC`,
    );
    const overrideResult = await this.executor.query<DetectionAlertOverrideDbRow>(
      `SELECT ${SELECT_ALERT_OVERRIDE_COLUMNS}
       FROM detection_alert_overrides
       ORDER BY detection_id ASC`,
    );

    return {
      ruleConfigs: ruleResult.rows.map(mapRowToRuleConfig),
      alertOverrides: overrideResult.rows.map(mapRowToAlertOverride),
    };
  }

  public async getRuleConfig(ruleId: string): Promise<DetectionRuleConfigRecord | null> {
    const result = await this.executor.query<DetectionRuleConfigDbRow>(
      `SELECT ${SELECT_RULE_CONFIG_COLUMNS}
       FROM detection_rule_configs
       WHERE rule_id = $1
       LIMIT 1`,
      [ruleId],
    );

    return result.rows[0] ? mapRowToRuleConfig(result.rows[0]) : null;
  }

  public async upsertRuleEnabled(
    ruleId: string,
    enabled: boolean,
  ): Promise<DetectionRuleConfigRecord> {
    const result = await this.executor.query<DetectionRuleConfigDbRow>(
      `INSERT INTO detection_rule_configs (rule_id, enabled, updated_at)
       VALUES ($1, $2, NOW())
       ON CONFLICT (rule_id) DO UPDATE
         SET enabled = EXCLUDED.enabled,
             updated_at = NOW()
       RETURNING ${SELECT_RULE_CONFIG_COLUMNS}`,
      [ruleId, enabled],
    );

    if (!result.rows[0]) {
      throw new Error(`Failed to upsert enabled state for detection rule "${ruleId}".`);
    }

    return mapRowToRuleConfig(result.rows[0]);
  }

  public async upsertRuleThreshold(
    ruleId: string,
    thresholdConfig: DetectionRuleThresholdConfig,
  ): Promise<DetectionRuleConfigRecord> {
    const payload = JSON.stringify({
      minCount: thresholdConfig.minCount,
      windowMinutes: thresholdConfig.windowMinutes,
    });

    const result = await this.executor.query<DetectionRuleConfigDbRow>(
      `INSERT INTO detection_rule_configs (rule_id, threshold_config, updated_at)
       VALUES ($1, $2::jsonb, NOW())
       ON CONFLICT (rule_id) DO UPDATE
         SET threshold_config = EXCLUDED.threshold_config,
             updated_at = NOW()
       RETURNING ${SELECT_RULE_CONFIG_COLUMNS}`,
      [ruleId, payload],
    );

    if (!result.rows[0]) {
      throw new Error(`Failed to upsert threshold config for detection rule "${ruleId}".`);
    }

    return mapRowToRuleConfig(result.rows[0]);
  }

  public async getAlertOverride(detectionId: string): Promise<DetectionAlertOverrideRecord | null> {
    const result = await this.executor.query<DetectionAlertOverrideDbRow>(
      `SELECT ${SELECT_ALERT_OVERRIDE_COLUMNS}
       FROM detection_alert_overrides
       WHERE detection_id = $1
       LIMIT 1`,
      [detectionId],
    );

    return result.rows[0] ? mapRowToAlertOverride(result.rows[0]) : null;
  }

  public async upsertAlertStatus(
    detectionId: string,
    status: DetectionAlertStatus,
  ): Promise<DetectionAlertOverrideRecord> {
    const result = await this.executor.query<DetectionAlertOverrideDbRow>(
      `INSERT INTO detection_alert_overrides (detection_id, status, updated_at)
       VALUES ($1, $2, NOW())
       ON CONFLICT (detection_id) DO UPDATE
         SET status = EXCLUDED.status,
             updated_at = NOW()
       RETURNING ${SELECT_ALERT_OVERRIDE_COLUMNS}`,
      [detectionId, status],
    );

    if (!result.rows[0]) {
      throw new Error(`Failed to upsert status override for detection alert "${detectionId}".`);
    }

    return mapRowToAlertOverride(result.rows[0]);
  }

  public async upsertAlertIncidentLink(
    detectionId: string,
    linkedIncidentId: string,
  ): Promise<DetectionAlertOverrideRecord> {
    const result = await this.executor.query<DetectionAlertOverrideDbRow>(
      `INSERT INTO detection_alert_overrides (detection_id, linked_incident_id, updated_at)
       VALUES ($1, $2, NOW())
       ON CONFLICT (detection_id) DO UPDATE
         SET linked_incident_id = EXCLUDED.linked_incident_id,
             updated_at = NOW()
       RETURNING ${SELECT_ALERT_OVERRIDE_COLUMNS}`,
      [detectionId, linkedIncidentId],
    );

    if (!result.rows[0]) {
      throw new Error(`Failed to upsert incident link for detection alert "${detectionId}".`);
    }

    return mapRowToAlertOverride(result.rows[0]);
  }
}
