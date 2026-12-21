import type { SqlQueryExecutor } from '../../db/client.ts';
import type { IIdGenerator, IdSequenceScope } from '../interfaces.ts';

interface SequenceConfig {
  readonly sequenceName: string;
  readonly padWidth: number;
}

/**
 * Closed allowlist mapping every supported runtime ID scope to its dedicated
 * PostgreSQL sequence created in 0001_stage_7_3_core_persistence.sql.
 *
 * `dataset_import` uses 6-digit zero-padding (DS-IMP-000001 .. DS-IMP-999999)
 * so lexicographical tie-break ordering remains strictly newest-first.
 */
export const SEQUENCE_CONFIG_BY_SCOPE: Readonly<Record<IdSequenceScope, SequenceConfig>> =
  Object.freeze({
    incident: { sequenceName: 'seq_sentinel_incident', padWidth: 4 },
    investigation: { sequenceName: 'seq_sentinel_investigation', padWidth: 3 },
    audit: { sequenceName: 'seq_sentinel_audit', padWidth: 5 },
    notification: { sequenceName: 'seq_sentinel_notification', padWidth: 3 },
    note: { sequenceName: 'seq_sentinel_note', padWidth: 3 },
    task: { sequenceName: 'seq_sentinel_task', padWidth: 3 },
    timeline: { sequenceName: 'seq_sentinel_timeline', padWidth: 4 },
    indicator: { sequenceName: 'seq_sentinel_indicator', padWidth: 4 },
    indicator_comment: { sequenceName: 'seq_sentinel_indicator_comment', padWidth: 3 },
    indicator_history: { sequenceName: 'seq_sentinel_indicator_history', padWidth: 3 },
    indicator_source: { sequenceName: 'seq_sentinel_indicator_source', padWidth: 3 },
    report: { sequenceName: 'seq_sentinel_report', padWidth: 4 },
    dataset_import: { sequenceName: 'seq_sentinel_dataset_import', padWidth: 6 },
    sandbox_investigation: { sequenceName: 'seq_sentinel_sandbox_investigation', padWidth: 4 },
  });

const SAFE_PREFIX_PATTERN = /^[A-Za-z0-9_-]{1,32}$/;

/**
 * PostgreSQL sequence-backed collision-safe ID generator.
 * Uses `SELECT nextval($1)` so concurrent requests and multi-instance servers
 * never collide and IDs remain monotonic across restarts.
 */
export class PostgresIdGenerator implements IIdGenerator {
  constructor(private readonly executor: SqlQueryExecutor) {}

  public async nextId(scope: IdSequenceScope, prefix: string): Promise<string> {
    const config = SEQUENCE_CONFIG_BY_SCOPE[scope];
    if (!config) {
      throw new Error(`Unsupported ID sequence scope: "${String(scope)}".`);
    }

    if (!SAFE_PREFIX_PATTERN.test(prefix)) {
      throw new Error(`Invalid ID prefix format: "${prefix}".`);
    }

    const result = await this.executor.query<{ next_val: string | number }>(
      'SELECT nextval($1) AS next_val',
      [config.sequenceName],
    );

    const rawNextVal = result.rows[0]?.next_val;
    if (rawNextVal === undefined || rawNextVal === null) {
      throw new Error(`PostgreSQL sequence "${config.sequenceName}" returned no value.`);
    }

    const numericText = String(rawNextVal).trim();
    if (!/^\d+$/.test(numericText)) {
      throw new Error(
        `PostgreSQL sequence "${config.sequenceName}" returned non-numeric value "${numericText}".`,
      );
    }

    return `${prefix}${numericText.padStart(config.padWidth, '0')}`;
  }
}
