import type {
  IndicatorAnalystComment,
  IndicatorHistoryEntry,
  IndicatorSourceEvidence,
  ThreatIndicator,
  ThreatIndicatorType,
} from '../../../src/shared/types/security.ts';
import type { SqlQueryExecutor } from '../../db/client.ts';
import type { IndicatorQueryFilter, IThreatIndicatorRepository } from '../interfaces.ts';

interface ThreatIndicatorDbRow {
  id: string;
  type: ThreatIndicatorType;
  value: string;
  origin: ThreatIndicator['origin'];
  is_simulated: boolean;
  reputation: ThreatIndicator['reputation'];
  reputation_score: number | string | null;
  reputation_rationale: string;
  confidence: number | string;
  severity: ThreatIndicator['severity'];
  description: string;
  threat_actor: string | null;
  campaign: string | null;
  malware_family: string | null;
  first_seen: Date | string;
  last_seen: Date | string;
  tags: string[] | null;
  source_feed: string;
  active: boolean;
  reviewed: boolean;
  reviewed_by_analyst_id: string | null;
  reviewed_by_analyst_name: string | null;
  reviewed_at: Date | string | null;
}

interface IndicatorSourceEvidenceDbRow {
  id: string;
  indicator_id: string;
  source_name: string;
  provider_id: IndicatorSourceEvidence['providerId'] | null;
  origin: IndicatorSourceEvidence['origin'];
  is_simulated: boolean;
  reputation: IndicatorSourceEvidence['reputation'];
  reputation_score: number | string | null;
  confidence: number | string;
  retrieved_at: Date | string;
  summary: string;
  metadata: unknown;
}

interface IndicatorCommentDbRow {
  id: string;
  indicator_id: string;
  author_id: string;
  author_name: string;
  created_at: Date | string;
  comment: string;
}

interface IndicatorHistoryDbRow {
  id: string;
  indicator_id: string;
  event_timestamp: Date | string;
  actor_id: string;
  actor_name: string;
  action_type: IndicatorHistoryEntry['actionType'];
  summary: string;
}

const SELECT_INDICATOR_COLUMNS = `
  id,
  type,
  value,
  origin,
  is_simulated,
  reputation,
  reputation_score,
  reputation_rationale,
  confidence,
  severity,
  description,
  threat_actor,
  campaign,
  malware_family,
  first_seen,
  last_seen,
  tags,
  source_feed,
  active,
  reviewed,
  reviewed_by_analyst_id,
  reviewed_by_analyst_name,
  reviewed_at
`.trim();

const SELECT_EVIDENCE_COLUMNS = `
  id,
  indicator_id,
  source_name,
  provider_id,
  origin,
  is_simulated,
  reputation,
  reputation_score,
  confidence,
  retrieved_at,
  summary,
  metadata
`.trim();

const SELECT_COMMENT_COLUMNS = `
  id,
  indicator_id,
  author_id,
  author_name,
  created_at,
  comment
`.trim();

const SELECT_HISTORY_COLUMNS = `
  id,
  indicator_id,
  event_timestamp,
  actor_id,
  actor_name,
  action_type,
  summary
`.trim();

function escapeLikePattern(value: string): string {
  return value.replace(/[\\%_]/g, '\\$&');
}

function toIsoTimestamp(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

function normalizeTypeGroup(type: ThreatIndicatorType): string {
  return type === 'ip' || type === 'ipv4' || type === 'ipv6' ? 'ip' : type;
}

function parseMetadataObject(
  value: unknown,
): Record<string, string | number | boolean> | undefined {
  if (value === null || value === undefined) {
    return undefined;
  }
  const parsed: unknown = typeof value === 'string' ? JSON.parse(value) : value;
  if (typeof parsed !== 'object' || parsed === null || Array.isArray(parsed)) {
    throw new Error('Invalid JSONB metadata object in indicator_source_evidence.');
  }
  return structuredClone(parsed) as Record<string, string | number | boolean>;
}

function mapSourceEvidenceRow(row: IndicatorSourceEvidenceDbRow): IndicatorSourceEvidence {
  const item: IndicatorSourceEvidence = {
    id: row.id,
    sourceName: row.source_name,
    origin: row.origin,
    isSimulated: Boolean(row.is_simulated),
    reputation: row.reputation,
    reputationScore:
      row.reputation_score === null || row.reputation_score === undefined
        ? null
        : Number(row.reputation_score),
    confidence: Number(row.confidence),
    retrievedAt: toIsoTimestamp(row.retrieved_at),
    summary: row.summary,
  };
  if (row.provider_id !== null && row.provider_id !== undefined) {
    item.providerId = row.provider_id;
  }
  const metadata = parseMetadataObject(row.metadata);
  if (metadata !== undefined) {
    item.metadata = metadata;
  }
  return item;
}

function mapCommentRow(row: IndicatorCommentDbRow): IndicatorAnalystComment {
  return {
    id: row.id,
    indicatorId: row.indicator_id,
    authorId: row.author_id,
    authorName: row.author_name,
    createdAt: toIsoTimestamp(row.created_at),
    comment: row.comment,
  };
}

function mapHistoryRow(row: IndicatorHistoryDbRow): IndicatorHistoryEntry {
  return {
    id: row.id,
    timestamp: toIsoTimestamp(row.event_timestamp),
    actorId: row.actor_id,
    actorName: row.actor_name,
    actionType: row.action_type,
    summary: row.summary,
  };
}

/**
 * PostgreSQL adapter for threat indicators and strictly append-only child tables
 * (indicator_source_evidence, indicator_comments, indicator_history) implementing
 * IThreatIndicatorRepository.
 *
 * Key guarantees:
 * - Zero N+1 hydration via 3 sequential batched child queries (never overlaps
 *   queries on a single transactional PoolClient).
 * - Never writes STORED generated columns (normalized_type_group, normalized_value).
 * - Preserves IP-family normalization across 'ip', 'ipv4', and 'ipv6' matching
 *   uq_threat_indicators_normalized.
 * - Strictly append-only for child tables (SELECT/INSERT only; no UPDATE/DELETE
 *   and no silent ON CONFLICT DO NOTHING).
 * - No DELETE or TRUNCATE statements on any table (querytel_app least-privilege).
 */
export class PostgresThreatIndicatorRepository implements IThreatIndicatorRepository {
  constructor(
    private readonly executor: SqlQueryExecutor,
    private readonly inTransaction = false,
  ) {}

  public async findAll(filter?: IndicatorQueryFilter): Promise<ThreatIndicator[]> {
    const conditions: string[] = [];
    const values: unknown[] = [];

    if (filter?.origin) {
      values.push(filter.origin);
      conditions.push(`origin = $${values.length}`);
    }
    if (filter?.type) {
      if (filter.type === 'ip') {
        values.push('ip');
        conditions.push(`normalized_type_group = $${values.length}`);
      } else {
        values.push(filter.type);
        conditions.push(`type = $${values.length}`);
      }
    }
    if (filter?.reputation) {
      values.push(filter.reputation);
      conditions.push(`reputation = $${values.length}`);
    }
    if (filter?.severity) {
      values.push(filter.severity);
      conditions.push(`severity = $${values.length}`);
    }
    if (filter?.sourceFeed) {
      values.push(filter.sourceFeed);
      conditions.push(`source_feed = $${values.length}`);
    }
    if (typeof filter?.reviewed === 'boolean') {
      values.push(filter.reviewed);
      conditions.push(`reviewed = $${values.length}`);
    }
    if (typeof filter?.active === 'boolean') {
      values.push(filter.active);
      conditions.push(`active = $${values.length}`);
    }
    if (filter?.search && filter.search.trim()) {
      values.push(`%${escapeLikePattern(filter.search.trim())}%`);
      const p = `$${values.length}`;
      conditions.push(
        `(id ILIKE ${p} ESCAPE '\\' OR value ILIKE ${p} ESCAPE '\\' OR description ILIKE ${p} ESCAPE '\\' OR COALESCE(threat_actor, '') ILIKE ${p} ESCAPE '\\' OR COALESCE(campaign, '') ILIKE ${p} ESCAPE '\\' OR COALESCE(malware_family, '') ILIKE ${p} ESCAPE '\\' OR source_feed ILIKE ${p} ESCAPE '\\' OR array_to_string(tags, ' ') ILIKE ${p} ESCAPE '\\')`,
      );
    }

    const whereSql = conditions.length > 0 ? `WHERE ${conditions.join(' AND ')}` : '';
    const result = await this.executor.query<ThreatIndicatorDbRow>(
      `SELECT ${SELECT_INDICATOR_COLUMNS}
       FROM threat_indicators
       ${whereSql}
       ORDER BY last_seen DESC, id DESC`.trim(),
      values,
    );

    return this.hydrateIndicators(result.rows);
  }

  public async findById(id: string): Promise<ThreatIndicator | null> {
    const result = await this.executor.query<ThreatIndicatorDbRow>(
      `SELECT ${SELECT_INDICATOR_COLUMNS}
       FROM threat_indicators
       WHERE id = $1
       LIMIT 1`,
      [id],
    );
    if (!result.rows[0]) {
      return null;
    }
    const hydrated = await this.hydrateIndicators(result.rows);
    return hydrated[0] ?? null;
  }

  public async findByIdForUpdate(id: string): Promise<ThreatIndicator | null> {
    if (!this.inTransaction) {
      throw new Error(
        'PostgresThreatIndicatorRepository.findByIdForUpdate() requires an active transaction.',
      );
    }
    const result = await this.executor.query<ThreatIndicatorDbRow>(
      `SELECT ${SELECT_INDICATOR_COLUMNS}
       FROM threat_indicators
       WHERE id = $1
       FOR UPDATE`,
      [id],
    );
    if (!result.rows[0]) {
      return null;
    }
    const hydrated = await this.hydrateIndicators(result.rows);
    return hydrated[0] ?? null;
  }

  public async findByNormalizedValue(
    type: ThreatIndicatorType,
    value: string,
  ): Promise<ThreatIndicator | null> {
    const result = await this.executor.query<ThreatIndicatorDbRow>(
      `SELECT ${SELECT_INDICATOR_COLUMNS}
       FROM threat_indicators
       WHERE normalized_type_group = $1
         AND normalized_value = $2
       LIMIT 1`,
      [normalizeTypeGroup(type), value.trim().toLowerCase()],
    );
    if (!result.rows[0]) {
      return null;
    }
    const hydrated = await this.hydrateIndicators(result.rows);
    return hydrated[0] ?? null;
  }

  public async create(indicator: ThreatIndicator): Promise<ThreatIndicator> {
    for (const comment of indicator.comments) {
      if (comment.indicatorId !== indicator.id) {
        throw new Error(
          `Indicator comment "${comment.id}" indicatorId "${comment.indicatorId}" does not match indicator "${indicator.id}".`,
        );
      }
    }

    const inserted = await this.executor.query<ThreatIndicatorDbRow>(
      `INSERT INTO threat_indicators (
        id,
        type,
        value,
        origin,
        is_simulated,
        reputation,
        reputation_score,
        reputation_rationale,
        confidence,
        severity,
        description,
        threat_actor,
        campaign,
        malware_family,
        first_seen,
        last_seen,
        tags,
        source_feed,
        active,
        reviewed,
        reviewed_by_analyst_id,
        reviewed_by_analyst_name,
        reviewed_at
      ) VALUES (
        $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
        $12, $13, $14, $15, $16, $17::text[], $18, $19, $20, $21, $22, $23
      )
      RETURNING ${SELECT_INDICATOR_COLUMNS}`,
      [
        indicator.id,
        indicator.type,
        indicator.value,
        indicator.origin,
        indicator.isSimulated,
        indicator.reputation,
        indicator.reputationScore ?? null,
        indicator.reputationRationale,
        indicator.confidence,
        indicator.severity,
        indicator.description,
        indicator.threatActor ?? null,
        indicator.campaign ?? null,
        indicator.malwareFamily ?? null,
        indicator.firstSeen,
        indicator.lastSeen,
        indicator.tags,
        indicator.sourceFeed,
        indicator.active,
        indicator.reviewed,
        indicator.reviewedByAnalystId ?? null,
        indicator.reviewedByAnalystName ?? null,
        indicator.reviewedAt ?? null,
      ],
    );

    if (!inserted.rows[0]) {
      throw new Error(`Failed to persist threat indicator "${indicator.id}".`);
    }

    for (const evidence of indicator.sourceEvidence) {
      await this.insertSourceEvidence(indicator.id, evidence);
    }
    for (const comment of indicator.comments) {
      await this.insertComment(indicator.id, comment);
    }
    for (const entry of indicator.history) {
      await this.insertHistoryEntry(indicator.id, entry);
    }

    const hydrated = await this.hydrateIndicators(inserted.rows);
    return hydrated[0];
  }

  public async update(
    id: string,
    patch: Partial<ThreatIndicator>,
  ): Promise<ThreatIndicator | null> {
    const existing = await this.findById(id);
    if (!existing) {
      return null;
    }

    if (patch.comments) {
      for (const comment of patch.comments) {
        if (comment.indicatorId !== existing.id) {
          throw new Error(
            `Indicator comment "${comment.id}" indicatorId "${comment.indicatorId}" does not match indicator "${existing.id}".`,
          );
        }
      }
    }

    const sets: string[] = [];
    const values: unknown[] = [];

    const pushSet = (columnSql: string, value: unknown, cast = ''): void => {
      values.push(value);
      sets.push(`${columnSql} = $${values.length}${cast}`);
    };

    if (patch.type !== undefined) pushSet('type', patch.type);
    if (patch.value !== undefined) pushSet('value', patch.value);
    if (patch.origin !== undefined) pushSet('origin', patch.origin);
    if (patch.isSimulated !== undefined) pushSet('is_simulated', patch.isSimulated);
    if (patch.reputation !== undefined) pushSet('reputation', patch.reputation);
    if ('reputationScore' in patch) {
      pushSet('reputation_score', patch.reputationScore ?? null);
    }
    if (patch.reputationRationale !== undefined) {
      pushSet('reputation_rationale', patch.reputationRationale);
    }
    if (patch.confidence !== undefined) pushSet('confidence', patch.confidence);
    if (patch.severity !== undefined) pushSet('severity', patch.severity);
    if (patch.description !== undefined) pushSet('description', patch.description);
    if ('threatActor' in patch) pushSet('threat_actor', patch.threatActor ?? null);
    if ('campaign' in patch) pushSet('campaign', patch.campaign ?? null);
    if ('malwareFamily' in patch) pushSet('malware_family', patch.malwareFamily ?? null);
    if (patch.firstSeen !== undefined) pushSet('first_seen', patch.firstSeen);
    if (patch.lastSeen !== undefined) pushSet('last_seen', patch.lastSeen);
    if (patch.tags !== undefined) pushSet('tags', patch.tags, '::text[]');
    if (patch.sourceFeed !== undefined) pushSet('source_feed', patch.sourceFeed);
    if (patch.active !== undefined) pushSet('active', patch.active);
    if (patch.reviewed !== undefined) pushSet('reviewed', patch.reviewed);
    if ('reviewedByAnalystId' in patch) {
      pushSet('reviewed_by_analyst_id', patch.reviewedByAnalystId ?? null);
    }
    if ('reviewedByAnalystName' in patch) {
      pushSet('reviewed_by_analyst_name', patch.reviewedByAnalystName ?? null);
    }
    if ('reviewedAt' in patch) pushSet('reviewed_at', patch.reviewedAt ?? null);

    if (sets.length > 0) {
      values.push(id);
      await this.executor.query(
        `UPDATE threat_indicators
         SET ${sets.join(', ')}
         WHERE id = $${values.length}`,
        values,
      );
    }

    // Append-only child inserts: diff strictly by ID (handles prepended or appended arrays).
    if (patch.sourceEvidence) {
      const existingEvidenceIds = new Set(existing.sourceEvidence.map((e) => e.id));
      for (const evidence of patch.sourceEvidence) {
        if (!existingEvidenceIds.has(evidence.id)) {
          await this.insertSourceEvidence(existing.id, evidence);
          existingEvidenceIds.add(evidence.id);
        }
      }
    }

    if (patch.comments) {
      const existingCommentIds = new Set(existing.comments.map((c) => c.id));
      for (const comment of patch.comments) {
        if (!existingCommentIds.has(comment.id)) {
          await this.insertComment(existing.id, comment);
          existingCommentIds.add(comment.id);
        }
      }
    }

    if (patch.history) {
      const existingHistoryIds = new Set(existing.history.map((h) => h.id));
      for (const entry of patch.history) {
        if (!existingHistoryIds.has(entry.id)) {
          await this.insertHistoryEntry(existing.id, entry);
          existingHistoryIds.add(entry.id);
        }
      }
    }

    return this.findById(id);
  }

  private async hydrateIndicators(rows: ThreatIndicatorDbRow[]): Promise<ThreatIndicator[]> {
    if (rows.length === 0) {
      return [];
    }

    const indicatorIds = rows.map((r) => r.id);

    // Sequential batched child queries prevent overlapping calls on a single transactional PoolClient.
    const evidenceResult = await this.executor.query<IndicatorSourceEvidenceDbRow>(
      `SELECT ${SELECT_EVIDENCE_COLUMNS}
       FROM indicator_source_evidence
       WHERE indicator_id = ANY($1::text[])
       ORDER BY retrieved_at DESC, id DESC`,
      [indicatorIds],
    );
    const commentsResult = await this.executor.query<IndicatorCommentDbRow>(
      `SELECT ${SELECT_COMMENT_COLUMNS}
       FROM indicator_comments
       WHERE indicator_id = ANY($1::text[])
       ORDER BY created_at DESC, id DESC`,
      [indicatorIds],
    );
    const historyResult = await this.executor.query<IndicatorHistoryDbRow>(
      `SELECT ${SELECT_HISTORY_COLUMNS}
       FROM indicator_history
       WHERE indicator_id = ANY($1::text[])
       ORDER BY event_timestamp ASC, created_seq ASC`,
      [indicatorIds],
    );

    const evidenceByIndicator = new Map<string, IndicatorSourceEvidence[]>();
    for (const row of evidenceResult.rows) {
      const list = evidenceByIndicator.get(row.indicator_id) ?? [];
      list.push(mapSourceEvidenceRow(row));
      evidenceByIndicator.set(row.indicator_id, list);
    }

    const commentsByIndicator = new Map<string, IndicatorAnalystComment[]>();
    for (const row of commentsResult.rows) {
      const list = commentsByIndicator.get(row.indicator_id) ?? [];
      list.push(mapCommentRow(row));
      commentsByIndicator.set(row.indicator_id, list);
    }

    const historyByIndicator = new Map<string, IndicatorHistoryEntry[]>();
    for (const row of historyResult.rows) {
      const list = historyByIndicator.get(row.indicator_id) ?? [];
      list.push(mapHistoryRow(row));
      historyByIndicator.set(row.indicator_id, list);
    }

    return rows.map((row) => ({
      id: row.id,
      type: row.type,
      value: row.value,
      origin: row.origin,
      isSimulated: Boolean(row.is_simulated),
      reputation: row.reputation,
      reputationScore:
        row.reputation_score === null || row.reputation_score === undefined
          ? null
          : Number(row.reputation_score),
      reputationRationale: row.reputation_rationale,
      confidence: Number(row.confidence),
      severity: row.severity,
      description: row.description,
      threatActor: row.threat_actor ?? null,
      campaign: row.campaign ?? null,
      malwareFamily: row.malware_family ?? null,
      firstSeen: toIsoTimestamp(row.first_seen),
      lastSeen: toIsoTimestamp(row.last_seen),
      tags: Array.isArray(row.tags) ? [...row.tags] : [],
      sourceFeed: row.source_feed,
      active: Boolean(row.active),
      reviewed: Boolean(row.reviewed),
      reviewedByAnalystId: row.reviewed_by_analyst_id ?? null,
      reviewedByAnalystName: row.reviewed_by_analyst_name ?? null,
      reviewedAt: row.reviewed_at ? toIsoTimestamp(row.reviewed_at) : null,
      sourceEvidence: evidenceByIndicator.get(row.id) ?? [],
      comments: commentsByIndicator.get(row.id) ?? [],
      history: historyByIndicator.get(row.id) ?? [],
    }));
  }

  private async insertSourceEvidence(
    indicatorId: string,
    evidence: IndicatorSourceEvidence,
  ): Promise<void> {
    await this.executor.query(
      `INSERT INTO indicator_source_evidence (
        id,
        indicator_id,
        source_name,
        provider_id,
        origin,
        is_simulated,
        reputation,
        reputation_score,
        confidence,
        retrieved_at,
        summary,
        metadata
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb)`,
      [
        evidence.id,
        indicatorId,
        evidence.sourceName,
        evidence.providerId ?? null,
        evidence.origin,
        evidence.isSimulated,
        evidence.reputation,
        evidence.reputationScore ?? null,
        evidence.confidence,
        evidence.retrievedAt,
        evidence.summary,
        evidence.metadata ? JSON.stringify(evidence.metadata) : null,
      ],
    );
  }

  private async insertComment(
    indicatorId: string,
    comment: IndicatorAnalystComment,
  ): Promise<void> {
    await this.executor.query(
      `INSERT INTO indicator_comments (
        id,
        indicator_id,
        author_id,
        author_name,
        created_at,
        comment
      ) VALUES ($1, $2, $3, $4, $5, $6)`,
      [
        comment.id,
        indicatorId,
        comment.authorId,
        comment.authorName,
        comment.createdAt,
        comment.comment,
      ],
    );
  }

  private async insertHistoryEntry(
    indicatorId: string,
    entry: IndicatorHistoryEntry,
  ): Promise<void> {
    await this.executor.query(
      `INSERT INTO indicator_history (
        id,
        indicator_id,
        event_timestamp,
        actor_id,
        actor_name,
        action_type,
        summary
      ) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        entry.id,
        indicatorId,
        entry.timestamp,
        entry.actorId,
        entry.actorName,
        entry.actionType,
        entry.summary,
      ],
    );
  }
}
