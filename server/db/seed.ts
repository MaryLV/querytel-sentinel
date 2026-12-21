import { PUBLIC_DATASET_CATALOG } from '../ingestion/types.ts';
import {
  SIMULATED_ANALYSTS,
  SIMULATED_AUDIT_LOGS,
  SIMULATED_EVENTS,
  SIMULATED_INCIDENTS,
  SIMULATED_INDICATORS,
  SIMULATED_INVESTIGATIONS,
  SIMULATED_NOTIFICATIONS,
  SIMULATED_RISK_ASSESSMENTS,
  SIMULATED_SANDBOX_INVESTIGATIONS,
  SIMULATED_SANDBOX_SCANS,
} from '../repositories/simulated/seedData.ts';
import type { SqlConnectionPool } from './client.ts';

export interface SeedBaselineResult {
  // Stage 7.3 core tables
  catalogInserted: number;
  catalogSkipped: number;
  eventsInserted: number;
  eventsSkipped: number;
  auditLogsInserted: number;
  auditLogsSkipped: number;
  // Stage 7.4A operational tables
  analystsInserted: number;
  analystsSkipped: number;
  riskAssessmentsInserted: number;
  riskAssessmentsSkipped: number;
  indicatorsInserted: number;
  indicatorsSkipped: number;
  indicatorSourceEvidenceInserted: number;
  indicatorSourceEvidenceSkipped: number;
  indicatorCommentsInserted: number;
  indicatorCommentsSkipped: number;
  indicatorHistoryInserted: number;
  indicatorHistorySkipped: number;
  incidentsInserted: number;
  incidentsSkipped: number;
  investigationsInserted: number;
  investigationsSkipped: number;
  investigationNotesInserted: number;
  investigationNotesSkipped: number;
  investigationTasksInserted: number;
  investigationTasksSkipped: number;
  investigationTimelineInserted: number;
  investigationTimelineSkipped: number;
  investigationWorkflowStepsInserted: number;
  investigationWorkflowStepsSkipped: number;
  notificationsInserted: number;
  notificationsSkipped: number;
  sandboxScansInserted: number;
  sandboxScansSkipped: number;
  sandboxInvestigationsInserted: number;
  sandboxInvestigationsSkipped: number;
}

/**
 * Deterministic 2-int4 PostgreSQL advisory lock key scoped to Stage 7.4A baseline
 * seeding. Released automatically on COMMIT or ROLLBACK (safe with PgBouncer
 * transaction pooling such as Neon `-pooler` endpoints).
 */
export const SENTINEL_SEED_ADVISORY_LOCK_KEYS = [0x5154534c, 0x0000740a] as const;

const ANALYST_SEED_INSERT_SQL = `INSERT INTO analysts (
  id,
  display_order,
  name,
  email,
  title,
  role,
  shift,
  status,
  avatar_url,
  active_incidents_count,
  is_demo_profile,
  is_default_active
)
SELECT
  $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11,
  ($12::boolean AND NOT EXISTS (SELECT 1 FROM analysts WHERE is_default_active = TRUE))
ON CONFLICT (id) DO NOTHING
RETURNING id`;

const DEFAULT_ANALYST_SAVEPOINT = 'sp_seed_default_analyst';

function isDefaultAnalystUniqueViolation(err: unknown): boolean {
  if (!err || typeof err !== 'object') {
    return false;
  }
  const pgErr = err as { code?: unknown; constraint?: unknown };
  return pgErr.code === '23505' && pgErr.constraint === 'uq_analysts_single_default';
}

function getNormalizedIndicatorTypeGroup(type: string): string {
  return type === 'ip' || type === 'ipv4' || type === 'ipv6' ? 'ip' : type;
}

function getNormalizedIndicatorValue(value: string): string {
  return value.trim().toLowerCase();
}

/**
 * Safely and idempotently seeds the Stage 7.3 + Stage 7.4A baseline tables in
 * PostgreSQL in strict foreign-key dependency order:
 *
 *   1. dataset_catalog (PUBLIC_DATASET_CATALOG)
 *   2. analysts (SIMULATED_ANALYSTS; deterministic display_order + conflict/race-safe default slot)
 *   3. security_events (SIMULATED_EVENTS)
 *   4. risk_assessments (SIMULATED_RISK_ASSESSMENTS)
 *   5. threat_indicators -> indicator_source_evidence, indicator_comments, indicator_history
 *   6. incidents (SIMULATED_INCIDENTS)
 *   7. investigations -> investigation_notes, investigation_tasks,
 *                        investigation_timeline_entries, investigation_workflow_steps
 *   8. notifications (SIMULATED_NOTIFICATIONS; reverse-inserted so created_seq DESC matches unshift order)
 *   9. sandbox_scans (SIMULATED_SANDBOX_SCANS)
 *  10. sandbox_investigations (SIMULATED_SANDBOX_INVESTIGATIONS / SBX-INV-1001)
 *  11. audit_logs (SIMULATED_AUDIT_LOGS)
 *
 * Strict guarantees:
 * - Executes inside a single PostgreSQL transaction (all-or-nothing; ROLLBACK on error).
 * - Acquires a transaction-scoped advisory lock (`pg_advisory_xact_lock`) right after BEGIN
 *   to serialize concurrent seed invocations safely across sessions and pooled connections.
 * - Guards the default active analyst insert with a savepoint so if a concurrent non-seed
 *   transaction wins `uq_analysts_single_default` (SQLSTATE 23505), only that savepoint is
 *   rolled back and the demo analyst is retried as inactive while preserving the winner.
 * - Uses ON CONFLICT DO NOTHING so repeated executions never fail or duplicate rows.
 * - Atomically verifies parent identity, provenance (origin = 'SIMULATED' AND is_simulated = TRUE),
 *   and relational linkage via WHERE EXISTS predicates inside each dependent INSERT.
 * - Never updates, deletes, truncates, or relabels existing user-created or
 *   imported PUBLIC_DATASET records.
 * - Executes DML-only INSERT statements compatible with the least-privilege `querytel_app` role.
 */
export async function seedBaselineData(pool: SqlConnectionPool): Promise<SeedBaselineResult> {
  const client = await pool.connect();

  const result: SeedBaselineResult = {
    catalogInserted: 0,
    catalogSkipped: 0,
    eventsInserted: 0,
    eventsSkipped: 0,
    auditLogsInserted: 0,
    auditLogsSkipped: 0,
    analystsInserted: 0,
    analystsSkipped: 0,
    riskAssessmentsInserted: 0,
    riskAssessmentsSkipped: 0,
    indicatorsInserted: 0,
    indicatorsSkipped: 0,
    indicatorSourceEvidenceInserted: 0,
    indicatorSourceEvidenceSkipped: 0,
    indicatorCommentsInserted: 0,
    indicatorCommentsSkipped: 0,
    indicatorHistoryInserted: 0,
    indicatorHistorySkipped: 0,
    incidentsInserted: 0,
    incidentsSkipped: 0,
    investigationsInserted: 0,
    investigationsSkipped: 0,
    investigationNotesInserted: 0,
    investigationNotesSkipped: 0,
    investigationTasksInserted: 0,
    investigationTasksSkipped: 0,
    investigationTimelineInserted: 0,
    investigationTimelineSkipped: 0,
    investigationWorkflowStepsInserted: 0,
    investigationWorkflowStepsSkipped: 0,
    notificationsInserted: 0,
    notificationsSkipped: 0,
    sandboxScansInserted: 0,
    sandboxScansSkipped: 0,
    sandboxInvestigationsInserted: 0,
    sandboxInvestigationsSkipped: 0,
  };

  try {
    await client.query('BEGIN');

    // Serialize concurrent baseline seed invocations safely for the lifetime of this transaction.
    await client.query(
      'SELECT pg_advisory_xact_lock($1::int4, $2::int4)',
      [SENTINEL_SEED_ADVISORY_LOCK_KEYS[0], SENTINEL_SEED_ADVISORY_LOCK_KEYS[1]],
    );

    // 1. Dataset catalog (Stage 7.3)
    for (const entry of PUBLIC_DATASET_CATALOG) {
      const res = await client.query<{ dataset_id: string }>(
        `INSERT INTO dataset_catalog (
          dataset_id,
          dataset_name,
          adapter_id,
          origin,
          source_url,
          license_summary,
          redistribution_note,
          attribution,
          requires_user_supplied_file,
          supported_extensions,
          is_historical
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10::jsonb, $11)
        ON CONFLICT (dataset_id) DO NOTHING
        RETURNING dataset_id`,
        [
          entry.datasetId,
          entry.datasetName,
          entry.adapterId,
          entry.origin,
          entry.sourceUrl,
          entry.licenseSummary,
          entry.redistributionNote,
          entry.attribution,
          entry.requiresUserSuppliedFile,
          JSON.stringify(entry.supportedExtensions),
          entry.isHistorical,
        ],
      );
      if ((res.rowCount ?? res.rows.length) > 0) {
        result.catalogInserted += 1;
      } else {
        result.catalogSkipped += 1;
      }
    }

    // 2. Analysts (Stage 7.4A — FK parent for incidents, investigations, tasks, scans, sandbox investigations)
    // Preserve any existing default active analyst; if one already exists, atomically insert demo analysts
    // inactive with an explicit (id) conflict target so downstream demo FKs remain satisfied without overwriting.
    // Guard the default-active candidate with a savepoint so if a concurrent non-seed transaction commits a
    // different default analyst between NOT EXISTS and INSERT, only that conflict is rolled back and retried
    // as inactive. All unrelated database errors propagate and roll back the entire transaction.
    for (let idx = 0; idx < SIMULATED_ANALYSTS.length; idx += 1) {
      const analyst = SIMULATED_ANALYSTS[idx];
      const baseParams = [
        analyst.id,
        idx + 1,
        analyst.name,
        analyst.email,
        analyst.title,
        analyst.role,
        analyst.shift,
        analyst.status,
        analyst.avatarUrl,
        analyst.activeIncidentsCount,
        analyst.isDemoProfile,
      ];

      let res: { rowCount: number | null; rows: Array<{ id: string }> };
      if (idx === 0) {
        await client.query(`SAVEPOINT ${DEFAULT_ANALYST_SAVEPOINT}`);
        try {
          res = await client.query<{ id: string }>(ANALYST_SEED_INSERT_SQL, [...baseParams, true]);
          await client.query(`RELEASE SAVEPOINT ${DEFAULT_ANALYST_SAVEPOINT}`);
        } catch (err) {
          if (!isDefaultAnalystUniqueViolation(err)) {
            throw err;
          }
          await client.query(`ROLLBACK TO SAVEPOINT ${DEFAULT_ANALYST_SAVEPOINT}`);
          res = await client.query<{ id: string }>(ANALYST_SEED_INSERT_SQL, [...baseParams, false]);
          await client.query(`RELEASE SAVEPOINT ${DEFAULT_ANALYST_SAVEPOINT}`);
        }
      } else {
        res = await client.query<{ id: string }>(ANALYST_SEED_INSERT_SQL, [...baseParams, false]);
      }

      if ((res.rowCount ?? res.rows.length) > 0) {
        result.analystsInserted += 1;
      } else {
        result.analystsSkipped += 1;
      }
    }

    // 3. Security events (Stage 7.3)
    for (const evt of SIMULATED_EVENTS) {
      const res = await client.query<{ id: string }>(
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
          $1, $2, 'SIMULATED', TRUE, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
          $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, NULL, NULL, NULL, NULL, NULL
        )
        ON CONFLICT (id) DO NOTHING
        RETURNING id`,
        [
          evt.id,
          evt.timestamp,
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
        ],
      );
      if ((res.rowCount ?? res.rows.length) > 0) {
        result.eventsInserted += 1;
      } else {
        result.eventsSkipped += 1;
      }
    }

    // 4. Risk assessments (Stage 7.4A)
    for (let idx = 0; idx < SIMULATED_RISK_ASSESSMENTS.length; idx += 1) {
      const assessment = SIMULATED_RISK_ASSESSMENTS[idx];
      const res = await client.query<{ id: string }>(
        `INSERT INTO risk_assessments (
          id,
          display_order,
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
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12::jsonb, $13)
        ON CONFLICT (id) DO NOTHING
        RETURNING id`,
        [
          assessment.id,
          idx + 1,
          assessment.scopeName,
          assessment.assetGroup,
          assessment.origin,
          assessment.isSimulated,
          assessment.assessedAt,
          assessment.overallScore,
          assessment.riskTier,
          assessment.openFindingsCount,
          JSON.stringify(assessment.topVectors),
          JSON.stringify(assessment.recommendations),
          assessment.trendDirection,
        ],
      );
      if ((res.rowCount ?? res.rows.length) > 0) {
        result.riskAssessmentsInserted += 1;
      } else {
        result.riskAssessmentsSkipped += 1;
      }
    }

    // 5. Threat indicators + strictly append-only child records (Stage 7.4A)
    for (const ind of SIMULATED_INDICATORS) {
      const normalizedTypeGroup = getNormalizedIndicatorTypeGroup(ind.type);
      const normalizedValue = getNormalizedIndicatorValue(ind.value);

      const indRes = await client.query<{ id: string }>(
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
        )
        SELECT
          $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12,
          $13, $14, $15, $16, $17::text[], $18, $19, $20, $21::text, $22, $23
        WHERE $21::text IS NULL OR EXISTS (SELECT 1 FROM analysts a WHERE a.id = $21::text)
        ON CONFLICT DO NOTHING
        RETURNING id`,
        [
          ind.id,
          ind.type,
          ind.value,
          ind.origin,
          ind.isSimulated,
          ind.reputation,
          ind.reputationScore,
          ind.reputationRationale,
          ind.confidence,
          ind.severity,
          ind.description,
          ind.threatActor,
          ind.campaign,
          ind.malwareFamily,
          ind.firstSeen,
          ind.lastSeen,
          ind.tags,
          ind.sourceFeed,
          ind.active,
          ind.reviewed,
          ind.reviewedByAnalystId ?? null,
          ind.reviewedByAnalystName ?? null,
          ind.reviewedAt ?? null,
        ],
      );
      if ((indRes.rowCount ?? indRes.rows.length) > 0) {
        result.indicatorsInserted += 1;
      } else {
        result.indicatorsSkipped += 1;
      }

      // Atomically verify exact simulated parent identity, provenance, and normalized type/value
      // on every child insert so same-ID non-simulated or mismatched IOCs never receive demo children.
      for (const src of ind.sourceEvidence) {
        const srcRes = await client.query<{ id: string }>(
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
          )
          SELECT
            $1, $2::text, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12::jsonb
          WHERE EXISTS (
            SELECT 1
            FROM threat_indicators ti
            WHERE ti.id = $2::text
              AND ti.origin = 'SIMULATED'
              AND ti.is_simulated = TRUE
              AND ti.normalized_type_group = $13::text
              AND ti.normalized_value = $14::text
          )
          ON CONFLICT (id) DO NOTHING
          RETURNING id`,
          [
            src.id,
            ind.id,
            src.sourceName,
            src.providerId ?? null,
            src.origin,
            src.isSimulated,
            src.reputation,
            src.reputationScore,
            src.confidence,
            src.retrievedAt,
            src.summary,
            src.metadata ? JSON.stringify(src.metadata) : null,
            normalizedTypeGroup,
            normalizedValue,
          ],
        );
        if ((srcRes.rowCount ?? srcRes.rows.length) > 0) {
          result.indicatorSourceEvidenceInserted += 1;
        } else {
          result.indicatorSourceEvidenceSkipped += 1;
        }
      }

      for (const comment of ind.comments) {
        const cmtRes = await client.query<{ id: string }>(
          `INSERT INTO indicator_comments (
            id,
            indicator_id,
            author_id,
            author_name,
            created_at,
            comment
          )
          SELECT
            $1, $2::text, $3, $4, $5, $6
          WHERE EXISTS (
            SELECT 1
            FROM threat_indicators ti
            WHERE ti.id = $2::text
              AND ti.origin = 'SIMULATED'
              AND ti.is_simulated = TRUE
              AND ti.normalized_type_group = $7::text
              AND ti.normalized_value = $8::text
          )
          ON CONFLICT (id) DO NOTHING
          RETURNING id`,
          [
            comment.id,
            ind.id,
            comment.authorId,
            comment.authorName,
            comment.createdAt,
            comment.comment,
            normalizedTypeGroup,
            normalizedValue,
          ],
        );
        if ((cmtRes.rowCount ?? cmtRes.rows.length) > 0) {
          result.indicatorCommentsInserted += 1;
        } else {
          result.indicatorCommentsSkipped += 1;
        }
      }

      for (const hist of ind.history) {
        const histRes = await client.query<{ id: string }>(
          `INSERT INTO indicator_history (
            id,
            indicator_id,
            event_timestamp,
            actor_id,
            actor_name,
            action_type,
            summary
          )
          SELECT
            $1, $2::text, $3, $4, $5, $6, $7
          WHERE EXISTS (
            SELECT 1
            FROM threat_indicators ti
            WHERE ti.id = $2::text
              AND ti.origin = 'SIMULATED'
              AND ti.is_simulated = TRUE
              AND ti.normalized_type_group = $8::text
              AND ti.normalized_value = $9::text
          )
          ON CONFLICT (id) DO NOTHING
          RETURNING id`,
          [
            hist.id,
            ind.id,
            hist.timestamp,
            hist.actorId,
            hist.actorName,
            hist.actionType,
            hist.summary,
            normalizedTypeGroup,
            normalizedValue,
          ],
        );
        if ((histRes.rowCount ?? histRes.rows.length) > 0) {
          result.indicatorHistoryInserted += 1;
        } else {
          result.indicatorHistorySkipped += 1;
        }
      }
    }

    // 6. Incidents (Stage 7.4A — FK parent for investigations, sandbox_investigations)
    for (const inc of SIMULATED_INCIDENTS) {
      const incRes = await client.query<{ id: string }>(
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
        )
        SELECT
          $1, $2, $3, $4, $5, $6, $7, $8, $9, $10::text, $11, $12, $13, $14, $15,
          $16::text[], $17::text[], $18::text[], $19::text[], $20::text[],
          $21::text[], $22::text[], $23::jsonb, $24, $25
        WHERE EXISTS (SELECT 1 FROM analysts a WHERE a.id = $10::text)
        ON CONFLICT (id) DO NOTHING
        RETURNING id`,
        [
          inc.id,
          inc.title,
          inc.description,
          inc.origin,
          inc.isSimulated,
          inc.severity,
          inc.priority,
          inc.category,
          inc.status,
          inc.assignedAnalystId,
          inc.createdAt,
          inc.updatedAt,
          inc.resolvedAt ?? null,
          inc.closedAt ?? null,
          inc.resolutionSummary ?? null,
          inc.affectedAssets,
          inc.affectedAccounts,
          inc.relatedEventIds,
          inc.indicatorIds,
          inc.linkedDetectionIds ?? [],
          inc.datasetMeta?.datasetIds ?? [],
          inc.datasetMeta?.importIds ?? [],
          inc.datasetMeta ? JSON.stringify(inc.datasetMeta) : null,
          inc.riskScore,
          inc.slaMinutesRemaining,
        ],
      );
      if ((incRes.rowCount ?? incRes.rows.length) > 0) {
        result.incidentsInserted += 1;
      } else {
        result.incidentsSkipped += 1;
      }
    }

    // 7. Investigations + normalized child tables (Stage 7.4A)
    for (const inv of SIMULATED_INVESTIGATIONS) {
      // Atomically require the expected parent incident to be SIMULATED and lead analyst to exist
      // before creating a dependent demo investigation.
      const invRes = await client.query<{ id: string }>(
        `INSERT INTO investigations (
          id,
          incident_id,
          title,
          lead_analyst_id,
          status,
          origin,
          is_simulated,
          started_at,
          updated_at,
          hypothesis,
          findings,
          evidence_artifacts
        )
        SELECT
          $1, $2::text, $3, $4::text, $5, $6, $7, $8, $9, $10, $11::jsonb, $12::jsonb
        WHERE EXISTS (
          SELECT 1
          FROM incidents inc
          WHERE inc.id = $2::text
            AND inc.origin = 'SIMULATED'
            AND inc.is_simulated = TRUE
        )
        AND EXISTS (
          SELECT 1
          FROM analysts a
          WHERE a.id = $4::text
        )
        ON CONFLICT DO NOTHING
        RETURNING id`,
        [
          inv.id,
          inv.incidentId,
          inv.title,
          inv.leadAnalystId,
          inv.status,
          inv.origin,
          inv.isSimulated,
          inv.startedAt,
          inv.updatedAt,
          inv.hypothesis,
          JSON.stringify(inv.findings),
          JSON.stringify(inv.evidenceArtifacts),
        ],
      );
      if ((invRes.rowCount ?? invRes.rows.length) > 0) {
        result.investigationsInserted += 1;
      } else {
        result.investigationsSkipped += 1;
      }

      // Every investigation child insert atomically verifies exact simulated investigation identity,
      // matching incident_id linkage, AND simulated parent incident provenance.
      for (const note of inv.notes) {
        if (note.incidentId !== inv.incidentId) {
          result.investigationNotesSkipped += 1;
          continue;
        }
        const noteRes = await client.query<{ id: string }>(
          `INSERT INTO investigation_notes (
            id,
            investigation_id,
            incident_id,
            author_id,
            author_name,
            created_at,
            note_type,
            content
          )
          SELECT
            $1, $2::text, $3::text, $4, $5, $6, $7, $8
          WHERE EXISTS (
            SELECT 1
            FROM investigations inv
            JOIN incidents inc ON inc.id = inv.incident_id
            WHERE inv.id = $2::text
              AND inv.incident_id = $3::text
              AND inv.origin = 'SIMULATED'
              AND inv.is_simulated = TRUE
              AND inc.origin = 'SIMULATED'
              AND inc.is_simulated = TRUE
          )
          ON CONFLICT (id) DO NOTHING
          RETURNING id`,
          [
            note.id,
            inv.id,
            note.incidentId,
            note.authorId,
            note.authorName,
            note.createdAt,
            note.noteType,
            note.content,
          ],
        );
        if ((noteRes.rowCount ?? noteRes.rows.length) > 0) {
          result.investigationNotesInserted += 1;
        } else {
          result.investigationNotesSkipped += 1;
        }
      }

      for (const task of inv.tasks) {
        if (task.incidentId !== inv.incidentId) {
          result.investigationTasksSkipped += 1;
          continue;
        }
        const taskRes = await client.query<{ id: string }>(
          `INSERT INTO investigation_tasks (
            id,
            investigation_id,
            incident_id,
            title,
            description,
            assigned_analyst_id,
            priority,
            status,
            created_at,
            updated_at,
            completed_at,
            created_by_analyst_id
          )
          SELECT
            $1, $2::text, $3::text, $4, $5, $6::text, $7, $8, $9, $10, $11, $12
          WHERE EXISTS (
            SELECT 1
            FROM investigations inv
            JOIN incidents inc ON inc.id = inv.incident_id
            WHERE inv.id = $2::text
              AND inv.incident_id = $3::text
              AND inv.origin = 'SIMULATED'
              AND inv.is_simulated = TRUE
              AND inc.origin = 'SIMULATED'
              AND inc.is_simulated = TRUE
          )
          AND EXISTS (
            SELECT 1
            FROM analysts a
            WHERE a.id = $6::text
          )
          ON CONFLICT (id) DO NOTHING
          RETURNING id`,
          [
            task.id,
            inv.id,
            task.incidentId,
            task.title,
            task.description,
            task.assignedAnalystId,
            task.priority,
            task.status,
            task.createdAt,
            task.updatedAt,
            task.completedAt,
            task.createdByAnalystId,
          ],
        );
        if ((taskRes.rowCount ?? taskRes.rows.length) > 0) {
          result.investigationTasksInserted += 1;
        } else {
          result.investigationTasksSkipped += 1;
        }
      }

      for (const entry of inv.timelineEntries) {
        const tlRes = await client.query<{ id: string }>(
          `INSERT INTO investigation_timeline_entries (
            id,
            investigation_id,
            event_timestamp,
            author_id,
            author_name,
            event_type,
            summary
          )
          SELECT
            $1, $2::text, $3, $4, $5, $6, $7
          WHERE EXISTS (
            SELECT 1
            FROM investigations inv
            JOIN incidents inc ON inc.id = inv.incident_id
            WHERE inv.id = $2::text
              AND inv.incident_id = $8::text
              AND inv.origin = 'SIMULATED'
              AND inv.is_simulated = TRUE
              AND inc.origin = 'SIMULATED'
              AND inc.is_simulated = TRUE
          )
          ON CONFLICT (id) DO NOTHING
          RETURNING id`,
          [
            entry.id,
            inv.id,
            entry.timestamp,
            entry.authorId,
            entry.authorName,
            entry.eventType ?? null,
            entry.summary,
            inv.incidentId,
          ],
        );
        if ((tlRes.rowCount ?? tlRes.rows.length) > 0) {
          result.investigationTimelineInserted += 1;
        } else {
          result.investigationTimelineSkipped += 1;
        }
      }

      for (let stepIdx = 0; stepIdx < inv.responseWorkflow.length; stepIdx += 1) {
        const step = inv.responseWorkflow[stepIdx];
        const wfRes = await client.query<{ phase: string }>(
          `INSERT INTO investigation_workflow_steps (
            investigation_id,
            phase,
            step_order,
            title,
            recommendation,
            decision_status,
            decision_note,
            decided_by_analyst_id,
            decided_by_analyst_name,
            decided_at,
            is_simulated_decision
          )
          SELECT
            $1::text, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11
          WHERE EXISTS (
            SELECT 1
            FROM investigations inv
            JOIN incidents inc ON inc.id = inv.incident_id
            WHERE inv.id = $1::text
              AND inv.incident_id = $12::text
              AND inv.origin = 'SIMULATED'
              AND inv.is_simulated = TRUE
              AND inc.origin = 'SIMULATED'
              AND inc.is_simulated = TRUE
          )
          ON CONFLICT DO NOTHING
          RETURNING phase`,
          [
            inv.id,
            step.phase,
            stepIdx + 1,
            step.title,
            step.recommendation,
            step.decisionStatus,
            step.decisionNote,
            step.decidedByAnalystId,
            step.decidedByAnalystName,
            step.decidedAt,
            step.isSimulatedDecision,
            inv.incidentId,
          ],
        );
        if ((wfRes.rowCount ?? wfRes.rows.length) > 0) {
          result.investigationWorkflowStepsInserted += 1;
        } else {
          result.investigationWorkflowStepsSkipped += 1;
        }
      }
    }

    // 8. Notifications (Stage 7.4A — reverse-inserted so created_seq DESC preserves exact display order)
    for (const item of [...SIMULATED_NOTIFICATIONS].reverse()) {
      const ntfRes = await client.query<{ id: string }>(
        `INSERT INTO notifications (
          id,
          title,
          message,
          severity,
          event_timestamp,
          read,
          module_id,
          origin,
          is_simulated
        ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9)
        ON CONFLICT (id) DO NOTHING
        RETURNING id`,
        [
          item.id,
          item.title,
          item.message,
          item.severity,
          item.timestamp,
          item.read,
          item.moduleId,
          item.origin,
          item.isSimulated,
        ],
      );
      if ((ntfRes.rowCount ?? ntfRes.rows.length) > 0) {
        result.notificationsInserted += 1;
      } else {
        result.notificationsSkipped += 1;
      }
    }

    // 9. Legacy static sandbox scans (Stage 7.4A)
    for (const scan of SIMULATED_SANDBOX_SCANS) {
      const scanRes = await client.query<{ id: string }>(
        `INSERT INTO sandbox_scans (
          id,
          target_type,
          target_label,
          submitted_by_analyst_id,
          origin,
          is_simulated,
          status,
          verdict,
          risk_score,
          submitted_at,
          completed_at,
          environment_profile,
          behavioral_observations,
          network_artifacts,
          static_notes
        )
        SELECT
          $1, $2, $3, $4::text, $5, $6, $7, $8, $9, $10, $11, $12, $13::jsonb, $14::jsonb, $15
        WHERE EXISTS (SELECT 1 FROM analysts a WHERE a.id = $4::text)
        ON CONFLICT (id) DO NOTHING
        RETURNING id`,
        [
          scan.id,
          scan.targetType,
          scan.targetLabel,
          scan.submittedByAnalystId,
          scan.origin,
          scan.isSimulated,
          scan.status,
          scan.verdict,
          scan.riskScore,
          scan.submittedAt,
          scan.completedAt,
          scan.environmentProfile,
          JSON.stringify(scan.behavioralObservations),
          JSON.stringify(scan.networkArtifacts),
          scan.staticNotes,
        ],
      );
      if ((scanRes.rowCount ?? scanRes.rows.length) > 0) {
        result.sandboxScansInserted += 1;
      } else {
        result.sandboxScansSkipped += 1;
      }
    }

    // 10. Zero-Day Sandbox investigations (Stage 7.4A — extracted SBX-INV-1001 fixture)
    for (const sbx of SIMULATED_SANDBOX_INVESTIGATIONS) {
      const sbxRes = await client.query<{ id: string }>(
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
        )
        SELECT
          $1, $2, $3, $4, $5, $6::jsonb, $7, $8, $9, $10, $11, $12::text, $13, $14, $15, $16,
          $17::jsonb, $18::jsonb, $19::jsonb, $20::jsonb, $21::jsonb, $22::jsonb, $23::jsonb,
          $24::text, $25::text[], $26::text[], $27::jsonb
        WHERE EXISTS (SELECT 1 FROM analysts a WHERE a.id = $12::text)
          AND (
            $24::text IS NULL
            OR EXISTS (
              SELECT 1
              FROM incidents inc
              WHERE inc.id = $24::text
                AND inc.origin = 'SIMULATED'
                AND inc.is_simulated = TRUE
            )
          )
        ON CONFLICT DO NOTHING
        RETURNING id`,
        [
          sbx.id,
          sbx.target.normalizedUrl,
          sbx.target.hostname,
          sbx.target.scheme,
          sbx.target.port,
          JSON.stringify(sbx.target),
          sbx.status,
          sbx.verdict,
          sbx.createdAt,
          sbx.updatedAt,
          sbx.completedAt,
          sbx.createdByAnalystId,
          sbx.createdByAnalystName,
          sbx.origin,
          sbx.isSimulated,
          sbx.inspectionMode,
          JSON.stringify(sbx.modules),
          JSON.stringify(sbx.findings),
          JSON.stringify(sbx.evidence),
          JSON.stringify(sbx.providerResults),
          sbx.riskAssessment ? JSON.stringify(sbx.riskAssessment) : null,
          sbx.aiAnalysis ? JSON.stringify(sbx.aiAnalysis) : null,
          sbx.report ? JSON.stringify(sbx.report) : null,
          sbx.linkedIncidentId,
          sbx.linkedEventIds,
          sbx.linkedIndicatorIds,
          JSON.stringify(sbx.notes),
        ],
      );
      if ((sbxRes.rowCount ?? sbxRes.rows.length) > 0) {
        result.sandboxInvestigationsInserted += 1;
      } else {
        result.sandboxInvestigationsSkipped += 1;
      }
    }

    // 11. Audit logs (Stage 7.3 — strictly append-only)
    for (const log of SIMULATED_AUDIT_LOGS) {
      const res = await client.query<{ id: string }>(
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
        ON CONFLICT (id) DO NOTHING
        RETURNING id`,
        [
          log.id,
          log.timestamp,
          log.actorAnalystId,
          log.actorName,
          log.action,
          log.resourceType,
          log.resourceId,
          log.origin,
          log.isSimulated,
          log.outcome,
          log.sourceContext,
          log.details,
        ],
      );
      if ((res.rowCount ?? res.rows.length) > 0) {
        result.auditLogsInserted += 1;
      } else {
        result.auditLogsSkipped += 1;
      }
    }

    await client.query('COMMIT');
    return result;
  } catch (err) {
    try {
      await client.query('ROLLBACK');
    } catch {
      // Preserve original seed failure.
    }
    throw err;
  } finally {
    client.release();
  }
}
