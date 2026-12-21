import type {
  Investigation,
  InvestigationNote,
  InvestigationTask,
  InvestigationTimelineEntry,
  ResponseWorkflowItem,
  ResponseWorkflowPhase,
} from '../../../src/shared/types/security.ts';
import type { SqlQueryExecutor } from '../../db/client.ts';
import type { IInvestigationRepository } from '../interfaces.ts';

export const WORKFLOW_PHASE_ORDER: Readonly<Record<ResponseWorkflowPhase, number>> = Object.freeze({
  initial_triage: 1,
  evidence_collection: 2,
  scope_assessment: 3,
  containment_planning: 4,
  eradication_planning: 5,
  recovery: 6,
  final_review: 7,
});

interface InvestigationDbRow {
  id: string;
  incident_id: string;
  title: string;
  lead_analyst_id: string;
  status: Investigation['status'];
  origin: Investigation['origin'];
  is_simulated: boolean;
  started_at: Date | string;
  updated_at: Date | string;
  hypothesis: string;
  findings: unknown;
  evidence_artifacts: unknown;
}

interface InvestigationNoteDbRow {
  id: string;
  investigation_id: string;
  incident_id: string;
  author_id: string;
  author_name: string;
  created_at: Date | string;
  note_type: InvestigationNote['noteType'];
  content: string;
}

interface InvestigationTaskDbRow {
  id: string;
  investigation_id: string;
  incident_id: string;
  title: string;
  description: string;
  assigned_analyst_id: string;
  priority: InvestigationTask['priority'];
  status: InvestigationTask['status'];
  created_at: Date | string;
  updated_at: Date | string;
  completed_at: Date | string | null;
  created_by_analyst_id: string;
}

interface InvestigationTimelineDbRow {
  id: string;
  investigation_id: string;
  event_timestamp: Date | string;
  author_id: string;
  author_name: string;
  event_type: InvestigationTimelineEntry['eventType'] | null;
  summary: string;
}

interface InvestigationWorkflowStepDbRow {
  investigation_id: string;
  phase: ResponseWorkflowPhase;
  step_order: number | string;
  title: string;
  recommendation: string;
  decision_status: ResponseWorkflowItem['decisionStatus'];
  decision_note: string | null;
  decided_by_analyst_id: string | null;
  decided_by_analyst_name: string | null;
  decided_at: Date | string | null;
  is_simulated_decision: boolean;
}

const SELECT_INVESTIGATION_COLUMNS = `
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
`.trim();

const SELECT_NOTE_COLUMNS = `
  id,
  investigation_id,
  incident_id,
  author_id,
  author_name,
  created_at,
  note_type,
  content
`.trim();

const SELECT_TASK_COLUMNS = `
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
`.trim();

const SELECT_TIMELINE_COLUMNS = `
  id,
  investigation_id,
  event_timestamp,
  author_id,
  author_name,
  event_type,
  summary
`.trim();

const SELECT_WORKFLOW_COLUMNS = `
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
`.trim();

function toIsoTimestamp(value: Date | string): string {
  return value instanceof Date ? value.toISOString() : String(value);
}

function parseStringArrayJson(value: unknown, fieldName: string): string[] {
  const parsed: unknown = typeof value === 'string' ? JSON.parse(value) : value;
  if (!Array.isArray(parsed) || !parsed.every((item) => typeof item === 'string')) {
    throw new Error(`Invalid JSONB string array in investigations.${fieldName}.`);
  }
  return [...parsed];
}

function getWorkflowStepOrder(phase: ResponseWorkflowPhase): number {
  const order = WORKFLOW_PHASE_ORDER[phase];
  if (!order) {
    throw new Error(`Unsupported investigation workflow phase: "${String(phase)}".`);
  }
  return order;
}

function mapNoteRow(row: InvestigationNoteDbRow): InvestigationNote {
  return {
    id: row.id,
    incidentId: row.incident_id,
    authorId: row.author_id,
    authorName: row.author_name,
    createdAt: toIsoTimestamp(row.created_at),
    noteType: row.note_type,
    content: row.content,
  };
}

function mapTaskRow(row: InvestigationTaskDbRow): InvestigationTask {
  return {
    id: row.id,
    incidentId: row.incident_id,
    title: row.title,
    description: row.description,
    assignedAnalystId: row.assigned_analyst_id,
    priority: row.priority,
    status: row.status,
    createdAt: toIsoTimestamp(row.created_at),
    updatedAt: toIsoTimestamp(row.updated_at),
    completedAt: row.completed_at ? toIsoTimestamp(row.completed_at) : null,
    createdByAnalystId: row.created_by_analyst_id,
  };
}

function mapTimelineRow(row: InvestigationTimelineDbRow): InvestigationTimelineEntry {
  const entry: InvestigationTimelineEntry = {
    id: row.id,
    timestamp: toIsoTimestamp(row.event_timestamp),
    authorId: row.author_id,
    authorName: row.author_name,
    summary: row.summary,
  };
  if (row.event_type) {
    entry.eventType = row.event_type;
  }
  return entry;
}

function mapWorkflowRow(row: InvestigationWorkflowStepDbRow): ResponseWorkflowItem {
  return {
    phase: row.phase,
    title: row.title,
    recommendation: row.recommendation,
    decisionStatus: row.decision_status,
    decisionNote: row.decision_note ?? null,
    decidedByAnalystId: row.decided_by_analyst_id ?? null,
    decidedByAnalystName: row.decided_by_analyst_name ?? null,
    decidedAt: row.decided_at ? toIsoTimestamp(row.decided_at) : null,
    isSimulatedDecision: Boolean(row.is_simulated_decision),
  };
}

function tasksDiffer(a: InvestigationTask, b: InvestigationTask): boolean {
  return (
    a.title !== b.title ||
    a.description !== b.description ||
    a.assignedAnalystId !== b.assignedAnalystId ||
    a.priority !== b.priority ||
    a.status !== b.status ||
    a.updatedAt !== b.updatedAt ||
    (a.completedAt ?? null) !== (b.completedAt ?? null)
  );
}

function workflowStepsDiffer(a: ResponseWorkflowItem, b: ResponseWorkflowItem): boolean {
  return (
    a.title !== b.title ||
    a.recommendation !== b.recommendation ||
    a.decisionStatus !== b.decisionStatus ||
    (a.decisionNote ?? null) !== (b.decisionNote ?? null) ||
    (a.decidedByAnalystId ?? null) !== (b.decidedByAnalystId ?? null) ||
    (a.decidedByAnalystName ?? null) !== (b.decidedByAnalystName ?? null) ||
    (a.decidedAt ?? null) !== (b.decidedAt ?? null) ||
    a.isSimulatedDecision !== b.isSimulatedDecision
  );
}

/**
 * PostgreSQL adapter for investigations and normalized child tables
 * (investigation_notes, investigation_tasks, investigation_timeline_entries,
 * investigation_workflow_steps) implementing IInvestigationRepository.
 *
 * Key guarantees:
 * - Zero N+1 hydration: fetches all child tables in 4 sequential batched
 *   `WHERE investigation_id = ANY($1::text[])` queries (sequential so a single
 *   transactional PoolClient never receives overlapping queries).
 * - Append-only compliance for investigation_notes and
 *   investigation_timeline_entries (SELECT/INSERT only; never UPDATE/DELETE).
 * - Composite (investigation_id, incident_id) ownership checks on both notes
 *   and tasks, matching the PostgreSQL composite foreign keys.
 * - No DELETE or TRUNCATE statements on any table (strictly compatible with
 *   migration 0004 least-privilege querytel_app grants).
 */
export class PostgresInvestigationRepository implements IInvestigationRepository {
  constructor(
    private readonly executor: SqlQueryExecutor,
    private readonly inTransaction = false,
  ) {}

  public async findAll(): Promise<Investigation[]> {
    const invResult = await this.executor.query<InvestigationDbRow>(
      `SELECT ${SELECT_INVESTIGATION_COLUMNS}
       FROM investigations
       ORDER BY updated_at DESC, id DESC`,
    );
    return this.hydrateInvestigations(invResult.rows);
  }

  public async findById(id: string): Promise<Investigation | null> {
    const invResult = await this.executor.query<InvestigationDbRow>(
      `SELECT ${SELECT_INVESTIGATION_COLUMNS}
       FROM investigations
       WHERE id = $1
       LIMIT 1`,
      [id],
    );
    if (!invResult.rows[0]) {
      return null;
    }
    const hydrated = await this.hydrateInvestigations(invResult.rows);
    return hydrated[0] ?? null;
  }

  public async findByIncidentId(incidentId: string): Promise<Investigation | null> {
    const invResult = await this.executor.query<InvestigationDbRow>(
      `SELECT ${SELECT_INVESTIGATION_COLUMNS}
       FROM investigations
       WHERE incident_id = $1
       LIMIT 1`,
      [incidentId],
    );
    if (!invResult.rows[0]) {
      return null;
    }
    const hydrated = await this.hydrateInvestigations(invResult.rows);
    return hydrated[0] ?? null;
  }

  public async findByIncidentIdForUpdate(incidentId: string): Promise<Investigation | null> {
    if (!this.inTransaction) {
      throw new Error(
        'PostgresInvestigationRepository.findByIncidentIdForUpdate() requires an active transaction.',
      );
    }
    const invResult = await this.executor.query<InvestigationDbRow>(
      `SELECT ${SELECT_INVESTIGATION_COLUMNS}
       FROM investigations
       WHERE incident_id = $1
       FOR UPDATE`,
      [incidentId],
    );
    if (!invResult.rows[0]) {
      return null;
    }
    const hydrated = await this.hydrateInvestigations(invResult.rows);
    return hydrated[0] ?? null;
  }

  public async create(investigation: Investigation): Promise<Investigation> {
    // Validate composite ownership before writing any row.
    for (const note of investigation.notes) {
      if (note.incidentId !== investigation.incidentId) {
        throw new Error(
          `Investigation note "${note.id}" incidentId "${note.incidentId}" does not match investigation "${investigation.id}" incidentId "${investigation.incidentId}".`,
        );
      }
    }
    for (const task of investigation.tasks) {
      if (task.incidentId !== investigation.incidentId) {
        throw new Error(
          `Investigation task "${task.id}" incidentId "${task.incidentId}" does not match investigation "${investigation.id}" incidentId "${investigation.incidentId}".`,
        );
      }
    }
    for (const step of investigation.responseWorkflow) {
      getWorkflowStepOrder(step.phase);
    }

    const inserted = await this.executor.query<InvestigationDbRow>(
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
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11::jsonb, $12::jsonb)
      RETURNING ${SELECT_INVESTIGATION_COLUMNS}`,
      [
        investigation.id,
        investigation.incidentId,
        investigation.title,
        investigation.leadAnalystId,
        investigation.status,
        investigation.origin,
        investigation.isSimulated,
        investigation.startedAt,
        investigation.updatedAt,
        investigation.hypothesis,
        JSON.stringify(investigation.findings),
        JSON.stringify(investigation.evidenceArtifacts),
      ],
    );

    if (!inserted.rows[0]) {
      throw new Error(`Failed to persist investigation "${investigation.id}".`);
    }

    for (const note of investigation.notes) {
      await this.insertNote(investigation.id, note);
    }
    for (const task of investigation.tasks) {
      await this.insertTask(investigation.id, task);
    }
    for (const entry of investigation.timelineEntries) {
      await this.insertTimelineEntry(investigation.id, entry);
    }
    for (const step of investigation.responseWorkflow) {
      await this.upsertWorkflowStep(investigation.id, step);
    }

    const hydrated = await this.hydrateInvestigations(inserted.rows);
    return hydrated[0];
  }

  public async update(id: string, patch: Partial<Investigation>): Promise<Investigation | null> {
    const existing = await this.findById(id);
    if (!existing) {
      return null;
    }

    if (patch.incidentId !== undefined && patch.incidentId !== existing.incidentId) {
      throw new Error(
        `Cannot reassign investigation "${id}" from incident "${existing.incidentId}" to "${patch.incidentId}".`,
      );
    }

    if (patch.notes) {
      for (const note of patch.notes) {
        if (note.incidentId !== existing.incidentId) {
          throw new Error(
            `Investigation note "${note.id}" incidentId "${note.incidentId}" does not match investigation "${existing.id}" incidentId "${existing.incidentId}".`,
          );
        }
      }
    }

    if (patch.tasks) {
      for (const task of patch.tasks) {
        if (task.incidentId !== existing.incidentId) {
          throw new Error(
            `Investigation task "${task.id}" incidentId "${task.incidentId}" does not match investigation "${existing.id}" incidentId "${existing.incidentId}".`,
          );
        }
      }
    }

    if (patch.responseWorkflow) {
      for (const step of patch.responseWorkflow) {
        getWorkflowStepOrder(step.phase);
      }
    }

    // 1. Update scalar columns present in patch (field-scoped; never overwrites siblings).
    const sets: string[] = [];
    const values: unknown[] = [];

    const pushSet = (columnSql: string, value: unknown, cast = ''): void => {
      values.push(value);
      sets.push(`${columnSql} = $${values.length}${cast}`);
    };

    if (patch.title !== undefined) pushSet('title', patch.title);
    if (patch.leadAnalystId !== undefined) pushSet('lead_analyst_id', patch.leadAnalystId);
    if (patch.status !== undefined) pushSet('status', patch.status);
    if (patch.origin !== undefined) pushSet('origin', patch.origin);
    if (patch.isSimulated !== undefined) pushSet('is_simulated', patch.isSimulated);
    if (patch.startedAt !== undefined) pushSet('started_at', patch.startedAt);
    if (patch.updatedAt !== undefined) pushSet('updated_at', patch.updatedAt);
    if (patch.hypothesis !== undefined) pushSet('hypothesis', patch.hypothesis);
    if (patch.findings !== undefined) {
      pushSet('findings', JSON.stringify(patch.findings), '::jsonb');
    }
    if (patch.evidenceArtifacts !== undefined) {
      pushSet('evidence_artifacts', JSON.stringify(patch.evidenceArtifacts), '::jsonb');
    }

    if (sets.length > 0) {
      values.push(id);
      await this.executor.query(
        `UPDATE investigations
         SET ${sets.join(', ')}
         WHERE id = $${values.length}`,
        values,
      );
    }

    // 2. Append-only investigation notes (INSERT new IDs only).
    if (patch.notes) {
      const existingNoteIds = new Set(existing.notes.map((n) => n.id));
      for (const note of patch.notes) {
        if (!existingNoteIds.has(note.id)) {
          await this.insertNote(existing.id, note);
          existingNoteIds.add(note.id);
        }
      }
    }

    // 3. Mutable investigation tasks (INSERT new IDs, UPDATE changed rows scoped by composite key).
    if (patch.tasks) {
      const existingTasksById = new Map(existing.tasks.map((t) => [t.id, t]));
      for (const task of patch.tasks) {
        const prior = existingTasksById.get(task.id);
        if (!prior) {
          await this.insertTask(existing.id, task);
          existingTasksById.set(task.id, task);
        } else if (tasksDiffer(prior, task)) {
          await this.updateTask(existing.id, existing.incidentId, task);
          existingTasksById.set(task.id, task);
        }
      }
    }

    // 4. Append-only investigation timeline entries (INSERT new IDs only regardless of prepended/appended order).
    if (patch.timelineEntries) {
      const existingTimelineIds = new Set(existing.timelineEntries.map((t) => t.id));
      for (const entry of patch.timelineEntries) {
        if (!existingTimelineIds.has(entry.id)) {
          await this.insertTimelineEntry(existing.id, entry);
          existingTimelineIds.add(entry.id);
        }
      }
    }

    // 5. Mutable 7-phase response workflow steps (INSERT/UPDATE changed phases keyed on (investigation_id, phase)).
    if (patch.responseWorkflow) {
      const existingStepsByPhase = new Map(existing.responseWorkflow.map((s) => [s.phase, s]));
      for (const step of patch.responseWorkflow) {
        const prior = existingStepsByPhase.get(step.phase);
        if (!prior || workflowStepsDiffer(prior, step)) {
          await this.upsertWorkflowStep(existing.id, step);
          existingStepsByPhase.set(step.phase, step);
        }
      }
    }

    return this.findById(id);
  }

  private async hydrateInvestigations(rows: InvestigationDbRow[]): Promise<Investigation[]> {
    if (rows.length === 0) {
      return [];
    }

    const invIds = rows.map((r) => r.id);

    // Sequential batched child queries prevent overlapping calls on a single transactional PoolClient.
    const notesResult = await this.executor.query<InvestigationNoteDbRow>(
      `SELECT ${SELECT_NOTE_COLUMNS}
       FROM investigation_notes
       WHERE investigation_id = ANY($1::text[])
       ORDER BY created_at ASC, id ASC`,
      [invIds],
    );
    const tasksResult = await this.executor.query<InvestigationTaskDbRow>(
      `SELECT ${SELECT_TASK_COLUMNS}
       FROM investigation_tasks
       WHERE investigation_id = ANY($1::text[])
       ORDER BY created_at ASC, id ASC`,
      [invIds],
    );
    const timelineResult = await this.executor.query<InvestigationTimelineDbRow>(
      `SELECT ${SELECT_TIMELINE_COLUMNS}
       FROM investigation_timeline_entries
       WHERE investigation_id = ANY($1::text[])
       ORDER BY event_timestamp ASC, created_seq ASC`,
      [invIds],
    );
    const workflowResult = await this.executor.query<InvestigationWorkflowStepDbRow>(
      `SELECT ${SELECT_WORKFLOW_COLUMNS}
       FROM investigation_workflow_steps
       WHERE investigation_id = ANY($1::text[])
       ORDER BY step_order ASC, phase ASC`,
      [invIds],
    );

    const notesByInv = new Map<string, InvestigationNote[]>();
    for (const row of notesResult.rows) {
      const list = notesByInv.get(row.investigation_id) ?? [];
      list.push(mapNoteRow(row));
      notesByInv.set(row.investigation_id, list);
    }

    const tasksByInv = new Map<string, InvestigationTask[]>();
    for (const row of tasksResult.rows) {
      const list = tasksByInv.get(row.investigation_id) ?? [];
      list.push(mapTaskRow(row));
      tasksByInv.set(row.investigation_id, list);
    }

    const timelineByInv = new Map<string, InvestigationTimelineEntry[]>();
    for (const row of timelineResult.rows) {
      const list = timelineByInv.get(row.investigation_id) ?? [];
      list.push(mapTimelineRow(row));
      timelineByInv.set(row.investigation_id, list);
    }

    const workflowByInv = new Map<string, ResponseWorkflowItem[]>();
    for (const row of workflowResult.rows) {
      const list = workflowByInv.get(row.investigation_id) ?? [];
      list.push(mapWorkflowRow(row));
      workflowByInv.set(row.investigation_id, list);
    }

    return rows.map((row) => ({
      id: row.id,
      incidentId: row.incident_id,
      title: row.title,
      leadAnalystId: row.lead_analyst_id,
      status: row.status,
      origin: row.origin,
      isSimulated: Boolean(row.is_simulated),
      startedAt: toIsoTimestamp(row.started_at),
      updatedAt: toIsoTimestamp(row.updated_at),
      hypothesis: row.hypothesis,
      findings: parseStringArrayJson(row.findings, 'findings'),
      evidenceArtifacts: parseStringArrayJson(row.evidence_artifacts, 'evidence_artifacts'),
      notes: notesByInv.get(row.id) ?? [],
      tasks: tasksByInv.get(row.id) ?? [],
      timelineEntries: timelineByInv.get(row.id) ?? [],
      responseWorkflow: workflowByInv.get(row.id) ?? [],
    }));
  }

  private async insertNote(investigationId: string, note: InvestigationNote): Promise<void> {
    await this.executor.query(
      `INSERT INTO investigation_notes (
        id,
        investigation_id,
        incident_id,
        author_id,
        author_name,
        created_at,
        note_type,
        content
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8)`,
      [
        note.id,
        investigationId,
        note.incidentId,
        note.authorId,
        note.authorName,
        note.createdAt,
        note.noteType,
        note.content,
      ],
    );
  }

  private async insertTask(investigationId: string, task: InvestigationTask): Promise<void> {
    await this.executor.query(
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
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12)`,
      [
        task.id,
        investigationId,
        task.incidentId,
        task.title,
        task.description,
        task.assignedAnalystId,
        task.priority,
        task.status,
        task.createdAt,
        task.updatedAt,
        task.completedAt ?? null,
        task.createdByAnalystId,
      ],
    );
  }

  private async updateTask(
    investigationId: string,
    incidentId: string,
    task: InvestigationTask,
  ): Promise<void> {
    const result = await this.executor.query(
      `UPDATE investigation_tasks
       SET title = $4,
           description = $5,
           assigned_analyst_id = $6,
           priority = $7,
           status = $8,
           updated_at = $9,
           completed_at = $10
       WHERE id = $1
         AND investigation_id = $2
         AND incident_id = $3`,
      [
        task.id,
        investigationId,
        incidentId,
        task.title,
        task.description,
        task.assignedAnalystId,
        task.priority,
        task.status,
        task.updatedAt,
        task.completedAt ?? null,
      ],
    );
    if ((result.rowCount ?? 0) === 0) {
      throw new Error(
        `Failed to update investigation task "${task.id}" on investigation "${investigationId}" (incident "${incidentId}").`,
      );
    }
  }

  private async insertTimelineEntry(
    investigationId: string,
    entry: InvestigationTimelineEntry,
  ): Promise<void> {
    await this.executor.query(
      `INSERT INTO investigation_timeline_entries (
        id,
        investigation_id,
        event_timestamp,
        author_id,
        author_name,
        event_type,
        summary
      ) VALUES ($1, $2, $3, $4, $5, $6, $7)`,
      [
        entry.id,
        investigationId,
        entry.timestamp,
        entry.authorId,
        entry.authorName,
        entry.eventType ?? null,
        entry.summary,
      ],
    );
  }

  private async upsertWorkflowStep(
    investigationId: string,
    step: ResponseWorkflowItem,
  ): Promise<void> {
    const stepOrder = getWorkflowStepOrder(step.phase);
    await this.executor.query(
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
      ) VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
      ON CONFLICT (investigation_id, phase) DO UPDATE
        SET step_order = EXCLUDED.step_order,
            title = EXCLUDED.title,
            recommendation = EXCLUDED.recommendation,
            decision_status = EXCLUDED.decision_status,
            decision_note = EXCLUDED.decision_note,
            decided_by_analyst_id = EXCLUDED.decided_by_analyst_id,
            decided_by_analyst_name = EXCLUDED.decided_by_analyst_name,
            decided_at = EXCLUDED.decided_at,
            is_simulated_decision = EXCLUDED.is_simulated_decision`,
      [
        investigationId,
        step.phase,
        stepOrder,
        step.title,
        step.recommendation,
        step.decisionStatus,
        step.decisionNote ?? null,
        step.decidedByAnalystId ?? null,
        step.decidedByAnalystName ?? null,
        step.decidedAt ?? null,
        step.isSimulatedDecision,
      ],
    );
  }
}
