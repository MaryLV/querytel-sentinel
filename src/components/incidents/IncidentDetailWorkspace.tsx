import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  ClipboardCheck,
  Clock,
  FileText,
  History,
  Info,
  Link2,
  ListChecks,
  MessageSquarePlus,
  PlusCircle,
  Shield,
  ShieldCheck,
} from 'lucide-react';
import { useEffect, useState } from 'react';
import {
  INCIDENT_CATEGORY_LABELS,
  INCIDENT_PRIORITY_LABELS,
  INCIDENT_STATUS_LABELS,
  INCIDENT_STATUS_TEXT_CLASSES,
  SANDBOX_INVESTIGATION_VERDICT_LABELS,
  SANDBOX_INVESTIGATION_VERDICT_TEXT_CLASSES,
  SANDBOX_RISK_CLASS_TEXT_CLASSES,
  SEVERITY_TEXT_CLASSES,
  TASK_STATUS_CLASSES,
  TASK_STATUS_LABELS,
} from '../../config/theme';
import type {
  IncidentCategory,
  IncidentDetailPayload,
  IncidentPriority,
  IncidentStatus,
  InvestigationNote,
  InvestigationTaskStatus,
  ModuleId,
  ResponseWorkflowItem,
  ResponseWorkflowPhase,
  SeverityLevel,
  UpdateIncidentRequest,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { HistoricalDatasetBanner } from '../ui/HistoricalDatasetBanner';
import { EmptyState, ErrorState, LoadingState } from '../ui/StateViews';
import { OriginLabel, OutcomeIndicator, SeverityIndicator } from '../ui/StatusIndicators';
import {
  formatEventDestination,
  formatEventSource,
  formatFullUtcTimestamp,
} from '../detection/detectionFormatters';

interface IncidentDetailWorkspaceProps {
  detail: IncidentDetailPayload | null;
  loading: boolean;
  error: string | null;
  mutating: boolean;
  actionFeedback: string | null;
  actionError: string | null;
  onRetry: () => void;
  onUpdateIncident: (payload: UpdateIncidentRequest) => Promise<void>;
  onAddNote: (payload: {
    noteType: InvestigationNote['noteType'];
    content: string;
  }) => Promise<boolean>;
  onCreateTask: (payload: {
    title: string;
    description?: string;
    assignedAnalystId?: string;
    priority: Exclude<SeverityLevel, 'info'>;
  }) => Promise<boolean>;
  onUpdateTask: (
    taskId: string,
    payload: {
      status?: InvestigationTaskStatus;
      assignedAnalystId?: string;
      priority?: Exclude<SeverityLevel, 'info'>;
    },
  ) => Promise<void>;
  onRecordWorkflowDecision: (
    phase: ResponseWorkflowPhase,
    payload: {
      decisionStatus: ResponseWorkflowItem['decisionStatus'];
      decisionNote?: string;
    },
  ) => Promise<void>;
  onAddEvidence: (payload: {
    detectionId?: string;
    eventId?: string;
    indicatorId?: string;
    artifactLabel?: string;
    affectedAccount?: string;
  }) => Promise<boolean>;
  onNavigate?: (
    id: ModuleId,
    options?: {
      incidentId?: string;
      detectionId?: string;
      indicatorId?: string;
      sandboxInvestigationId?: string;
    },
  ) => void;
}

type DetailTab = 'overview' | 'timeline' | 'tasks' | 'workflow';

const NOTE_TYPE_LABELS: Record<InvestigationNote['noteType'], string> = {
  observation: 'Observation',
  finding: 'Confirmed Finding',
  hypothesis: 'Hypothesis',
  response_decision: 'Response Decision',
};

const NOTE_TYPE_CLASSES: Record<InvestigationNote['noteType'], string> = {
  observation: 'text-[#06B6D4]',
  finding: 'text-[#22C55E]',
  hypothesis: 'text-[#A78BFA]',
  response_decision: 'text-[#F97316]',
};

const WORKFLOW_DECISION_CLASSES: Record<
  ResponseWorkflowItem['decisionStatus'],
  string
> = {
  pending: 'text-[#94A3B8]',
  recorded: 'text-[#38BDF8]',
  completed: 'text-[#22C55E]',
};

export function IncidentDetailWorkspace({
  detail,
  loading,
  error,
  mutating,
  actionFeedback,
  actionError,
  onRetry,
  onUpdateIncident,
  onAddNote,
  onCreateTask,
  onUpdateTask,
  onRecordWorkflowDecision,
  onAddEvidence,
  onNavigate,
}: IncidentDetailWorkspaceProps) {
  const [activeTab, setActiveTab] = useState<DetailTab>('overview');
  const [pendingResolutionStatus, setPendingResolutionStatus] = useState<
    'resolved' | 'closed' | null
  >(null);
  const [resolutionDraft, setResolutionDraft] = useState('');

  // Note state
  const [noteType, setNoteType] = useState<InvestigationNote['noteType']>('observation');
  const [noteContent, setNoteContent] = useState('');

  // Task state
  const [taskTitle, setTaskTitle] = useState('');
  const [taskDescription, setTaskDescription] = useState('');
  const [taskPriority, setTaskPriority] =
    useState<Exclude<SeverityLevel, 'info'>>('high');
  const [taskAssigneeId, setTaskAssigneeId] = useState('');

  // Evidence attach state
  const [showAttachEvidence, setShowAttachEvidence] = useState(false);
  const [attachDetectionId, setAttachDetectionId] = useState('');
  const [attachEventId, setAttachEventId] = useState('');
  const [attachIndicatorId, setAttachIndicatorId] = useState('');
  const [attachArtifactLabel, setAttachArtifactLabel] = useState('');
  const [attachAccount, setAttachAccount] = useState('');

  // Workflow note drafts keyed by phase
  const [workflowNotes, setWorkflowNotes] = useState<Record<string, string>>({});
  const [workflowStatuses, setWorkflowStatuses] = useState<
    Record<string, ResponseWorkflowItem['decisionStatus']>
  >({});

  useEffect(() => {
    if (detail) {
      setPendingResolutionStatus(null);
      setResolutionDraft(detail.incident.resolutionSummary ?? '');
      setTaskAssigneeId(detail.incident.assignedAnalystId);
      setAttachDetectionId('');
      setAttachEventId('');
      setAttachIndicatorId('');
      setAttachArtifactLabel('');
      setAttachAccount('');

      const noteMap: Record<string, string> = {};
      const statusMap: Record<string, ResponseWorkflowItem['decisionStatus']> = {};
      for (const item of detail.investigation.responseWorkflow) {
        noteMap[item.phase] = item.decisionNote ?? '';
        statusMap[item.phase] = item.decisionStatus;
      }
      setWorkflowNotes(noteMap);
      setWorkflowStatuses(statusMap);
    }
  }, [detail?.incident.id, detail?.incident.updatedAt]);

  const handleTransitionClick = async (targetStatus: IncidentStatus) => {
    if (targetStatus === 'resolved' || targetStatus === 'closed') {
      setPendingResolutionStatus(targetStatus);
      return;
    }
    setPendingResolutionStatus(null);
    await onUpdateIncident({ status: targetStatus });
  };

  const handleConfirmResolution = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!pendingResolutionStatus) return;
    await onUpdateIncident({
      status: pendingResolutionStatus,
      resolutionSummary: resolutionDraft.trim() || undefined,
    });
    setPendingResolutionStatus(null);
  };

  const handleNoteSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = noteContent.trim();
    if (!trimmed) return;
    const ok = await onAddNote({ noteType, content: trimmed });
    if (ok) {
      setNoteContent('');
    }
  };

  const handleTaskSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const trimmed = taskTitle.trim();
    if (!trimmed) return;
    const ok = await onCreateTask({
      title: trimmed,
      description: taskDescription.trim() || undefined,
      assignedAnalystId: taskAssigneeId || undefined,
      priority: taskPriority,
    });
    if (ok) {
      setTaskTitle('');
      setTaskDescription('');
    }
  };

  const handleEvidenceSubmit = async (e: React.FormEvent) => {
    e.preventDefault();
    const ok = await onAddEvidence({
      detectionId: attachDetectionId || undefined,
      eventId: attachEventId || undefined,
      indicatorId: attachIndicatorId || undefined,
      artifactLabel: attachArtifactLabel.trim() || undefined,
      affectedAccount: attachAccount.trim() || undefined,
    });
    if (ok) {
      setAttachDetectionId('');
      setAttachEventId('');
      setAttachIndicatorId('');
      setAttachArtifactLabel('');
      setAttachAccount('');
      setShowAttachEvidence(false);
    }
  };

  const incidentDatasetMeta = detail?.incident.datasetMeta;
  const isHistoricalIncident = Boolean(
    detail &&
      (detail.incident.origin === 'PUBLIC_DATASET' ||
        incidentDatasetMeta?.isHistorical),
  );

  // Aggregate provenance details exclusively from fields returned by the API
  const provenanceDatasetIds = detail
    ? Array.from(
        new Set([
          ...(incidentDatasetMeta?.datasetIds ?? []),
          ...detail.linkedDetections.flatMap((d) => d.datasetMeta?.datasetIds ?? []),
          ...detail.relatedEvents
            .map((e) => e.datasetMeta?.datasetId ?? '')
            .filter(Boolean),
        ]),
      )
    : [];
  const provenanceDatasetNames = detail
    ? Array.from(
        new Set([
          ...(incidentDatasetMeta?.datasetNames ?? []),
          ...detail.linkedDetections.flatMap((d) => d.datasetMeta?.datasetNames ?? []),
          ...detail.relatedEvents
            .map((e) => e.datasetMeta?.datasetName ?? '')
            .filter(Boolean),
        ]),
      )
    : [];
  const provenanceImportIds = detail
    ? Array.from(
        new Set([
          ...(incidentDatasetMeta?.importIds ?? []),
          ...detail.linkedDetections.flatMap((d) => d.datasetMeta?.importIds ?? []),
          ...detail.relatedEvents
            .map((e) => e.datasetMeta?.importId ?? '')
            .filter(Boolean),
        ]),
      )
    : [];
  const provenanceSourceIdentifiers = detail
    ? Array.from(
        new Set(
          detail.relatedEvents
            .map((e) => e.datasetMeta?.sourceIdentifier ?? '')
            .filter(Boolean),
        ),
      )
    : [];
  const provenanceOriginalTimestamps = detail
    ? Array.from(
        new Set([
          ...detail.relatedEvents
            .map((e) => e.datasetMeta?.originalTimestampRaw ?? '')
            .filter(Boolean),
          ...detail.linkedDetections.flatMap(
            (d) => d.datasetMeta?.originalTimestampsSample ?? [],
          ),
        ]),
      ).slice(0, 6)
    : [];
  const provenanceActorUsernames = detail
    ? Array.from(
        new Set([
          ...detail.relatedEvents
            .map((e) => e.actorUsername?.trim() ?? '')
            .filter(Boolean),
          ...detail.linkedDetections.flatMap(
            (d) => d.datasetMeta?.actorUsernames ?? [],
          ),
        ]),
      )
    : [];
  const hasTimestampYearInferredFlag = Boolean(
    incidentDatasetMeta !== undefined ||
      detail?.linkedDetections.some((d) => d.datasetMeta !== undefined) ||
      detail?.relatedEvents.some((e) => e.datasetMeta !== undefined),
  );
  const provenanceTimestampYearInferred = Boolean(
    incidentDatasetMeta?.timestampYearInferred ||
      detail?.linkedDetections.some((d) => d.datasetMeta?.timestampYearInferred) ||
      detail?.relatedEvents.some((e) => e.datasetMeta?.timestampYearInferred),
  );
  const hasAnyProvenanceMetadata = Boolean(
    isHistoricalIncident ||
      incidentDatasetMeta ||
      provenanceDatasetIds.length > 0 ||
      provenanceImportIds.length > 0 ||
      provenanceSourceIdentifiers.length > 0,
  );
  const observedSourceIps = detail
    ? detail.sourceIps.filter((ip) => ip.trim().length > 0)
    : [];
  const observedDestinationIps = detail
    ? detail.destinationIps.filter((ip) => ip.trim().length > 0)
    : [];

  return (
    <ContentPanel
      className="lg:col-span-7"
      title={
        detail
          ? `${detail.incident.id} — Investigation Workspace`
          : 'Investigation Workspace'
      }
      description={
        detail
          ? detail.incident.title
          : 'Select an incident from the queue to inspect its evidence, timeline, tasks, and response workflow.'
      }
      actions={
        detail ? (
          <div className="flex flex-wrap items-center gap-2">
            <OriginLabel
              origin={detail.incident.origin}
              showFullLabel={isHistoricalIncident}
            />
            <SeverityIndicator severity={detail.incident.severity} />
          </div>
        ) : undefined
      }
    >
      {loading && (
        <LoadingState rows={6} label="Loading investigation dossier and evidence..." />
      )}

      {!loading && error && <ErrorState message={error} onRetry={onRetry} />}

      {!loading && !error && !detail && (
        <EmptyState
          title="No incident selected"
          description="Choose an incident from the triage queue or create a new incident record."
        />
      )}

      {!loading && !error && detail && (
        <div className="space-y-5">
          {isHistoricalIncident && (
            <HistoricalDatasetBanner
              compact
              detail={
                incidentDatasetMeta?.historicalDisclosure ??
                'This incident dossier is an advisory research record derived from imported historical public dataset logs. It does not represent a live security incident or active infrastructure threat.'
              }
            />
          )}

          {actionFeedback && (
            <div className="px-4 py-3 rounded-md bg-[#22C55E]/10 border border-[#22C55E]/35 flex items-center gap-2 text-xs text-[#E6EDF7]">
              <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0" aria-hidden="true" />
              <span>{actionFeedback}</span>
            </div>
          )}

          {actionError && (
            <div className="px-4 py-3 rounded-md bg-[#EF4444]/10 border border-[#EF4444]/35 flex items-center gap-2 text-xs text-[#EF4444]">
              <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>{actionError}</span>
            </div>
          )}

          {/* Lifecycle Status & Assignment Controls */}
          <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-4 text-xs">
            <div className="grid grid-cols-2 sm:grid-cols-4 gap-3">
              <div>
                <label htmlFor="detail-severity" className="block text-[#94A3B8] mb-1">
                  Severity
                </label>
                <select
                  id="detail-severity"
                  disabled={mutating}
                  value={detail.incident.severity}
                  onChange={(e) =>
                    void onUpdateIncident({ severity: e.target.value as SeverityLevel })
                  }
                  className={`w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-medium focus:outline-none focus:border-[#38BDF8] ${
                    SEVERITY_TEXT_CLASSES[detail.incident.severity]
                  }`}
                >
                  <option value="critical">Critical</option>
                  <option value="high">High</option>
                  <option value="medium">Medium</option>
                  <option value="low">Low</option>
                  <option value="info">Info</option>
                </select>
              </div>

              <div>
                <label htmlFor="detail-priority" className="block text-[#94A3B8] mb-1">
                  Priority
                </label>
                <select
                  id="detail-priority"
                  disabled={mutating}
                  value={detail.incident.priority}
                  onChange={(e) =>
                    void onUpdateIncident({ priority: e.target.value as IncidentPriority })
                  }
                  className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
                >
                  {(Object.keys(INCIDENT_PRIORITY_LABELS) as IncidentPriority[]).map((p) => (
                    <option key={p} value={p}>
                      {INCIDENT_PRIORITY_LABELS[p]}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="detail-category" className="block text-[#94A3B8] mb-1">
                  Category
                </label>
                <select
                  id="detail-category"
                  disabled={mutating}
                  value={detail.incident.category}
                  onChange={(e) =>
                    void onUpdateIncident({ category: e.target.value as IncidentCategory })
                  }
                  className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
                >
                  {(Object.keys(INCIDENT_CATEGORY_LABELS) as IncidentCategory[]).map((cat) => (
                    <option key={cat} value={cat}>
                      {INCIDENT_CATEGORY_LABELS[cat]}
                    </option>
                  ))}
                </select>
              </div>

              <div>
                <label htmlFor="detail-analyst" className="block text-[#94A3B8] mb-1">
                  Assigned Analyst
                </label>
                <select
                  id="detail-analyst"
                  disabled={mutating}
                  value={detail.incident.assignedAnalystId}
                  onChange={(e) =>
                    void onUpdateIncident({ assignedAnalystId: e.target.value })
                  }
                  className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
                >
                  {detail.analysts.map((analyst) => (
                    <option key={analyst.id} value={analyst.id}>
                      {analyst.name}
                    </option>
                  ))}
                </select>
              </div>
            </div>

            {/* Validated Lifecycle Transition Buttons */}
            <div className="pt-3 border-t border-[#263449] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div>
                <span className="text-[#94A3B8] mr-2">Current Lifecycle State:</span>
                <span
                  className={`font-semibold ${
                    INCIDENT_STATUS_TEXT_CLASSES[detail.incident.status]
                  }`}
                >
                  {INCIDENT_STATUS_LABELS[detail.incident.status]}
                </span>
              </div>

              <div className="flex flex-wrap items-center gap-1.5">
                <span className="text-[#94A3B8] mr-1">Transition to:</span>
                {detail.allowedTransitions.map((nextStatus) => (
                  <button
                    key={nextStatus}
                    type="button"
                    disabled={mutating}
                    onClick={() => void handleTransitionClick(nextStatus)}
                    className={`px-2.5 py-1 rounded border border-[#263449] bg-[#111C2E] hover:border-[#38BDF8]/60 font-medium transition-colors cursor-pointer disabled:opacity-50 ${
                      INCIDENT_STATUS_TEXT_CLASSES[nextStatus]
                    }`}
                  >
                    {INCIDENT_STATUS_LABELS[nextStatus]}
                  </button>
                ))}
              </div>
            </div>

            {pendingResolutionStatus && (
              <form
                onSubmit={handleConfirmResolution}
                className="p-3 rounded bg-[#111C2E] border border-[#22C55E]/35 space-y-2.5"
              >
                <label
                  htmlFor="resolution-summary-input"
                  className="block font-medium text-[#E6EDF7]"
                >
                  Resolution Summary ({INCIDENT_STATUS_LABELS[pendingResolutionStatus]})
                </label>
                <textarea
                  id="resolution-summary-input"
                  rows={2}
                  value={resolutionDraft}
                  onChange={(e) => setResolutionDraft(e.target.value)}
                  placeholder="Document verified root cause, simulated containment/eradication outcome, and handoff guidance..."
                  className="w-full px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded text-[#E6EDF7] placeholder:text-[#94A3B8]/70 focus:outline-none focus:border-[#22C55E]"
                />
                <div className="flex items-center justify-end gap-2">
                  <button
                    type="button"
                    onClick={() => setPendingResolutionStatus(null)}
                    className="px-3 py-1 rounded bg-[#0B1220] border border-[#263449] text-[#94A3B8] hover:text-[#E6EDF7] cursor-pointer"
                  >
                    Cancel
                  </button>
                  <button
                    type="submit"
                    disabled={mutating}
                    className="px-3 py-1 rounded bg-[#22C55E]/15 border border-[#22C55E]/40 text-[#22C55E] font-medium hover:bg-[#22C55E]/25 cursor-pointer disabled:opacity-50"
                  >
                    Confirm {INCIDENT_STATUS_LABELS[pendingResolutionStatus]}
                  </button>
                </div>
              </form>
            )}

            {/* Timestamps */}
            <div className="pt-2 border-t border-[#263449] flex flex-wrap items-center gap-x-5 gap-y-1 text-[11px] font-mono tabular-nums text-[#94A3B8]">
              <span>Created: {formatFullUtcTimestamp(detail.incident.createdAt)}</span>
              <span>Updated: {formatFullUtcTimestamp(detail.incident.updatedAt)}</span>
              {detail.incident.resolvedAt && (
                <span className="text-[#22C55E]">
                  Resolved: {formatFullUtcTimestamp(detail.incident.resolvedAt)}
                </span>
              )}
              {detail.incident.closedAt && (
                <span>
                  Closed: {formatFullUtcTimestamp(detail.incident.closedAt)}
                </span>
              )}
            </div>
          </div>

          {/* Workspace Sub-Navigation Tabs */}
          <div
            role="tablist"
            aria-label="Investigation Workspace Sections"
            className="flex flex-wrap items-center gap-1 p-1 bg-[#0B1220] border border-[#263449] rounded-md"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'overview'}
              onClick={() => setActiveTab('overview')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer ${
                activeTab === 'overview'
                  ? 'bg-[#38BDF8]/15 text-[#38BDF8]'
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              <Shield className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Overview &amp; Evidence</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'timeline'}
              onClick={() => setActiveTab('timeline')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer ${
                activeTab === 'timeline'
                  ? 'bg-[#06B6D4]/15 text-[#06B6D4]'
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              <History className="w-3.5 h-3.5" aria-hidden="true" />
              <span>
                Timeline &amp; Notes ({detail.investigation.notes.length})
              </span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'tasks'}
              onClick={() => setActiveTab('tasks')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer ${
                activeTab === 'tasks'
                  ? 'bg-[#A78BFA]/15 text-[#A78BFA]'
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              <ListChecks className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Tasks ({detail.investigation.tasks.length})</span>
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'workflow'}
              onClick={() => setActiveTab('workflow')}
              className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer ${
                activeTab === 'workflow'
                  ? 'bg-[#22C55E]/15 text-[#22C55E]'
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              <ClipboardCheck className="w-3.5 h-3.5" aria-hidden="true" />
              <span>Response Workflow</span>
            </button>
          </div>

          {/* TAB 1: OVERVIEW & EVIDENCE */}
          {activeTab === 'overview' && (
            <div className="space-y-5 text-xs">
              {hasAnyProvenanceMetadata && (
                <div className="p-4 rounded-lg bg-[#0B1220] border border-[#F59E0B]/35 space-y-3">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <h3 className="text-xs font-semibold uppercase tracking-wider text-[#F59E0B]">
                      Historical Dataset Provenance
                    </h3>
                    <span className="text-[11px] font-medium text-[#F59E0B]">
                      Advisory Only · Not Live Monitoring
                    </span>
                  </div>

                  <dl className="grid grid-cols-1 sm:grid-cols-2 gap-x-4 gap-y-2.5 text-xs">
                    <div>
                      <dt className="text-[11px] text-[#94A3B8]">Origin</dt>
                      <dd className="mt-0.5">
                        <OriginLabel
                          origin={detail.incident.origin}
                          showFullLabel={isHistoricalIncident}
                        />
                      </dd>
                    </div>

                    {(provenanceDatasetNames.length > 0 ||
                      provenanceDatasetIds.length > 0) && (
                      <div>
                        <dt className="text-[11px] text-[#94A3B8]">Dataset Name &amp; ID</dt>
                        {provenanceDatasetNames.length > 0 && (
                          <dd className="text-[#E6EDF7] mt-0.5">
                            {provenanceDatasetNames.join(', ')}
                          </dd>
                        )}
                        {provenanceDatasetIds.length > 0 && (
                          <dd className="font-mono text-[11px] text-[#94A3B8]">
                            {provenanceDatasetIds.join(', ')}
                          </dd>
                        )}
                      </div>
                    )}

                    {provenanceImportIds.length > 0 && (
                      <div>
                        <dt className="text-[11px] text-[#94A3B8]">Import ID(s)</dt>
                        <dd className="font-mono text-[11px] text-[#E6EDF7] mt-0.5 break-all">
                          {provenanceImportIds.join(', ')}
                        </dd>
                      </div>
                    )}

                    {provenanceSourceIdentifiers.length > 0 && (
                      <div>
                        <dt className="text-[11px] text-[#94A3B8]">Source Identifier(s)</dt>
                        <dd className="font-mono text-[11px] text-[#E6EDF7] mt-0.5 break-all">
                          {provenanceSourceIdentifiers.join(', ')}
                        </dd>
                      </div>
                    )}

                    {hasTimestampYearInferredFlag && (
                      <div>
                        <dt className="text-[11px] text-[#94A3B8]">
                          Timestamp Year Provenance
                        </dt>
                        <dd
                          className={`mt-0.5 font-medium ${
                            provenanceTimestampYearInferred
                              ? 'text-[#F59E0B]'
                              : 'text-[#E6EDF7]'
                          }`}
                        >
                          {provenanceTimestampYearInferred
                            ? 'Year inferred (placeholder year used — source log lacked a year)'
                            : 'Explicit year present in source logs'}
                        </dd>
                      </div>
                    )}

                    {provenanceActorUsernames.length > 0 && (
                      <div>
                        <dt className="text-[11px] text-[#94A3B8]">
                          Observed Actor Username(s)
                        </dt>
                        <dd className="font-mono text-[11px] text-[#E6EDF7] mt-0.5 break-words">
                          {provenanceActorUsernames.join(', ')}
                        </dd>
                      </div>
                    )}

                    {provenanceOriginalTimestamps.length > 0 && (
                      <div className="sm:col-span-2">
                        <dt className="text-[11px] text-[#94A3B8]">
                          Original Source Timestamp(s)
                        </dt>
                        <dd className="font-mono text-[11px] text-[#E6EDF7]/90 mt-0.5 break-words">
                          {provenanceOriginalTimestamps.join(' · ')}
                        </dd>
                      </div>
                    )}
                  </dl>

                  <p className="text-[11px] text-[#F59E0B] bg-[#F59E0B]/10 border border-[#F59E0B]/30 rounded px-3 py-2 leading-relaxed">
                    <span className="font-semibold">Advisory Notice:</span>{' '}
                    {incidentDatasetMeta?.historicalDisclosure ??
                      'Historical PUBLIC_DATASET incidents are advisory research records derived from archived public logs and do not represent live security events or active threats.'}
                  </p>
                </div>
              )}

              <div className="space-y-2">
                <h3 className="font-semibold text-[#E6EDF7]">Incident Overview</h3>
                <p className="text-[#94A3B8] leading-relaxed">
                  {detail.incident.description}
                </p>
                {detail.incident.resolutionSummary && (
                  <div className="p-3 rounded bg-[#22C55E]/8 border border-[#22C55E]/30">
                    <span className="font-semibold text-[#22C55E] block mb-1">
                      Resolution Summary
                    </span>
                    <p className="text-[#E6EDF7] leading-relaxed">
                      {detail.incident.resolutionSummary}
                    </p>
                  </div>
                )}
              </div>

              {/* Working Hypothesis */}
              <div className="p-3.5 rounded-md bg-[#0B1220] border border-[#263449]">
                <div className="flex items-center gap-2 font-medium text-[#A78BFA] mb-1">
                  <ShieldCheck className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Working Hypothesis ({detail.investigation.id})</span>
                </div>
                <p className="text-[#E6EDF7] leading-relaxed">
                  {detail.investigation.hypothesis}
                </p>
                {detail.investigation.findings.length > 0 && (
                  <ul className="mt-3 pt-3 border-t border-[#263449] space-y-1.5 text-[#94A3B8]">
                    {detail.investigation.findings.map((finding, idx) => (
                      <li key={idx} className="flex items-start gap-2">
                        <span className="font-mono text-[#A78BFA]">0{idx + 1}.</span>
                        <span className="text-[#E6EDF7]/90 leading-relaxed">{finding}</span>
                      </li>
                    ))}
                  </ul>
                )}
              </div>

              {/* Scope & Network Telemetry */}
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div className="p-3 rounded bg-[#0B1220] border border-[#263449]">
                  <span className="text-[#94A3B8] block mb-1">Source IPs Observed</span>
                  <span className="font-mono text-[#E6EDF7] break-all">
                    {observedSourceIps.length > 0 ? observedSourceIps.join(', ') : 'None'}
                  </span>
                </div>
                <div className="p-3 rounded bg-[#0B1220] border border-[#263449]">
                  <span className="text-[#94A3B8] block mb-1">Destination IPs Observed</span>
                  <span className="font-mono text-[#E6EDF7] break-all">
                    {observedDestinationIps.length > 0
                      ? observedDestinationIps.join(', ')
                      : isHistoricalIncident
                        ? 'Unavailable in source logs'
                        : 'None'}
                  </span>
                </div>
                <div className="p-3 rounded bg-[#0B1220] border border-[#263449]">
                  <span className="text-[#94A3B8] block mb-1">Affected Hosts</span>
                  <span className="font-mono text-[#E6EDF7] break-all">
                    {detail.incident.affectedAssets.length > 0
                      ? detail.incident.affectedAssets.join(', ')
                      : 'None recorded'}
                  </span>
                </div>
                <div className="p-3 rounded bg-[#0B1220] border border-[#263449]">
                  <span className="text-[#94A3B8] block mb-1">Affected Accounts</span>
                  <span className="font-mono text-[#F97316] break-all">
                    {detail.incident.affectedAccounts.length > 0
                      ? detail.incident.affectedAccounts.join(', ')
                      : 'None observed'}
                  </span>
                </div>
              </div>

              {/* Attach Evidence Toggle & Form */}
              <div className="pt-2 border-t border-[#263449] space-y-3">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold text-[#E6EDF7]">
                    Correlated Evidence &amp; Artifacts
                  </h3>
                  <button
                    type="button"
                    onClick={() => setShowAttachEvidence((prev) => !prev)}
                    className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] text-[#38BDF8] font-medium cursor-pointer"
                  >
                    <PlusCircle className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>{showAttachEvidence ? 'Close Evidence Form' : 'Attach Evidence'}</span>
                  </button>
                </div>

                {showAttachEvidence && (
                  <form
                    onSubmit={handleEvidenceSubmit}
                    className="p-3.5 rounded-md bg-[#0B1220] border border-[#38BDF8]/35 space-y-3"
                  >
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2.5">
                      <div>
                        <label
                          htmlFor="attach-detection"
                          className="block text-[#94A3B8] mb-1"
                        >
                          Link Detection Alert
                        </label>
                        <select
                          id="attach-detection"
                          value={attachDetectionId}
                          onChange={(e) => setAttachDetectionId(e.target.value)}
                          className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
                        >
                          <option value="">None</option>
                          {detail.availableDetectionsToLink.map((d) => (
                            <option key={d.id} value={d.id}>
                              {d.id} · {d.title}
                            </option>
                          ))}
                        </select>
                      </div>

                      <div>
                        <label htmlFor="attach-event" className="block text-[#94A3B8] mb-1">
                          Link Security Event
                        </label>
                        <select
                          id="attach-event"
                          value={attachEventId}
                          onChange={(e) => setAttachEventId(e.target.value)}
                          className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
                        >
                          <option value="">None</option>
                          {detail.availableEventsToLink.map((evt) => (
                            <option key={evt.id} value={evt.id}>
                              {evt.id} · {evt.eventType} ({evt.sourceIp})
                            </option>
                          ))}
                        </select>
                      </div>

                      <div>
                        <label
                          htmlFor="attach-indicator"
                          className="block text-[#94A3B8] mb-1"
                        >
                          Link Threat Indicator (IOC)
                        </label>
                        <select
                          id="attach-indicator"
                          value={attachIndicatorId}
                          onChange={(e) => setAttachIndicatorId(e.target.value)}
                          className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
                        >
                          <option value="">None</option>
                          {detail.availableIndicatorsToLink.map((ioc) => (
                            <option key={ioc.id} value={ioc.id}>
                              {ioc.id} · {ioc.value}
                            </option>
                          ))}
                        </select>
                      </div>

                      <div>
                        <label
                          htmlFor="attach-account"
                          className="block text-[#94A3B8] mb-1"
                        >
                          Add Affected Account
                        </label>
                        <input
                          id="attach-account"
                          type="text"
                          value={attachAccount}
                          onChange={(e) => setAttachAccount(e.target.value)}
                          placeholder="e.g., svc-deploy"
                          className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-mono text-[#E6EDF7]"
                        />
                      </div>
                    </div>

                    <div>
                      <label
                        htmlFor="attach-artifact"
                        className="block text-[#94A3B8] mb-1"
                      >
                        Add Evidence Artifact Reference
                      </label>
                      <input
                        id="attach-artifact"
                        type="text"
                        value={attachArtifactLabel}
                        onChange={(e) => setAttachArtifactLabel(e.target.value)}
                        placeholder="e.g., SIM-PCAP-edge-vpn-01-capture.pcap"
                        className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded font-mono text-[#E6EDF7]"
                      />
                    </div>

                    <div className="flex justify-end">
                      <button
                        type="submit"
                        disabled={mutating}
                        className="px-3.5 py-1.5 rounded bg-[#38BDF8]/15 hover:bg-[#38BDF8]/25 border border-[#38BDF8]/40 text-[#38BDF8] font-medium cursor-pointer disabled:opacity-50"
                      >
                        Attach to Dossier
                      </button>
                    </div>
                  </form>
                )}

                {/* Linked Detection Alerts */}
                <div className="space-y-2">
                  <div className="flex items-center justify-between text-[#94A3B8]">
                    <span>
                      Triggered Detection Alerts ({detail.linkedDetections.length})
                    </span>
                  </div>
                  {detail.linkedDetections.length === 0 ? (
                    <p className="text-[#94A3B8]">
                      No detection alerts currently linked. Attach a detection above or escalate from Threat Detection.
                    </p>
                  ) : (
                    <div className="space-y-2">
                      {detail.linkedDetections.map((det) => {
                        const detHistorical =
                          det.origin === 'PUBLIC_DATASET' ||
                          Boolean(det.datasetMeta?.isHistorical);
                        return (
                          <div
                            key={det.id}
                            className="p-3 rounded bg-[#0B1220] border border-[#263449] flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                          >
                            <div className="space-y-0.5">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono text-[#38BDF8]">{det.id}</span>
                                <SeverityIndicator severity={det.severity} />
                                <OriginLabel origin={det.origin} />
                                {detHistorical && (
                                  <span className="text-[11px] font-medium text-[#F59E0B]">
                                    Historical (Not Live)
                                  </span>
                                )}
                                <span className="font-mono text-[#94A3B8] tabular-nums">
                                  Confidence {det.confidence}%
                                </span>
                              </div>
                              <p className="text-[#E6EDF7] font-medium">{det.title}</p>
                              <p className="text-[#94A3B8]">
                                {det.ruleName} · {det.matchedEventCount} matched events
                              </p>
                            </div>
                            {onNavigate && (
                              <button
                                type="button"
                                onClick={() =>
                                  onNavigate('threat-detection', { detectionId: det.id })
                                }
                                className="inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded bg-[#111C2E] border border-[#263449] hover:border-[#38BDF8]/50 text-[#38BDF8] shrink-0 cursor-pointer"
                              >
                                <Link2 className="w-3.5 h-3.5" aria-hidden="true" />
                                <span>Inspect Detection</span>
                              </button>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* Linked Threat Indicators */}
                <div className="space-y-2 pt-2">
                  <div className="flex items-center justify-between">
                    <span className="text-[#94A3B8]">
                      Related Threat Indicators ({detail.relatedIndicators.length})
                    </span>
                    {onNavigate && detail.relatedIndicators.length > 0 && (
                      <button
                        type="button"
                        onClick={() => onNavigate('threat-intelligence')}
                        className="inline-flex items-center gap-1 text-[#D946EF] hover:text-[#E6EDF7] cursor-pointer"
                      >
                        <span>Open Threat Intelligence</span>
                        <ArrowRight className="w-3 h-3" aria-hidden="true" />
                      </button>
                    )}
                  </div>
                  {detail.relatedIndicators.length === 0 ? (
                    <p className="text-[#94A3B8]">No IOC records linked.</p>
                  ) : (
                    <div className="grid grid-cols-1 sm:grid-cols-2 gap-2">
                      {detail.relatedIndicators.map((ioc) => (
                        <div
                          key={ioc.id}
                          className="p-2.5 rounded bg-[#0B1220] border border-[#263449] flex flex-col justify-between gap-1.5"
                        >
                          <div>
                            <div className="flex items-center justify-between gap-2 font-mono">
                              <span className="text-[#D946EF]">{ioc.id}</span>
                              <span className="text-[#94A3B8] tabular-nums">
                                Conf {ioc.confidence}%
                              </span>
                            </div>
                            <div className="font-mono text-[#E6EDF7] mt-1 break-all">
                              {ioc.value}
                            </div>
                            <div className="text-[#94A3B8] mt-1">
                              {ioc.threatActor ?? 'Unattributed'} ·{' '}
                              {ioc.malwareFamily ?? ioc.reputation}
                            </div>
                          </div>
                          {onNavigate && (
                            <button
                              type="button"
                              onClick={() =>
                                onNavigate('threat-intelligence', { indicatorId: ioc.id })
                              }
                              className="inline-flex items-center gap-1 text-[11px] text-[#D946EF] hover:text-[#E6EDF7] cursor-pointer self-start"
                            >
                              <span>Inspect IOC</span>
                              <ArrowRight className="w-3 h-3" aria-hidden="true" />
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>

                {/* Related Security Events */}
                <div className="space-y-2 pt-2">
                  <span className="text-[#94A3B8] block">
                    Related Security Events ({detail.relatedEvents.length})
                  </span>
                  {detail.relatedEvents.length === 0 ? (
                    <p className="text-[#94A3B8]">No telemetry events linked.</p>
                  ) : (
                    <div className="divide-y divide-[#263449] rounded border border-[#263449] bg-[#0B1220]">
                      {detail.relatedEvents.map((evt) => {
                        const evtMeta = evt.datasetMeta;
                        return (
                          <div key={evt.id} className="p-3 space-y-1">
                            <div className="flex flex-wrap items-center justify-between gap-2">
                              <div className="flex flex-wrap items-center gap-2">
                                <span className="font-mono text-[#E6EDF7]">{evt.id}</span>
                                <SeverityIndicator severity={evt.severity} />
                                <OriginLabel origin={evt.origin} />
                                <span className="text-[#E6EDF7] font-medium">
                                  {evt.eventType}
                                </span>
                              </div>
                              <span className="font-mono text-[#94A3B8] tabular-nums">
                                {formatFullUtcTimestamp(evt.timestamp)}
                              </span>
                            </div>
                            <p className="text-[#94A3B8]">{evt.summary}</p>
                            <div className="font-mono text-[11px] text-[#94A3B8] flex flex-wrap gap-x-3 gap-y-0.5 break-words">
                              <span>
                                {formatEventSource(evt)} → {formatEventDestination(evt)} (
                                {evt.protocol})
                              </span>
                              <span>Host: {evt.host}</span>
                              <span className="text-[#A78BFA]">{evt.mitreTechnique}</span>
                              {evt.actorUsername && (
                                <span className="text-[#E6EDF7]">
                                  User: {evt.actorUsername}
                                </span>
                              )}
                              {evt.authOutcome && <span>Auth: {evt.authOutcome}</span>}
                            </div>
                            {evtMeta && (
                              <div className="font-mono text-[11px] text-[#94A3B8] flex flex-wrap items-center gap-x-3 gap-y-0.5 pt-0.5">
                                <span className="text-[#E6EDF7]">
                                  Dataset: {evtMeta.datasetId}
                                </span>
                                <span>Import: {evtMeta.importId}</span>
                                <span>Source: {evtMeta.sourceIdentifier}</span>
                                {typeof evtMeta.sourceLineNumber === 'number' && (
                                  <span>Line #{evtMeta.sourceLineNumber}</span>
                                )}
                                {evtMeta.originalTimestampRaw && (
                                  <span>Raw time: {evtMeta.originalTimestampRaw}</span>
                                )}
                                {evtMeta.timestampYearInferred && (
                                  <span
                                    title={evtMeta.timestampNote}
                                    className="font-sans font-medium text-[#F59E0B]"
                                  >
                                    Year inferred (placeholder)
                                  </span>
                                )}
                              </div>
                            )}
                          </div>
                        );
                      })}
                    </div>
                  )}
                </div>

                {/* Evidence Artifacts */}
                <div className="space-y-2 pt-2">
                  <span className="text-[#94A3B8] block">
                    Evidence Artifacts ({detail.investigation.evidenceArtifacts.length})
                  </span>
                  {detail.investigation.evidenceArtifacts.length === 0 ? (
                    <p className="text-[#94A3B8]">No evidence artifacts attached yet.</p>
                  ) : (
                    <div className="flex flex-wrap gap-2 font-mono">
                      {detail.investigation.evidenceArtifacts.map((artifact) => (
                        <span
                          key={artifact}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded bg-[#0B1220] border border-[#263449] text-[#E6EDF7]"
                        >
                          <FileText
                            className="w-3.5 h-3.5 text-[#06B6D4]"
                            aria-hidden="true"
                          />
                          <span>{artifact}</span>
                        </span>
                      ))}
                    </div>
                  )}
                </div>

                {/* Linked Zero-Day Sandbox Investigations */}
                <div className="space-y-2 pt-3 border-t border-[#263449]">
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[#94A3B8]">
                      Linked Zero-Day Sandbox Investigations (
                      {detail.linkedSandboxInvestigations?.length ?? 0})
                    </span>
                    {onNavigate && (
                      <button
                        type="button"
                        onClick={() => onNavigate('zero-day-sandbox')}
                        className="inline-flex items-center gap-1 text-[#38BDF8] hover:underline cursor-pointer"
                      >
                        <span>Open Zero-Day Sandbox</span>
                        <ArrowRight className="w-3 h-3" aria-hidden="true" />
                      </button>
                    )}
                  </div>
                  {!detail.linkedSandboxInvestigations ||
                  detail.linkedSandboxInvestigations.length === 0 ? (
                    <p className="text-[#94A3B8]">
                      No URL sandbox investigations linked to this incident yet.
                    </p>
                  ) : (
                    <div className="space-y-2">
                      {detail.linkedSandboxInvestigations.map((sbx) => (
                        <div
                          key={sbx.id}
                          className="p-3 rounded bg-[#0B1220] border border-[#263449] flex flex-wrap items-center justify-between gap-2"
                        >
                          <div className="min-w-0 space-y-0.5">
                            <div className="flex flex-wrap items-center gap-2 font-mono">
                              <span className="font-semibold text-[#E6EDF7]">{sbx.id}</span>
                              <span
                                className={`font-semibold uppercase ${
                                  SANDBOX_INVESTIGATION_VERDICT_TEXT_CLASSES[sbx.verdict]
                                }`}
                              >
                                {SANDBOX_INVESTIGATION_VERDICT_LABELS[sbx.verdict]}
                              </span>
                              {sbx.riskAssessment && (
                                <span
                                  className={`tabular-nums ${
                                    SANDBOX_RISK_CLASS_TEXT_CLASSES[
                                      sbx.riskAssessment.classification
                                    ]
                                  }`}
                                >
                                  {sbx.riskAssessment.classification} (
                                  {sbx.riskAssessment.score}/100)
                                </span>
                              )}
                              <OriginLabel origin={sbx.origin} />
                            </div>
                            <p className="font-mono text-[11px] text-[#94A3B8] truncate">
                              {sbx.target.normalizedUrl}
                            </p>
                          </div>
                          {onNavigate && (
                            <button
                              type="button"
                              onClick={() =>
                                onNavigate('zero-day-sandbox', {
                                  sandboxInvestigationId: sbx.id,
                                })
                              }
                              className="inline-flex items-center gap-1.5 px-2.5 py-1 bg-[#111C2E] border border-[#263449] hover:border-[#38BDF8]/60 rounded text-[11px] text-[#E6EDF7] cursor-pointer whitespace-nowrap"
                            >
                              <span>Inspect in Sandbox</span>
                              <ArrowRight className="w-3 h-3 text-[#38BDF8]" />
                            </button>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              </div>
            </div>
          )}

          {/* TAB 2: TIMELINE & ANALYST NOTES */}
          {activeTab === 'timeline' && (
            <div className="space-y-5 text-xs">
              <form
                onSubmit={handleNoteSubmit}
                className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-3"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2 font-semibold text-[#E6EDF7]">
                    <MessageSquarePlus
                      className="w-4 h-4 text-[#06B6D4]"
                      aria-hidden="true"
                    />
                    <span>Append Investigation Note</span>
                  </div>
                  <select
                    aria-label="Note category"
                    value={noteType}
                    onChange={(e) =>
                      setNoteType(e.target.value as InvestigationNote['noteType'])
                    }
                    className="px-2.5 py-1 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
                  >
                    <option value="observation">Observation</option>
                    <option value="finding">Confirmed Finding</option>
                    <option value="hypothesis">Hypothesis</option>
                    <option value="response_decision">Response Decision</option>
                  </select>
                </div>

                <textarea
                  required
                  minLength={4}
                  rows={3}
                  value={noteContent}
                  onChange={(e) => setNoteContent(e.target.value)}
                  placeholder="Record analyst observation, verified finding, or response rationale (notes are append-only)..."
                  className="w-full px-3 py-2 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] placeholder:text-[#94A3B8]/70 focus:outline-none focus:border-[#06B6D4]"
                />

                <div className="flex justify-end">
                  <button
                    type="submit"
                    disabled={mutating}
                    className="px-3.5 py-1.5 rounded bg-[#06B6D4]/15 hover:bg-[#06B6D4]/25 border border-[#06B6D4]/40 text-[#06B6D4] font-medium cursor-pointer disabled:opacity-50"
                  >
                    Append Note
                  </button>
                </div>
              </form>

              {/* Analyst Notes History */}
              <div className="space-y-2.5">
                <h3 className="font-semibold text-[#E6EDF7]">
                  Analyst Notes ({detail.investigation.notes.length})
                </h3>
                {detail.investigation.notes.length === 0 ? (
                  <p className="text-[#94A3B8]">
                    No analyst notes recorded yet. Add an observation or finding above.
                  </p>
                ) : (
                  <div className="space-y-2">
                    {detail.investigation.notes.map((note) => (
                      <div
                        key={note.id}
                        className="p-3 rounded bg-[#0B1220] border border-[#263449] space-y-1.5"
                      >
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <div className="flex items-center gap-2">
                            <span
                              className={`font-medium ${NOTE_TYPE_CLASSES[note.noteType]}`}
                            >
                              {NOTE_TYPE_LABELS[note.noteType]}
                            </span>
                            <span aria-hidden="true" className="text-[#94A3B8]">
                              ·
                            </span>
                            <span className="text-[#E6EDF7] font-medium">
                              {note.authorName}
                            </span>
                          </div>
                          <span className="font-mono text-[#94A3B8] tabular-nums">
                            {formatFullUtcTimestamp(note.createdAt)}
                          </span>
                        </div>
                        <p className="text-[#E6EDF7]/90 leading-relaxed">{note.content}</p>
                      </div>
                    ))}
                  </div>
                )}
              </div>

              {/* Investigation Timeline */}
              <div className="space-y-3 pt-3 border-t border-[#263449]">
                <h3 className="font-semibold text-[#E6EDF7]">
                  Investigation Chronological Timeline (
                  {detail.investigation.timelineEntries.length})
                </h3>
                <div className="space-y-3">
                  {detail.investigation.timelineEntries.map((entry) => (
                    <div key={entry.id} className="flex items-start gap-3">
                      <Clock
                        className="w-3.5 h-3.5 text-[#38BDF8] mt-0.5 shrink-0"
                        aria-hidden="true"
                      />
                      <div>
                        <div className="flex flex-wrap items-center gap-2 text-[#94A3B8]">
                          <span className="font-mono tabular-nums">
                            {formatFullUtcTimestamp(entry.timestamp)}
                          </span>
                          <span aria-hidden="true">·</span>
                          <span className="text-[#E6EDF7] font-medium">
                            {entry.authorName}
                          </span>
                          {entry.eventType && (
                            <>
                              <span aria-hidden="true">·</span>
                              <span className="font-mono text-[#38BDF8]">
                                {entry.eventType}
                              </span>
                            </>
                          )}
                        </div>
                        <p className="text-[#94A3B8] mt-0.5 leading-relaxed">
                          {entry.summary}
                        </p>
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              {/* Linked Audit Logs */}
              <div className="space-y-2.5 pt-3 border-t border-[#263449]">
                <div className="flex items-center justify-between">
                  <h3 className="font-semibold text-[#E6EDF7]">
                    Audit Trail ({detail.relatedAuditLogs.length})
                  </h3>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() => onNavigate('audit-reporting')}
                      className="inline-flex items-center gap-1 text-[#38BDF8] hover:text-[#E6EDF7] cursor-pointer"
                    >
                      <span>Open Audit &amp; Reporting</span>
                      <ArrowRight className="w-3 h-3" aria-hidden="true" />
                    </button>
                  )}
                </div>
                {detail.relatedAuditLogs.length === 0 ? (
                  <p className="text-[#94A3B8]">
                    Audit logs will appear here as analyst actions are recorded.
                  </p>
                ) : (
                  <div className="divide-y divide-[#263449] rounded border border-[#263449] bg-[#0B1220]">
                    {detail.relatedAuditLogs.slice(0, 8).map((log) => (
                      <div
                        key={log.id}
                        className="p-2.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2"
                      >
                        <div className="space-y-0.5">
                          <div className="flex items-center gap-2 font-mono">
                            <span className="text-[#E6EDF7]">{log.action}</span>
                            <OutcomeIndicator outcome={log.outcome} />
                          </div>
                          <p className="text-[#94A3B8]">{log.details}</p>
                        </div>
                        <div className="font-mono text-[11px] text-[#94A3B8] tabular-nums shrink-0 text-right">
                          <div>{log.actorName}</div>
                          <div>{formatFullUtcTimestamp(log.timestamp)}</div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 3: INVESTIGATION TASKS */}
          {activeTab === 'tasks' && (
            <div className="space-y-5 text-xs">
              <form
                onSubmit={handleTaskSubmit}
                className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-3"
              >
                <h3 className="font-semibold text-[#E6EDF7]">
                  Create Investigation Task
                </h3>
                <div className="grid grid-cols-1 sm:grid-cols-3 gap-2.5">
                  <div className="sm:col-span-3">
                    <label htmlFor="task-title" className="block text-[#94A3B8] mb-1">
                      Task Title
                    </label>
                    <input
                      id="task-title"
                      type="text"
                      required
                      minLength={3}
                      value={taskTitle}
                      onChange={(e) => setTaskTitle(e.target.value)}
                      placeholder="e.g., Verify MFA logs and session revocation for target user"
                      className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
                    />
                  </div>
                  <div className="sm:col-span-3">
                    <label htmlFor="task-desc" className="block text-[#94A3B8] mb-1">
                      Instructions / Scope (optional)
                    </label>
                    <input
                      id="task-desc"
                      type="text"
                      value={taskDescription}
                      onChange={(e) => setTaskDescription(e.target.value)}
                      placeholder="Details for the assigned SOC responder..."
                      className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
                    />
                  </div>
                  <div>
                    <label htmlFor="task-priority" className="block text-[#94A3B8] mb-1">
                      Priority
                    </label>
                    <select
                      id="task-priority"
                      value={taskPriority}
                      onChange={(e) =>
                        setTaskPriority(
                          e.target.value as Exclude<SeverityLevel, 'info'>,
                        )
                      }
                      className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
                    >
                      <option value="critical">Critical</option>
                      <option value="high">High</option>
                      <option value="medium">Medium</option>
                      <option value="low">Low</option>
                    </select>
                  </div>
                  <div>
                    <label htmlFor="task-assignee" className="block text-[#94A3B8] mb-1">
                      Assign Analyst
                    </label>
                    <select
                      id="task-assignee"
                      value={taskAssigneeId}
                      onChange={(e) => setTaskAssigneeId(e.target.value)}
                      className="w-full px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
                    >
                      {detail.analysts.map((a) => (
                        <option key={a.id} value={a.id}>
                          {a.name}
                        </option>
                      ))}
                    </select>
                  </div>
                  <div className="flex items-end justify-end">
                    <button
                      type="submit"
                      disabled={mutating}
                      className="w-full px-3 py-1.5 rounded bg-[#A78BFA]/15 hover:bg-[#A78BFA]/25 border border-[#A78BFA]/40 text-[#A78BFA] font-medium cursor-pointer disabled:opacity-50"
                    >
                      Add Task
                    </button>
                  </div>
                </div>
              </form>

              <div className="space-y-2.5">
                <h3 className="font-semibold text-[#E6EDF7]">
                  Checklist &amp; Responder Tasks ({detail.investigation.tasks.length})
                </h3>
                {detail.investigation.tasks.length === 0 ? (
                  <p className="text-[#94A3B8]">
                    No tasks created for this investigation yet.
                  </p>
                ) : (
                  <div className="space-y-2.5">
                    {detail.investigation.tasks.map((task) => (
                      <div
                        key={task.id}
                        className="p-3.5 rounded bg-[#0B1220] border border-[#263449] space-y-2.5"
                      >
                        <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-2">
                          <div className="space-y-1">
                            <div className="flex items-center gap-2">
                              <span className="font-mono text-[#94A3B8]">{task.id}</span>
                              <SeverityIndicator severity={task.priority} />
                            </div>
                            <p className="text-sm font-medium text-[#E6EDF7]">
                              {task.title}
                            </p>
                            {task.description && (
                              <p className="text-[#94A3B8] leading-relaxed">
                                {task.description}
                              </p>
                            )}
                          </div>
                          <span
                            className={`font-medium shrink-0 ${
                              TASK_STATUS_CLASSES[task.status]
                            }`}
                          >
                            {TASK_STATUS_LABELS[task.status]}
                          </span>
                        </div>

                        <div className="pt-2 border-t border-[#263449] flex flex-wrap items-center justify-between gap-2">
                          <div className="flex flex-wrap items-center gap-2">
                            <select
                              aria-label={`Status for ${task.title}`}
                              disabled={mutating}
                              value={task.status}
                              onChange={(e) =>
                                void onUpdateTask(task.id, {
                                  status: e.target.value as InvestigationTaskStatus,
                                })
                              }
                              className="px-2 py-1 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
                            >
                              <option value="pending">Pending</option>
                              <option value="in_progress">In Progress</option>
                              <option value="completed">Completed</option>
                              <option value="blocked">Blocked</option>
                            </select>

                            <select
                              aria-label={`Assignee for ${task.title}`}
                              disabled={mutating}
                              value={task.assignedAnalystId}
                              onChange={(e) =>
                                void onUpdateTask(task.id, {
                                  assignedAnalystId: e.target.value,
                                })
                              }
                              className="px-2 py-1 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
                            >
                              {detail.analysts.map((a) => (
                                <option key={a.id} value={a.id}>
                                  {a.name}
                                </option>
                              ))}
                            </select>
                          </div>

                          <div className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
                            {task.completedAt
                              ? `Completed: ${formatFullUtcTimestamp(task.completedAt)}`
                              : `Updated: ${formatFullUtcTimestamp(task.updatedAt)}`}
                          </div>
                        </div>
                      </div>
                    ))}
                  </div>
                )}
              </div>
            </div>
          )}

          {/* TAB 4: RESPONSE WORKFLOW (ANALYST DECISIONS / SIMULATED OR ADVISORY ONLY) */}
          {activeTab === 'workflow' && (
            <div className="space-y-4 text-xs">
              {isHistoricalIncident ? (
                <div className="p-3.5 rounded-md bg-[#F59E0B]/10 border border-[#F59E0B]/35 flex items-start gap-3">
                  <Info
                    className="w-4 h-4 text-[#F59E0B] mt-0.5 shrink-0"
                    aria-hidden="true"
                  />
                  <p className="text-[#E6EDF7]/90 leading-relaxed">
                    <span className="text-[#F59E0B] font-semibold">
                      Advisory-Only Historical Dataset Review (Not Live Response):
                    </span>{' '}
                    This incident originates from an imported historical public dataset and
                    does not represent a live security event. Workflow entries below document
                    advisory research review decisions only; no containment, host isolation,
                    or live remediation actions are executed.
                  </p>
                </div>
              ) : (
                <div className="p-3.5 rounded-md bg-[#0B1220] border border-[#263449] flex items-start gap-3">
                  <Info
                    className="w-4 h-4 text-[#06B6D4] mt-0.5 shrink-0"
                    aria-hidden="true"
                  />
                  <p className="text-[#94A3B8] leading-relaxed">
                    <span className="text-[#E6EDF7] font-medium">
                      Analyst Response Decisions Only (Simulated Mode):
                    </span>{' '}
                    Workflow phases below record analyst triage, containment, eradication, and
                    recovery decisions inside the simulated dossier and audit trail. No live
                    firewall blocking, host isolation, or directory account disabling is
                    executed.
                  </p>
                </div>
              )}

              <div className="space-y-3">
                {detail.investigation.responseWorkflow.map((item) => {
                  const statusValue =
                    workflowStatuses[item.phase] ?? item.decisionStatus;
                  const noteValue = workflowNotes[item.phase] ?? '';
                  return (
                    <div
                      key={item.phase}
                      className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-3"
                    >
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <div>
                          <h4 className="text-sm font-semibold text-[#E6EDF7]">
                            {item.title}
                          </h4>
                          <p className="text-[#94A3B8] mt-0.5 leading-relaxed">
                            {item.recommendation}
                          </p>
                        </div>
                        <span
                          className={`font-mono uppercase font-medium shrink-0 ${
                            WORKFLOW_DECISION_CLASSES[item.decisionStatus]
                          }`}
                        >
                          {item.decisionStatus} ·{' '}
                          {isHistoricalIncident ? 'Advisory Decision' : 'Simulated Decision'}
                        </span>
                      </div>

                      <div className="grid grid-cols-1 sm:grid-cols-12 gap-2.5 items-center pt-2 border-t border-[#263449]">
                        <select
                          aria-label={`Decision status for ${item.title}`}
                          value={statusValue}
                          onChange={(e) =>
                            setWorkflowStatuses((prev) => ({
                              ...prev,
                              [item.phase]: e.target.value as ResponseWorkflowItem['decisionStatus'],
                            }))
                          }
                          className="sm:col-span-3 px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7]"
                        >
                          <option value="pending">Pending</option>
                          <option value="recorded">Decision Recorded</option>
                          <option value="completed">Phase Completed</option>
                        </select>

                        <input
                          type="text"
                          aria-label={`Decision note for ${item.title}`}
                          value={noteValue}
                          onChange={(e) =>
                            setWorkflowNotes((prev) => ({
                              ...prev,
                              [item.phase]: e.target.value,
                            }))
                          }
                          placeholder={
                            isHistoricalIncident
                              ? 'Record advisory research review rationale (non-operational)...'
                              : 'Record analyst containment/eradication decision rationale...'
                          }
                          className="sm:col-span-7 px-2.5 py-1.5 bg-[#111C2E] border border-[#263449] rounded text-[#E6EDF7] placeholder:text-[#94A3B8]/70"
                        />

                        <button
                          type="button"
                          disabled={mutating}
                          onClick={() =>
                            void onRecordWorkflowDecision(item.phase, {
                              decisionStatus: statusValue,
                              decisionNote: noteValue.trim() || undefined,
                            })
                          }
                          className="sm:col-span-2 px-3 py-1.5 rounded bg-[#22C55E]/15 hover:bg-[#22C55E]/25 border border-[#22C55E]/40 text-[#22C55E] font-medium cursor-pointer disabled:opacity-50"
                        >
                          Save Decision
                        </button>
                      </div>

                      {item.decidedAt && (
                        <div className="text-[11px] font-mono text-[#94A3B8] tabular-nums">
                          Recorded by {item.decidedByAnalystName ?? item.decidedByAnalystId} on{' '}
                          {formatFullUtcTimestamp(item.decidedAt)}
                        </div>
                      )}
                    </div>
                  );
                })}
              </div>
            </div>
          )}
        </div>
      )}
    </ContentPanel>
  );
}
