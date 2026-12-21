import { AlertTriangle, Database, RotateCcw } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import { IncidentAnalyticsSection } from '../components/incidents/IncidentAnalyticsSection';
import { IncidentDetailWorkspace } from '../components/incidents/IncidentDetailWorkspace';
import { IncidentOverviewCards } from '../components/incidents/IncidentOverviewCards';
import {
  IncidentQueuePanel,
  type IncidentFiltersState,
} from '../components/incidents/IncidentQueuePanel';
import { ContentPanel } from '../components/ui/ContentPanel';
import { HistoricalDatasetBanner } from '../components/ui/HistoricalDatasetBanner';
import { PageHeader } from '../components/ui/PageHeader';
import { ErrorState, LoadingState } from '../components/ui/StateViews';
import { PermissionGateBanner } from '../components/auth/PermissionGateBanner';
import { useAuth } from '../context/AuthContext';
import { useSentinelQuery } from '../hooks/useSentinelQuery';
import { sentinelApi } from '../services/apiClient';
import type {
  CreateIncidentRequest,
  DataOrigin,
  IncidentDetailPayload,
  IncidentStatus,
  InvestigationNote,
  InvestigationTaskStatus,
  ModuleId,
  ResponseWorkflowItem,
  ResponseWorkflowPhase,
  SeverityLevel,
  UpdateIncidentRequest,
} from '../shared/types/security';

interface IncidentInvestigationPageProps {
  initialIncidentId?: string | null;
  onNavigate?: (
    id: ModuleId,
    options?: {
      incidentId?: string;
      detectionId?: string;
      indicatorId?: string;
      sandboxInvestigationId?: string;
    },
  ) => void;
  onNotificationsRefresh?: () => void;
}

interface ProvenanceScopeState {
  origin: DataOrigin | 'all';
  datasetId: string;
  importId: string;
}

const DEFAULT_PROVENANCE: ProvenanceScopeState = {
  origin: 'all',
  datasetId: '',
  importId: '',
};

const DEFAULT_FILTERS: IncidentFiltersState = {
  severity: 'all',
  status: 'all',
  assignedAnalystId: 'all',
  category: 'all',
  timeRange: 'all',
  search: '',
  sortBy: 'updatedAt',
  sortOrder: 'desc',
};

const ORIGIN_SCOPE_OPTIONS: Array<{
  value: DataOrigin | 'all';
  label: string;
  activeClass: string;
}> = [
  { value: 'all', label: 'All Origins', activeClass: 'bg-[#38BDF8]/15 text-[#38BDF8]' },
  { value: 'SIMULATED', label: 'SIMULATED', activeClass: 'bg-[#38BDF8]/15 text-[#38BDF8]' },
  {
    value: 'PUBLIC_DATASET',
    label: 'PUBLIC_DATASET',
    activeClass: 'bg-[#F59E0B]/15 text-[#F59E0B]',
  },
];

export function IncidentInvestigationPage({
  initialIncidentId = null,
  onNavigate,
  onNotificationsRefresh,
}: IncidentInvestigationPageProps) {
  const [provenance, setProvenance] = useState<ProvenanceScopeState>(DEFAULT_PROVENANCE);
  const { hasPermission, authenticated, openLoginModal, handleAuthError } = useAuth();
  const canWriteIncidents = hasPermission('incidents:write');
  const canWorkflow = hasPermission('incidents:workflow');
  const [filters, setFilters] = useState<IncidentFiltersState>(DEFAULT_FILTERS);
  const [reloadToken, setReloadToken] = useState(0);
  const [selectedIncidentId, setSelectedIncidentId] = useState<string | null>(
    initialIncidentId,
  );

  const [detailData, setDetailData] = useState<IncidentDetailPayload | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [mutating, setMutating] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [actionFeedback, setActionFeedback] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const detailAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (initialIncidentId) {
      setSelectedIncidentId(initialIncidentId);
      setActionFeedback(null);
      setActionError(null);
    }
  }, [initialIncidentId]);

  const trimmedDatasetId = provenance.datasetId.trim();
  const trimmedImportId = provenance.importId.trim();
  const isPublicDatasetScoped =
    provenance.origin === 'PUBLIC_DATASET' ||
    trimmedDatasetId.length > 0 ||
    trimmedImportId.length > 0;
  const hasProvenanceFilter =
    provenance.origin !== 'all' ||
    trimmedDatasetId.length > 0 ||
    trimmedImportId.length > 0;
  const activeOriginScope: 'ALL' | 'SIMULATED' | 'PUBLIC_DATASET' = isPublicDatasetScoped
    ? 'PUBLIC_DATASET'
    : provenance.origin === 'SIMULATED'
      ? 'SIMULATED'
      : 'ALL';

  const effectiveOriginParam =
    provenance.origin === 'all' ? undefined : provenance.origin;
  const effectiveDatasetIdParam = trimmedDatasetId || undefined;
  const effectiveImportIdParam = trimmedImportId || undefined;

  // Backend-known datasets and import batches for honest filter options (falls back to text inputs when empty/unavailable)
  const catalogQuery = useSentinelQuery(
    (signal) => sentinelApi.getDatasetCatalog(signal),
    [],
  );

  const importsQuery = useSentinelQuery(
    (signal) => sentinelApi.listDatasetImports({ limit: 100, offset: 0 }, signal),
    [reloadToken],
  );

  const catalogDatasets = catalogQuery.data?.datasets ?? [];
  const allImportRecords = importsQuery.data?.imports ?? [];
  const filteredImportRecords = useMemo(() => {
    if (!trimmedDatasetId) {
      return allImportRecords;
    }
    return allImportRecords.filter((imp) => imp.datasetId === trimmedDatasetId);
  }, [allImportRecords, trimmedDatasetId]);

  const workspaceQuery = useSentinelQuery(
    (signal) =>
      sentinelApi.getIncidentsWorkspace(
        {
          ...filters,
          origin: effectiveOriginParam,
          datasetId: effectiveDatasetIdParam,
          importId: effectiveImportIdParam,
        },
        signal,
      ),
    [
      filters.severity,
      filters.status,
      filters.assignedAnalystId,
      filters.category,
      filters.timeRange,
      filters.search,
      filters.sortBy,
      filters.sortOrder,
      effectiveOriginParam,
      effectiveDatasetIdParam,
      effectiveImportIdParam,
      reloadToken,
    ],
  );

  const workspace = workspaceQuery.data;

  const { simulatedCount, publicDatasetCount } = useMemo(() => {
    if (!workspace) {
      return { simulatedCount: 0, publicDatasetCount: 0 };
    }
    let simulated = 0;
    let publicDataset = 0;
    for (const item of workspace.incidents) {
      if (item.origin === 'PUBLIC_DATASET' || item.datasetMeta?.isHistorical) {
        publicDataset += 1;
      } else {
        simulated += 1;
      }
    }
    return { simulatedCount: simulated, publicDatasetCount: publicDataset };
  }, [workspace]);

  useEffect(() => {
    if (!workspace) return;
    if (workspace.incidents.length === 0) {
      detailAbortRef.current?.abort();
      setSelectedIncidentId(null);
      setDetailData(null);
      setDetailError(null);
      return;
    }
    const stillPresent = workspace.incidents.some(
      (item) => item.id === selectedIncidentId,
    );
    if (!stillPresent) {
      setSelectedIncidentId(workspace.incidents[0].id);
    }
  }, [workspace, selectedIncidentId]);

  const loadIncidentDetail = useCallback(async (incidentId: string) => {
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;

    setDetailLoading(true);
    setDetailError(null);
    try {
      const res = await sentinelApi.getIncidentDetail(incidentId, controller.signal);
      if (!controller.signal.aborted) {
        setDetailData(res.data);
      }
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') {
        return;
      }
      if (!controller.signal.aborted) {
        setDetailError(
          err instanceof Error ? err.message : 'Unable to load incident dossier.',
        );
      }
    } finally {
      if (!controller.signal.aborted) {
        setDetailLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!selectedIncidentId) {
      detailAbortRef.current?.abort();
      setDetailData(null);
      setDetailError(null);
      return;
    }
    void loadIncidentDetail(selectedIncidentId);
    return () => {
      detailAbortRef.current?.abort();
    };
  }, [selectedIncidentId, loadIncidentDetail]);

  const handleOriginScopeChange = useCallback((nextOrigin: DataOrigin | 'all') => {
    setProvenance((prev) => {
      if (nextOrigin !== 'PUBLIC_DATASET') {
        return { origin: nextOrigin, datasetId: '', importId: '' };
      }
      return { ...prev, origin: nextOrigin };
    });
  }, []);

  const handleDatasetIdChange = useCallback(
    (nextDatasetId: string) => {
      const clean = nextDatasetId.trim();
      setProvenance((prev) => {
        let nextImportId = prev.importId;
        if (clean && nextImportId) {
          const matched = allImportRecords.find((imp) => imp.importId === nextImportId);
          if (
            (matched && matched.datasetId !== clean) ||
            (!matched && prev.datasetId.trim().length > 0 && prev.datasetId.trim() !== clean)
          ) {
            nextImportId = '';
          }
        }
        return {
          origin: clean.length > 0 ? 'PUBLIC_DATASET' : prev.origin,
          datasetId: nextDatasetId,
          importId: nextImportId,
        };
      });
    },
    [allImportRecords],
  );

  const handleImportIdChange = useCallback((nextImportId: string) => {
    const clean = nextImportId.trim();
    setProvenance((prev) => ({
      origin: clean.length > 0 ? 'PUBLIC_DATASET' : prev.origin,
      datasetId: prev.datasetId,
      importId: nextImportId,
    }));
  }, []);

  const resetProvenanceFilters = useCallback(() => {
    setProvenance(DEFAULT_PROVENANCE);
  }, []);

  const updateFilter = useCallback(
    <K extends keyof IncidentFiltersState>(key: K, value: IncidentFiltersState[K]) => {
      setFilters((prev) => ({ ...prev, [key]: value }));
    },
    [],
  );

  const resetFilters = useCallback(() => {
    setFilters(DEFAULT_FILTERS);
  }, []);

  const resetAllFilters = useCallback(() => {
    setProvenance(DEFAULT_PROVENANCE);
    setFilters(DEFAULT_FILTERS);
  }, []);

  const handleSelectStatusFromChart = useCallback((status: IncidentStatus) => {
    setFilters((prev) => ({
      ...prev,
      status: prev.status === status ? 'all' : status,
    }));
  }, []);

  const handleSelectSeverityFromChart = useCallback((severity: SeverityLevel) => {
    setFilters((prev) => ({
      ...prev,
      severity: prev.severity === severity ? 'all' : severity,
    }));
  }, []);

  const handleCreateIncident = useCallback(
    async (payload: CreateIncidentRequest): Promise<boolean> => {
      if (!canWriteIncidents) {
        const msg = authenticated
          ? 'Your role does not include incident creation permission.'
          : 'Sign in as an analyst to create incidents.';
        setCreateError(msg);
        if (!authenticated) openLoginModal(msg);
        return false;
      }
      setCreating(true);
      setCreateError(null);
      setActionFeedback(null);
      setActionError(null);
      try {
        const res = await sentinelApi.createIncident(payload);
        setDetailData(res.data);
        setSelectedIncidentId(res.data.incident.id);
        setReloadToken((n) => n + 1);
        onNotificationsRefresh?.();
        const isHistorical =
          res.data.incident.origin === 'PUBLIC_DATASET' ||
          Boolean(res.data.incident.datasetMeta?.isHistorical);
        setActionFeedback(
          isHistorical
            ? `Created historical public dataset advisory incident ${res.data.incident.id} with investigation dossier ${res.data.investigation.id}.`
            : `Created simulated incident ${res.data.incident.id} with investigation dossier ${res.data.investigation.id}.`,
        );
        return true;
      } catch (err: unknown) {
        setCreateError(handleAuthError(err, 'Failed to create incident.'));
        return false;
      } finally {
        setCreating(false);
      }
    },
    [canWriteIncidents, authenticated, openLoginModal, handleAuthError, onNotificationsRefresh],
  );

  const handleUpdateIncident = useCallback(
    async (payload: UpdateIncidentRequest) => {
      if (!selectedIncidentId) return;
      if (!canWriteIncidents) {
        const msg = authenticated
          ? 'Your role does not include incident update permission.'
          : 'Sign in as an analyst to update incidents.';
        setActionError(msg);
        if (!authenticated) openLoginModal(msg);
        return;
      }
      setMutating(true);
      setActionFeedback(null);
      setActionError(null);
      try {
        const res = await sentinelApi.updateIncident(selectedIncidentId, payload);
        setDetailData(res.data);
        setReloadToken((n) => n + 1);
        onNotificationsRefresh?.();
        const updates: string[] = [];
        if (payload.status) updates.push(`status -> ${payload.status}`);
        if (payload.severity) updates.push(`severity -> ${payload.severity}`);
        if (payload.priority) updates.push(`priority -> ${payload.priority}`);
        if (payload.category) updates.push(`category -> ${payload.category}`);
        if (payload.assignedAnalystId) updates.push('analyst assignment updated');
        setActionFeedback(
          `Updated ${selectedIncidentId}${updates.length > 0 ? ` (${updates.join(', ')})` : ''}.`,
        );
      } catch (err: unknown) {
        setActionError(handleAuthError(err, 'Failed to update incident.'));
      } finally {
        setMutating(false);
      }
    },
    [selectedIncidentId, canWriteIncidents, authenticated, openLoginModal, handleAuthError, onNotificationsRefresh],
  );

  const handleAddNote = useCallback(
    async (payload: {
      noteType: InvestigationNote['noteType'];
      content: string;
    }): Promise<boolean> => {
      if (!selectedIncidentId) return false;
      if (!canWriteIncidents) {
        const msg = authenticated
          ? 'Your role does not include investigation note permission.'
          : 'Sign in as an analyst to add investigation notes.';
        setActionError(msg);
        if (!authenticated) openLoginModal(msg);
        return false;
      }
      setMutating(true);
      setActionFeedback(null);
      setActionError(null);
      try {
        const res = await sentinelApi.addInvestigationNote(selectedIncidentId, payload);
        setDetailData(res.data);
        setReloadToken((n) => n + 1);
        setActionFeedback(`Appended ${payload.noteType} note to dossier timeline.`);
        return true;
      } catch (err: unknown) {
        setActionError(handleAuthError(err, 'Failed to add investigation note.'));
        return false;
      } finally {
        setMutating(false);
      }
    },
    [selectedIncidentId, canWriteIncidents, authenticated, openLoginModal, handleAuthError],
  );

  const handleCreateTask = useCallback(
    async (payload: {
      title: string;
      description?: string;
      assignedAnalystId?: string;
      priority: Exclude<SeverityLevel, 'info'>;
    }): Promise<boolean> => {
      if (!selectedIncidentId) return false;
      if (!canWriteIncidents) {
        const msg = authenticated
          ? 'Your role does not include investigation task permission.'
          : 'Sign in as an analyst to create investigation tasks.';
        setActionError(msg);
        if (!authenticated) openLoginModal(msg);
        return false;
      }
      setMutating(true);
      setActionFeedback(null);
      setActionError(null);
      try {
        const res = await sentinelApi.createInvestigationTask(selectedIncidentId, payload);
        setDetailData(res.data);
        setReloadToken((n) => n + 1);
        setActionFeedback(`Added investigation task "${payload.title}".`);
        return true;
      } catch (err: unknown) {
        setActionError(handleAuthError(err, 'Failed to create investigation task.'));
        return false;
      } finally {
        setMutating(false);
      }
    },
    [selectedIncidentId, canWriteIncidents, authenticated, openLoginModal, handleAuthError],
  );

  const handleUpdateTask = useCallback(
    async (
      taskId: string,
      payload: {
        status?: InvestigationTaskStatus;
        assignedAnalystId?: string;
        priority?: Exclude<SeverityLevel, 'info'>;
      },
    ) => {
      if (!selectedIncidentId) return;
      if (!canWriteIncidents) {
        const msg = authenticated
          ? 'Your role does not include task update permission.'
          : 'Sign in as an analyst to update investigation tasks.';
        setActionError(msg);
        if (!authenticated) openLoginModal(msg);
        return;
      }
      setMutating(true);
      setActionFeedback(null);
      setActionError(null);
      try {
        const res = await sentinelApi.updateInvestigationTask(
          selectedIncidentId,
          taskId,
          payload,
        );
        setDetailData(res.data);
        setReloadToken((n) => n + 1);
        setActionFeedback(`Updated task ${taskId}.`);
      } catch (err: unknown) {
        setActionError(handleAuthError(err, 'Failed to update task.'));
      } finally {
        setMutating(false);
      }
    },
    [selectedIncidentId, canWriteIncidents, authenticated, openLoginModal, handleAuthError],
  );

  const handleRecordWorkflowDecision = useCallback(
    async (
      phase: ResponseWorkflowPhase,
      payload: {
        decisionStatus: ResponseWorkflowItem['decisionStatus'];
        decisionNote?: string;
      },
    ) => {
      if (!selectedIncidentId) return;
      if (!canWorkflow) {
        const msg = authenticated
          ? 'Response workflow decisions require Tier 2 Responder or SOC Lead role.'
          : 'Sign in as a Tier 2 Responder or SOC Lead to record workflow decisions.';
        setActionError(msg);
        if (!authenticated) openLoginModal(msg);
        return;
      }
      setMutating(true);
      setActionFeedback(null);
      setActionError(null);
      try {
        const res = await sentinelApi.recordResponseDecision(
          selectedIncidentId,
          phase,
          payload,
        );
        setDetailData(res.data);
        setReloadToken((n) => n + 1);
        const isHistorical =
          res.data.incident.origin === 'PUBLIC_DATASET' ||
          Boolean(res.data.incident.datasetMeta?.isHistorical);
        setActionFeedback(
          isHistorical
            ? `Recorded advisory historical dataset review decision for "${phase.replace(/_/g, ' ')}".`
            : `Recorded simulated analyst response decision for "${phase.replace(/_/g, ' ')}".`,
        );
      } catch (err: unknown) {
        setActionError(handleAuthError(err, 'Failed to record response decision.'));
      } finally {
        setMutating(false);
      }
    },
    [selectedIncidentId, canWorkflow, authenticated, openLoginModal, handleAuthError],
  );

  const handleAddEvidence = useCallback(
    async (payload: {
      detectionId?: string;
      eventId?: string;
      indicatorId?: string;
      artifactLabel?: string;
      affectedAccount?: string;
    }): Promise<boolean> => {
      if (!selectedIncidentId) return false;
      if (!canWriteIncidents) {
        const msg = authenticated
          ? 'Your role does not include evidence attachment permission.'
          : 'Sign in as an analyst to attach evidence.';
        setActionError(msg);
        if (!authenticated) openLoginModal(msg);
        return false;
      }
      setMutating(true);
      setActionFeedback(null);
      setActionError(null);
      try {
        const res = await sentinelApi.addIncidentEvidence(selectedIncidentId, payload);
        setDetailData(res.data);
        setReloadToken((n) => n + 1);
        const isHistorical =
          res.data.incident.origin === 'PUBLIC_DATASET' ||
          Boolean(res.data.incident.datasetMeta?.isHistorical);
        setActionFeedback(
          isHistorical
            ? 'Attached additional evidence to historical public dataset dossier.'
            : 'Attached additional simulated evidence to incident dossier.',
        );
        return true;
      } catch (err: unknown) {
        setActionError(handleAuthError(err, 'Failed to attach evidence.'));
        return false;
      } finally {
        setMutating(false);
      }
    },
    [selectedIncidentId, canWriteIncidents, authenticated, openLoginModal, handleAuthError],
  );

  const historicalScopeDetail = useMemo(() => {
    const scopeParts: string[] = [];
    if (trimmedDatasetId) {
      scopeParts.push(`dataset "${trimmedDatasetId}"`);
    }
    if (trimmedImportId) {
      scopeParts.push(`import batch "${trimmedImportId}"`);
    }
    const targetPhrase =
      scopeParts.length > 0
        ? `Scoped to ${scopeParts.join(' · ')}.`
        : 'Scoped to PUBLIC_DATASET records.';
    return `${targetPhrase} Showing historical public dataset advisory dossiers for research and retrospective review — not live security incidents or active infrastructure monitoring.`;
  }, [trimmedDatasetId, trimmedImportId]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Incident Investigation"
        subtitle="SOC analyst investigation workspace for triaging simulated incidents and reviewing historical public dataset advisory dossiers, lifecycle transitions, tasks, and documented decisions."
        origin={isPublicDatasetScoped ? 'PUBLIC_DATASET' : 'SIMULATED'}
        contextLabel={
          isPublicDatasetScoped
            ? 'Historical Public Dataset Advisory Dossiers (Not Live)'
            : 'Lifecycle Management & Case Dossiers'
        }
      />

      {!canWriteIncidents && (
        <PermissionGateBanner
          compact
          permission="incidents:write"
          description="Read-only view: sign in as an analyst to create incidents, add notes/tasks, attach evidence, or record workflow decisions."
        />
      )}

      {/* Provenance Scope Filter Bar */}
      <div
        role="region"
        aria-label="Data Provenance Scope Filters"
        className="px-4 py-3 rounded-lg bg-[#111C2E] border border-[#263449] flex flex-wrap items-center gap-3 text-xs"
      >
        <div className="flex items-center gap-1.5 text-[#94A3B8] shrink-0">
          <Database
            className={`w-3.5 h-3.5 ${isPublicDatasetScoped ? 'text-[#F59E0B]' : 'text-[#38BDF8]'}`}
            aria-hidden="true"
          />
          <span className="font-medium text-[#E6EDF7]">Provenance Scope</span>
        </div>

        <div
          role="group"
          aria-label="Filter incidents by data origin"
          className="flex flex-wrap items-center gap-1 p-1 bg-[#0B1220] border border-[#263449] rounded-md"
        >
          {ORIGIN_SCOPE_OPTIONS.map((opt) => (
            <button
              key={opt.value}
              type="button"
              onClick={() => handleOriginScopeChange(opt.value)}
              className={`px-2.5 py-1 text-xs font-mono font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                provenance.origin === opt.value
                  ? opt.activeClass
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>

        {catalogDatasets.length > 0 ? (
          <select
            aria-label="Filter incidents by dataset ID"
            value={provenance.datasetId}
            onChange={(e) => handleDatasetIdChange(e.target.value)}
            className="px-2.5 py-1.5 max-w-[260px] bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#F59E0B]"
          >
            <option value="">Dataset ID: All</option>
            {catalogDatasets.map((ds) => (
              <option key={ds.datasetId} value={ds.datasetId}>
                {ds.datasetId} — {ds.datasetName}
              </option>
            ))}
          </select>
        ) : (
          <input
            type="text"
            aria-label="Filter incidents by dataset ID"
            value={provenance.datasetId}
            onChange={(e) => handleDatasetIdChange(e.target.value)}
            placeholder="Dataset ID (optional)"
            className="px-2.5 py-1.5 w-48 bg-[#0B1220] border border-[#263449] rounded-md text-xs font-mono text-[#E6EDF7] placeholder:text-[#94A3B8] focus:outline-none focus:border-[#F59E0B]"
          />
        )}

        {filteredImportRecords.length > 0 ? (
          <select
            aria-label="Filter incidents by import ID"
            value={provenance.importId}
            onChange={(e) => handleImportIdChange(e.target.value)}
            className="px-2.5 py-1.5 max-w-[280px] bg-[#0B1220] border border-[#263449] rounded-md text-xs font-mono text-[#E6EDF7] focus:outline-none focus:border-[#F59E0B]"
          >
            <option value="">Import ID: All</option>
            {filteredImportRecords.map((imp) => (
              <option key={imp.importId} value={imp.importId}>
                {imp.importId} · {imp.datasetId} ({imp.importedEventsCount} evts)
              </option>
            ))}
          </select>
        ) : (
          <input
            type="text"
            aria-label="Filter incidents by import ID"
            value={provenance.importId}
            onChange={(e) => handleImportIdChange(e.target.value)}
            placeholder="Import ID (optional)"
            className="px-2.5 py-1.5 w-52 bg-[#0B1220] border border-[#263449] rounded-md text-xs font-mono text-[#E6EDF7] placeholder:text-[#94A3B8] focus:outline-none focus:border-[#F59E0B]"
          />
        )}

        {hasProvenanceFilter && (
          <button
            type="button"
            onClick={resetProvenanceFilters}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs text-[#38BDF8] hover:text-[#E6EDF7] cursor-pointer ml-auto"
          >
            <RotateCcw className="w-3 h-3" aria-hidden="true" />
            <span>Reset Provenance</span>
          </button>
        )}
      </div>

      {/* Historical Public Dataset Banner — shown ONLY when scoped to PUBLIC_DATASET / datasetId / importId */}
      {isPublicDatasetScoped && (
        <HistoricalDatasetBanner
          detail={historicalScopeDetail}
          actions={
            <button
              type="button"
              onClick={resetProvenanceFilters}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#F59E0B]/40 rounded-md transition-colors cursor-pointer whitespace-nowrap"
            >
              <RotateCcw className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
              <span>View All Origins</span>
            </button>
          }
        />
      )}

      {workspaceQuery.loading && !workspace && (
        <ContentPanel>
          <LoadingState
            rows={6}
            label={
              isPublicDatasetScoped
                ? 'Loading historical public dataset advisory dossiers...'
                : 'Loading incident queue and investigation dossiers...'
            }
          />
        </ContentPanel>
      )}

      {!workspaceQuery.loading && workspaceQuery.error && !workspace && (
        <ContentPanel>
          <ErrorState
            message={workspaceQuery.error}
            onRetry={workspaceQuery.refetch}
          />
        </ContentPanel>
      )}

      {!workspaceQuery.loading && workspaceQuery.error && workspace && (
        <div
          role="alert"
          className="px-4 py-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/35 flex flex-wrap items-center justify-between gap-3 text-xs text-[#E6EDF7]"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertTriangle className="w-4 h-4 text-[#EF4444] shrink-0" aria-hidden="true" />
            <span className="truncate">
              Unable to refresh incident workspace: {workspaceQuery.error}
            </span>
          </div>
          <button
            type="button"
            onClick={workspaceQuery.refetch}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded cursor-pointer shrink-0"
          >
            <RotateCcw className="w-3 h-3" aria-hidden="true" />
            <span>Retry</span>
          </button>
        </div>
      )}

      {workspace && (
        <>
          <IncidentOverviewCards
            summary={workspace.summary}
            activeOriginScope={activeOriginScope}
            simulatedCount={simulatedCount}
            publicDatasetCount={publicDatasetCount}
            onFilterActive={() =>
              setFilters((prev) => ({ ...prev, status: 'active' }))
            }
            onFilterCriticalHigh={() =>
              setFilters((prev) => ({ ...prev, severity: 'critical' }))
            }
            onFilterResolvedClosed={() =>
              setFilters((prev) => ({ ...prev, status: 'resolved' }))
            }
            onResetFilters={resetFilters}
          />

          <IncidentAnalyticsSection
            summary={workspace.summary}
            selectedStatus={filters.status}
            selectedSeverity={filters.severity}
            onSelectStatus={handleSelectStatusFromChart}
            onSelectSeverity={handleSelectSeverityFromChart}
          />

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <IncidentQueuePanel
              incidents={workspace.incidents}
              analysts={workspace.analysts}
              availableDetections={workspace.availableDetections}
              filters={filters}
              originScope={provenance.origin}
              isPublicDatasetScoped={isPublicDatasetScoped}
              hasProvenanceFilter={hasProvenanceFilter}
              selectedIncidentId={selectedIncidentId}
              refreshing={workspaceQuery.loading}
              creating={creating}
              createError={createError}
              onUpdateFilter={updateFilter}
              onResetFilters={resetFilters}
              onResetAllFilters={resetAllFilters}
              onRefresh={() => setReloadToken((n) => n + 1)}
              onSelectIncident={(id) => {
                setActionFeedback(null);
                setActionError(null);
                setSelectedIncidentId(id);
              }}
              onCreateIncident={handleCreateIncident}
            />

            <IncidentDetailWorkspace
              detail={detailData}
              loading={detailLoading}
              error={detailError}
              mutating={mutating}
              actionFeedback={actionFeedback}
              actionError={actionError}
              onRetry={() => {
                if (selectedIncidentId) void loadIncidentDetail(selectedIncidentId);
              }}
              onUpdateIncident={handleUpdateIncident}
              onAddNote={handleAddNote}
              onCreateTask={handleCreateTask}
              onUpdateTask={handleUpdateTask}
              onRecordWorkflowDecision={handleRecordWorkflowDecision}
              onAddEvidence={handleAddEvidence}
              onNavigate={onNavigate}
            />
          </div>
        </>
      )}
    </div>
  );
}
