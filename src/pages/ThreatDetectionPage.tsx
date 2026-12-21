import { AlertTriangle, Database, RotateCcw } from 'lucide-react';
import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  DetectionAlertsTable,
  type DetectionFiltersState,
} from '../components/detection/DetectionAlertsTable';
import { DetectionAnalyticsSection } from '../components/detection/DetectionAnalyticsSection';
import { DetectionDetailPanel } from '../components/detection/DetectionDetailPanel';
import { DetectionOverviewCards } from '../components/detection/DetectionOverviewCards';
import { DetectionRulesPanel } from '../components/detection/DetectionRulesPanel';
import {
  EventStreamPanel,
  type EventStreamFilterState,
} from '../components/detection/EventStreamPanel';
import { ContentPanel } from '../components/ui/ContentPanel';
import { HistoricalDatasetBanner } from '../components/ui/HistoricalDatasetBanner';
import { PageHeader } from '../components/ui/PageHeader';
import { ErrorState, LoadingState } from '../components/ui/StateViews';
import { PermissionGateBanner } from '../components/auth/PermissionGateBanner';
import { useAuth } from '../context/AuthContext';
import { useSentinelQuery } from '../hooks/useSentinelQuery';
import { sentinelApi } from '../services/apiClient';
import type {
  CreateIncidentFromDetectionRequest,
  DataOrigin,
  DetectionAlertStatus,
  DetectionCategory,
  DetectionDetailPayload,
  ModuleId,
} from '../shared/types/security';

interface ThreatDetectionPageProps {
  initialDetectionId?: string | null;
  onNavigate?: (
    id: ModuleId,
    options?: { incidentId?: string; detectionId?: string; indicatorId?: string },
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

const DEFAULT_FILTERS: DetectionFiltersState = {
  severity: 'all',
  category: 'all',
  status: 'all',
  timeRange: 'all',
  sourceIp: 'all',
  ruleName: 'all',
  search: '',
  sortBy: 'detectedAt',
  sortOrder: 'desc',
};

const DEFAULT_EVENT_FILTERS: EventStreamFilterState = {
  severity: 'all',
  status: 'all',
  search: '',
  limit: 25,
  offset: 0,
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

type WorkspaceTab = 'alerts' | 'rules' | 'events';

export function ThreatDetectionPage({
  initialDetectionId = null,
  onNavigate,
  onNotificationsRefresh,
}: ThreatDetectionPageProps) {
  const { hasPermission, authenticated, openLoginModal, handleAuthError } = useAuth();
  const canTriageDetections = hasPermission('detections:triage');
  const canWriteIncidents = hasPermission('incidents:write');
  const canAdminRules = hasPermission('detection_rules:admin');
  const [activeTab, setActiveTab] = useState<WorkspaceTab>('alerts');
  const [provenance, setProvenance] = useState<ProvenanceScopeState>(DEFAULT_PROVENANCE);
  const [filters, setFilters] = useState<DetectionFiltersState>(DEFAULT_FILTERS);
  const [eventFilters, setEventFilters] =
    useState<EventStreamFilterState>(DEFAULT_EVENT_FILTERS);
  const [reloadToken, setReloadToken] = useState(0);

  // Selected detection & inspection state
  const [selectedDetectionId, setSelectedDetectionId] = useState<string | null>(
    initialDetectionId,
  );
  const [detailData, setDetailData] = useState<DetectionDetailPayload | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [detailMutating, setDetailMutating] = useState(false);
  const [actionFeedback, setActionFeedback] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);
  const [togglingRuleId, setTogglingRuleId] = useState<string | null>(null);
  const detailAbortRef = useRef<AbortController | null>(null);

  useEffect(() => {
    if (initialDetectionId) {
      setSelectedDetectionId(initialDetectionId);
      setActiveTab('alerts');
      setActionFeedback(null);
      setActionError(null);
    }
  }, [initialDetectionId]);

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
  const effectiveTimeRange = isPublicDatasetScoped ? 'all' : filters.timeRange;

  // Backend-known datasets and import batches for honest filter options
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
      sentinelApi.getDetectionsWorkspace(
        {
          ...filters,
          timeRange: effectiveTimeRange,
          origin: effectiveOriginParam,
          datasetId: effectiveDatasetIdParam,
          importId: effectiveImportIdParam,
        },
        signal,
      ),
    [
      filters.severity,
      filters.category,
      filters.status,
      effectiveTimeRange,
      filters.sourceIp,
      filters.ruleName,
      filters.search,
      filters.sortBy,
      filters.sortOrder,
      effectiveOriginParam,
      effectiveDatasetIdParam,
      effectiveImportIdParam,
      reloadToken,
    ],
  );

  const eventsQuery = useSentinelQuery(
    (signal) =>
      sentinelApi.getEvents(
        {
          origin: effectiveOriginParam,
          datasetId: effectiveDatasetIdParam,
          importId: effectiveImportIdParam,
          severity: eventFilters.severity,
          status: eventFilters.status,
          search: eventFilters.search,
          limit: eventFilters.limit,
          offset: eventFilters.offset,
        },
        signal,
      ),
    [
      effectiveOriginParam,
      effectiveDatasetIdParam,
      effectiveImportIdParam,
      eventFilters.severity,
      eventFilters.status,
      eventFilters.search,
      eventFilters.limit,
      eventFilters.offset,
      reloadToken,
    ],
  );

  const loadDetectionDetail = useCallback(async (detectionId: string) => {
    detailAbortRef.current?.abort();
    const controller = new AbortController();
    detailAbortRef.current = controller;

    setDetailLoading(true);
    setDetailError(null);
    try {
      const res = await sentinelApi.getDetectionDetail(detectionId, controller.signal);
      if (!controller.signal.aborted) {
        setDetailData(res.data);
      }
    } catch (err: unknown) {
      if (err instanceof Error && err.name === 'AbortError') {
        return;
      }
      if (!controller.signal.aborted) {
        setDetailError(
          err instanceof Error ? err.message : 'Unable to load detection inspection.',
        );
      }
    } finally {
      if (!controller.signal.aborted) {
        setDetailLoading(false);
      }
    }
  }, []);

  useEffect(() => {
    if (!selectedDetectionId) {
      detailAbortRef.current?.abort();
      setDetailData(null);
      setDetailError(null);
      return;
    }
    void loadDetectionDetail(selectedDetectionId);
    return () => {
      detailAbortRef.current?.abort();
    };
  }, [selectedDetectionId, loadDetectionDetail]);

  const handleOriginScopeChange = useCallback((nextOrigin: DataOrigin | 'all') => {
    setProvenance((prev) => {
      if (nextOrigin !== 'PUBLIC_DATASET') {
        return { origin: nextOrigin, datasetId: '', importId: '' };
      }
      return { ...prev, origin: nextOrigin };
    });
    if (nextOrigin === 'PUBLIC_DATASET') {
      setFilters((prev) => (prev.timeRange === 'all' ? prev : { ...prev, timeRange: 'all' }));
    }
    setEventFilters((prev) => (prev.offset === 0 ? prev : { ...prev, offset: 0 }));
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
      if (clean.length > 0) {
        setFilters((prev) => (prev.timeRange === 'all' ? prev : { ...prev, timeRange: 'all' }));
      }
      setEventFilters((prev) => (prev.offset === 0 ? prev : { ...prev, offset: 0 }));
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
    if (clean.length > 0) {
      setFilters((prev) => (prev.timeRange === 'all' ? prev : { ...prev, timeRange: 'all' }));
    }
    setEventFilters((prev) => (prev.offset === 0 ? prev : { ...prev, offset: 0 }));
  }, []);

  const resetProvenanceFilters = useCallback(() => {
    setProvenance(DEFAULT_PROVENANCE);
    setEventFilters((prev) => (prev.offset === 0 ? prev : { ...prev, offset: 0 }));
  }, []);

  const updateFilter = useCallback(
    <K extends keyof DetectionFiltersState>(key: K, value: DetectionFiltersState[K]) => {
      setFilters((prev) => ({ ...prev, [key]: value }));
    },
    [],
  );

  const updateEventFilter = useCallback(
    (patch: Partial<EventStreamFilterState>, resetOffset = true) => {
      setEventFilters((prev) => ({
        ...prev,
        ...patch,
        offset: resetOffset ? 0 : (patch.offset ?? prev.offset),
      }));
    },
    [],
  );

  const resetDetectionFilters = useCallback(() => {
    setFilters(DEFAULT_FILTERS);
  }, []);

  const resetEventFilters = useCallback(() => {
    setEventFilters((prev) => ({
      ...DEFAULT_EVENT_FILTERS,
      limit: prev.limit,
    }));
  }, []);

  const resetAllFilters = useCallback(() => {
    setProvenance(DEFAULT_PROVENANCE);
    setFilters(DEFAULT_FILTERS);
    setEventFilters(DEFAULT_EVENT_FILTERS);
  }, []);

  const handleSelectCategoryFromChart = useCallback((category: DetectionCategory) => {
    setFilters((prev) => ({
      ...prev,
      category: prev.category === category ? 'all' : category,
    }));
    setActiveTab('alerts');
  }, []);

  const handleInspectDetection = useCallback((detectionId: string) => {
    setActionFeedback(null);
    setActionError(null);
    setSelectedDetectionId(detectionId);
  }, []);

  const handleUpdateDetectionStatus = useCallback(
    async (status: DetectionAlertStatus) => {
      if (!selectedDetectionId) return;
      if (!canTriageDetections) {
        const msg = authenticated
          ? 'Your role does not include detection triage permission.'
          : 'Sign in as an analyst to update detection triage status.';
        setActionError(msg);
        if (!authenticated) openLoginModal(msg);
        return;
      }
      setDetailMutating(true);
      setActionFeedback(null);
      setActionError(null);
      try {
        await sentinelApi.updateDetectionStatus(selectedDetectionId, status);
        await loadDetectionDetail(selectedDetectionId);
        setReloadToken((n) => n + 1);
        setActionFeedback(`Detection triage status updated to "${status}".`);
      } catch (err: unknown) {
        setActionError(handleAuthError(err, 'Failed to update detection status.'));
      } finally {
        setDetailMutating(false);
      }
    },
    [selectedDetectionId, canTriageDetections, authenticated, openLoginModal, handleAuthError, loadDetectionDetail],
  );

  const handleCreateIncident = useCallback(
    async (payload: CreateIncidentFromDetectionRequest) => {
      if (!selectedDetectionId) return;
      if (!canWriteIncidents) {
        const msg = authenticated
          ? 'Your role does not include incident creation permission.'
          : 'Sign in as an analyst to create incidents from detections.';
        setActionError(msg);
        if (!authenticated) openLoginModal(msg);
        return;
      }
      setDetailMutating(true);
      setActionFeedback(null);
      setActionError(null);
      try {
        const res = await sentinelApi.createIncidentFromDetection(
          selectedDetectionId,
          payload,
        );
        setDetailData(res.data.detail);
        setReloadToken((n) => n + 1);
        onNotificationsRefresh?.();
        setActionFeedback(
          `Created incident ${res.data.incident.id} and linked investigation dossier.`,
        );
      } catch (err: unknown) {
        setActionError(handleAuthError(err, 'Failed to create incident from detection.'));
      } finally {
        setDetailMutating(false);
      }
    },
    [selectedDetectionId, canWriteIncidents, authenticated, openLoginModal, handleAuthError, onNotificationsRefresh],
  );

  const handleLinkIncident = useCallback(
    async (incidentId: string) => {
      if (!selectedDetectionId) return;
      if (!canWriteIncidents) {
        const msg = authenticated
          ? 'Your role does not include incident link permission.'
          : 'Sign in as an analyst to link detections to incidents.';
        setActionError(msg);
        if (!authenticated) openLoginModal(msg);
        return;
      }
      setDetailMutating(true);
      setActionFeedback(null);
      setActionError(null);
      try {
        const res = await sentinelApi.linkDetectionToIncident(
          selectedDetectionId,
          incidentId,
        );
        setDetailData(res.data);
        setReloadToken((n) => n + 1);
        setActionFeedback(`Linked detection ${selectedDetectionId} to incident ${incidentId}.`);
      } catch (err: unknown) {
        setActionError(handleAuthError(err, 'Failed to link incident.'));
      } finally {
        setDetailMutating(false);
      }
    },
    [selectedDetectionId, canWriteIncidents, authenticated, openLoginModal, handleAuthError],
  );

  const handleToggleRule = useCallback(
    async (ruleId: string, enabled: boolean) => {
      if (!canAdminRules) {
        const msg = authenticated
          ? 'Only SOC Leads can modify detection rule configuration.'
          : 'Sign in as a SOC Lead to enable or disable detection rules.';
        setActionError(msg);
        if (!authenticated) openLoginModal(msg);
        return;
      }
      setTogglingRuleId(ruleId);
      setActionError(null);
      try {
        await sentinelApi.toggleDetectionRule(ruleId, enabled);
        setReloadToken((n) => n + 1);
        if (selectedDetectionId) {
          await loadDetectionDetail(selectedDetectionId).catch(() => {
            setSelectedDetectionId(null);
          });
        }
      } catch (err: unknown) {
        setActionError(handleAuthError(err, 'Failed to update detection rule state.'));
      } finally {
        setTogglingRuleId(null);
      }
    },
    [selectedDetectionId, canAdminRules, authenticated, openLoginModal, handleAuthError, loadDetectionDetail],
  );

  const handleFilterAlertsByRule = useCallback((ruleName: string) => {
    setFilters((prev) => ({ ...prev, ruleName }));
    setActiveTab('alerts');
  }, []);

  const handleOpenIncident = useCallback(
    (incidentId: string) => {
      onNavigate?.('incident-investigation', { incidentId });
    },
    [onNavigate],
  );

  const workspace = workspaceQuery.data;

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
    return `${targetPhrase} Showing archived public dataset detections and events across all history — not live infrastructure monitoring.`;
  }, [trimmedDatasetId, trimmedImportId]);

  const eventTabCountLabel = eventsQuery.data
    ? `${eventsQuery.data.length}${
        eventsQuery.data.length === eventFilters.limit ? '+' : ''
      }`
    : null;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Detection"
        subtitle="Explainable rule-based threat detection engine correlating simulated telemetry and imported historical public dataset records, behavioral thresholds, and IOC indicators."
        origin={isPublicDatasetScoped ? 'PUBLIC_DATASET' : 'SIMULATED'}
        contextLabel={
          isPublicDatasetScoped
            ? 'Historical Public Dataset Inspection & Alert Triage'
            : 'Rule Evaluation & Alert Triage'
        }
        actions={
          <div
            role="tablist"
            aria-label="Threat Detection Views"
            className="flex items-center gap-1 p-1 bg-[#111C2E] border border-[#263449] rounded-md"
          >
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'alerts'}
              onClick={() => setActiveTab('alerts')}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                activeTab === 'alerts'
                  ? 'bg-[#38BDF8]/15 text-[#38BDF8]'
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              Detection Alerts
              {workspace && (
                <span className="ml-1.5 font-mono tabular-nums">
                  ({workspace.detections.length})
                </span>
              )}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'rules'}
              onClick={() => setActiveTab('rules')}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                activeTab === 'rules'
                  ? 'bg-[#A78BFA]/15 text-[#A78BFA]'
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              Rule Management
              {workspace && (
                <span className="ml-1.5 font-mono tabular-nums">
                  ({workspace.rules.length})
                </span>
              )}
            </button>
            <button
              type="button"
              role="tab"
              aria-selected={activeTab === 'events'}
              onClick={() => setActiveTab('events')}
              className={`px-3 py-1.5 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                activeTab === 'events'
                  ? 'bg-[#06B6D4]/15 text-[#06B6D4]'
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              Event Stream
              {eventTabCountLabel !== null && (
                <span className="ml-1.5 font-mono tabular-nums">
                  ({eventTabCountLabel})
                </span>
              )}
            </button>
          </div>
        }
      />

      {!canTriageDetections && (
        <PermissionGateBanner
          compact
          permission="detections:triage"
          description="Read-only view: sign in as an analyst to triage alerts, create or link incidents, or adjust detection rules."
        />
      )}

      {/* Shared Provenance Scope Filter Bar */}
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
          aria-label="Filter by data origin"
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
            aria-label="Filter by dataset ID"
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
            aria-label="Filter by dataset ID"
            value={provenance.datasetId}
            onChange={(e) => handleDatasetIdChange(e.target.value)}
            placeholder="Dataset ID (optional)"
            className="px-2.5 py-1.5 w-48 bg-[#0B1220] border border-[#263449] rounded-md text-xs font-mono text-[#E6EDF7] placeholder:text-[#94A3B8] focus:outline-none focus:border-[#F59E0B]"
          />
        )}

        {filteredImportRecords.length > 0 ? (
          <select
            aria-label="Filter by import ID"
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
            aria-label="Filter by import ID"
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
                ? 'Evaluating historical public dataset records and detection rules...'
                : 'Evaluating security events and detection rules...'
            }
          />
        </ContentPanel>
      )}

      {!workspaceQuery.loading && workspaceQuery.error && !workspace && (
        <ContentPanel>
          <ErrorState message={workspaceQuery.error} onRetry={workspaceQuery.refetch} />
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
              Unable to refresh Threat Detection results: {workspaceQuery.error}
            </span>
          </div>
          <button
            type="button"
            onClick={workspaceQuery.refetch}
            className="px-3 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#EF4444]/40 rounded-md cursor-pointer shrink-0"
          >
            Retry
          </button>
        </div>
      )}

      {workspace && (
        <>
          <DetectionOverviewCards
            summary={workspace.summary}
            activeOriginScope={activeOriginScope}
            onFilterCriticalHigh={() => {
              setFilters((prev) => ({ ...prev, severity: 'critical' }));
              setActiveTab('alerts');
            }}
            onOpenRulesTab={() => setActiveTab('rules')}
            onResetAllFilters={() => {
              resetAllFilters();
              setActiveTab('alerts');
            }}
          />

          <DetectionAnalyticsSection
            summary={workspace.summary}
            selectedCategory={filters.category}
            onSelectCategory={handleSelectCategoryFromChart}
          />

          {selectedDetectionId && (
            <DetectionDetailPanel
              detail={detailData}
              loading={detailLoading}
              error={detailError}
              mutating={detailMutating}
              actionFeedback={actionFeedback}
              actionError={actionError}
              onClose={() => setSelectedDetectionId(null)}
              onRetry={() => void loadDetectionDetail(selectedDetectionId)}
              onUpdateStatus={handleUpdateDetectionStatus}
              onCreateIncident={handleCreateIncident}
              onLinkIncident={handleLinkIncident}
              onOpenIncident={handleOpenIncident}
              onOpenIndicator={(indicatorId) =>
                onNavigate?.('threat-intelligence', { indicatorId })
              }
            />
          )}

          {activeTab === 'alerts' && (
            <DetectionAlertsTable
              detections={workspace.detections}
              availableSourceIps={workspace.availableSourceIps}
              availableRuleNames={workspace.availableRuleNames}
              filters={filters}
              originScope={provenance.origin}
              isPublicDatasetScoped={isPublicDatasetScoped}
              hasProvenanceFilter={hasProvenanceFilter}
              selectedDetectionId={selectedDetectionId}
              refreshing={workspaceQuery.loading}
              onUpdateFilter={updateFilter}
              onResetFilters={resetDetectionFilters}
              onResetAllFilters={resetAllFilters}
              onRefresh={() => setReloadToken((n) => n + 1)}
              onInspectDetection={handleInspectDetection}
              onOpenIncident={handleOpenIncident}
            />
          )}

          {activeTab === 'rules' && (
            <DetectionRulesPanel
              rules={workspace.rules}
              togglingRuleId={togglingRuleId}
              onToggleRule={handleToggleRule}
              onFilterAlertsByRule={handleFilterAlertsByRule}
            />
          )}
        </>
      )}

      {activeTab === 'events' && (
        <EventStreamPanel
          events={eventsQuery.data}
          loading={eventsQuery.loading}
          error={eventsQuery.error}
          filters={eventFilters}
          originScope={provenance.origin}
          datasetId={trimmedDatasetId}
          importId={trimmedImportId}
          isPublicDatasetScoped={isPublicDatasetScoped}
          onUpdateFilter={updateEventFilter}
          onResetEventFilters={resetEventFilters}
          onResetAllFilters={resetAllFilters}
          onRefresh={() => setReloadToken((n) => n + 1)}
        />
      )}
    </div>
  );
}
