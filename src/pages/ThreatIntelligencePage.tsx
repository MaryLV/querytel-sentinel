import { Info } from 'lucide-react';
import { useCallback, useEffect, useState } from 'react';
import { ExternalProvidersPanel } from '../components/intelligence/ExternalProvidersPanel';
import { ThreatIndicatorDetailPanel } from '../components/intelligence/ThreatIndicatorDetailPanel';
import { ThreatIntelAnalyticsSection } from '../components/intelligence/ThreatIntelAnalyticsSection';
import { ThreatIntelOverviewCards } from '../components/intelligence/ThreatIntelOverviewCards';
import {
  ThreatIntelTablePanel,
  type ThreatIntelFiltersState,
} from '../components/intelligence/ThreatIntelTablePanel';
import { ContentPanel } from '../components/ui/ContentPanel';
import { PageHeader } from '../components/ui/PageHeader';
import { ErrorState, LoadingState } from '../components/ui/StateViews';
import { PermissionGateBanner } from '../components/auth/PermissionGateBanner';
import { useAuth } from '../context/AuthContext';
import { useSentinelQuery } from '../hooks/useSentinelQuery';
import { sentinelApi } from '../services/apiClient';
import type {
  CreateIndicatorRequest,
  ExternalIntelligenceProviderId,
  ExternalProviderLookupResult,
  ModuleId,
  ThreatIndicatorDetailPayload,
  ThreatIndicatorType,
  ThreatReputation,
  UpdateIndicatorRequest,
} from '../shared/types/security';

interface ThreatIntelligencePageProps {
  initialIndicatorId?: string | null;
  onNavigate?: (
    id: ModuleId,
    options?: { incidentId?: string; detectionId?: string; indicatorId?: string },
  ) => void;
  onNotificationsRefresh?: () => void;
}

const DEFAULT_FILTERS: ThreatIntelFiltersState = {
  type: 'all',
  reputation: 'all',
  severity: 'all',
  sourceFeed: 'all',
  search: '',
  sortBy: 'lastSeen',
  sortOrder: 'desc',
};

export function ThreatIntelligencePage({
  initialIndicatorId = null,
  onNavigate,
  onNotificationsRefresh,
}: ThreatIntelligencePageProps) {
  const { hasPermission, authenticated, openLoginModal, handleAuthError } = useAuth();
  const canWriteIntel = hasPermission('intelligence:write');
  const canReviewIntel = hasPermission('intelligence:review');
  const canLookupProviders = hasPermission('intelligence:provider_lookup');
  const canWriteIncidents = hasPermission('incidents:write');
  const [filters, setFilters] = useState<ThreatIntelFiltersState>(DEFAULT_FILTERS);
  const [reloadToken, setReloadToken] = useState(0);
  const [selectedIndicatorId, setSelectedIndicatorId] = useState<string | null>(
    initialIndicatorId,
  );

  const [detailData, setDetailData] = useState<ThreatIndicatorDetailPayload | null>(
    null,
  );
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [mutating, setMutating] = useState(false);
  const [creating, setCreating] = useState(false);
  const [createError, setCreateError] = useState<string | null>(null);
  const [actionFeedback, setActionFeedback] = useState<string | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  useEffect(() => {
    if (initialIndicatorId) {
      setSelectedIndicatorId(initialIndicatorId);
      setActionFeedback(null);
      setActionError(null);
    }
  }, [initialIndicatorId]);

  const workspaceQuery = useSentinelQuery(
    (signal) => sentinelApi.getThreatIntelligenceWorkspace(filters, signal),
    [
      filters.type,
      filters.reputation,
      filters.severity,
      filters.sourceFeed,
      filters.search,
      filters.sortBy,
      filters.sortOrder,
      reloadToken,
    ],
  );

  const workspace = workspaceQuery.data;

  useEffect(() => {
    if (!workspace) return;
    if (workspace.indicators.length === 0) {
      setSelectedIndicatorId(null);
      setDetailData(null);
      return;
    }
    const stillPresent = workspace.indicators.some(
      (item) => item.id === selectedIndicatorId,
    );
    if (!stillPresent) {
      setSelectedIndicatorId(workspace.indicators[0].id);
    }
  }, [workspace, selectedIndicatorId]);

  const loadIndicatorDetail = useCallback(async (indicatorId: string) => {
    setDetailLoading(true);
    setDetailError(null);
    try {
      const res = await sentinelApi.getThreatIndicatorDetail(indicatorId);
      setDetailData(res.data);
    } catch (err: unknown) {
      setDetailError(
        err instanceof Error ? err.message : 'Unable to load indicator detail.',
      );
    } finally {
      setDetailLoading(false);
    }
  }, []);

  useEffect(() => {
    if (!selectedIndicatorId) {
      setDetailData(null);
      return;
    }
    void loadIndicatorDetail(selectedIndicatorId);
  }, [selectedIndicatorId, reloadToken, loadIndicatorDetail]);

  const handleChangeFilters = (next: Partial<ThreatIntelFiltersState>) => {
    setFilters((prev) => ({ ...prev, ...next }));
  };

  const handleResetFilters = () => {
    setFilters(DEFAULT_FILTERS);
  };

  const handleSelectReputationChart = (reputation: ThreatReputation) => {
    setFilters((prev) => ({
      ...prev,
      reputation: prev.reputation === reputation ? 'all' : reputation,
    }));
  };

  const handleSelectTypeChart = (type: ThreatIndicatorType) => {
    setFilters((prev) => ({
      ...prev,
      type: prev.type === type ? 'all' : type,
    }));
  };

  const handleSelectSourceChart = (sourceFeed: string) => {
    setFilters((prev) => ({
      ...prev,
      sourceFeed: prev.sourceFeed === sourceFeed ? 'all' : sourceFeed,
    }));
  };

  const handleCreateIndicator = async (
    payload: CreateIndicatorRequest,
  ): Promise<boolean> => {
    if (!canWriteIntel) {
      const msg = authenticated
        ? 'Your role does not include indicator creation permission.'
        : 'Sign in as an analyst to create threat indicators.';
      setCreateError(msg);
      if (!authenticated) openLoginModal(msg);
      return false;
    }
    setCreating(true);
    setCreateError(null);
    setActionFeedback(null);
    setActionError(null);
    try {
      const res = await sentinelApi.createThreatIndicator(payload);
      setDetailData(res.data);
      setSelectedIndicatorId(res.data.indicator.id);
      setActionFeedback(
        `Created simulated indicator ${res.data.indicator.id} (${res.data.indicator.value}) and logged audit entry.`,
      );
      setReloadToken((t) => t + 1);
      return true;
    } catch (err: unknown) {
      setCreateError(handleAuthError(err, 'Unable to create threat indicator.'));
      return false;
    } finally {
      setCreating(false);
    }
  };

  const handleUpdateIndicator = async (
    payload: UpdateIndicatorRequest,
  ): Promise<boolean> => {
    if (!selectedIndicatorId) return false;
    if (!canWriteIntel) {
      const msg = authenticated
        ? 'Your role does not include indicator update permission.'
        : 'Sign in as an analyst to update threat indicators.';
      setActionError(msg);
      if (!authenticated) openLoginModal(msg);
      return false;
    }
    setMutating(true);
    setActionFeedback(null);
    setActionError(null);
    try {
      const res = await sentinelApi.updateThreatIndicator(selectedIndicatorId, payload);
      setDetailData(res.data);
      setActionFeedback(
        `Updated classification & tags for ${res.data.indicator.id}; original source evidence preserved.`,
      );
      setReloadToken((t) => t + 1);
      return true;
    } catch (err: unknown) {
      setActionError(handleAuthError(err, 'Unable to update threat indicator.'));
      return false;
    } finally {
      setMutating(false);
    }
  };

  const handleAddComment = async (comment: string): Promise<boolean> => {
    if (!selectedIndicatorId) return false;
    if (!canWriteIntel) {
      const msg = authenticated
        ? 'Your role does not include indicator comment permission.'
        : 'Sign in as an analyst to add comments.';
      setActionError(msg);
      if (!authenticated) openLoginModal(msg);
      return false;
    }
    setMutating(true);
    setActionFeedback(null);
    setActionError(null);
    try {
      const res = await sentinelApi.addIndicatorComment(selectedIndicatorId, comment);
      setDetailData(res.data);
      setActionFeedback(`Recorded analyst comment on ${selectedIndicatorId}.`);
      setReloadToken((t) => t + 1);
      return true;
    } catch (err: unknown) {
      setActionError(handleAuthError(err, 'Unable to post analyst comment.'));
      return false;
    } finally {
      setMutating(false);
    }
  };

  const handleToggleReviewed = async (reviewed: boolean) => {
    if (!selectedIndicatorId) return;
    if (!canReviewIntel) {
      const msg = authenticated
        ? 'Marking indicators reviewed requires Threat Hunter or SOC Lead role.'
        : 'Sign in as a Threat Hunter or SOC Lead to mark indicators reviewed.';
      setActionError(msg);
      if (!authenticated) openLoginModal(msg);
      return;
    }
    setMutating(true);
    setActionFeedback(null);
    setActionError(null);
    try {
      const res = await sentinelApi.markIndicatorReviewed(selectedIndicatorId, reviewed);
      setDetailData(res.data);
      setActionFeedback(
        reviewed
          ? `Marked ${selectedIndicatorId} as reviewed.`
          : `Reopened review status on ${selectedIndicatorId}.`,
      );
      setReloadToken((t) => t + 1);
    } catch (err: unknown) {
      setActionError(handleAuthError(err, 'Unable to update review state.'));
    } finally {
      setMutating(false);
    }
  };

  const handleAttachToIncident = async (
    incidentId: string,
    indicatorId: string,
  ): Promise<boolean> => {
    if (!canWriteIncidents) {
      const msg = authenticated
        ? 'Your role does not include incident evidence permission.'
        : 'Sign in as an analyst to attach IOCs to incidents.';
      setActionError(msg);
      if (!authenticated) openLoginModal(msg);
      return false;
    }
    setMutating(true);
    setActionFeedback(null);
    setActionError(null);
    try {
      await sentinelApi.addIncidentEvidence(incidentId, { indicatorId });
      await loadIndicatorDetail(indicatorId);
      setActionFeedback(`Attached ${indicatorId} as evidence on incident ${incidentId}.`);
      setReloadToken((t) => t + 1);
      onNotificationsRefresh?.();
      return true;
    } catch (err: unknown) {
      setActionError(handleAuthError(err, 'Unable to attach IOC to incident.'));
      return false;
    } finally {
      setMutating(false);
    }
  };

  const handleLookupIndicatorProvider = async (
    providerId: ExternalIntelligenceProviderId,
    indicatorId: string,
  ): Promise<ExternalProviderLookupResult> => {
    if (!canLookupProviders) {
      const msg = authenticated
        ? 'External threat intelligence lookups require Threat Hunter or SOC Lead role.'
        : 'Sign in as a Threat Hunter or SOC Lead to run external provider lookups.';
      if (!authenticated) openLoginModal(msg);
      throw new Error(msg);
    }
    try {
      const res = await sentinelApi.lookupExternalThreatProvider(providerId, {
        indicatorId,
      });
      if (res.data.available) {
        await loadIndicatorDetail(indicatorId);
        setReloadToken((t) => t + 1);
      }
      return res.data;
    } catch (err) {
      throw new Error(handleAuthError(err, 'External provider lookup failed.'));
    }
  };

  const handleLookupStandaloneProvider = async (
    providerId: ExternalIntelligenceProviderId,
    payload: { type: ThreatIndicatorType; value: string },
  ): Promise<ExternalProviderLookupResult> => {
    if (!canLookupProviders) {
      const msg = authenticated
        ? 'External threat intelligence lookups require Threat Hunter or SOC Lead role.'
        : 'Sign in as a Threat Hunter or SOC Lead to run external provider lookups.';
      if (!authenticated) openLoginModal(msg);
      throw new Error(msg);
    }
    try {
      const res = await sentinelApi.lookupExternalThreatProvider(providerId, payload);
      if (res.data.available && res.data.reputation && !res.data.metadata?.cacheHit) {
        setReloadToken((t) => t + 1);
        if (selectedIndicatorId) {
          void loadIndicatorDetail(selectedIndicatorId);
        }
      }
      return res.data;
    } catch (err) {
      throw new Error(handleAuthError(err, 'External provider lookup failed.'));
    }
  };

  return (
    <div className="space-y-6">
      <PageHeader
        title="Threat Intelligence"
        subtitle="IOC management, multi-source reputation assessment, cross-module correlation, and optional server-side external intelligence adapters."
        origin="SIMULATED"
        contextLabel="IOC Investigation & Correlation"
      />

      {!canWriteIntel && (
        <PermissionGateBanner
          compact
          permission="intelligence:write"
          description="Read-only view: sign in as an analyst to create/edit IOCs, add comments, or run authorized external provider lookups."
        />
      )}

      <div className="px-4 py-3 rounded-lg bg-[#111C2E] border border-[#263449] flex items-start gap-3">
        <Info className="w-4 h-4 text-[#D946EF] mt-0.5 shrink-0" aria-hidden="true" />
        <p className="text-xs text-[#94A3B8] leading-relaxed">
          All built-in IOC records, reputation scores, and telemetry correlations operate cleanly
          within the <span className="font-mono text-[#06B6D4]">SIMULATED</span> partition with
          zero required API keys. Optional external adapters (VirusTotal, AbuseIPDB, URLhaus,
          AlienVault OTX) remain server-side only and are strictly labeled{' '}
          <span className="font-mono text-[#D946EF]">EXTERNAL INTEL</span> when configured.
        </p>
      </div>

      {workspaceQuery.loading && !workspace && (
        <ContentPanel>
          <LoadingState rows={6} label="Loading Threat Intelligence IOC workspace..." />
        </ContentPanel>
      )}

      {!workspaceQuery.loading && workspaceQuery.error && !workspace && (
        <ContentPanel>
          <ErrorState
            message={workspaceQuery.error}
            onRetry={() => setReloadToken((t) => t + 1)}
          />
        </ContentPanel>
      )}

      {workspace && (
        <div className="space-y-6">
          <ThreatIntelOverviewCards
            summary={workspace.summary}
            activeReputation={filters.reputation}
            onFilterReputation={(rep) =>
              handleChangeFilters({
                reputation: filters.reputation === rep ? 'all' : rep,
              })
            }
            onResetFilters={handleResetFilters}
          />

          <ThreatIntelAnalyticsSection
            summary={workspace.summary}
            selectedReputation={filters.reputation}
            selectedType={filters.type}
            selectedSource={filters.sourceFeed}
            onSelectReputation={handleSelectReputationChart}
            onSelectType={handleSelectTypeChart}
            onSelectSource={handleSelectSourceChart}
          />

          <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
            <ThreatIntelTablePanel
              indicators={workspace.indicators}
              correlationCounts={workspace.correlationCounts}
              availableSources={workspace.availableSources}
              loading={workspaceQuery.loading}
              error={workspaceQuery.error}
              filters={filters}
              selectedIndicatorId={selectedIndicatorId}
              creating={creating}
              createError={createError}
              onChangeFilters={handleChangeFilters}
              onResetFilters={handleResetFilters}
              onRefresh={() => setReloadToken((t) => t + 1)}
              onSelectIndicator={(id) => {
                setSelectedIndicatorId(id);
                setActionFeedback(null);
                setActionError(null);
              }}
              onCreateIndicator={handleCreateIndicator}
            />

            <ThreatIndicatorDetailPanel
              detail={detailData}
              loading={detailLoading}
              error={detailError}
              mutating={mutating}
              actionFeedback={actionFeedback}
              actionError={actionError}
              onRetry={() => {
                if (selectedIndicatorId) {
                  void loadIndicatorDetail(selectedIndicatorId);
                }
              }}
              onUpdateIndicator={handleUpdateIndicator}
              onAddComment={handleAddComment}
              onToggleReviewed={handleToggleReviewed}
              onAttachToIncident={handleAttachToIncident}
              onLookupExternalProvider={handleLookupIndicatorProvider}
              onNavigate={onNavigate}
            />
          </div>

          <ExternalProvidersPanel
            providers={workspace.providers}
            onLookupProvider={handleLookupStandaloneProvider}
          />
        </div>
      )}
    </div>
  );
}
