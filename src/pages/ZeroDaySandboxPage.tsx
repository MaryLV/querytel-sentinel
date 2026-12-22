import { ShieldCheck } from 'lucide-react';
import { useCallback, useEffect, useMemo, useState } from 'react';
import { SandboxOverviewStrip } from '../components/sandbox/SandboxOverviewStrip';
import { SandboxUrlSubmissionBar } from '../components/sandbox/SandboxUrlSubmissionBar';
import {
  SandboxUnifiedQueuePanel,
  type SandboxQueueRecordSelection,
  type SandboxRecordKindFilter,
  type SandboxVerdictFilter,
} from '../components/sandbox/SandboxUnifiedQueuePanel';
import { SandboxInvestigationDetailWorkspace } from '../components/sandbox/SandboxInvestigationDetailWorkspace';
import type { SandboxNavigationOptions } from '../components/sandbox/SandboxIncidentAndReportPanel';
import { PermissionGateBanner } from '../components/auth/PermissionGateBanner';
import { ContentPanel } from '../components/ui/ContentPanel';
import { PageHeader } from '../components/ui/PageHeader';
import { ErrorState, LoadingState } from '../components/ui/StateViews';
import { useAuth } from '../context/AuthContext';
import { useSentinelQuery } from '../hooks/useSentinelQuery';
import { sentinelApi } from '../services/apiClient';
import type {
  ModuleId,
  SandboxInvestigationDetailPayload,
  SandboxInvestigationStatus,
} from '../shared/types/security';

interface ZeroDaySandboxPageProps {
  initialInvestigationId?: string | null;
  onNavigate?: (id: ModuleId, options?: SandboxNavigationOptions) => void;
  onNotificationsRefresh?: () => void;
}

export function ZeroDaySandboxPage({
  initialInvestigationId = null,
  onNavigate,
  onNotificationsRefresh,
}: ZeroDaySandboxPageProps) {
  const { hasPermission, authenticated, openLoginModal, handleAuthError } = useAuth();
  const canRunSandbox = hasPermission('sandbox:run');
  const canWriteIncidents = hasPermission('incidents:write');
  const [verdictFilter, setVerdictFilter] = useState<SandboxVerdictFilter>('all');
  const [statusFilter, setStatusFilter] = useState<SandboxInvestigationStatus | 'all'>('all');
  const [recordKindFilter, setRecordKindFilter] =
    useState<SandboxRecordKindFilter>('all');
  const [searchQuery, setSearchQuery] = useState('');
  const [sortOrder, setSortOrder] = useState<'desc' | 'asc'>('desc');
  const [reloadToken, setReloadToken] = useState(0);

  const [selected, setSelected] = useState<SandboxQueueRecordSelection | null>(() =>
    initialInvestigationId
      ? { kind: 'url_investigation', id: initialInvestigationId }
      : null,
  );

  const [detailData, setDetailData] =
    useState<SandboxInvestigationDetailPayload | null>(null);
  const [detailLoading, setDetailLoading] = useState(false);
  const [detailError, setDetailError] = useState<string | null>(null);
  const [reanalyzing, setReanalyzing] = useState(false);
  const [linking, setLinking] = useState(false);

  // Sync deep-link focus from Incident Investigation or other modules
  useEffect(() => {
    if (initialInvestigationId) {
      setSelected({ kind: 'url_investigation', id: initialInvestigationId });
      setRecordKindFilter('all');
      setVerdictFilter('all');
      setStatusFilter('all');
      setSearchQuery('');
    }
  }, [initialInvestigationId]);

  // Preserved Stage 1 Simulated Artifact Scan Queue (/api/v1/sandbox)
  const legacyQuery = useSentinelQuery(
    (signal) => sentinelApi.getSandboxScans(undefined, signal),
    [reloadToken],
  );

  // Stage 5A/5B URL Investigation Repository (/api/sandbox/investigations)
  const investigationsQuery = useSentinelQuery(
    (signal) => sentinelApi.listSandboxInvestigations(undefined, signal),
    [reloadToken],
  );

  const legacyScans = useMemo(() => legacyQuery.data ?? [], [legacyQuery.data]);
  const investigations = useMemo(
    () => investigationsQuery.data?.investigations ?? [],
    [investigationsQuery.data],
  );

  // Auto-select initial record once loaded
  useEffect(() => {
    if (selected) {
      if (selected.kind === 'url_investigation') {
        const exists = investigations.some((i) => i.id === selected.id);
        if (exists || investigationsQuery.loading) return;
      } else {
        const exists = legacyScans.some((s) => s.id === selected.id);
        if (exists || legacyQuery.loading) return;
      }
    }

    if (!authenticated) {
      if (legacyQuery.loading) return;
      const simulatedLegacyScan = legacyScans.find(
        (scan) =>
          scan.origin === 'SIMULATED' &&
          scan.isSimulated === true &&
          scan.id.startsWith('SIM-SBX-'),
      );
      if (simulatedLegacyScan) {
        setSelected({ kind: 'legacy_scan', id: simulatedLegacyScan.id });
        return;
      }
    }

    if (investigations.length > 0) {
      setSelected({ kind: 'url_investigation', id: investigations[0].id });
    } else if (legacyScans.length > 0) {
      setSelected({ kind: 'legacy_scan', id: legacyScans[0].id });
    }
  }, [
    authenticated,
    investigations,
    legacyScans,
    selected,
    investigationsQuery.loading,
    legacyQuery.loading,
  ]);

  const loadInvestigationDetail = useCallback(
    async (investigationId: string, signal?: AbortSignal) => {
      if (!authenticated) {
        setDetailData(null);
        setDetailError(null);
        setDetailLoading(false);
        return;
      }
      setDetailLoading(true);
      setDetailError(null);
      try {
        const res = await sentinelApi.getSandboxInvestigationDetail(
          investigationId,
          signal,
        );
        if (!signal?.aborted) {
          setDetailData(res.data);
        }
      } catch (err) {
        if (!signal?.aborted) {
          setDetailError(
            handleAuthError(
              err,
              'Failed to load sandbox investigation detail.',
            ),
          );
        }
      } finally {
        if (!signal?.aborted) {
          setDetailLoading(false);
        }
      }
    },
    [authenticated, handleAuthError],
  );

  useEffect(() => {
    if (selected?.kind !== 'url_investigation' || !authenticated) {
      setDetailData(null);
      setDetailError(null);
      setDetailLoading(false);
      return;
    }

    const controller = new AbortController();
    void loadInvestigationDetail(selected.id, controller.signal);
    return () => controller.abort();
  }, [selected, authenticated, loadInvestigationDetail]);

  const handleInvestigationCreated = useCallback(
    (createdDetail: SandboxInvestigationDetailPayload) => {
      setDetailData(createdDetail);
      setSelected({
        kind: 'url_investigation',
        id: createdDetail.investigation.id,
      });
      setVerdictFilter('all');
      setStatusFilter('all');
      setRecordKindFilter('all');
      setReloadToken((n) => n + 1);
      onNotificationsRefresh?.();
    },
    [onNotificationsRefresh],
  );

  const handleRefreshSelected = useCallback(async () => {
    setReloadToken((n) => n + 1);
    if (selected?.kind === 'url_investigation') {
      await loadInvestigationDetail(selected.id);
    }
  }, [selected, loadInvestigationDetail]);

  const handleReanalyze = useCallback(
    async (options?: { allowAiAnalysis?: boolean }) => {
      if (selected?.kind !== 'url_investigation') return;
      if (!canRunSandbox) {
        const msg = authenticated
          ? 'Your role does not include permission to re-analyze sandbox investigations.'
          : 'Sign in as an analyst to re-run sandbox analysis.';
        setDetailError(msg);
        if (!authenticated) openLoginModal(msg);
        return;
      }
      setReanalyzing(true);
      setDetailError(null);
      try {
        const res = await sentinelApi.analyzeSandboxInvestigation(selected.id, {
          allowExternalProviders: true,
          allowAiAnalysis: options?.allowAiAnalysis ?? true,
        });
        setDetailData(res.data);
        setReloadToken((n) => n + 1);
        onNotificationsRefresh?.();
      } catch (err) {
        setDetailError(handleAuthError(err, 'Failed to re-analyze sandbox investigation.'));
      } finally {
        setReanalyzing(false);
      }
    },
    [selected, canRunSandbox, authenticated, openLoginModal, handleAuthError, onNotificationsRefresh],
  );

  const handleLinkIncident = useCallback(
    async (incidentId: string, note?: string): Promise<boolean> => {
      if (selected?.kind !== 'url_investigation') return false;
      if (!canWriteIncidents) {
        const msg = authenticated
          ? 'Your role does not include permission to link investigations to incidents.'
          : 'Sign in as an analyst to link sandbox investigations to incidents.';
        setDetailError(msg);
        if (!authenticated) openLoginModal(msg);
        return false;
      }
      setLinking(true);
      try {
        const res = await sentinelApi.linkSandboxInvestigationToIncident(
          selected.id,
          { incidentId, note },
        );
        setDetailData(res.data);
        setReloadToken((n) => n + 1);
        onNotificationsRefresh?.();
        return true;
      } catch (err) {
        setDetailError(handleAuthError(err, 'Failed to link sandbox investigation to incident.'));
        return false;
      } finally {
        setLinking(false);
      }
    },
    [selected, canWriteIncidents, authenticated, openLoginModal, handleAuthError, onNotificationsRefresh],
  );

  const handleResetFilters = () => {
    setVerdictFilter('all');
    setStatusFilter('all');
    setRecordKindFilter('all');
    setSearchQuery('');
  };

  const selectedLegacyScan =
    selected?.kind === 'legacy_scan'
      ? legacyScans.find((s) => s.id === selected.id) ?? null
      : null;

  const initialLoading =
    investigationsQuery.loading &&
    legacyQuery.loading &&
    investigations.length === 0 &&
    legacyScans.length === 0;

  const fatalError =
    !investigationsQuery.data && !legacyQuery.data
      ? investigationsQuery.error ?? legacyQuery.error
      : null;

  return (
    <div className="space-y-6">
      <PageHeader
        title="Zero-Day Sandbox"
        subtitle="Interactive SOC URL investigation workspace with SSRF-protected safe HTTP inspection, six deterministic analysis modules, Gemini AI synthesis, incident correlation, and PDF/CSV reporting."
        origin={
          detailData?.investigation.origin ??
          (selectedLegacyScan?.origin ?? 'SIMULATED')
        }
        contextLabel="Safe URL & Artifact Analysis Workspace"
      />

      {/* Safe Inspection Policy Notice */}
      <div className="px-4 py-3.5 rounded-lg bg-[#111C2E] border border-[#263449] flex items-start gap-3">
        <ShieldCheck
          className="w-4 h-4 text-[#22C55E] mt-0.5 shrink-0"
          aria-hidden="true"
        />
        <p className="text-xs text-[#94A3B8] leading-relaxed">
          <span className="text-[#22C55E] font-medium">Safe Inspection Boundary:</span>{' '}
          Querytel Sentinel never executes submitted JavaScript, macros, or downloaded payloads, and the browser never connects directly to submitted URLs. Server-side SSRF guards block private networks, loopback, and cloud metadata targets while strictly separating{' '}
          <span className="font-mono text-[#22C55E]">LOCAL TELEMETRY</span>,{' '}
          <span className="font-mono text-[#06B6D4]">SIMULATED</span>,{' '}
          <span className="font-mono text-[#D946EF]">EXTERNAL INTEL</span>, and{' '}
          <span className="font-mono text-[#A78BFA]">AI GENERATED</span> data.
        </p>
      </div>

      {/* Overview Strip (URL Investigations + Preserved Legacy Simulated Artifact Scans) */}
      <SandboxOverviewStrip
        investigationsPayload={investigationsQuery.data}
        legacyScans={legacyScans}
        authenticated={authenticated}
      />

      {/* Interactive URL Submission Panel */}
      <SandboxUrlSubmissionBar
        existingInvestigations={investigations}
        policy={investigationsQuery.data?.policy ?? null}
        onInvestigationCreated={handleInvestigationCreated}
        onSelectExisting={(id) =>
          setSelected({ kind: 'url_investigation', id })
        }
      />

      {initialLoading && (
        <ContentPanel>
          <LoadingState
            rows={4}
            label="Loading Zero-Day Sandbox investigations and historical artifact scans..."
          />
        </ContentPanel>
      )}

      {!initialLoading && fatalError && (
        <ContentPanel>
          <ErrorState
            message={fatalError}
            onRetry={() => {
              investigationsQuery.refetch();
              legacyQuery.refetch();
            }}
          />
        </ContentPanel>
      )}

      {!initialLoading && !fatalError && (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-6 items-start">
          {/* Left Column: Unified Queue with Verdict, Status, Source Type, Search & Sort */}
          <div className="lg:col-span-5">
            <SandboxUnifiedQueuePanel
              investigations={investigations}
              legacyScans={legacyScans}
              selected={selected}
              onSelect={setSelected}
              verdictFilter={verdictFilter}
              onVerdictFilterChange={setVerdictFilter}
              statusFilter={statusFilter}
              onStatusFilterChange={setStatusFilter}
              recordKindFilter={recordKindFilter}
              onRecordKindFilterChange={setRecordKindFilter}
              searchQuery={searchQuery}
              onSearchQueryChange={setSearchQuery}
              sortOrder={sortOrder}
              onSortOrderToggle={() =>
                setSortOrder((prev) => (prev === 'desc' ? 'asc' : 'desc'))
              }
              onResetFilters={handleResetFilters}
            />
          </div>

          {/* Right Column: URL Investigation Detail Workspace OR Preserved Legacy Artifact Viewer */}
          <div className="lg:col-span-7">
            {selected?.kind === 'url_investigation' && !authenticated ? (
              <PermissionGateBanner
                permission="workspace:read"
                title="Sign In to Inspect URL Investigation Details"
                description="Live URL submission and detailed URL investigation records require analyst sign-in. Select a historical simulated artifact scan (SIM-SBX-*) in the queue to explore a read-only inspection report."
              />
            ) : (
              <SandboxInvestigationDetailWorkspace
                mode={selected ? selected.kind : 'none'}
                detail={detailData}
                legacyScan={selectedLegacyScan}
                loading={detailLoading}
                error={detailError}
                reanalyzing={reanalyzing}
                linking={linking}
                onRefresh={handleRefreshSelected}
                onReanalyze={handleReanalyze}
                onLinkIncident={handleLinkIncident}
                onReportActivity={handleRefreshSelected}
                onNavigate={onNavigate}
              />
            )}
          </div>
        </div>
      )}
    </div>
  );
}
