import {
  AlertTriangle,
  ArrowUpRight,
  Database,
  FileSpreadsheet,
  Info,
  RotateCcw,
} from 'lucide-react';
import { useCallback, useMemo, useState } from 'react';
import { AnalyticsFiltersBar } from '../components/analytics/AnalyticsFiltersBar';
import { DetectionAnalyticsSection } from '../components/analytics/DetectionAnalyticsSection';
import { EventAnalyticsSection } from '../components/analytics/EventAnalyticsSection';
import { IncidentAnalyticsSection } from '../components/analytics/IncidentAnalyticsSection';
import { OperationalOverviewSection } from '../components/analytics/OperationalOverviewSection';
import { ThreatIntelAnalyticsPanel } from '../components/analytics/ThreatIntelAnalyticsPanel';
import { formatFullUtcTimestamp } from '../components/detection/detectionFormatters';
import { ContentPanel } from '../components/ui/ContentPanel';
import { HistoricalDatasetBanner } from '../components/ui/HistoricalDatasetBanner';
import { PageHeader } from '../components/ui/PageHeader';
import { ErrorState, LoadingState } from '../components/ui/StateViews';
import {
  DATASET_IMPORT_STATUS_LABELS,
  DATASET_IMPORT_STATUS_TEXT_CLASSES,
} from '../config/theme';
import { useSentinelQuery } from '../hooks/useSentinelQuery';
import { sentinelApi } from '../services/apiClient';
import type {
  AnalyticsFilterParams,
  DataOrigin,
  ModuleId,
} from '../shared/types/security';

interface SecurityAnalyticsPageProps {
  onNavigate?: (
    moduleId: ModuleId,
    options?: { incidentId?: string; detectionId?: string; indicatorId?: string },
  ) => void;
}

interface DatasetSelectionState {
  datasetId: string;
  importId: string;
}

const DEFAULT_FILTERS: AnalyticsFilterParams = {
  timeRange: 'all',
  origin: 'SIMULATED',
};

const DEFAULT_DATASET_SELECTION: DatasetSelectionState = {
  datasetId: '',
  importId: '',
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

export function SecurityAnalyticsPage({ onNavigate }: SecurityAnalyticsPageProps) {
  const [filters, setFilters] = useState<AnalyticsFilterParams>(DEFAULT_FILTERS);
  const [datasetSelection, setDatasetSelection] = useState<DatasetSelectionState>(
    DEFAULT_DATASET_SELECTION,
  );

  const trimmedDatasetId = datasetSelection.datasetId.trim();
  const trimmedImportId = datasetSelection.importId.trim();
  const activeOrigin = filters.origin;
  const isPublicDatasetScoped = activeOrigin === 'PUBLIC_DATASET';
  const isAllOriginsSelected = activeOrigin === undefined;
  const hasDatasetOrImportSelected =
    trimmedDatasetId.length > 0 || trimmedImportId.length > 0;
  const hasProvenanceOverride =
    activeOrigin !== 'SIMULATED' || hasDatasetOrImportSelected;

  const originScopeKind: 'ALL' | 'SIMULATED' | 'PUBLIC_DATASET' | 'OTHER' =
    isAllOriginsSelected
      ? 'ALL'
      : activeOrigin === 'PUBLIC_DATASET'
        ? 'PUBLIC_DATASET'
        : activeOrigin === 'SIMULATED'
          ? 'SIMULATED'
          : 'OTHER';

  // Fetch catalog & import history from existing backend endpoints
  const catalogQuery = useSentinelQuery(
    (signal) => sentinelApi.getDatasetCatalog(signal),
    [],
  );

  const importsQuery = useSentinelQuery(
    (signal) => sentinelApi.listDatasetImports({ limit: 100, offset: 0 }, signal),
    [],
  );

  const catalogDatasets = catalogQuery.data?.datasets ?? [];
  const allImportRecords = importsQuery.data?.imports ?? [];
  const totalRecordedImports = importsQuery.data?.pagination.total ?? 0;
  const hasImportedDatasets = totalRecordedImports > 0;

  const filteredImportRecords = useMemo(() => {
    if (!trimmedDatasetId) {
      return allImportRecords;
    }
    return allImportRecords.filter((imp) => imp.datasetId === trimmedDatasetId);
  }, [allImportRecords, trimmedDatasetId]);

  const selectedCatalogEntry = useMemo(
    () =>
      trimmedDatasetId
        ? catalogDatasets.find((ds) => ds.datasetId === trimmedDatasetId) ?? null
        : null,
    [catalogDatasets, trimmedDatasetId],
  );

  const selectedImportRecord = useMemo(
    () =>
      trimmedImportId
        ? allImportRecords.find((imp) => imp.importId === trimmedImportId) ?? null
        : null,
    [allImportRecords, trimmedImportId],
  );

  // Only pass backend-supported query parameters to GET /api/v1/analytics
  const { data, loading, error, refetch } = useSentinelQuery(
    (signal) => sentinelApi.getSecurityAnalytics(filters, signal),
    [
      filters.timeRange,
      filters.severity,
      filters.eventCategory,
      filters.incidentStatus,
      filters.detectionCategory,
      filters.origin,
    ],
  );

  const handleOriginScopeChange = useCallback((nextOrigin: DataOrigin | 'all' | undefined) => {
    const normalizedOrigin: DataOrigin | undefined =
      nextOrigin === 'all' ? undefined : nextOrigin;

    if (normalizedOrigin !== 'PUBLIC_DATASET') {
      setDatasetSelection(DEFAULT_DATASET_SELECTION);
    }
    setFilters((prev) => ({
      ...prev,
      origin: normalizedOrigin,
      // Switching to PUBLIC_DATASET resets timeRange to 'all' so historical years are not hidden by a simulated anchor cutoff
      timeRange: normalizedOrigin === 'PUBLIC_DATASET' ? 'all' : prev.timeRange,
    }));
  }, []);

  const handleDatasetIdChange = useCallback(
    (nextDatasetId: string) => {
      const clean = nextDatasetId.trim();
      setDatasetSelection((prev) => {
        let nextImportId = prev.importId;
        if (clean && nextImportId) {
          const matched = allImportRecords.find((imp) => imp.importId === nextImportId);
          if (matched && matched.datasetId !== clean) {
            nextImportId = '';
          }
        }
        return {
          datasetId: nextDatasetId,
          importId: nextImportId,
        };
      });
      if (clean.length > 0) {
        setFilters((prev) => ({
          ...prev,
          origin: 'PUBLIC_DATASET',
          timeRange: 'all',
        }));
      }
    },
    [allImportRecords],
  );

  const handleImportIdChange = useCallback((nextImportId: string) => {
    const clean = nextImportId.trim();
    setDatasetSelection((prev) => ({
      ...prev,
      importId: nextImportId,
    }));
    if (clean.length > 0) {
      setFilters((prev) => ({
        ...prev,
        origin: 'PUBLIC_DATASET',
        timeRange: 'all',
      }));
    }
  }, []);

  const resetProvenanceFilters = useCallback(() => {
    setDatasetSelection(DEFAULT_DATASET_SELECTION);
    setFilters((prev) => ({ ...prev, origin: 'SIMULATED' }));
  }, []);

  const resetAllFilters = useCallback(() => {
    setDatasetSelection(DEFAULT_DATASET_SELECTION);
    setFilters(DEFAULT_FILTERS);
  }, []);

  // Prevent silently combining historical public dataset dates and simulated dates on MM-DD trend charts
  const suppressMixedEraTrends = isAllOriginsSelected && hasImportedDatasets;

  const headerOrigin: DataOrigin = isPublicDatasetScoped
    ? 'PUBLIC_DATASET'
    : activeOrigin ?? 'SIMULATED';

  const historicalBannerDetail = useMemo(() => {
    const base =
      'Showing analytics strictly scoped to origin=PUBLIC_DATASET. These records represent archived historical security logs for research and benchmarking — they do NOT represent current threats or live security monitoring.';
    if (hasDatasetOrImportSelected) {
      return `${base} Note: GET /api/v1/analytics does not filter by datasetId or importId; charts below aggregate all imported PUBLIC_DATASET records.`;
    }
    return base;
  }, [hasDatasetOrImportSelected]);

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
        <div className="flex-1">
          <PageHeader
            title="Security Analytics"
            subtitle="SOC telemetry, rule effectiveness, incident workload, and threat intelligence analytics derived directly from shared Querytel Sentinel repositories with explicit provenance separation."
            origin={headerOrigin}
            contextLabel={
              isPublicDatasetScoped
                ? 'Historical Public Dataset Analytics (Not Live Threats)'
                : isAllOriginsSelected
                  ? 'Cross-Origin Repository Analytics (Mixed Scope)'
                  : 'Simulated Operational Analytics'
            }
          />
        </div>
        {onNavigate && (
          <button
            type="button"
            onClick={() => onNavigate('audit-reporting')}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-medium bg-[#111C2E] hover:bg-[#19263D] border border-[#263449] text-[#E6EDF7] cursor-pointer shrink-0 self-start sm:mt-1"
          >
            <FileSpreadsheet className="w-3.5 h-3.5 text-[#22C55E]" aria-hidden="true" />
            <span>Export Security Reports</span>
          </button>
        )}
      </div>

      {/* Provenance Scope Bar */}
      <div
        role="region"
        aria-label="Analytics Provenance Scope Filters"
        className="px-4 py-3 rounded-lg bg-[#111C2E] border border-[#263449] space-y-2.5 text-xs"
      >
        <div className="flex flex-wrap items-center gap-3">
          <div className="flex items-center gap-1.5 text-[#94A3B8] shrink-0">
            <Database
              className={`w-3.5 h-3.5 ${isPublicDatasetScoped ? 'text-[#F59E0B]' : 'text-[#38BDF8]'}`}
              aria-hidden="true"
            />
            <span className="font-medium text-[#E6EDF7]">Provenance Scope</span>
          </div>

          <div
            role="group"
            aria-label="Filter analytics by data origin"
            className="flex flex-wrap items-center gap-1 p-1 bg-[#0B1220] border border-[#263449] rounded-md"
          >
            {ORIGIN_SCOPE_OPTIONS.map((opt) => {
              const isActive =
                opt.value === 'all'
                  ? activeOrigin === undefined
                  : activeOrigin === opt.value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  onClick={() => handleOriginScopeChange(opt.value)}
                  className={`px-2.5 py-1 text-xs font-mono font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                    isActive
                      ? opt.activeClass
                      : 'text-[#94A3B8] hover:text-[#E6EDF7]'
                  }`}
                >
                  {opt.label}
                </button>
              );
            })}
          </div>

          {catalogDatasets.length > 0 ? (
            <select
              aria-label="Reference dataset ID (not filtered by analytics endpoint)"
              value={datasetSelection.datasetId}
              onChange={(e) => handleDatasetIdChange(e.target.value)}
              className="px-2.5 py-1.5 max-w-[260px] bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#F59E0B]"
            >
              <option value="">Dataset ID: All PUBLIC_DATASET</option>
              {catalogDatasets.map((ds) => (
                <option key={ds.datasetId} value={ds.datasetId}>
                  {ds.datasetId} — {ds.datasetName}
                </option>
              ))}
            </select>
          ) : (
            <input
              type="text"
              aria-label="Reference dataset ID (not filtered by analytics endpoint)"
              value={datasetSelection.datasetId}
              onChange={(e) => handleDatasetIdChange(e.target.value)}
              placeholder="Dataset ID (reference only)"
              className="px-2.5 py-1.5 w-52 bg-[#0B1220] border border-[#263449] rounded-md text-xs font-mono text-[#E6EDF7] placeholder:text-[#94A3B8] focus:outline-none focus:border-[#F59E0B]"
            />
          )}

          {filteredImportRecords.length > 0 ? (
            <select
              aria-label="Reference import ID (not filtered by analytics endpoint)"
              value={datasetSelection.importId}
              onChange={(e) => handleImportIdChange(e.target.value)}
              className="px-2.5 py-1.5 max-w-[280px] bg-[#0B1220] border border-[#263449] rounded-md text-xs font-mono text-[#E6EDF7] focus:outline-none focus:border-[#F59E0B]"
            >
              <option value="">Import ID: All PUBLIC_DATASET</option>
              {filteredImportRecords.map((imp) => (
                <option key={imp.importId} value={imp.importId}>
                  {imp.importId} · {imp.datasetId} ({imp.importedEventsCount} evts)
                </option>
              ))}
            </select>
          ) : (
            <input
              type="text"
              aria-label="Reference import ID (not filtered by analytics endpoint)"
              value={datasetSelection.importId}
              onChange={(e) => handleImportIdChange(e.target.value)}
              placeholder="Import ID (reference only)"
              className="px-2.5 py-1.5 w-52 bg-[#0B1220] border border-[#263449] rounded-md text-xs font-mono text-[#E6EDF7] placeholder:text-[#94A3B8] focus:outline-none focus:border-[#F59E0B]"
            />
          )}

          {hasProvenanceOverride && (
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

        <p className="text-[11px] text-[#94A3B8] flex items-center gap-1.5">
          <Info className="w-3.5 h-3.5 text-[#06B6D4] shrink-0" aria-hidden="true" />
          <span>
            Backend <span className="font-mono">GET /api/v1/analytics</span> supports{' '}
            <span className="font-mono text-[#E6EDF7]">origin</span> filtering only; Dataset ID and
            Import ID selections switch analytics to <span className="font-mono">PUBLIC_DATASET</span>{' '}
            and show reference metadata without narrowing the aggregated charts.
          </span>
        </p>
      </div>

      {/* Historical Public Dataset Banner */}
      {isPublicDatasetScoped && (
        <HistoricalDatasetBanner
          detail={historicalBannerDetail}
          actions={
            <button
              type="button"
              onClick={resetProvenanceFilters}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#F59E0B]/40 rounded-md transition-colors cursor-pointer whitespace-nowrap"
            >
              <RotateCcw className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
              <span>Return to SIMULATED</span>
            </button>
          }
        />
      )}

      {/* Explicit Backend API Limitation & Verified Metadata Card when Dataset ID or Import ID is selected */}
      {hasDatasetOrImportSelected && (
        <div
          role="note"
          aria-label="Analytics dataset and import filtering limitation"
          className="px-4 py-3.5 rounded-lg bg-[#111C2E] border border-[#F59E0B]/40 space-y-2.5 text-xs"
        >
          <div className="flex flex-wrap items-start justify-between gap-3">
            <div className="flex items-start gap-2.5 min-w-0">
              <AlertTriangle
                className="w-4 h-4 text-[#F59E0B] mt-0.5 shrink-0"
                aria-hidden="true"
              />
              <div className="space-y-1">
                <p className="font-semibold text-[#F59E0B]">
                  Dataset ID / Import ID Filtering Is Not Supported by GET /api/v1/analytics
                </p>
                <p className="text-[#E6EDF7]/90 leading-relaxed">
                  The charts below are filtered at{' '}
                  <span className="font-mono text-[#F59E0B]">origin=PUBLIC_DATASET</span> level and
                  aggregate all imported public datasets together — they are{' '}
                  <strong className="text-[#E6EDF7]">not</strong> restricted to{' '}
                  {trimmedDatasetId && (
                    <span className="font-mono text-[#F59E0B]">{trimmedDatasetId}</span>
                  )}
                  {trimmedDatasetId && trimmedImportId && ' / '}
                  {trimmedImportId && (
                    <span className="font-mono text-[#F59E0B]">{trimmedImportId}</span>
                  )}
                  . To inspect records strictly filtered to a single dataset or import batch, open
                  Threat Detection or Incident Investigation.
                </p>
              </div>
            </div>

            {onNavigate && (
              <div className="flex flex-wrap items-center gap-2 shrink-0">
                <button
                  type="button"
                  onClick={() => onNavigate('threat-detection')}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] text-[#38BDF8] font-mono cursor-pointer"
                >
                  <span>Threat Detection</span>
                  <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate('dataset-imports')}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] text-[#F59E0B] font-mono cursor-pointer"
                >
                  <span>Dataset Imports</span>
                  <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                </button>
              </div>
            )}
          </div>

          {(selectedCatalogEntry || selectedImportRecord) && (
            <div className="grid grid-cols-1 md:grid-cols-2 gap-3 pt-2 border-t border-[#263449]">
              {selectedCatalogEntry && (
                <div className="p-2.5 rounded bg-[#0B1220] border border-[#263449] space-y-0.5">
                  <div className="text-[11px] text-[#94A3B8]">
                    Selected Catalog Dataset (Reference Only)
                  </div>
                  <div className="text-[#E6EDF7] font-medium">
                    {selectedCatalogEntry.datasetName}{' '}
                    <span className="font-mono text-[#F59E0B]">
                      ({selectedCatalogEntry.datasetId})
                    </span>
                  </div>
                  <div className="text-[11px] font-mono text-[#94A3B8]">
                    Adapter: {selectedCatalogEntry.adapterDisplayName} ·{' '}
                    {selectedCatalogEntry.licenseSummary}
                  </div>
                </div>
              )}

              {selectedImportRecord && (
                <div className="p-2.5 rounded bg-[#0B1220] border border-[#263449] space-y-0.5">
                  <div className="text-[11px] text-[#94A3B8]">
                    Selected Import Batch (Reference Only)
                  </div>
                  <div className="font-mono text-[#E6EDF7]">
                    {selectedImportRecord.importId} ·{' '}
                    <span
                      className={
                        DATASET_IMPORT_STATUS_TEXT_CLASSES[selectedImportRecord.status]
                      }
                    >
                      {DATASET_IMPORT_STATUS_LABELS[selectedImportRecord.status]}
                    </span>
                  </div>
                  <div className="text-[11px] font-mono text-[#94A3B8] tabular-nums">
                    {selectedImportRecord.importedEventsCount.toLocaleString()} imported evt(s) ·{' '}
                    {formatFullUtcTimestamp(selectedImportRecord.importedAt)}
                  </div>
                </div>
              )}
            </div>
          )}
        </div>
      )}

      {/* Time-window anchor warning when user narrows timeRange on historical PUBLIC_DATASET */}
      {isPublicDatasetScoped && filters.timeRange && filters.timeRange !== 'all' && (
        <div
          role="note"
          className="px-4 py-3 rounded-lg bg-[#111C2E] border border-[#F59E0B]/35 flex flex-wrap items-center justify-between gap-3 text-xs text-[#E6EDF7]"
        >
          <div className="flex items-start gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 text-[#F59E0B] mt-0.5 shrink-0" aria-hidden="true" />
            <p className="text-[#94A3B8] leading-relaxed">
              <span className="font-mono text-[#F59E0B] font-medium">Historical Time Window Note:</span>{' '}
              <span className="font-mono">GET /api/v1/analytics</span> computes the{' '}
              <span className="font-mono text-[#E6EDF7]">{filters.timeRange}</span> cutoff from the
              latest timestamp across all repositories, which may exclude older historical public
              dataset records.
            </p>
          </div>
          <button
            type="button"
            onClick={() => setFilters((prev) => ({ ...prev, timeRange: 'all' }))}
            className="px-3 py-1.5 rounded bg-[#0B1220] hover:bg-[#19263D] border border-[#F59E0B]/40 text-xs font-mono text-[#F59E0B] cursor-pointer shrink-0"
          >
            Set Window to All
          </button>
        </div>
      )}

      {/* Mixed-Origin Aggregation Warning when All Origins is explicitly selected */}
      {isAllOriginsSelected && (
        <div
          role="note"
          className="px-4 py-3.5 rounded-lg bg-[#F59E0B]/10 border border-[#F59E0B]/40 flex flex-col sm:flex-row sm:items-center justify-between gap-3 text-xs"
        >
          <div className="flex items-start gap-2.5 min-w-0">
            <AlertTriangle className="w-4 h-4 text-[#F59E0B] mt-0.5 shrink-0" aria-hidden="true" />
            <div className="space-y-1">
              <p className="font-semibold text-[#F59E0B]">
                All Origins Selected — Cross-Origin Aggregation Warning
              </p>
              <p className="text-[#E6EDF7]/90 leading-relaxed">
                {hasImportedDatasets
                  ? `At least ${totalRecordedImports} historical public dataset import(s) are present. Calling GET /api/v1/analytics without an origin filter combines SIMULATED and PUBLIC_DATASET counts together and buckets trends by MM-DD without year separation. Mixed-era date-trend charts are paused below to prevent misleading comparisons.`
                  : 'Calling GET /api/v1/analytics without an origin parameter aggregates all stored origins together and does not report a separate PUBLIC_DATASET partition in Data Source Health. Select SIMULATED or PUBLIC_DATASET for strict provenance isolation.'}
              </p>
            </div>
          </div>
          <div className="flex items-center gap-2 shrink-0">
            <button
              type="button"
              onClick={() => handleOriginScopeChange('SIMULATED')}
              className="px-3 py-1.5 rounded bg-[#0B1220] hover:bg-[#19263D] border border-[#38BDF8]/40 text-xs font-mono text-[#38BDF8] cursor-pointer whitespace-nowrap"
            >
              Scope: SIMULATED
            </button>
            <button
              type="button"
              onClick={() => handleOriginScopeChange('PUBLIC_DATASET')}
              className="px-3 py-1.5 rounded bg-[#0B1220] hover:bg-[#19263D] border border-[#F59E0B]/40 text-xs font-mono text-[#F59E0B] cursor-pointer whitespace-nowrap"
            >
              Scope: PUBLIC_DATASET
            </button>
          </div>
        </div>
      )}

      <AnalyticsFiltersBar
        filters={filters}
        anchorTimestamp={data?.anchorTimestamp}
        hasProvenanceOverride={hasProvenanceOverride}
        onChange={setFilters}
        onOriginChange={(origin) => handleOriginScopeChange(origin)}
        onReset={resetAllFilters}
      />

      {loading && !data && (
        <ContentPanel>
          <LoadingState
            rows={6}
            label={
              isPublicDatasetScoped
                ? 'Aggregating historical public dataset analytics...'
                : 'Aggregating repository analytics across SOC domains...'
            }
          />
        </ContentPanel>
      )}

      {!loading && error && !data && (
        <ContentPanel>
          <ErrorState message={error} onRetry={refetch} />
        </ContentPanel>
      )}

      {!loading && error && data && (
        <div
          role="alert"
          className="px-4 py-3 rounded-lg bg-[#EF4444]/10 border border-[#EF4444]/35 flex flex-wrap items-center justify-between gap-3 text-xs text-[#E6EDF7]"
        >
          <div className="flex items-center gap-2 min-w-0">
            <AlertTriangle className="w-4 h-4 text-[#EF4444] shrink-0" aria-hidden="true" />
            <span className="truncate">Unable to refresh analytics: {error}</span>
          </div>
          <button
            type="button"
            onClick={refetch}
            className="inline-flex items-center gap-1.5 px-2.5 py-1 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded cursor-pointer shrink-0"
          >
            <RotateCcw className="w-3 h-3" aria-hidden="true" />
            <span>Retry</span>
          </button>
        </div>
      )}

      {data && (
        <div className="space-y-6">
          <OperationalOverviewSection
            overview={data.operationalOverview}
            originScope={originScopeKind}
            onNavigate={(mod) => onNavigate?.(mod)}
          />

          <EventAnalyticsSection
            analytics={data.eventAnalytics}
            originScope={originScopeKind}
            suppressMixedEraTrends={suppressMixedEraTrends}
            onSelectOrigin={(origin) => handleOriginScopeChange(origin)}
            onNavigate={(mod) => onNavigate?.(mod)}
          />

          <DetectionAnalyticsSection
            analytics={data.detectionAnalytics}
            originScope={originScopeKind}
            suppressMixedEraTrends={suppressMixedEraTrends}
            onSelectOrigin={(origin) => handleOriginScopeChange(origin)}
            onNavigate={(mod) => onNavigate?.(mod)}
          />

          <IncidentAnalyticsSection
            analytics={data.incidentAnalytics}
            originScope={originScopeKind}
            onNavigate={(mod) => onNavigate?.(mod)}
          />

          <ThreatIntelAnalyticsPanel
            analytics={data.threatIntelAnalytics}
            riskAssessments={data.riskAssessments}
            onNavigate={(mod) => onNavigate?.(mod)}
          />
        </div>
      )}
    </div>
  );
}
