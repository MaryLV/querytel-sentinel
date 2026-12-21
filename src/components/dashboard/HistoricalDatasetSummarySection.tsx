import { ArrowUpRight, Database, FileSpreadsheet, History, RefreshCw } from 'lucide-react';
import {
  DATASET_IMPORT_STATUS_LABELS,
  DATASET_IMPORT_STATUS_TEXT_CLASSES,
} from '../../config/theme';
import { useSentinelQuery } from '../../hooks/useSentinelQuery';
import { sentinelApi } from '../../services/apiClient';
import type { ModuleId } from '../../shared/types/security';
import { formatFullUtcTimestamp } from '../detection/detectionFormatters';
import { ContentPanel } from '../ui/ContentPanel';
import { HistoricalDatasetBanner } from '../ui/HistoricalDatasetBanner';
import { EmptyState, ErrorState, LoadingState } from '../ui/StateViews';
import { OriginLabel } from '../ui/StatusIndicators';

interface HistoricalDatasetSummarySectionProps {
  onNavigate: (id: ModuleId) => void;
}

const DASHBOARD_IMPORTS_PAGE_LIMIT = 10;

export function HistoricalDatasetSummarySection({
  onNavigate,
}: HistoricalDatasetSummarySectionProps) {
  const catalogQuery = useSentinelQuery(
    (signal) => sentinelApi.getDatasetCatalog(signal),
    [],
  );

  const importsQuery = useSentinelQuery(
    (signal) =>
      sentinelApi.listDatasetImports(
        { limit: DASHBOARD_IMPORTS_PAGE_LIMIT, offset: 0 },
        signal,
      ),
    [],
  );

  const isLoading = catalogQuery.loading && importsQuery.loading;
  const isRefreshing =
    (catalogQuery.loading && Boolean(catalogQuery.data)) ||
    (importsQuery.loading && Boolean(importsQuery.data));

  const catalog = catalogQuery.data;
  const importsPayload = importsQuery.data;

  const handleRefreshAll = () => {
    catalogQuery.refetch();
    importsQuery.refetch();
  };

  return (
    <section
      aria-label="Historical Public Dataset Activity — Not Live Monitoring"
      className="space-y-4 pt-2"
    >
      <HistoricalDatasetBanner
        detail="Historical Public Dataset Activity — Not Live Monitoring. This section summarizes cataloged public datasets and recorded import history separately from the SIMULATED operational dashboard metrics above."
        actions={
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={handleRefreshAll}
              disabled={isRefreshing}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap"
            >
              <RefreshCw
                className={`w-3.5 h-3.5 text-[#F59E0B] ${isRefreshing ? 'animate-spin' : ''}`}
                aria-hidden="true"
              />
              <span>Refresh</span>
            </button>
            <button
              type="button"
              onClick={() => onNavigate('dataset-imports')}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#F59E0B]/40 rounded-md transition-colors cursor-pointer whitespace-nowrap"
            >
              <span>Dataset Imports</span>
              <ArrowUpRight className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
            </button>
          </div>
        }
      />

      <ContentPanel
        title="Historical Public Dataset Activity — Not Live Monitoring"
        description="Read-only summary populated directly from the public dataset catalog and import history APIs. Operational KPIs and charts above remain strictly SIMULATED."
        actions={<OriginLabel origin="PUBLIC_DATASET" />}
      >
        {isLoading ? (
          <LoadingState
            rows={4}
            label="Loading historical public dataset catalog and import history..."
          />
        ) : (
          <div className="space-y-5">
            {/* High-level API-backed counts (never inferred from paginated subsets) */}
            <div className="grid grid-cols-1 sm:grid-cols-3 gap-4 text-xs">
              <div className="p-3.5 rounded-md bg-[#0B1220] border border-[#263449]">
                <div className="flex items-center justify-between text-[#94A3B8]">
                  <span>Cataloged Public Datasets</span>
                  <Database className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
                </div>
                <div className="font-mono text-2xl font-semibold text-[#E6EDF7] tabular-nums mt-1.5">
                  {catalog ? catalog.datasets.length : '—'}
                </div>
                <p className="text-[11px] text-[#94A3B8] mt-1">
                  {catalog
                    ? `${catalog.datasets.filter((d) => d.adapterEnabled).length} adapter(s) enabled · user-supplied files`
                    : catalogQuery.error
                      ? 'Catalog unavailable'
                      : 'Loading catalog...'}
                </p>
              </div>

              <div className="p-3.5 rounded-md bg-[#0B1220] border border-[#263449]">
                <div className="flex items-center justify-between text-[#94A3B8]">
                  <span>Recorded Import Batches</span>
                  <History className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
                </div>
                <div className="font-mono text-2xl font-semibold text-[#F59E0B] tabular-nums mt-1.5">
                  {importsPayload ? importsPayload.pagination.total : '—'}
                </div>
                <p className="text-[11px] text-[#94A3B8] mt-1 font-mono tabular-nums">
                  {importsPayload
                    ? importsPayload.pagination.hasMore
                      ? `Showing ${importsPayload.pagination.returned} of ${importsPayload.pagination.total} recorded imports`
                      : `${importsPayload.pagination.returned} of ${importsPayload.pagination.total} shown`
                    : importsQuery.error
                      ? 'Import history unavailable'
                      : 'Loading import history...'}
                </p>
              </div>

              <div className="p-3.5 rounded-md bg-[#0B1220] border border-[#263449]">
                <div className="flex items-center justify-between text-[#94A3B8]">
                  <span>Imported Events (Verified Scope)</span>
                  <FileSpreadsheet className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
                </div>
                {importsPayload && !importsPayload.pagination.hasMore ? (
                  <>
                    <div className="font-mono text-2xl font-semibold text-[#E6EDF7] tabular-nums mt-1.5">
                      {importsPayload.imports
                        .reduce((sum, item) => sum + item.importedEventsCount, 0)
                        .toLocaleString()}
                    </div>
                    <p className="text-[11px] text-[#94A3B8] mt-1">
                      Sum across all {importsPayload.pagination.total} recorded import batch(es)
                    </p>
                  </>
                ) : importsPayload && importsPayload.pagination.hasMore ? (
                  <>
                    <div className="font-mono text-base font-semibold text-[#E6EDF7] mt-2">
                      Per-batch counts below
                    </div>
                    <p className="text-[11px] text-[#94A3B8] mt-1">
                      Global sum omitted because only {importsPayload.pagination.returned} of{' '}
                      {importsPayload.pagination.total} imports are loaded on this summary page.
                    </p>
                  </>
                ) : (
                  <>
                    <div className="font-mono text-2xl font-semibold text-[#94A3B8] mt-1.5">—</div>
                    <p className="text-[11px] text-[#94A3B8] mt-1">
                      {importsQuery.error
                        ? 'Import history unavailable'
                        : 'Loading import history...'}
                    </p>
                  </>
                )}
              </div>
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-12 gap-5 items-start">
              {/* Available Historical Datasets */}
              <div className="lg:col-span-5 space-y-2.5">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold text-[#E6EDF7]">
                    Available Historical Datasets
                  </h3>
                  {catalog && (
                    <span className="text-[11px] font-mono text-[#94A3B8] tabular-nums">
                      {catalog.datasets.length} cataloged
                    </span>
                  )}
                </div>

                {catalogQuery.loading && !catalog && (
                  <LoadingState rows={2} label="Loading dataset catalog..." />
                )}

                {!catalogQuery.loading && catalogQuery.error && (
                  <ErrorState
                    title="Unable to load dataset catalog"
                    message={catalogQuery.error}
                    onRetry={catalogQuery.refetch}
                  />
                )}

                {!catalogQuery.loading && !catalogQuery.error && catalog && (
                  <>
                    {catalog.datasets.length === 0 ? (
                      <EmptyState
                        title="No public datasets registered"
                        description="No dataset adapters are currently returned by the catalog endpoint."
                      />
                    ) : (
                      <div className="space-y-2">
                        {catalog.datasets.map((ds) => (
                          <div
                            key={ds.datasetId}
                            className="p-3 rounded-md bg-[#0B1220] border border-[#263449] border-l-2 border-l-[#F59E0B] text-xs space-y-1.5"
                          >
                            <div className="flex items-start justify-between gap-2">
                              <div className="min-w-0">
                                <p className="font-medium text-[#E6EDF7] truncate">
                                  {ds.datasetName}
                                </p>
                                <p className="font-mono text-[11px] text-[#F59E0B] mt-0.5">
                                  {ds.datasetId}
                                </p>
                              </div>
                              <span
                                className={`font-mono text-[11px] shrink-0 ${
                                  ds.adapterEnabled ? 'text-[#22C55E]' : 'text-[#94A3B8]'
                                }`}
                              >
                                {ds.adapterEnabled ? 'Adapter Ready' : 'Disabled'}
                              </span>
                            </div>
                            <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] text-[#94A3B8] font-mono">
                              <span>{ds.adapterDisplayName}</span>
                              <span>·</span>
                              <span>{ds.supportedExtensions.join(', ')}</span>
                            </div>
                          </div>
                        ))}
                      </div>
                    )}
                  </>
                )}
              </div>

              {/* Recent Import History */}
              <div className="lg:col-span-7 space-y-2.5">
                <div className="flex items-center justify-between">
                  <h3 className="text-xs font-semibold text-[#E6EDF7]">
                    Recent Historical Dataset Imports
                  </h3>
                  {importsPayload && (
                    <span className="text-[11px] font-mono text-[#94A3B8] tabular-nums">
                      Showing {importsPayload.pagination.returned} of{' '}
                      {importsPayload.pagination.total}
                    </span>
                  )}
                </div>

                {importsQuery.loading && !importsPayload && (
                  <LoadingState rows={3} label="Loading dataset import history..." />
                )}

                {!importsQuery.loading && importsQuery.error && (
                  <ErrorState
                    title="Unable to load import history"
                    message={importsQuery.error}
                    onRetry={importsQuery.refetch}
                  />
                )}

                {!importsQuery.loading && !importsQuery.error && importsPayload && (
                  <>
                    {importsPayload.imports.length === 0 ? (
                      <EmptyState
                        title="No historical dataset imports recorded yet"
                        description="Upload a user-supplied public security log file in Dataset Imports to ingest historical records separately from simulated operational telemetry."
                        action={
                          <button
                            type="button"
                            onClick={() => onNavigate('dataset-imports')}
                            className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#F59E0B]/40 rounded-md cursor-pointer"
                          >
                            <span>Open Dataset Imports</span>
                            <ArrowUpRight className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
                          </button>
                        }
                      />
                    ) : (
                      <div className="overflow-x-auto border border-[#263449] rounded-md">
                        <table className="w-full text-left border-collapse text-xs">
                          <thead>
                            <tr className="border-b border-[#263449] bg-[#0B1220] text-[11px] font-medium text-[#94A3B8]">
                              <th className="py-2.5 px-3 whitespace-nowrap">Import / Dataset</th>
                              <th className="py-2.5 px-3 whitespace-nowrap">Status</th>
                              <th className="py-2.5 px-3 text-right whitespace-nowrap">
                                Imported Events
                              </th>
                              <th className="py-2.5 px-3 whitespace-nowrap">Imported At (UTC)</th>
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#263449] bg-[#0B1220]/40">
                            {importsPayload.imports.map((imp) => (
                              <tr key={imp.importId} className="hover:bg-[#19263D]/30">
                                <td className="py-2.5 px-3 align-top">
                                  <div className="font-mono text-[#E6EDF7]">{imp.importId}</div>
                                  <div className="text-[11px] text-[#94A3B8] mt-0.5">
                                    {imp.datasetName}{' '}
                                    <span className="font-mono text-[#F59E0B]">
                                      ({imp.datasetId})
                                    </span>
                                  </div>
                                  <div className="font-mono text-[10px] text-[#94A3B8] mt-0.5 truncate max-w-[240px]">
                                    {imp.sourceFileName}
                                  </div>
                                </td>
                                <td className="py-2.5 px-3 align-top whitespace-nowrap">
                                  <span
                                    className={`font-mono font-medium ${
                                      DATASET_IMPORT_STATUS_TEXT_CLASSES[imp.status]
                                    }`}
                                  >
                                    {DATASET_IMPORT_STATUS_LABELS[imp.status]}
                                  </span>
                                </td>
                                <td className="py-2.5 px-3 text-right font-mono tabular-nums align-top whitespace-nowrap">
                                  <div className="text-[#E6EDF7] font-semibold">
                                    {imp.importedEventsCount.toLocaleString()}
                                  </div>
                                  <div className="text-[10px] text-[#94A3B8] mt-0.5">
                                    {imp.parsedEventsCount.toLocaleString()} parsed
                                  </div>
                                </td>
                                <td className="py-2.5 px-3 font-mono tabular-nums text-[11px] text-[#94A3B8] align-top whitespace-nowrap">
                                  {formatFullUtcTimestamp(imp.importedAt)}
                                </td>
                              </tr>
                            ))}
                          </tbody>
                        </table>
                      </div>
                    )}
                  </>
                )}
              </div>
            </div>
          </div>
        )}
      </ContentPanel>
    </section>
  );
}
