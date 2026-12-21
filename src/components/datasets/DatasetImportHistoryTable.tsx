import {
  ChevronLeft,
  ChevronRight,
  Eye,
  RefreshCw,
  RotateCcw,
  Search,
} from 'lucide-react';
import { DATASET_IMPORT_STATUS_LABELS } from '../../config/theme';
import type {
  DatasetCatalogItem,
  DatasetImportHistoryPayload,
  DatasetImportRecord,
  DatasetImportStatus,
  DatasetImportsQueryParams,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState, ErrorState, LoadingState } from '../ui/StateViews';
import {
  DatasetImportStatusIndicator,
  OriginLabel,
} from '../ui/StatusIndicators';
import { formatNumber, formatUtcTimestamp } from './formatters';

interface DatasetImportHistoryTableProps {
  data: DatasetImportHistoryPayload | null;
  loading: boolean;
  error: string | null;
  datasets: DatasetCatalogItem[];
  filters: DatasetImportsQueryParams;
  selectedImportId: string | null;
  onUpdateFilters: (patch: Partial<DatasetImportsQueryParams>, resetOffset?: boolean) => void;
  onResetFilters: () => void;
  onRefresh: () => void;
  onInspectImport: (record: DatasetImportRecord) => void;
}

const PERSISTED_STATUSES: DatasetImportStatus[] = [
  'completed',
  'completed_with_warnings',
  'duplicate_skipped',
];

const PAGE_SIZE_OPTIONS = [10, 25, 50];

export function DatasetImportHistoryTable({
  data,
  loading,
  error,
  datasets,
  filters,
  selectedImportId,
  onUpdateFilters,
  onResetFilters,
  onRefresh,
  onInspectImport,
}: DatasetImportHistoryTableProps) {
  const imports = data?.imports ?? [];
  const pagination = data?.pagination;
  const limit = filters.limit ?? pagination?.limit ?? 25;
  const offset = filters.offset ?? pagination?.offset ?? 0;

  const hasActiveFilter =
    Boolean(filters.datasetId && filters.datasetId !== 'all') ||
    Boolean(filters.status && filters.status !== 'all') ||
    Boolean(filters.search && filters.search.trim().length > 0);

  const canGoPrevious = offset > 0;
  const canGoNext = Boolean(pagination?.hasMore);
  const showingStart = imports.length > 0 ? offset + 1 : 0;
  const showingEnd = offset + imports.length;

  return (
    <ContentPanel
      title="Historical Dataset Import History"
      description="Persisted public dataset import batches with SHA-256 attribution, record counts, and historical event time spans. Rejected uploads fail validation and are not added as completed history entries."
      actions={
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer disabled:opacity-60"
        >
          <RefreshCw
            className={`w-3.5 h-3.5 text-[#F59E0B] ${loading ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          <span>Refresh History</span>
        </button>
      }
      noPadding
    >
      {/* Filter Toolbar */}
      <div className="px-5 py-3.5 border-b border-[#263449] bg-[#0B1220]/40 flex flex-wrap items-center gap-2.5 text-xs">
        <div className="relative flex-1 min-w-[200px]">
          <Search
            className="w-3.5 h-3.5 text-[#94A3B8] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="search"
            value={filters.search ?? ''}
            onChange={(e) => onUpdateFilters({ search: e.target.value }, true)}
            placeholder="Search import ID, dataset, filename, SHA-256..."
            aria-label="Search dataset import history"
            className="pl-8 pr-3 py-1.5 w-full bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] placeholder:text-[#94A3B8] focus:outline-none focus:border-[#F59E0B]"
          />
        </div>

        <select
          aria-label="Filter import history by dataset"
          value={filters.datasetId ?? 'all'}
          onChange={(e) =>
            onUpdateFilters(
              { datasetId: e.target.value === 'all' ? undefined : e.target.value },
              true,
            )
          }
          className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#F59E0B]"
        >
          <option value="all">Dataset: All</option>
          {datasets.map((entry) => (
            <option key={entry.datasetId} value={entry.datasetId}>
              {entry.datasetName} ({entry.datasetId})
            </option>
          ))}
        </select>

        <select
          aria-label="Filter import history by status"
          value={filters.status ?? 'all'}
          onChange={(e) =>
            onUpdateFilters(
              { status: e.target.value as DatasetImportStatus | 'all' },
              true,
            )
          }
          className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#F59E0B]"
        >
          <option value="all">Status: All</option>
          {PERSISTED_STATUSES.map((status) => (
            <option key={status} value={status}>
              {DATASET_IMPORT_STATUS_LABELS[status]}
            </option>
          ))}
        </select>

        <select
          aria-label="Rows per page"
          value={limit}
          onChange={(e) =>
            onUpdateFilters({ limit: Number.parseInt(e.target.value, 10) }, true)
          }
          className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs font-mono text-[#E6EDF7] focus:outline-none focus:border-[#F59E0B]"
        >
          {PAGE_SIZE_OPTIONS.map((size) => (
            <option key={size} value={size}>
              {size} / page
            </option>
          ))}
        </select>

        {hasActiveFilter && (
          <button
            type="button"
            onClick={onResetFilters}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs text-[#F59E0B] hover:text-[#E6EDF7] cursor-pointer"
          >
            <RotateCcw className="w-3 h-3" aria-hidden="true" />
            <span>Reset</span>
          </button>
        )}
      </div>

      {/* Loading / Error / Empty / Data */}
      {loading && (
        <LoadingState rows={4} label="Loading public dataset import history..." />
      )}

      {!loading && error && (
        <ErrorState
          title="Unable to load dataset import history"
          message={error}
          onRetry={onRefresh}
        />
      )}

      {!loading && !error && imports.length === 0 && (
        <EmptyState
          title={
            hasActiveFilter
              ? 'No dataset imports match active filters'
              : 'No public datasets imported yet'
          }
          description={
            hasActiveFilter
              ? 'Adjust or reset the dataset, status, or search filters to view recorded import batches.'
              : 'Upload a user-supplied public security log file above to populate historical import records.'
          }
          action={
            hasActiveFilter ? (
              <button
                type="button"
                onClick={onResetFilters}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
                <span>Reset History Filters</span>
              </button>
            ) : undefined
          }
        />
      )}

      {!loading && !error && imports.length > 0 && (
        <>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-[#263449] text-[11px] font-medium text-[#94A3B8] bg-[#0B1220]/60">
                  <th className="py-3 px-4 whitespace-nowrap">Import ID / Imported At</th>
                  <th className="py-3 px-4 whitespace-nowrap">Dataset &amp; Source File</th>
                  <th className="py-3 px-4 whitespace-nowrap">Origin &amp; Scope</th>
                  <th className="py-3 px-4 whitespace-nowrap">Status</th>
                  <th className="py-3 px-4 whitespace-nowrap">Records Breakdown</th>
                  <th className="py-3 px-4 whitespace-nowrap">Historical Span</th>
                  <th className="py-3 px-4 whitespace-nowrap text-right">Inspect</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#263449] text-xs">
                {imports.map((record) => {
                  const isSelected = record.importId === selectedImportId;
                  return (
                    <tr
                      key={record.importId}
                      onClick={() => onInspectImport(record)}
                      className={`transition-colors cursor-pointer ${
                        isSelected ? 'bg-[#F59E0B]/10' : 'hover:bg-[#19263D]/35'
                      }`}
                    >
                      <td className="py-3 px-4 align-top whitespace-nowrap font-mono tabular-nums">
                        <div className="text-[#E6EDF7] font-semibold">{record.importId}</div>
                        <div className="text-[11px] text-[#94A3B8] mt-0.5">
                          {formatUtcTimestamp(record.importedAt)}
                        </div>
                        <div className="text-[11px] text-[#94A3B8] mt-0.5 font-sans">
                          By {record.importedByAnalystName}
                        </div>
                      </td>

                      <td className="py-3 px-4 align-top min-w-[220px] max-w-[320px]">
                        <p className="font-medium text-[#E6EDF7]">{record.datasetName}</p>
                        <p className="font-mono text-[11px] text-[#94A3B8] mt-0.5 break-all">
                          {record.sourceFileName}
                        </p>
                        <div className="font-mono text-[11px] text-[#94A3B8] mt-0.5">
                          {record.datasetId} · sha256:{record.fileSha256.slice(0, 12)}
                        </div>
                      </td>

                      <td className="py-3 px-4 align-top whitespace-nowrap space-y-1">
                        <div>
                          <OriginLabel origin={record.origin} />
                        </div>
                        <div className="text-[11px] text-[#F59E0B] font-medium">
                          {record.isHistorical ? 'Historical (Not Live)' : 'Non-Simulated'}
                        </div>
                      </td>

                      <td className="py-3 px-4 align-top whitespace-nowrap">
                        <DatasetImportStatusIndicator status={record.status} />
                        {record.warnings.length > 0 && (
                          <div className="text-[11px] text-[#F59E0B] mt-1 font-mono">
                            {record.warnings.length} warning
                            {record.warnings.length === 1 ? '' : 's'}
                          </div>
                        )}
                      </td>

                      <td className="py-3 px-4 align-top whitespace-nowrap font-mono text-[11px] tabular-nums">
                        <div className="text-[#22C55E] font-semibold">
                          {formatNumber(record.importedEventsCount)} imported
                        </div>
                        <div className="text-[#94A3B8] mt-0.5">
                          {formatNumber(record.parsedEventsCount)} parsed ·{' '}
                          {formatNumber(record.duplicateEventsSkipped)} dup
                        </div>
                        <div className="text-[#94A3B8] mt-0.5">
                          {formatNumber(record.malformedLinesSkipped)} malformed ·{' '}
                          {formatNumber(record.ignoredNoiseLines)} noise
                        </div>
                      </td>

                      <td className="py-3 px-4 align-top whitespace-nowrap font-mono text-[11px] tabular-nums text-[#94A3B8]">
                        {record.timeSpanStart || record.timeSpanEnd ? (
                          <>
                            <div className="text-[#E6EDF7]">
                              {formatUtcTimestamp(record.timeSpanStart)}
                            </div>
                            <div className="mt-0.5">
                              → {formatUtcTimestamp(record.timeSpanEnd)}
                            </div>
                          </>
                        ) : (
                          <span>—</span>
                        )}
                        {record.timestampYearInferredCount > 0 && (
                          <div className="text-[#F59E0B] mt-0.5 font-sans">
                            Year inferred ({formatNumber(record.timestampYearInferredCount)})
                          </div>
                        )}
                      </td>

                      <td className="py-3 px-4 align-top text-right whitespace-nowrap">
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onInspectImport(record);
                          }}
                          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer"
                        >
                          <Eye className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
                          <span>Inspect</span>
                        </button>
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>

          {/* Pagination Footer */}
          <div className="px-5 py-3 border-t border-[#263449] bg-[#0B1220]/40 flex flex-wrap items-center justify-between gap-3 text-xs">
            <div className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
              Showing {formatNumber(showingStart)}–{formatNumber(showingEnd)}
              {typeof pagination?.total === 'number' && (
                <> of {formatNumber(pagination.total)} matching import batch(es)</>
              )}
              {' '}· offset={offset}
            </div>

            <div className="flex items-center gap-2">
              <button
                type="button"
                disabled={!canGoPrevious || loading}
                onClick={() =>
                  onUpdateFilters({ offset: Math.max(0, offset - limit) }, false)
                }
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] text-[#E6EDF7] cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <ChevronLeft className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Previous</span>
              </button>
              <button
                type="button"
                disabled={!canGoNext || loading}
                onClick={() => onUpdateFilters({ offset: offset + limit }, false)}
                className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] text-[#E6EDF7] cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
              >
                <span>Next</span>
                <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
              </button>
            </div>
          </div>
        </>
      )}
    </ContentPanel>
  );
}
