import { ArrowUpDown, Eye, Lock, RotateCcw, Search } from 'lucide-react';
import { useMemo, useState } from 'react';
import type {
  AnalyticsTimeRange,
  AuditExplorerPayload,
  AuditExplorerQueryParams,
  AuditLog,
  AuditSortField,
  DataOrigin,
  DatasetCatalogItem,
  DatasetImportRecord,
  ModuleId,
} from '../../shared/types/security';
import { formatFullUtcTimestamp } from '../detection/detectionFormatters';
import { ContentPanel } from '../ui/ContentPanel';
import { HistoricalDatasetBanner } from '../ui/HistoricalDatasetBanner';
import { EmptyState, ErrorState, LoadingState } from '../ui/StateViews';
import { OriginLabel, OutcomeIndicator } from '../ui/StatusIndicators';
import { AuditDetailDrawer } from './AuditDetailDrawer';

const OUTCOME_OPTIONS: Array<{ value: '' | AuditLog['outcome']; label: string; activeClass: string }> = [
  { value: '', label: 'All', activeClass: 'bg-[#38BDF8]/15 text-[#38BDF8]' },
  { value: 'success', label: 'Success', activeClass: 'bg-[#22C55E]/15 text-[#22C55E]' },
  { value: 'denied', label: 'Denied', activeClass: 'bg-[#F43F5E]/15 text-[#F43F5E]' },
  { value: 'error', label: 'Error', activeClass: 'bg-[#EF4444]/15 text-[#EF4444]' },
];

interface AuditExplorerPanelProps {
  filters: AuditExplorerQueryParams;
  data: AuditExplorerPayload | null;
  datasetImports?: DatasetImportRecord[];
  catalogDatasets?: DatasetCatalogItem[];
  loading: boolean;
  error: string | null;
  onChangeFilters: (next: AuditExplorerQueryParams) => void;
  onResetFilters: () => void;
  onRetry: () => void;
  onNavigate?: (moduleId: ModuleId) => void;
}

export function AuditExplorerPanel({
  filters,
  data,
  datasetImports = [],
  catalogDatasets = [],
  loading,
  error,
  onChangeFilters,
  onResetFilters,
  onRetry,
  onNavigate,
}: AuditExplorerPanelProps) {
  const [selectedLog, setSelectedLog] = useState<AuditLog | null>(null);

  const sortField = filters.sortBy ?? 'timestamp';
  const sortOrder = filters.sortOrder ?? 'desc';

  const datasetImportsById = useMemo(() => {
    const map = new Map<string, DatasetImportRecord>();
    for (const imp of datasetImports) {
      map.set(imp.importId, imp);
    }
    return map;
  }, [datasetImports]);

  const catalogById = useMemo(() => {
    const map = new Map<string, DatasetCatalogItem>();
    for (const ds of catalogDatasets) {
      map.set(ds.datasetId, ds);
    }
    return map;
  }, [catalogDatasets]);

  // Preserve backend-returned resource types and always include dataset_import (supported by GET /api/v1/audit/explorer)
  const resourceTypeOptions = useMemo(() => {
    const merged = new Set<AuditLog['resourceType']>(data?.availableResourceTypes ?? []);
    merged.add('dataset_import');
    return Array.from(merged).sort();
  }, [data?.availableResourceTypes]);

  const publicDatasetAuditCount = useMemo(
    () =>
      (data?.logs ?? []).filter(
        (log) => log.origin === 'PUBLIC_DATASET' || log.resourceType === 'dataset_import',
      ).length,
    [data?.logs],
  );

  const isHistoricalDatasetFilterActive =
    filters.origin === 'PUBLIC_DATASET' || filters.resourceType === 'dataset_import';

  const handleToggleSort = (field: AuditSortField) => {
    if (sortField === field) {
      onChangeFilters({
        ...filters,
        sortBy: field,
        sortOrder: sortOrder === 'asc' ? 'desc' : 'asc',
      });
    } else {
      onChangeFilters({
        ...filters,
        sortBy: field,
        sortOrder: field === 'timestamp' ? 'desc' : 'asc',
      });
    }
  };

  return (
    <>
      <ContentPanel
        title="Audit Log Explorer"
        description="Searchable, filterable, sortable governance log across SOC analyst actions, rule changes, IOC triage, historical dataset imports, and report exports."
        actions={
          <div className="flex flex-wrap items-center gap-2">
            <div className="relative">
              <Search
                className="w-3.5 h-3.5 text-[#94A3B8] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
                aria-hidden="true"
              />
              <input
                type="search"
                value={filters.search ?? ''}
                onChange={(e) => onChangeFilters({ ...filters, search: e.target.value || undefined })}
                placeholder="Search ID, actor, action, target..."
                aria-label="Search audit logs"
                className="pl-8 pr-3 py-1.5 w-60 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] placeholder:text-[#94A3B8] focus:outline-none focus:border-[#38BDF8]"
              />
            </div>

            <div
              role="group"
              aria-label="Filter by outcome"
              className="flex items-center gap-1 p-1 bg-[#0B1220] border border-[#263449] rounded-md"
            >
              {OUTCOME_OPTIONS.map((opt) => {
                const isActive = (filters.outcome ?? '') === opt.value;
                return (
                  <button
                    key={opt.label}
                    type="button"
                    onClick={() =>
                      onChangeFilters({
                        ...filters,
                        outcome: (opt.value || undefined) as AuditLog['outcome'] | undefined,
                      })
                    }
                    className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer ${
                      isActive ? opt.activeClass : 'text-[#94A3B8] hover:text-[#E6EDF7]'
                    }`}
                  >
                    {opt.label}
                  </button>
                );
              })}
            </div>
          </div>
        }
        noPadding
      >
        <div className="p-4 border-b border-[#263449] bg-[#0B1220]/50 space-y-3">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2 text-[#22C55E]">
              <Lock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>
                {data?.immutabilityNotice ??
                  'Audit records are strictly append-only and cannot be edited or deleted.'}
              </span>
            </div>
            {data && (
              <div className="flex flex-wrap items-center gap-4 font-mono tabular-nums text-[11px]">
                <span className="text-[#E6EDF7]">Total: {data.summary.total}</span>
                <span className="text-[#22C55E]">Success: {data.summary.successCount}</span>
                <span className="text-[#F43F5E]">Denied: {data.summary.deniedCount}</span>
                <span className="text-[#EF4444]">Error: {data.summary.errorCount}</span>
                <span className="text-[#F59E0B]">
                  Dataset Imports: {publicDatasetAuditCount}
                </span>
              </div>
            )}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-6 gap-2.5 text-xs">
            <select
              aria-label="Filter by action"
              value={filters.action ?? ''}
              onChange={(e) =>
                onChangeFilters({ ...filters, action: e.target.value || undefined })
              }
              className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
            >
              <option value="">All Actions</option>
              {(data?.availableActions ?? []).map((action) => (
                <option key={action} value={action}>
                  {action}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by resource type"
              value={filters.resourceType ?? ''}
              onChange={(e) =>
                onChangeFilters({
                  ...filters,
                  resourceType: (e.target.value || undefined) as
                    | AuditLog['resourceType']
                    | undefined,
                })
              }
              className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
            >
              <option value="">All Resource Types</option>
              {resourceTypeOptions.map((rt) => (
                <option key={rt} value={rt}>
                  {rt === 'dataset_import' ? 'dataset_import (Public Dataset)' : rt}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by actor"
              value={filters.actor ?? ''}
              onChange={(e) =>
                onChangeFilters({ ...filters, actor: e.target.value || undefined })
              }
              className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
            >
              <option value="">All Actors</option>
              {(data?.availableActors ?? []).map((actor) => (
                <option key={actor.id} value={actor.id}>
                  {actor.name}
                </option>
              ))}
            </select>

            <select
              aria-label="Filter by provenance origin"
              value={filters.origin ?? ''}
              onChange={(e) =>
                onChangeFilters({
                  ...filters,
                  origin: (e.target.value || undefined) as DataOrigin | undefined,
                })
              }
              className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
            >
              <option value="">All Origins</option>
              <option value="SIMULATED">SIMULATED</option>
              <option value="PUBLIC_DATASET">PUBLIC_DATASET</option>
              <option value="EXTERNAL_THREAT_INTEL">EXTERNAL_THREAT_INTEL</option>
              <option value="LOCAL_TELEMETRY">LOCAL_TELEMETRY</option>
            </select>

            <select
              aria-label="Filter by time window"
              value={filters.timeRange ?? 'all'}
              onChange={(e) =>
                onChangeFilters({
                  ...filters,
                  timeRange: e.target.value as AnalyticsTimeRange,
                })
              }
              className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
            >
              <option value="all">All Time</option>
              <option value="6h">Last 6 Hours</option>
              <option value="24h">Last 24 Hours</option>
              <option value="7d">Last 7 Days</option>
              <option value="30d">Last 30 Days</option>
            </select>

            <button
              type="button"
              onClick={onResetFilters}
              className="inline-flex items-center justify-center gap-1.5 px-3 py-1.5 bg-[#111C2E] hover:bg-[#19263D] border border-[#263449] rounded-md text-xs text-[#E6EDF7] cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
              <span>Reset Explorer</span>
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-3 text-xs">
            <label className="flex items-center gap-2 text-[#94A3B8]">
              <span>From (UTC)</span>
              <input
                type="date"
                aria-label="Filter audit logs from date"
                value={filters.from ? filters.from.slice(0, 10) : ''}
                onChange={(e) =>
                  onChangeFilters({
                    ...filters,
                    from: e.target.value ? `${e.target.value}T00:00:00.000Z` : undefined,
                  })
                }
                className="px-2.5 py-1 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] font-mono focus:outline-none focus:border-[#38BDF8]"
              />
            </label>
            <label className="flex items-center gap-2 text-[#94A3B8]">
              <span>To (UTC)</span>
              <input
                type="date"
                aria-label="Filter audit logs to date"
                value={filters.to ? filters.to.slice(0, 10) : ''}
                onChange={(e) =>
                  onChangeFilters({
                    ...filters,
                    to: e.target.value ? `${e.target.value}T23:59:59.999Z` : undefined,
                  })
                }
                className="px-2.5 py-1 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] font-mono focus:outline-none focus:border-[#38BDF8]"
              />
            </label>
          </div>

          {isHistoricalDatasetFilterActive && (
            <HistoricalDatasetBanner
              compact
              detail="Showing append-only governance audit entries for historical public dataset imports — distinct from live security operations."
            />
          )}
        </div>

        {loading && <LoadingState rows={5} label="Querying immutable audit store..." />}

        {!loading && error && <ErrorState message={error} onRetry={onRetry} />}

        {!loading && !error && data && (
          <>
            {data.logs.length === 0 ? (
              <EmptyState
                title="No matching audit entries"
                description={
                  isHistoricalDatasetFilterActive
                    ? 'No historical public dataset import audit records match the active filters. Import a dataset in Dataset Imports to generate dataset_import governance entries.'
                    : 'Adjust your action, actor, resource type, outcome, or search filter.'
                }
                action={
                  <button
                    type="button"
                    onClick={onResetFilters}
                    className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md cursor-pointer"
                  >
                    <RotateCcw className="w-3.5 h-3.5 text-[#38BDF8]" />
                    <span>Reset Filters</span>
                  </button>
                }
              />
            ) : (
              <div className="overflow-x-auto">
                <table className="w-full text-left border-collapse">
                  <thead>
                    <tr className="border-b border-[#263449] text-[11px] font-medium text-[#94A3B8] bg-[#0B1220]/60">
                      <th className="py-3 px-4 whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => handleToggleSort('timestamp')}
                          className="inline-flex items-center gap-1 hover:text-[#E6EDF7] cursor-pointer"
                        >
                          <span>Timestamp (UTC) / ID</span>
                          <ArrowUpDown className="w-3 h-3" aria-hidden="true" />
                        </button>
                      </th>
                      <th className="py-3 px-4 whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => handleToggleSort('actorName')}
                          className="inline-flex items-center gap-1 hover:text-[#E6EDF7] cursor-pointer"
                        >
                          <span>Actor</span>
                          <ArrowUpDown className="w-3 h-3" aria-hidden="true" />
                        </button>
                      </th>
                      <th className="py-3 px-4 whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => handleToggleSort('action')}
                          className="inline-flex items-center gap-1 hover:text-[#E6EDF7] cursor-pointer"
                        >
                          <span>Action &amp; Details</span>
                          <ArrowUpDown className="w-3 h-3" aria-hidden="true" />
                        </button>
                      </th>
                      <th className="py-3 px-4 whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => handleToggleSort('resourceType')}
                          className="inline-flex items-center gap-1 hover:text-[#E6EDF7] cursor-pointer"
                        >
                          <span>Target Resource</span>
                          <ArrowUpDown className="w-3 h-3" aria-hidden="true" />
                        </button>
                      </th>
                      <th className="py-3 px-4 whitespace-nowrap">
                        <button
                          type="button"
                          onClick={() => handleToggleSort('outcome')}
                          className="inline-flex items-center gap-1 hover:text-[#E6EDF7] cursor-pointer"
                        >
                          <span>Outcome</span>
                          <ArrowUpDown className="w-3 h-3" aria-hidden="true" />
                        </button>
                      </th>
                      <th className="py-3 px-4 whitespace-nowrap text-right">Origin / Inspect</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#263449] text-xs">
                    {data.logs.map((log) => {
                      const isDatasetImport =
                        log.resourceType === 'dataset_import' ||
                        log.origin === 'PUBLIC_DATASET';
                      const matchedImport =
                        log.resourceType === 'dataset_import'
                          ? datasetImportsById.get(log.resourceId)
                          : undefined;
                      const matchedCatalog =
                        matchedImport
                          ? catalogById.get(matchedImport.datasetId)
                          : log.resourceType === 'dataset_import'
                            ? catalogById.get(log.resourceId)
                            : undefined;

                      return (
                        <tr
                          key={log.id}
                          className={`hover:bg-[#19263D]/35 transition-colors cursor-pointer ${
                            isDatasetImport ? 'border-l-2 border-l-[#F59E0B]' : ''
                          }`}
                          onClick={() => setSelectedLog(log)}
                        >
                          <td className="py-3 px-4 font-mono tabular-nums text-[#E6EDF7] whitespace-nowrap align-top">
                            <div>{log.id}</div>
                            <div className="text-[11px] text-[#94A3B8] mt-0.5">
                              {formatFullUtcTimestamp(log.timestamp)}
                            </div>
                          </td>
                          <td className="py-3 px-4 align-top whitespace-nowrap">
                            <div className="text-[#E6EDF7] font-medium">{log.actorName}</div>
                            <div className="text-[11px] text-[#94A3B8] mt-0.5">
                              {log.sourceContext}
                            </div>
                          </td>
                          <td className="py-3 px-4 align-top min-w-[260px]">
                            <div className="flex flex-wrap items-center gap-2">
                              <p
                                className={`font-mono ${
                                  isDatasetImport ? 'text-[#F59E0B]' : 'text-[#06B6D4]'
                                }`}
                              >
                                {log.action}
                              </p>
                              {isDatasetImport && (
                                <span className="font-mono text-[10px] text-[#F59E0B]">
                                  Historical Dataset Import (Not Live)
                                </span>
                              )}
                            </div>
                            <p className="text-[#94A3B8] mt-0.5 leading-relaxed line-clamp-2">
                              {log.details}
                            </p>
                          </td>
                          <td className="py-3 px-4 font-mono text-[#E6EDF7] align-top whitespace-nowrap">
                            <div>{log.resourceId}</div>
                            <div
                              className={`text-[11px] mt-0.5 ${
                                isDatasetImport ? 'text-[#F59E0B]' : 'text-[#94A3B8]'
                              }`}
                            >
                              {log.resourceType}
                            </div>
                            {(matchedImport || matchedCatalog) && (
                              <div className="text-[10px] text-[#94A3B8] mt-0.5 font-sans">
                                {matchedImport?.datasetName ?? matchedCatalog?.datasetName}
                                {matchedImport && (
                                  <span className="font-mono text-[#F59E0B] ml-1">
                                    ({matchedImport.datasetId})
                                  </span>
                                )}
                              </div>
                            )}
                            {matchedImport?.sourceIdentifier && (
                              <div className="text-[10px] font-mono text-[#94A3B8] mt-0.5 max-w-[220px] truncate">
                                {matchedImport.sourceIdentifier}
                              </div>
                            )}
                          </td>
                          <td className="py-3 px-4 align-top whitespace-nowrap">
                            <OutcomeIndicator outcome={log.outcome} />
                          </td>
                          <td className="py-3 px-4 align-top text-right whitespace-nowrap">
                            <div className="flex items-center justify-end gap-2">
                              <OriginLabel origin={log.origin} />
                              <button
                                type="button"
                                onClick={(e) => {
                                  e.stopPropagation();
                                  setSelectedLog(log);
                                }}
                                aria-label={`Inspect audit record ${log.id}`}
                                className="p-1 rounded bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] text-[#94A3B8] hover:text-[#38BDF8] cursor-pointer"
                              >
                                <Eye className="w-3.5 h-3.5" aria-hidden="true" />
                              </button>
                            </div>
                          </td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            )}
          </>
        )}
      </ContentPanel>

      <AuditDetailDrawer
        log={selectedLog}
        datasetImportsById={datasetImportsById}
        catalogById={catalogById}
        onNavigate={onNavigate}
        onClose={() => setSelectedLog(null)}
      />
    </>
  );
}
