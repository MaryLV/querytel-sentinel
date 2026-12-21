import {
  ChevronLeft,
  ChevronRight,
  RefreshCw,
  RotateCcw,
  Search,
} from 'lucide-react';
import { DISPOSITION_TEXT_CLASSES } from '../../config/theme';
import type {
  DataOrigin,
  SecurityEvent,
  SeverityLevel,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState, ErrorState, LoadingState } from '../ui/StateViews';
import { OriginLabel, SeverityIndicator } from '../ui/StatusIndicators';
import {
  formatEventDestination,
  formatEventSource,
  formatFullUtcTimestamp,
} from './detectionFormatters';

export interface EventStreamFilterState {
  severity: string;
  status: string;
  search: string;
  limit: number;
  offset: number;
}

interface EventStreamPanelProps {
  events: SecurityEvent[] | null;
  loading: boolean;
  error: string | null;
  filters: EventStreamFilterState;
  originScope: DataOrigin | 'all';
  datasetId: string;
  importId: string;
  isPublicDatasetScoped: boolean;
  onUpdateFilter: (
    patch: Partial<EventStreamFilterState>,
    resetOffset?: boolean,
  ) => void;
  onResetEventFilters: () => void;
  onResetAllFilters: () => void;
  onRefresh: () => void;
}

const EVENT_SEVERITY_FILTERS: Array<{
  value: string;
  label: string;
  activeClass: string;
}> = [
  { value: 'all', label: 'All', activeClass: 'bg-[#38BDF8]/15 text-[#38BDF8]' },
  { value: 'critical', label: 'Critical', activeClass: 'bg-[#EF4444]/15 text-[#EF4444]' },
  { value: 'high', label: 'High', activeClass: 'bg-[#F97316]/15 text-[#F97316]' },
  { value: 'medium', label: 'Medium', activeClass: 'bg-[#EAB308]/15 text-[#EAB308]' },
  { value: 'low', label: 'Low', activeClass: 'bg-[#3B82F6]/15 text-[#3B82F6]' },
  { value: 'info', label: 'Info', activeClass: 'bg-[#06B6D4]/15 text-[#06B6D4]' },
];

const EVENT_STATUS_OPTIONS: Array<{ value: string; label: string }> = [
  { value: 'all', label: 'Status: All' },
  { value: 'new', label: 'New' },
  { value: 'triaged', label: 'Triaged' },
  { value: 'correlated', label: 'Correlated' },
  { value: 'archived', label: 'Archived' },
];

const PAGE_SIZE_OPTIONS = [25, 50, 100];

export function EventStreamPanel({
  events,
  loading,
  error,
  filters,
  originScope,
  datasetId,
  importId,
  isPublicDatasetScoped,
  onUpdateFilter,
  onResetEventFilters,
  onResetAllFilters,
  onRefresh,
}: EventStreamPanelProps) {
  const rows = events ?? [];
  const hasEventFilter =
    filters.severity !== 'all' ||
    filters.status !== 'all' ||
    filters.search.trim().length > 0;
  const hasProvenanceFilter =
    originScope !== 'all' || datasetId.length > 0 || importId.length > 0;

  // Flat-array API contract: a page with exactly `limit` rows may have a next page.
  const canGoPrevious = filters.offset > 0;
  const canGoNext = rows.length === filters.limit;
  const rangeStart = rows.length > 0 ? filters.offset + 1 : 0;
  const rangeEnd = filters.offset + rows.length;

  const panelTitle = isPublicDatasetScoped
    ? 'Historical Public Dataset Event Stream'
    : originScope === 'SIMULATED'
      ? 'Simulated Security Event Stream'
      : 'Security Event Stream';

  const panelDescription = isPublicDatasetScoped
    ? 'Archived public dataset log records normalized with preserved source timestamps, attribution, and deterministic fingerprints. Not live monitoring.'
    : originScope === 'SIMULATED'
      ? 'Simulated telemetry records ingested by the repository and evaluated by SecurityDetectionEngine.'
      : 'Normalized security events across active data origins evaluated by SecurityDetectionEngine. Use provenance controls above to isolate simulated or historical dataset records.';

  return (
    <ContentPanel
      title={panelTitle}
      description={panelDescription}
      actions={
        <button
          type="button"
          onClick={onRefresh}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer disabled:opacity-60"
        >
          <RefreshCw
            className={`w-3.5 h-3.5 ${isPublicDatasetScoped ? 'text-[#F59E0B]' : 'text-[#38BDF8]'} ${
              loading ? 'animate-spin' : ''
            }`}
            aria-hidden="true"
          />
          <span>Refresh Events</span>
        </button>
      }
      noPadding
    >
      {/* Event Stream Filter Toolbar */}
      <div className="px-5 py-3.5 border-b border-[#263449] bg-[#0B1220]/40 flex flex-wrap items-center gap-2.5 text-xs">
        <div className="relative flex-1 min-w-[210px]">
          <Search
            className="w-3.5 h-3.5 text-[#94A3B8] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="search"
            value={filters.search}
            onChange={(e) => onUpdateFilter({ search: e.target.value }, true)}
            placeholder="Search IP, host, username, MITRE, dataset..."
            aria-label="Search security events"
            className="pl-8 pr-3 py-1.5 w-full bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] placeholder:text-[#94A3B8] focus:outline-none focus:border-[#38BDF8]"
          />
        </div>

        <div
          role="group"
          aria-label="Filter events by severity"
          className="flex flex-wrap items-center gap-1 p-1 bg-[#0B1220] border border-[#263449] rounded-md"
        >
          {EVENT_SEVERITY_FILTERS.map((opt) => (
            <button
              key={opt.value}
              type="button"
              onClick={() => onUpdateFilter({ severity: opt.value }, true)}
              className={`px-2 py-1 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                filters.severity === opt.value
                  ? opt.activeClass
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              {opt.label}
            </button>
          ))}
        </div>

        <select
          aria-label="Filter events by status"
          value={filters.status}
          onChange={(e) => onUpdateFilter({ status: e.target.value }, true)}
          className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
        >
          {EVENT_STATUS_OPTIONS.map((opt) => (
            <option key={opt.value} value={opt.value}>
              {opt.label}
            </option>
          ))}
        </select>

        <select
          aria-label="Events per page"
          value={filters.limit}
          onChange={(e) =>
            onUpdateFilter({ limit: Number.parseInt(e.target.value, 10) }, true)
          }
          className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs font-mono text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
        >
          {PAGE_SIZE_OPTIONS.map((size) => (
            <option key={size} value={size}>
              {size} / page
            </option>
          ))}
        </select>

        {hasEventFilter && (
          <button
            type="button"
            onClick={onResetEventFilters}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs text-[#38BDF8] hover:text-[#E6EDF7] cursor-pointer"
          >
            <RotateCcw className="w-3 h-3" aria-hidden="true" />
            <span>Reset Event Filters</span>
          </button>
        )}
      </div>

      {loading && (
        <LoadingState
          rows={5}
          label={
            isPublicDatasetScoped
              ? 'Querying historical public dataset event records...'
              : 'Querying security event stream...'
          }
        />
      )}

      {!loading && error && (
        <ErrorState
          title="Unable to load security event stream"
          message={error}
          onRetry={onRefresh}
        />
      )}

      {!loading && !error && events && (
        <>
          {rows.length === 0 ? (
            <EmptyState
              title={
                filters.offset > 0
                  ? 'No additional events on this page'
                  : isPublicDatasetScoped
                    ? 'No historical public dataset events match active filters'
                    : 'No matching security events'
              }
              description={
                filters.offset > 0
                  ? 'You have reached the end of the matching event records. Return to the previous page or adjust filters.'
                  : isPublicDatasetScoped
                    ? 'No imported PUBLIC_DATASET events matched the selected dataset, import batch, severity, status, or search criteria. Import a public dataset file in Dataset Imports or clear active filters.'
                    : 'No security events matched the active origin, severity, status, or search criteria.'
              }
              action={
                <div className="flex flex-wrap items-center justify-center gap-2">
                  {filters.offset > 0 && (
                    <button
                      type="button"
                      onClick={() =>
                        onUpdateFilter(
                          { offset: Math.max(0, filters.offset - filters.limit) },
                          false,
                        )
                      }
                      className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer"
                    >
                      <ChevronLeft className="w-3.5 h-3.5" aria-hidden="true" />
                      <span>Previous Page</span>
                    </button>
                  )}
                  {(hasEventFilter || hasProvenanceFilter) && (
                    <button
                      type="button"
                      onClick={onResetAllFilters}
                      className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer"
                    >
                      <RotateCcw className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
                      <span>Reset All Filters</span>
                    </button>
                  )}
                </div>
              }
            />
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse">
                <thead>
                  <tr className="border-b border-[#263449] text-[11px] font-medium text-[#94A3B8] bg-[#0B1220]/60">
                    <th className="py-3 px-4 whitespace-nowrap">Event ID &amp; Timestamp (UTC)</th>
                    <th className="py-3 px-4 whitespace-nowrap">Severity &amp; Status</th>
                    <th className="py-3 px-4 whitespace-nowrap">Event Type &amp; Summary</th>
                    <th className="py-3 px-4 whitespace-nowrap">Source → Destination</th>
                    <th className="py-3 px-4 whitespace-nowrap">Host / Technique</th>
                    <th className="py-3 px-4 whitespace-nowrap text-right">Origin &amp; Provenance</th>
                  </tr>
                </thead>
                <tbody className="divide-y divide-[#263449] text-xs">
                  {rows.map((event) => {
                    const meta = event.datasetMeta;
                    const isPublicDataset =
                      event.origin === 'PUBLIC_DATASET' || Boolean(meta?.isHistorical);
                    return (
                      <tr
                        key={event.id}
                        className="hover:bg-[#19263D]/35 transition-colors"
                      >
                        <td className="py-3 px-4 font-mono tabular-nums whitespace-nowrap align-top">
                          <div className="text-[#E6EDF7] font-medium">{event.id}</div>
                          <div className="text-[11px] text-[#E6EDF7]/85 mt-0.5">
                            {formatFullUtcTimestamp(event.timestamp)}
                          </div>
                          {meta?.originalTimestampRaw && (
                            <div className="text-[11px] text-[#94A3B8] mt-0.5">
                              Raw: {meta.originalTimestampRaw}
                            </div>
                          )}
                          {meta?.timestampYearInferred && (
                            <div
                              title={meta.timestampNote}
                              className="text-[11px] text-[#F59E0B] mt-0.5 font-sans font-medium"
                            >
                              Year inferred (placeholder)
                            </div>
                          )}
                        </td>

                        <td className="py-3 px-4 align-top whitespace-nowrap">
                          <SeverityIndicator severity={event.severity as SeverityLevel} />
                          <div className="mt-1 flex flex-wrap items-center gap-1.5 font-mono text-[11px]">
                            <span className="text-[#94A3B8] uppercase">{event.status}</span>
                            {event.disposition && (
                              <>
                                <span className="text-[#263449]" aria-hidden="true">
                                  ·
                                </span>
                                <span
                                  className={`uppercase ${
                                    DISPOSITION_TEXT_CLASSES[event.disposition]
                                  }`}
                                >
                                  {event.disposition}
                                </span>
                              </>
                            )}
                          </div>
                          {event.authOutcome && (
                            <div className="text-[11px] font-mono text-[#94A3B8] mt-0.5">
                              auth:{event.authOutcome}
                            </div>
                          )}
                        </td>

                        <td className="py-3 px-4 align-top min-w-[260px] max-w-[380px]">
                          <p className="font-medium text-[#E6EDF7]">{event.eventType}</p>
                          <p className="text-[#94A3B8] mt-0.5 leading-relaxed">
                            {event.summary}
                          </p>
                          {event.actorUsername && (
                            <div className="text-[11px] font-mono text-[#E6EDF7]/85 mt-1">
                              User: {event.actorUsername}
                            </div>
                          )}
                          {meta?.rawLogExcerpt && (
                            <p className="text-[11px] font-mono text-[#94A3B8] mt-1 break-all line-clamp-2">
                              {meta.rawLogExcerpt}
                            </p>
                          )}
                        </td>

                        <td className="py-3 px-4 font-mono text-[11px] text-[#E6EDF7] tabular-nums align-top min-w-[200px]">
                          <div>{formatEventSource(event)}</div>
                          <div className="text-[#94A3B8] mt-0.5 break-words">
                            → {formatEventDestination(event)} ({event.protocol})
                          </div>
                        </td>

                        <td className="py-3 px-4 align-top whitespace-nowrap">
                          <div className="font-mono text-[#E6EDF7]">{event.host}</div>
                          <div className="text-[11px] text-[#94A3B8] mt-0.5">
                            {event.mitreTactic} ·{' '}
                            <span className="font-mono text-[#A78BFA]">
                              {event.mitreTechnique}
                            </span>
                          </div>
                          <div className="text-[11px] font-mono text-[#94A3B8] mt-0.5">
                            {event.sensorId}
                          </div>
                        </td>

                        <td className="py-3 px-4 align-top text-right whitespace-nowrap space-y-0.5">
                          <div className="flex justify-end">
                            <OriginLabel origin={event.origin} />
                          </div>
                          {isPublicDataset && (
                            <div className="text-[11px] text-[#F59E0B] font-medium">
                              Historical (Not Live)
                            </div>
                          )}
                          {meta && (
                            <div className="font-mono text-[11px] text-[#94A3B8] space-y-0.5 pt-0.5">
                              <div className="text-[#E6EDF7]">{meta.datasetId}</div>
                              <div>{meta.importId}</div>
                              <div
                                title={meta.sourceIdentifier}
                                className="max-w-[200px] truncate ml-auto"
                              >
                                {meta.sourceIdentifier}
                              </div>
                              {typeof meta.sourceLineNumber === 'number' && (
                                <div>line #{meta.sourceLineNumber}</div>
                              )}
                            </div>
                          )}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
          )}

          {/* Honest Flat-Array Pagination Footer (no fabricated total count) */}
          {(rows.length > 0 || filters.offset > 0) && (
            <div className="px-5 py-3 border-t border-[#263449] bg-[#0B1220]/40 flex flex-wrap items-center justify-between gap-3 text-xs">
              <div className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
                {rows.length > 0 ? (
                  <>
                    Showing rows {rangeStart.toLocaleString()}–{rangeEnd.toLocaleString()} (
                    {rows.length.toLocaleString()} returned · offset={filters.offset} · limit=
                    {filters.limit}
                    {rows.length < filters.limit ? ' · end of matching events' : ' · more rows may exist'}
                    )
                  </>
                ) : (
                  <>0 rows returned at offset={filters.offset}</>
                )}
              </div>

              <div className="flex items-center gap-2">
                <button
                  type="button"
                  disabled={!canGoPrevious || loading}
                  onClick={() =>
                    onUpdateFilter(
                      { offset: Math.max(0, filters.offset - filters.limit) },
                      false,
                    )
                  }
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] text-[#E6EDF7] cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  <ChevronLeft className="w-3.5 h-3.5" aria-hidden="true" />
                  <span>Previous</span>
                </button>
                <button
                  type="button"
                  disabled={!canGoNext || loading}
                  onClick={() =>
                    onUpdateFilter({ offset: filters.offset + filters.limit }, false)
                  }
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded-md bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] text-[#E6EDF7] cursor-pointer disabled:opacity-40 disabled:cursor-not-allowed"
                >
                  <span>Next</span>
                  <ChevronRight className="w-3.5 h-3.5" aria-hidden="true" />
                </button>
              </div>
            </div>
          )}
        </>
      )}
    </ContentPanel>
  );
}
