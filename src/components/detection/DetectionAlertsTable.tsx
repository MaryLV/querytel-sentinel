import {
  ArrowDownUp,
  Eye,
  Link2,
  RefreshCw,
  RotateCcw,
  Search,
} from 'lucide-react';
import {
  DETECTION_CATEGORY_LABELS,
  DETECTION_STATUS_CLASSES,
  DETECTION_STATUS_LABELS,
} from '../../config/theme';
import type {
  DataOrigin,
  DetectionAlert,
  DetectionCategory,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';
import { OriginLabel, SeverityIndicator } from '../ui/StatusIndicators';
import { formatFullUtcTimestamp } from './detectionFormatters';

export interface DetectionFiltersState {
  severity: string;
  category: string;
  status: string;
  timeRange: string;
  sourceIp: string;
  ruleName: string;
  search: string;
  sortBy: 'detectedAt' | 'severity' | 'confidence' | 'matchedEventCount';
  sortOrder: 'asc' | 'desc';
}

interface DetectionAlertsTableProps {
  detections: DetectionAlert[];
  availableSourceIps: string[];
  availableRuleNames: string[];
  filters: DetectionFiltersState;
  originScope?: DataOrigin | 'all';
  isPublicDatasetScoped?: boolean;
  hasProvenanceFilter?: boolean;
  selectedDetectionId: string | null;
  refreshing: boolean;
  onUpdateFilter: <K extends keyof DetectionFiltersState>(
    key: K,
    value: DetectionFiltersState[K],
  ) => void;
  onResetFilters: () => void;
  onResetAllFilters?: () => void;
  onRefresh: () => void;
  onInspectDetection: (detectionId: string) => void;
  onOpenIncident?: (incidentId: string) => void;
}

const TIME_RANGE_OPTIONS = [
  { value: 'all', label: 'All Time' },
  { value: '6h', label: '6h' },
  { value: '24h', label: '24h' },
  { value: '7d', label: '7d' },
];

const ALL_CATEGORIES: DetectionCategory[] = [
  'brute_force_auth',
  'repeated_failed_logins',
  'suspicious_login_pattern',
  'unusual_network_traffic',
  'port_scanning',
  'suspicious_outbound',
  'malware_indicators',
  'firewall_denied_activity',
  'repeated_suspicious_destinations',
  'multi_event_attack_sequence',
];

export function DetectionAlertsTable({
  detections,
  availableSourceIps,
  availableRuleNames,
  filters,
  originScope = 'all',
  isPublicDatasetScoped = false,
  hasProvenanceFilter = false,
  selectedDetectionId,
  refreshing,
  onUpdateFilter,
  onResetFilters,
  onResetAllFilters,
  onRefresh,
  onInspectDetection,
  onOpenIncident,
}: DetectionAlertsTableProps) {
  const hasActiveFilter =
    filters.severity !== 'all' ||
    filters.category !== 'all' ||
    filters.status !== 'all' ||
    filters.timeRange !== 'all' ||
    filters.sourceIp !== 'all' ||
    filters.ruleName !== 'all' ||
    filters.search.trim().length > 0;

  const panelTitle = isPublicDatasetScoped
    ? 'Historical Public Dataset Detection Alerts'
    : originScope === 'SIMULATED'
      ? 'Simulated Detection Alerts'
      : 'Recent Detection Alerts';

  const panelDescription = isPublicDatasetScoped
    ? 'Explainable rule-based detections generated from imported historical public dataset records across all history. Not live monitoring.'
    : originScope === 'SIMULATED'
      ? 'Explainable rule-based detections derived from simulated event clusters, protocol anomalies, and IOC correlations.'
      : 'Explainable rule-based detections derived from simulated telemetry and imported historical public dataset records.';

  const effectiveTimeRange = isPublicDatasetScoped ? 'all' : filters.timeRange;

  return (
    <ContentPanel
      title={panelTitle}
      description={panelDescription}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <div
            role="group"
            aria-label="Filter detections by time range"
            className="flex items-center gap-1 p-1 bg-[#0B1220] border border-[#263449] rounded-md"
          >
            {TIME_RANGE_OPTIONS.map((opt) => {
              const isDisabled = isPublicDatasetScoped && opt.value !== 'all';
              const isSelected = effectiveTimeRange === opt.value;
              return (
                <button
                  key={opt.value}
                  type="button"
                  disabled={isDisabled}
                  title={
                    isDisabled
                      ? 'Historical public dataset records are always queried across All Time'
                      : undefined
                  }
                  onClick={() => onUpdateFilter('timeRange', opt.value)}
                  className={`px-2 py-1 text-xs font-medium rounded transition-colors whitespace-nowrap ${
                    isSelected
                      ? isPublicDatasetScoped
                        ? 'bg-[#F59E0B]/15 text-[#F59E0B]'
                        : 'bg-[#38BDF8]/15 text-[#38BDF8]'
                      : isDisabled
                        ? 'text-[#94A3B8]/40 cursor-not-allowed'
                        : 'text-[#94A3B8] hover:text-[#E6EDF7] cursor-pointer'
                  }`}
                >
                  {isPublicDatasetScoped && opt.value === 'all'
                    ? 'All Time (Historical)'
                    : opt.label}
                </button>
              );
            })}
          </div>

          <button
            type="button"
            onClick={onRefresh}
            disabled={refreshing}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer disabled:opacity-60"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${isPublicDatasetScoped ? 'text-[#F59E0B]' : 'text-[#38BDF8]'} ${
                refreshing ? 'animate-spin' : ''
              }`}
              aria-hidden="true"
            />
            <span>Refresh</span>
          </button>
        </div>
      }
      noPadding
    >
      {/* Multi-facet Filter Toolbar */}
      <div className="px-5 py-3.5 border-b border-[#263449] bg-[#0B1220]/40 flex flex-wrap items-center gap-2.5">
        <div className="relative flex-1 min-w-[210px]">
          <Search
            className="w-3.5 h-3.5 text-[#94A3B8] absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none"
            aria-hidden="true"
          />
          <input
            type="search"
            value={filters.search}
            onChange={(e) => onUpdateFilter('search', e.target.value)}
            placeholder="Search detection, rule, IP, host, event ID, dataset..."
            aria-label="Search detection alerts"
            className="pl-8 pr-3 py-1.5 w-full bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] placeholder:text-[#94A3B8] focus:outline-none focus:border-[#38BDF8]"
          />
        </div>

        <select
          aria-label="Filter by severity"
          value={filters.severity}
          onChange={(e) => onUpdateFilter('severity', e.target.value)}
          className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
        >
          <option value="all">Severity: All</option>
          <option value="critical">Critical</option>
          <option value="high">High</option>
          <option value="medium">Medium</option>
          <option value="low">Low</option>
        </select>

        <select
          aria-label="Filter by detection category"
          value={filters.category}
          onChange={(e) => onUpdateFilter('category', e.target.value)}
          className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
        >
          <option value="all">Category: All (10)</option>
          {ALL_CATEGORIES.map((cat) => (
            <option key={cat} value={cat}>
              {DETECTION_CATEGORY_LABELS[cat]}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by status"
          value={filters.status}
          onChange={(e) => onUpdateFilter('status', e.target.value)}
          className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
        >
          <option value="all">Status: All</option>
          <option value="open">Open</option>
          <option value="acknowledged">Acknowledged</option>
          <option value="investigating">Investigating</option>
          <option value="resolved">Resolved</option>
        </select>

        <select
          aria-label="Filter by source IP"
          value={filters.sourceIp}
          onChange={(e) => onUpdateFilter('sourceIp', e.target.value)}
          className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs font-mono text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
        >
          <option value="all">Source IP: All</option>
          {availableSourceIps.map((ip) => (
            <option key={ip} value={ip}>
              {ip}
            </option>
          ))}
        </select>

        <select
          aria-label="Filter by rule name"
          value={filters.ruleName}
          onChange={(e) => onUpdateFilter('ruleName', e.target.value)}
          className="px-2.5 py-1.5 max-w-[220px] bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
        >
          <option value="all">Rule: All</option>
          {availableRuleNames.map((name) => (
            <option key={name} value={name}>
              {name}
            </option>
          ))}
        </select>

        <div className="flex items-center gap-1">
          <select
            aria-label="Sort detections by"
            value={filters.sortBy}
            onChange={(e) =>
              onUpdateFilter(
                'sortBy',
                e.target.value as DetectionFiltersState['sortBy'],
              )
            }
            className="px-2.5 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
          >
            <option value="detectedAt">Sort: Timestamp</option>
            <option value="severity">Sort: Severity</option>
            <option value="confidence">Sort: Confidence</option>
            <option value="matchedEventCount">Sort: Events</option>
          </select>

          <button
            type="button"
            onClick={() =>
              onUpdateFilter('sortOrder', filters.sortOrder === 'desc' ? 'asc' : 'desc')
            }
            title={`Toggle sort order (${filters.sortOrder})`}
            aria-label="Toggle sort direction"
            className="px-2.5 py-1.5 bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md text-xs text-[#E6EDF7] inline-flex items-center gap-1 cursor-pointer"
          >
            <ArrowDownUp className="w-3.5 h-3.5 text-[#94A3B8]" aria-hidden="true" />
            <span className="font-mono uppercase">{filters.sortOrder}</span>
          </button>
        </div>

        {hasActiveFilter && (
          <button
            type="button"
            onClick={onResetFilters}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs text-[#38BDF8] hover:text-[#E6EDF7] cursor-pointer"
          >
            <RotateCcw className="w-3 h-3" aria-hidden="true" />
            <span>Reset</span>
          </button>
        )}
      </div>

      {detections.length === 0 ? (
        <EmptyState
          title={
            isPublicDatasetScoped
              ? 'No historical public dataset detections match active filters'
              : 'No detections match active filters'
          }
          description={
            isPublicDatasetScoped
              ? 'No imported PUBLIC_DATASET detections matched the active dataset, import batch, severity, category, status, IP, or rule filters. Import a public dataset in Dataset Imports or clear active filters.'
              : 'No rule detections matched the selected provenance, severity, category, status, time range, IP, or rule filters.'
          }
          action={
            <div className="flex flex-wrap items-center justify-center gap-2">
              {hasActiveFilter && (
                <button
                  type="button"
                  onClick={onResetFilters}
                  className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer"
                >
                  <RotateCcw className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
                  <span>Reset Detection Filters</span>
                </button>
              )}
              {(hasProvenanceFilter || !hasActiveFilter) && onResetAllFilters && (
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
                <th className="py-3 px-4 whitespace-nowrap">Detection / Time (UTC)</th>
                <th className="py-3 px-4 whitespace-nowrap">Severity</th>
                <th className="py-3 px-4 whitespace-nowrap">Rule &amp; Trigger Summary</th>
                <th className="py-3 px-4 whitespace-nowrap">Category / MITRE</th>
                <th className="py-3 px-4 whitespace-nowrap">Source IP → Assets</th>
                <th className="py-3 px-4 whitespace-nowrap">Confidence</th>
                <th className="py-3 px-4 whitespace-nowrap">Status &amp; Incident</th>
                <th className="py-3 px-4 whitespace-nowrap text-right">Inspect</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#263449] text-xs">
              {detections.map((det) => {
                const isSelected = det.id === selectedDetectionId;
                const meta = det.datasetMeta;
                const isHistorical =
                  det.origin === 'PUBLIC_DATASET' || Boolean(meta?.isHistorical);
                return (
                  <tr
                    key={det.id}
                    onClick={() => onInspectDetection(det.id)}
                    className={`transition-colors cursor-pointer ${
                      isSelected ? 'bg-[#38BDF8]/10' : 'hover:bg-[#19263D]/35'
                    }`}
                  >
                    <td className="py-3 px-4 align-top whitespace-nowrap font-mono tabular-nums">
                      <div className="text-[#E6EDF7] font-medium">{det.id}</div>
                      <div className="text-[11px] text-[#94A3B8] mt-0.5">
                        {formatFullUtcTimestamp(det.detectedAt)}
                      </div>
                      <div className="mt-1">
                        <OriginLabel origin={det.origin} />
                      </div>
                      {isHistorical && (
                        <div className="text-[11px] font-sans font-medium text-[#F59E0B] mt-0.5">
                          Historical (Not Live)
                        </div>
                      )}
                      {meta && (
                        <div className="text-[11px] text-[#94A3B8] mt-0.5 space-y-0.5">
                          {meta.datasetIds.length > 0 && (
                            <div className="text-[#E6EDF7]/85">
                              {meta.datasetIds.join(', ')}
                            </div>
                          )}
                          {meta.importIds.length > 0 && (
                            <div
                              title={meta.importIds.join(', ')}
                              className="max-w-[180px] truncate"
                            >
                              {meta.importIds.join(', ')}
                            </div>
                          )}
                          {meta.timestampYearInferred && (
                            <div className="font-sans text-[#F59E0B]">
                              Year inferred
                            </div>
                          )}
                        </div>
                      )}
                    </td>

                    <td className="py-3 px-4 align-top whitespace-nowrap">
                      <SeverityIndicator severity={det.severity} />
                    </td>

                    <td className="py-3 px-4 align-top min-w-[270px] max-w-[380px]">
                      <p className="font-medium text-[#E6EDF7]">{det.title}</p>
                      <p className="text-[11px] text-[#94A3B8] mt-0.5 leading-relaxed line-clamp-2">
                        {det.explanation}
                      </p>
                      <div className="mt-1 text-[11px] font-mono text-[#94A3B8]">
                        {det.ruleId} · {det.ruleName}
                      </div>
                    </td>

                    <td className="py-3 px-4 align-top whitespace-nowrap">
                      <div className="text-[#E6EDF7]">
                        {DETECTION_CATEGORY_LABELS[det.detectionCategory]}
                      </div>
                      <div className="font-mono text-[11px] text-[#A78BFA] mt-0.5">
                        {det.mitreTechnique}
                      </div>
                    </td>

                    <td className="py-3 px-4 align-top font-mono text-[11px] tabular-nums whitespace-nowrap">
                      <div className="text-[#E6EDF7]">
                        {det.sourceIps.length > 0
                          ? det.sourceIps.join(', ')
                          : 'Source IP unavailable'}
                      </div>
                      <div className="text-[#94A3B8] mt-0.5">
                        {det.affectedHosts.join(', ')}
                      </div>
                    </td>

                    <td className="py-3 px-4 align-top font-mono tabular-nums whitespace-nowrap">
                      <div className="text-[#E6EDF7] font-semibold">
                        {det.confidence}%
                      </div>
                      <div className="text-[11px] text-[#94A3B8] mt-0.5">
                        {det.matchedEventCount} event{det.matchedEventCount === 1 ? '' : 's'}
                        {det.relatedIndicatorIds.length > 0 && (
                          <span className="text-[#D946EF]">
                            {' '}
                            · {det.relatedIndicatorIds.length} IOC
                          </span>
                        )}
                      </div>
                    </td>

                    <td className="py-3 px-4 align-top whitespace-nowrap">
                      <div
                        className={`font-medium ${DETECTION_STATUS_CLASSES[det.status]}`}
                      >
                        {DETECTION_STATUS_LABELS[det.status]}
                      </div>
                      {det.linkedIncidentId ? (
                        <button
                          type="button"
                          onClick={(e) => {
                            e.stopPropagation();
                            onOpenIncident?.(det.linkedIncidentId!);
                          }}
                          className="mt-1 inline-flex items-center gap-1 font-mono text-[11px] text-[#38BDF8] hover:text-[#E6EDF7] cursor-pointer"
                        >
                          <Link2 className="w-3 h-3" aria-hidden="true" />
                          <span>{det.linkedIncidentId}</span>
                        </button>
                      ) : (
                        <div className="mt-1 text-[11px] text-[#94A3B8]">Unlinked</div>
                      )}
                    </td>

                    <td className="py-3 px-4 align-top text-right whitespace-nowrap">
                      <button
                        type="button"
                        onClick={(e) => {
                          e.stopPropagation();
                          onInspectDetection(det.id);
                        }}
                        className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer"
                      >
                        <Eye className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
                        <span>Inspect</span>
                      </button>
                    </td>
                  </tr>
                );
              })}
            </tbody>
          </table>
        </div>
      )}
    </ContentPanel>
  );
}
