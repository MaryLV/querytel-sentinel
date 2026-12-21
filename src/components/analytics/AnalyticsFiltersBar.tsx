import { RotateCcw } from 'lucide-react';
import { DETECTION_CATEGORY_LABELS, INCIDENT_STATUS_LABELS } from '../../config/theme';
import type {
  AnalyticsFilterParams,
  AnalyticsTimeRange,
  DataOrigin,
  DetectionCategory,
  IncidentStatus,
  SecurityEvent,
  SeverityLevel,
} from '../../shared/types/security';
import { formatFullUtcTimestamp } from '../detection/detectionFormatters';

const TIME_RANGES: Array<{ value: AnalyticsTimeRange; label: string }> = [
  { value: '6h', label: '6H' },
  { value: '24h', label: '24H' },
  { value: '7d', label: '7D' },
  { value: '30d', label: '30D' },
  { value: 'all', label: 'All' },
];

const SEVERITIES: Array<{ value: SeverityLevel; label: string }> = [
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
  { value: 'info', label: 'Info' },
];

const EVENT_CATEGORIES: Array<{ value: SecurityEvent['category']; label: string }> = [
  { value: 'authentication', label: 'Authentication' },
  { value: 'network_anomaly', label: 'Network Anomaly' },
  { value: 'endpoint_execution', label: 'Endpoint Execution' },
  { value: 'data_exfiltration', label: 'Data Exfiltration' },
  { value: 'policy_violation', label: 'Policy Violation' },
];

const ORIGINS: Array<{ value: DataOrigin; label: string }> = [
  { value: 'SIMULATED', label: 'SIMULATED' },
  { value: 'PUBLIC_DATASET', label: 'PUBLIC_DATASET (Historical)' },
  { value: 'LOCAL_TELEMETRY', label: 'Local Telemetry' },
  { value: 'EXTERNAL_THREAT_INTEL', label: 'External Intel' },
];

interface AnalyticsFiltersBarProps {
  filters: AnalyticsFilterParams;
  anchorTimestamp?: string;
  hasProvenanceOverride?: boolean;
  onChange: (next: AnalyticsFilterParams) => void;
  onOriginChange?: (origin: DataOrigin | undefined) => void;
  onReset: () => void;
}

export function AnalyticsFiltersBar({
  filters,
  anchorTimestamp,
  hasProvenanceOverride = false,
  onChange,
  onOriginChange,
  onReset,
}: AnalyticsFiltersBarProps) {
  const activeTimeRange = filters.timeRange ?? 'all';
  const hasCustomFilter = Boolean(
    (filters.timeRange && filters.timeRange !== 'all') ||
      filters.severity ||
      filters.eventCategory ||
      filters.detectionCategory ||
      filters.incidentStatus ||
      filters.origin !== 'SIMULATED' ||
      hasProvenanceOverride,
  );

  return (
    <div className="bg-[#111C2E] border border-[#263449] rounded-md p-4 space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-xs font-medium text-[#94A3B8] mr-1">Time Window</span>
          <div
            role="group"
            aria-label="Analytics time range"
            className="flex items-center gap-1 p-1 bg-[#0B1220] border border-[#263449] rounded-md"
          >
            {TIME_RANGES.map((opt) => (
              <button
                key={opt.value}
                type="button"
                onClick={() => onChange({ ...filters, timeRange: opt.value })}
                className={`px-2.5 py-1 text-xs font-mono font-medium rounded transition-colors cursor-pointer ${
                  activeTimeRange === opt.value
                    ? 'bg-[#38BDF8]/15 text-[#38BDF8]'
                    : 'text-[#94A3B8] hover:text-[#E6EDF7]'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>
        </div>

        <div className="flex items-center gap-3 text-xs">
          {anchorTimestamp && (
            <span className="text-[#94A3B8] font-mono tabular-nums">
              Anchor: {formatFullUtcTimestamp(anchorTimestamp)}
            </span>
          )}
          {hasCustomFilter && (
            <button
              type="button"
              onClick={onReset}
              className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md text-xs text-[#E6EDF7] cursor-pointer"
            >
              <RotateCcw className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
              <span>Reset Filters</span>
            </button>
          )}
        </div>
      </div>

      <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 pt-1">
        <label className="block text-xs">
          <span className="text-[#94A3B8] block mb-1">Severity</span>
          <select
            value={filters.severity ?? ''}
            onChange={(e) =>
              onChange({
                ...filters,
                severity: (e.target.value || undefined) as SeverityLevel | undefined,
              })
            }
            className="w-full px-3 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
          >
            <option value="">All Severities</option>
            {SEVERITIES.map((s) => (
              <option key={s.value} value={s.value}>
                {s.label}
              </option>
            ))}
          </select>
        </label>

        <label className="block text-xs">
          <span className="text-[#94A3B8] block mb-1">Event Category</span>
          <select
            value={filters.eventCategory ?? ''}
            onChange={(e) =>
              onChange({
                ...filters,
                eventCategory: (e.target.value || undefined) as
                  | SecurityEvent['category']
                  | undefined,
              })
            }
            className="w-full px-3 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
          >
            <option value="">All Event Categories</option>
            {EVENT_CATEGORIES.map((c) => (
              <option key={c.value} value={c.value}>
                {c.label}
              </option>
            ))}
          </select>
        </label>

        <label className="block text-xs">
          <span className="text-[#94A3B8] block mb-1">Detection Category</span>
          <select
            value={filters.detectionCategory ?? ''}
            onChange={(e) =>
              onChange({
                ...filters,
                detectionCategory: (e.target.value || undefined) as DetectionCategory | undefined,
              })
            }
            className="w-full px-3 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
          >
            <option value="">All Detection Categories</option>
            {(Object.keys(DETECTION_CATEGORY_LABELS) as DetectionCategory[]).map((cat) => (
              <option key={cat} value={cat}>
                {DETECTION_CATEGORY_LABELS[cat]}
              </option>
            ))}
          </select>
        </label>

        <label className="block text-xs">
          <span className="text-[#94A3B8] block mb-1">Incident Status</span>
          <select
            value={filters.incidentStatus ?? ''}
            onChange={(e) =>
              onChange({
                ...filters,
                incidentStatus: (e.target.value || undefined) as IncidentStatus | undefined,
              })
            }
            className="w-full px-3 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
          >
            <option value="">All Incident Statuses</option>
            {(Object.keys(INCIDENT_STATUS_LABELS) as IncidentStatus[]).map((status) => (
              <option key={status} value={status}>
                {INCIDENT_STATUS_LABELS[status]}
              </option>
            ))}
          </select>
        </label>

        <label className="block text-xs">
          <span className="text-[#94A3B8] block mb-1">Data Provenance</span>
          <select
            value={filters.origin ?? ''}
            onChange={(e) => {
              const nextOrigin = (e.target.value || undefined) as DataOrigin | undefined;
              if (onOriginChange) {
                onOriginChange(nextOrigin);
              } else {
                onChange({ ...filters, origin: nextOrigin });
              }
            }}
            className="w-full px-3 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
          >
            <option value="">All Origins</option>
            {ORIGINS.map((o) => (
              <option key={o.value} value={o.value}>
                {o.label}
              </option>
            ))}
          </select>
        </label>
      </div>
    </div>
  );
}
