import { RefreshCw } from 'lucide-react';
import { OriginLabel } from '../ui/StatusIndicators';
import type { TimeRangeKey } from '../../utils/dashboardMetrics';

interface DashboardHeaderProps {
  timeRange: TimeRangeKey;
  onTimeRangeChange: (range: TimeRangeKey) => void;
  onRefresh: () => void;
  isRefreshing: boolean;
  lastUpdated: Date | null;
  anchorTimestamp: string | null;
}

const TIME_RANGES: Array<{ value: TimeRangeKey; label: string }> = [
  { value: '6h', label: '6H' },
  { value: '24h', label: '24H' },
  { value: '7d', label: '7D' },
  { value: 'all', label: 'All' },
];

export function DashboardHeader({
  timeRange,
  onTimeRangeChange,
  onRefresh,
  isRefreshing,
  lastUpdated,
  anchorTimestamp,
}: DashboardHeaderProps) {
  return (
    <div className="pb-5 mb-6 border-b border-[#263449] flex flex-col xl:flex-row xl:items-end xl:justify-between gap-4">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8] mb-2">
          <OriginLabel origin="SIMULATED" />
          <span aria-hidden="true" className="text-[#263449]">
            ·
          </span>
          <span>Rule-Based Telemetry Simulation · SOC Operations Console</span>
          {lastUpdated && (
            <>
              <span aria-hidden="true" className="text-[#263449]">
                ·
              </span>
              <span className="font-mono tabular-nums text-[#94A3B8]">
                Last updated {lastUpdated.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit', second: '2-digit' })}
              </span>
            </>
          )}
        </div>
        <h1 className="font-display text-2xl font-semibold text-[#E6EDF7] tracking-tight text-balance">
          Security Operations Center
        </h1>
        <p className="text-sm text-[#94A3B8] mt-1.5 max-w-3xl leading-relaxed">
          Operational monitoring over simulated security events, detection rules, firewall
          dispositions, and incident triage queues.
          {anchorTimestamp && (
            <span className="font-mono text-xs text-[#94A3B8] ml-1.5">
              (Dataset anchor: {new Date(anchorTimestamp).toISOString().slice(0, 16).replace('T', ' ')} UTC)
            </span>
          )}
        </p>
      </div>

      <div className="flex flex-wrap items-center gap-3 shrink-0">
        <div
          role="group"
          aria-label="Select dashboard time range"
          className="flex items-center gap-1 p-1 bg-[#111C2E] border border-[#263449] rounded-md"
        >
          {TIME_RANGES.map((option) => (
            <button
              key={option.value}
              type="button"
              onClick={() => onTimeRangeChange(option.value)}
              className={`px-3 py-1.5 text-xs font-mono font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                timeRange === option.value
                  ? 'bg-[#38BDF8]/15 text-[#38BDF8]'
                  : 'text-[#94A3B8] hover:text-[#E6EDF7]'
              }`}
            >
              {option.label}
            </button>
          ))}
        </div>

        <button
          type="button"
          onClick={onRefresh}
          disabled={isRefreshing}
          className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium text-[#E6EDF7] bg-[#111C2E] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer disabled:opacity-60 whitespace-nowrap"
        >
          <RefreshCw
            className={`w-3.5 h-3.5 text-[#38BDF8] ${isRefreshing ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          <span>{isRefreshing ? 'Refreshing...' : 'Refresh'}</span>
        </button>
      </div>
    </div>
  );
}
