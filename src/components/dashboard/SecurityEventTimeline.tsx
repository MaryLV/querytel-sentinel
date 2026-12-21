import { ArrowRight, RotateCcw } from 'lucide-react';
import { DISPOSITION_TEXT_CLASSES } from '../../config/theme';
import type { SecurityEvent } from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';
import { OriginLabel, SeverityIndicator } from '../ui/StatusIndicators';

interface SecurityEventTimelineProps {
  events: SecurityEvent[];
  severityFilter: string;
  onSeverityFilterChange: (severity: string) => void;
  onOpenThreatDetection: () => void;
}

const SEVERITY_OPTIONS = [
  { value: 'all', label: 'All' },
  { value: 'critical', label: 'Critical' },
  { value: 'high', label: 'High' },
  { value: 'medium', label: 'Medium' },
  { value: 'low', label: 'Low' },
];

export function SecurityEventTimeline({
  events,
  severityFilter,
  onSeverityFilterChange,
  onOpenThreatDetection,
}: SecurityEventTimelineProps) {
  const filtered =
    severityFilter === 'all'
      ? events
      : events.filter((event) => event.severity === severityFilter);

  const visibleEvents = filtered.slice(0, 8);

  return (
    <ContentPanel
      title="Recent Security Event Timeline"
      description={`Showing ${visibleEvents.length} of ${filtered.length} simulated SecurityEvent records in selected range.`}
      actions={
        <div className="flex flex-wrap items-center gap-3">
          <div
            role="group"
            aria-label="Filter recent events by severity"
            className="flex items-center gap-1 p-1 bg-[#0B1220] border border-[#263449] rounded-md"
          >
            {SEVERITY_OPTIONS.map((opt) => (
              <button
                key={opt.value}
                type="button"
                onClick={() => onSeverityFilterChange(opt.value)}
                className={`px-2.5 py-1 text-xs font-medium rounded transition-colors cursor-pointer whitespace-nowrap ${
                  severityFilter === opt.value
                    ? 'bg-[#38BDF8]/15 text-[#38BDF8]'
                    : 'text-[#94A3B8] hover:text-[#E6EDF7]'
                }`}
              >
                {opt.label}
              </button>
            ))}
          </div>

          <button
            type="button"
            onClick={onOpenThreatDetection}
            className="inline-flex items-center gap-1 text-xs font-medium text-[#38BDF8] hover:text-[#E6EDF7] cursor-pointer whitespace-nowrap"
          >
            <span>Open Threat Detection</span>
            <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      }
      noPadding
    >
      {visibleEvents.length === 0 ? (
        <EmptyState
          title="No security events match selected severity"
          description="Try selecting All severities or expanding the dashboard time range."
          action={
            severityFilter !== 'all' ? (
              <button
                type="button"
                onClick={() => onSeverityFilterChange('all')}
                className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md cursor-pointer"
              >
                <RotateCcw className="w-3.5 h-3.5 text-[#38BDF8]" />
                <span>Show All Severities</span>
              </button>
            ) : undefined
          }
        />
      ) : (
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-[#263449] text-[11px] font-medium text-[#94A3B8] bg-[#0B1220]/60">
                <th className="py-3 px-4 whitespace-nowrap">Timestamp (UTC)</th>
                <th className="py-3 px-4 whitespace-nowrap">Category &amp; Event</th>
                <th className="py-3 px-4 whitespace-nowrap">Source IP</th>
                <th className="py-3 px-4 whitespace-nowrap">Severity</th>
                <th className="py-3 px-4 whitespace-nowrap">Detection Result</th>
                <th className="py-3 px-4 whitespace-nowrap text-right">Origin</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-[#263449] text-xs">
              {visibleEvents.map((event) => {
                const dispositionClass = event.disposition
                  ? DISPOSITION_TEXT_CLASSES[event.disposition]
                  : 'text-[#E6EDF7]';
                return (
                  <tr key={event.id} className="hover:bg-[#19263D]/35 transition-colors">
                    <td className="py-3 px-4 font-mono tabular-nums text-[#E6EDF7] whitespace-nowrap align-top">
                      <div>{event.timestamp.slice(0, 10)}</div>
                      <div className="text-[11px] text-[#94A3B8] mt-0.5">
                        {event.timestamp.slice(11, 19)}Z · {event.id}
                      </div>
                    </td>
                    <td className="py-3 px-4 align-top min-w-[230px]">
                      <p className="font-medium text-[#E6EDF7]">{event.eventType}</p>
                      <p className="text-[11px] text-[#94A3B8] mt-0.5 capitalize">
                        {event.category.replace('_', ' ')} · {event.host}
                      </p>
                    </td>
                    <td className="py-3 px-4 font-mono tabular-nums text-[#E6EDF7] whitespace-nowrap align-top">
                      <div>{event.sourceIp}</div>
                      <div className="text-[11px] text-[#94A3B8] mt-0.5">
                        → {event.destinationIp}:{event.destinationPort}
                      </div>
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap align-top">
                      <SeverityIndicator severity={event.severity} />
                    </td>
                    <td className="py-3 px-4 whitespace-nowrap align-top">
                      <span className={`font-medium ${dispositionClass}`}>
                        {event.detectionResult ?? event.status}
                      </span>
                    </td>
                    <td className="py-3 px-4 text-right whitespace-nowrap align-top">
                      <OriginLabel origin={event.origin} />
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
