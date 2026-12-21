import { ArrowRight } from 'lucide-react';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';
import type { AttackVectorItem } from '../../utils/dashboardMetrics';

interface AttackVectorPanelProps {
  vectors: AttackVectorItem[];
  onOpenThreatDetection: () => void;
}

export function AttackVectorPanel({
  vectors,
  onOpenThreatDetection,
}: AttackVectorPanelProps) {
  return (
    <ContentPanel
      title="Attack Vector Analysis"
      description="Detected categories represented in the current simulated SecurityEvent window."
      actions={
        <button
          type="button"
          onClick={onOpenThreatDetection}
          className="inline-flex items-center gap-1 text-xs font-medium text-[#38BDF8] hover:text-[#E6EDF7] cursor-pointer whitespace-nowrap"
        >
          <span>Inspect Events</span>
          <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
        </button>
      }
    >
      {vectors.length === 0 ? (
        <EmptyState
          title="No attack vectors in selected window"
          description="Expand the dashboard time range to inspect category distributions."
        />
      ) : (
        <div className="space-y-4">
          {vectors.map((item) => (
            <div key={item.category} className="space-y-1.5">
              <div className="flex items-center justify-between gap-3 text-xs">
                <div className="flex items-center gap-2 min-w-0">
                  <svg className="w-2.5 h-2.5 shrink-0" viewBox="0 0 10 10" aria-hidden="true">
                    <rect width="10" height="10" rx="2" fill={item.color} />
                  </svg>
                  <span className="text-[#E6EDF7] font-medium truncate">{item.label}</span>
                </div>
                <span className="font-mono tabular-nums text-[#94A3B8] shrink-0">
                  <span className="text-[#E6EDF7] font-medium">{item.count}</span> events ({item.percentage}%)
                </span>
              </div>
              <svg
                className="w-full h-2 rounded bg-[#0B1220] overflow-hidden block"
                role="img"
                aria-label={`${item.label}: ${item.percentage}%`}
              >
                <rect
                  x="0"
                  y="0"
                  width={`${Math.max(item.percentage, 4)}%`}
                  height="8"
                  rx="2"
                  fill={item.color}
                />
              </svg>
            </div>
          ))}
        </div>
      )}
    </ContentPanel>
  );
}
