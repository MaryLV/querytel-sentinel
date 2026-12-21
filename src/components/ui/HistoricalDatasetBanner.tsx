import { History } from 'lucide-react';
import type { ReactNode } from 'react';
import { OriginLabel } from './StatusIndicators';

export const HISTORICAL_DATASET_PRIMARY_MESSAGE =
  'Historical Public Dataset — Not Live Monitoring';

interface HistoricalDatasetBannerProps {
  detail?: string;
  compact?: boolean;
  actions?: ReactNode;
  className?: string;
}

export function HistoricalDatasetBanner({
  detail,
  compact = false,
  actions,
  className = '',
}: HistoricalDatasetBannerProps) {
  return (
    <div
      role="note"
      aria-label={HISTORICAL_DATASET_PRIMARY_MESSAGE}
      className={`rounded-lg border border-[#F59E0B]/40 bg-[#F59E0B]/10 ${
        compact ? 'px-3.5 py-2.5' : 'px-4 py-3.5'
      } flex flex-col sm:flex-row sm:items-center justify-between gap-3 ${className}`}
    >
      <div className="flex items-start gap-3 min-w-0">
        <History
          className={`${compact ? 'w-4 h-4 mt-0.5' : 'w-4 h-4 mt-0.5'} text-[#F59E0B] shrink-0`}
          aria-hidden="true"
        />
        <div className="min-w-0 space-y-1">
          <div className="flex flex-wrap items-center gap-x-2.5 gap-y-1">
            <p className="text-xs font-semibold text-[#F59E0B] tracking-tight">
              {HISTORICAL_DATASET_PRIMARY_MESSAGE}
            </p>
            <span className="text-[#263449]" aria-hidden="true">
              ·
            </span>
            <OriginLabel origin="PUBLIC_DATASET" />
          </div>
          {detail && (
            <p className="text-xs text-[#E6EDF7]/90 leading-relaxed">{detail}</p>
          )}
        </div>
      </div>
      {actions && <div className="flex items-center gap-2 shrink-0">{actions}</div>}
    </div>
  );
}
