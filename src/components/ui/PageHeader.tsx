import type { ReactNode } from 'react';
import type { DataOrigin } from '../../shared/types/security';
import { OriginLabel } from './StatusIndicators';

interface PageHeaderProps {
  title: string;
  subtitle: string;
  origin?: DataOrigin;
  contextLabel?: string;
  actions?: ReactNode;
}

export function PageHeader({
  title,
  subtitle,
  origin = 'SIMULATED',
  contextLabel = 'Stage 1 Architectural Foundation',
  actions,
}: PageHeaderProps) {
  return (
    <div className="pb-5 mb-6 border-b border-[#263449] flex flex-col lg:flex-row lg:items-end lg:justify-between gap-4">
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-2 text-xs text-[#94A3B8] mb-2">
          <OriginLabel origin={origin} />
          <span aria-hidden="true" className="text-[#263449]">
            ·
          </span>
          <span>{contextLabel}</span>
        </div>
        <h1 className="font-display text-2xl font-semibold text-[#E6EDF7] tracking-tight text-balance">
          {title}
        </h1>
        <p className="text-sm text-[#94A3B8] mt-1.5 max-w-3xl leading-relaxed">{subtitle}</p>
      </div>
      {actions && <div className="flex items-center gap-3 shrink-0">{actions}</div>}
    </div>
  );
}
