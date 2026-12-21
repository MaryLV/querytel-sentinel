import { ArrowRight, type LucideIcon } from 'lucide-react';

export type KpiTone =
  | 'neutral'
  | 'critical'
  | 'high'
  | 'healthy'
  | 'info'
  | 'ai'
  | 'blocked'
  | 'externalIntel'
  | 'active';

const TONE_VALUE_CLASS: Record<KpiTone, string> = {
  neutral: 'text-[#E6EDF7]',
  critical: 'text-[#EF4444]',
  high: 'text-[#F97316]',
  healthy: 'text-[#22C55E]',
  info: 'text-[#06B6D4]',
  ai: 'text-[#A78BFA]',
  blocked: 'text-[#F43F5E]',
  externalIntel: 'text-[#D946EF]',
  active: 'text-[#38BDF8]',
};

const TONE_ICON_CLASS: Record<KpiTone, string> = {
  neutral: 'text-[#94A3B8]',
  critical: 'text-[#EF4444]',
  high: 'text-[#F97316]',
  healthy: 'text-[#22C55E]',
  info: 'text-[#06B6D4]',
  ai: 'text-[#A78BFA]',
  blocked: 'text-[#F43F5E]',
  externalIntel: 'text-[#D946EF]',
  active: 'text-[#38BDF8]',
};

interface KpiMetricCardProps {
  title: string;
  value: string | number;
  description: string;
  originNote: string;
  tone?: KpiTone;
  icon: LucideIcon;
  onClick?: () => void;
  actionLabel?: string;
}

export function KpiMetricCard({
  title,
  value,
  description,
  originNote,
  tone = 'neutral',
  icon: Icon,
  onClick,
  actionLabel,
}: KpiMetricCardProps) {
  const content = (
    <>
      <div className="flex items-center justify-between gap-2 text-xs text-[#94A3B8]">
        <span className="truncate">{title}</span>
        <Icon className={`w-4 h-4 shrink-0 ${TONE_ICON_CLASS[tone]}`} aria-hidden="true" />
      </div>
      <p
        className={`mt-2 font-mono text-2xl font-semibold tabular-nums ${TONE_VALUE_CLASS[tone]}`}
      >
        {value}
      </p>
      <p className="mt-1 text-xs text-[#94A3B8] leading-snug">{description}</p>
      <div className="mt-3 pt-2.5 border-t border-[#263449] flex items-center justify-between gap-2 text-[11px]">
        <span className="font-mono text-[#94A3B8] truncate">{originNote}</span>
        {actionLabel && (
          <span className="inline-flex items-center gap-1 text-[#38BDF8] group-hover:text-[#E6EDF7] transition-colors whitespace-nowrap shrink-0">
            <span>{actionLabel}</span>
            <ArrowRight className="w-3 h-3" aria-hidden="true" />
          </span>
        )}
      </div>
    </>
  );

  if (onClick) {
    return (
      <button
        type="button"
        onClick={onClick}
        className="w-full text-left p-4 rounded-lg bg-[#111C2E] border border-[#263449] hover:border-[#38BDF8]/50 transition-colors cursor-pointer group flex flex-col justify-between"
      >
        {content}
      </button>
    );
  }

  return (
    <div className="p-4 rounded-lg bg-[#111C2E] border border-[#263449] flex flex-col justify-between">
      {content}
    </div>
  );
}
