import {
  AlertOctagon,
  AlertTriangle,
  Ban,
  CheckCircle2,
  CopyCheck,
  Database,
  Info,
  ShieldAlert,
  XCircle,
} from 'lucide-react';
import {
  DATASET_IMPORT_STATUS_LABELS,
  DATASET_IMPORT_STATUS_TEXT_CLASSES,
  ORIGIN_STYLES,
  SEVERITY_TEXT_CLASSES,
} from '../../config/theme';
import type {
  DataOrigin,
  DatasetImportStatus,
  SeverityLevel,
} from '../../shared/types/security';

const SEVERITY_META: Record<
  SeverityLevel,
  { label: string; Icon: typeof AlertOctagon }
> = {
  critical: { label: 'Critical', Icon: AlertOctagon },
  high: { label: 'High', Icon: ShieldAlert },
  medium: { label: 'Medium', Icon: AlertTriangle },
  low: { label: 'Low', Icon: Info },
  info: { label: 'Info', Icon: Info },
};

export function SeverityIndicator({ severity }: { severity: SeverityLevel }) {
  const meta = SEVERITY_META[severity];
  const Icon = meta.Icon;
  return (
    <span
      className={`inline-flex items-center gap-1.5 text-xs font-medium ${SEVERITY_TEXT_CLASSES[severity]} whitespace-nowrap`}
    >
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{meta.label}</span>
    </span>
  );
}

export function OriginLabel({
  origin,
  showFullLabel = false,
}: {
  origin: DataOrigin;
  showFullLabel?: boolean;
}) {
  const meta = ORIGIN_STYLES[origin];
  return (
    <span
      title={meta.fullLabel}
      aria-label={`Data origin: ${meta.fullLabel}`}
      className={`inline-flex items-center gap-1.5 font-mono text-[11px] font-medium ${meta.textClass} whitespace-nowrap`}
    >
      <Database className="w-3 h-3 shrink-0 opacity-85" aria-hidden="true" />
      <span>{showFullLabel ? meta.fullLabel : meta.label}</span>
    </span>
  );
}

const DATASET_IMPORT_STATUS_ICONS: Record<
  DatasetImportStatus,
  typeof CheckCircle2
> = {
  completed: CheckCircle2,
  completed_with_warnings: AlertTriangle,
  duplicate_skipped: CopyCheck,
  failed: XCircle,
};

export function DatasetImportStatusIndicator({
  status,
}: {
  status: DatasetImportStatus;
}) {
  const Icon = DATASET_IMPORT_STATUS_ICONS[status];
  const label = DATASET_IMPORT_STATUS_LABELS[status];
  return (
    <span
      aria-label={`Import status: ${label}`}
      className={`inline-flex items-center gap-1.5 text-xs font-medium ${DATASET_IMPORT_STATUS_TEXT_CLASSES[status]} whitespace-nowrap`}
    >
      <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>{label}</span>
    </span>
  );
}

export function OutcomeIndicator({
  outcome,
}: {
  outcome: 'success' | 'denied' | 'error';
}) {
  if (outcome === 'success') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#22C55E] whitespace-nowrap">
        <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>Success</span>
      </span>
    );
  }
  if (outcome === 'denied') {
    return (
      <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#F43F5E] whitespace-nowrap">
        <Ban className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
        <span>Denied</span>
      </span>
    );
  }
  return (
    <span className="inline-flex items-center gap-1.5 text-xs font-medium text-[#EF4444] whitespace-nowrap">
      <XCircle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
      <span>Error</span>
    </span>
  );
}
