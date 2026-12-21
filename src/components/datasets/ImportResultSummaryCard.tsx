import {
  AlertTriangle,
  CheckCircle2,
  CopyCheck,
  Eye,
  X,
} from 'lucide-react';
import type { DatasetImportApiPayload } from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import {
  DatasetImportStatusIndicator,
  OriginLabel,
} from '../ui/StatusIndicators';
import { formatNumber, formatUtcTimestamp } from './formatters';

interface ImportResultSummaryCardProps {
  result: DatasetImportApiPayload;
  onInspectDetail: () => void;
  onDismiss: () => void;
}

export function ImportResultSummaryCard({
  result,
  onInspectDetail,
  onDismiss,
}: ImportResultSummaryCardProps) {
  const { importRecord, idempotentDuplicate, summary } = result;

  const metricItems: Array<{ label: string; value: number; toneClass: string }> = [];
  if (typeof summary.totalLinesRead === 'number') {
    metricItems.push({
      label: 'Lines Read',
      value: summary.totalLinesRead,
      toneClass: 'text-[#E6EDF7]',
    });
  }
  if (typeof summary.parsedEventsCount === 'number') {
    metricItems.push({
      label: 'Parsed Events',
      value: summary.parsedEventsCount,
      toneClass: 'text-[#38BDF8]',
    });
  }
  if (typeof summary.importedEventsCount === 'number') {
    metricItems.push({
      label: 'New Events Imported',
      value: summary.importedEventsCount,
      toneClass: 'text-[#22C55E]',
    });
  }
  if (typeof summary.duplicateEventsSkipped === 'number') {
    metricItems.push({
      label: 'Duplicates Skipped',
      value: summary.duplicateEventsSkipped,
      toneClass: 'text-[#06B6D4]',
    });
  }
  if (typeof summary.malformedLinesSkipped === 'number') {
    metricItems.push({
      label: 'Malformed Lines Skipped',
      value: summary.malformedLinesSkipped,
      toneClass: summary.malformedLinesSkipped > 0 ? 'text-[#F59E0B]' : 'text-[#94A3B8]',
    });
  }
  if (typeof summary.ignoredNoiseLines === 'number') {
    metricItems.push({
      label: 'Noise Lines Ignored',
      value: summary.ignoredNoiseLines,
      toneClass: 'text-[#94A3B8]',
    });
  }

  return (
    <ContentPanel
      title={
        idempotentDuplicate
          ? `Idempotent Duplicate Detected · ${summary.importId}`
          : `Dataset Import Complete · ${summary.importId}`
      }
      description={
        idempotentDuplicate
          ? 'An identical file hash was previously imported for this dataset. No duplicate security events were created.'
          : 'Server validation, parsing, and deterministic deduplication completed successfully.'
      }
      actions={
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={onInspectDetail}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded-md text-xs font-medium bg-[#F59E0B]/15 hover:bg-[#F59E0B]/25 border border-[#F59E0B]/45 text-[#F59E0B] transition-colors cursor-pointer"
          >
            <Eye className="w-3.5 h-3.5" aria-hidden="true" />
            <span>Open Import Detail</span>
          </button>
          <button
            type="button"
            onClick={onDismiss}
            aria-label="Dismiss import result summary"
            className="p-1.5 rounded-md text-[#94A3B8] hover:text-[#E6EDF7] bg-[#0B1220] border border-[#263449] cursor-pointer"
          >
            <X className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        </div>
      }
    >
      <div className="space-y-4 text-xs">
        {/* Status & Provenance Row */}
        <div
          className={`rounded-md px-3.5 py-2.5 border flex flex-wrap items-center justify-between gap-3 ${
            idempotentDuplicate
              ? 'bg-[#06B6D4]/10 border-[#06B6D4]/35'
              : 'bg-[#22C55E]/10 border-[#22C55E]/35'
          }`}
        >
          <div className="flex flex-wrap items-center gap-2.5">
            {idempotentDuplicate ? (
              <CopyCheck className="w-4 h-4 text-[#06B6D4] shrink-0" aria-hidden="true" />
            ) : (
              <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0" aria-hidden="true" />
            )}
            <DatasetImportStatusIndicator status={summary.status} />
            <span className="text-[#263449]" aria-hidden="true">
              ·
            </span>
            <OriginLabel origin={importRecord.origin} />
            <span className="text-[#263449]" aria-hidden="true">
              ·
            </span>
            <span className="font-mono text-[#E6EDF7]">{importRecord.sourceFileName}</span>
          </div>

          <div className="font-mono text-[11px] text-[#94A3B8] tabular-nums">
            Import ID: <span className="text-[#E6EDF7] font-semibold">{summary.importId}</span> ·
            Dataset: <span className="text-[#E6EDF7]">{summary.datasetId}</span> · Adapter:{' '}
            <span className="text-[#E6EDF7]">{summary.adapterId}</span>
          </div>
        </div>

        {/* Returned Counts Grid */}
        {metricItems.length > 0 && (
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            {metricItems.map((metric) => (
              <div
                key={metric.label}
                className="rounded-md bg-[#0B1220] border border-[#263449] p-3"
              >
                <span className="block text-[11px] text-[#94A3B8]">{metric.label}</span>
                <span
                  className={`block mt-1 font-mono text-lg font-semibold tabular-nums ${metric.toneClass}`}
                >
                  {formatNumber(metric.value)}
                </span>
              </div>
            ))}
          </div>
        )}

        {/* Provenance & Time Span Summary */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
          <div className="rounded-md bg-[#0B1220] border border-[#263449] p-3 space-y-1">
            <span className="text-[11px] font-medium text-[#94A3B8] block">
              Historical Event Time Span
            </span>
            <p className="font-mono text-[#E6EDF7] tabular-nums">
              {summary.timeSpanStart || summary.timeSpanEnd
                ? `${formatUtcTimestamp(summary.timeSpanStart)} → ${formatUtcTimestamp(summary.timeSpanEnd)}`
                : 'No historical timestamps extracted'}
            </p>
            <p className="text-[11px] text-[#94A3B8]">
              Reference Year:{' '}
              <span className="font-mono text-[#E6EDF7]">
                {importRecord.referenceYearUsed !== null
                  ? importRecord.referenceYearUsed
                  : 'Not provided (placeholder preserved)'}
              </span>
              {typeof importRecord.timestampYearInferredCount === 'number' &&
                importRecord.timestampYearInferredCount > 0 && (
                  <span className="text-[#F59E0B]">
                    {' '}
                    · {formatNumber(importRecord.timestampYearInferredCount)} event(s) with inferred
                    year
                  </span>
                )}
            </p>
          </div>

          <div className="rounded-md bg-[#0B1220] border border-[#263449] p-3 space-y-1">
            <span className="text-[11px] font-medium text-[#94A3B8] block">
              Batch Fingerprint &amp; Attribution
            </span>
            <p className="font-mono text-[11px] text-[#E6EDF7] break-all">
              SHA-256: {importRecord.fileSha256}
            </p>
            <p className="text-[11px] text-[#94A3B8]">
              Imported at {formatUtcTimestamp(importRecord.importedAt)} by{' '}
              <span className="text-[#E6EDF7]">{importRecord.importedByAnalystName}</span>
            </p>
          </div>
        </div>

        {/* Parser Warnings */}
        {importRecord.warnings.length > 0 && (
          <div className="rounded-md bg-[#F59E0B]/10 border border-[#F59E0B]/35 p-3.5 space-y-1.5">
            <div className="flex items-center gap-2 font-semibold text-[#F59E0B]">
              <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>Import Warnings ({importRecord.warnings.length})</span>
            </div>
            <ul className="space-y-1 text-[#E6EDF7]/90 leading-relaxed">
              {importRecord.warnings.map((warning, idx) => (
                <li key={idx}>· {warning}</li>
              ))}
            </ul>
          </div>
        )}
      </div>
    </ContentPanel>
  );
}
