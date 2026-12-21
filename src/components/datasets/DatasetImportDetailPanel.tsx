import {
  AlertTriangle,
  Clock,
  FileText,
  Hash,
  Info,
  Scale,
  X,
} from 'lucide-react';
import type { DatasetImportRecord } from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { HistoricalDatasetBanner } from '../ui/HistoricalDatasetBanner';
import { ErrorState, LoadingState } from '../ui/StateViews';
import {
  DatasetImportStatusIndicator,
  OriginLabel,
} from '../ui/StatusIndicators';
import { formatNumber, formatUtcTimestamp } from './formatters';

interface DatasetImportDetailPanelProps {
  importId: string;
  record: DatasetImportRecord | null;
  loading: boolean;
  error: string | null;
  onRetry: () => void;
  onClose: () => void;
}

export function DatasetImportDetailPanel({
  importId,
  record,
  loading,
  error,
  onRetry,
  onClose,
}: DatasetImportDetailPanelProps) {
  return (
    <ContentPanel
      title={`Import Batch Detail · ${importId}`}
      description={
        record
          ? `${record.datasetName} (${record.sourceFileName})`
          : 'Retrieving full provenance, timestamp, and parsing metadata for the selected import batch.'
      }
      actions={
        <button
          type="button"
          onClick={onClose}
          aria-label="Close import detail panel"
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-[#94A3B8] hover:text-[#E6EDF7] bg-[#0B1220] border border-[#263449] rounded-md cursor-pointer"
        >
          <X className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Close</span>
        </button>
      }
    >
      {loading && (
        <LoadingState
          rows={4}
          label={`Loading import record details for ${importId}...`}
        />
      )}

      {!loading && error && (
        <ErrorState
          title={`Unable to load details for ${importId}`}
          message={error}
          onRetry={onRetry}
        />
      )}

      {!loading && !error && !record && (
        <ErrorState
          title="Import record unavailable"
          message={`No detail record is currently available for import "${importId}".`}
          onRetry={onRetry}
        />
      )}

      {!loading && !error && record && (
        <div className="space-y-5 text-xs">
          {record.isHistorical && (
            <HistoricalDatasetBanner
              compact
              detail="All timestamps and events associated with this import batch come from a historical public dataset archive and do not represent live telemetry."
            />
          )}

          {/* Header Metadata Bar */}
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2 pb-4 border-b border-[#263449]">
            <DatasetImportStatusIndicator status={record.status} />
            <span className="text-[#263449]" aria-hidden="true">
              ·
            </span>
            <OriginLabel origin={record.origin} showFullLabel />
            <span className="text-[#263449]" aria-hidden="true">
              ·
            </span>
            <span className="font-mono text-[#E6EDF7]">
              {record.isHistorical ? 'Historical Archive' : 'Non-Simulated Source'}
            </span>
            <span className="text-[#263449]" aria-hidden="true">
              ·
            </span>
            <span className="font-mono text-[#94A3B8] tabular-nums">
              Imported {formatUtcTimestamp(record.importedAt)}
            </span>
          </div>

          {/* Counts Breakdown */}
          <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
            <div className="rounded-md bg-[#0B1220] border border-[#263449] p-3">
              <span className="block text-[11px] text-[#94A3B8]">Lines Read</span>
              <span className="block mt-1 font-mono text-base font-semibold text-[#E6EDF7] tabular-nums">
                {formatNumber(record.totalLinesRead)}
              </span>
            </div>
            <div className="rounded-md bg-[#0B1220] border border-[#263449] p-3">
              <span className="block text-[11px] text-[#94A3B8]">Parsed Events</span>
              <span className="block mt-1 font-mono text-base font-semibold text-[#38BDF8] tabular-nums">
                {formatNumber(record.parsedEventsCount)}
              </span>
            </div>
            <div className="rounded-md bg-[#0B1220] border border-[#263449] p-3">
              <span className="block text-[11px] text-[#94A3B8]">Imported Events</span>
              <span className="block mt-1 font-mono text-base font-semibold text-[#22C55E] tabular-nums">
                {formatNumber(record.importedEventsCount)}
              </span>
            </div>
            <div className="rounded-md bg-[#0B1220] border border-[#263449] p-3">
              <span className="block text-[11px] text-[#94A3B8]">Duplicates Skipped</span>
              <span className="block mt-1 font-mono text-base font-semibold text-[#06B6D4] tabular-nums">
                {formatNumber(record.duplicateEventsSkipped)}
              </span>
            </div>
            <div className="rounded-md bg-[#0B1220] border border-[#263449] p-3">
              <span className="block text-[11px] text-[#94A3B8]">Malformed Skipped</span>
              <span
                className={`block mt-1 font-mono text-base font-semibold tabular-nums ${
                  record.malformedLinesSkipped > 0 ? 'text-[#F59E0B]' : 'text-[#94A3B8]'
                }`}
              >
                {formatNumber(record.malformedLinesSkipped)}
              </span>
            </div>
            <div className="rounded-md bg-[#0B1220] border border-[#263449] p-3">
              <span className="block text-[11px] text-[#94A3B8]">Noise Ignored</span>
              <span className="block mt-1 font-mono text-base font-semibold text-[#94A3B8] tabular-nums">
                {formatNumber(record.ignoredNoiseLines)}
              </span>
            </div>
          </div>

          {/* Detailed Source, Timestamp & Integrity Metadata */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-md bg-[#0B1220] border border-[#263449] p-4 space-y-2.5">
              <div className="flex items-center gap-2 font-semibold text-[#E6EDF7]">
                <FileText className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
                <span>Source &amp; Batch Provenance</span>
              </div>
              <dl className="space-y-1.5">
                <div className="flex justify-between gap-3">
                  <dt className="text-[#94A3B8]">Import ID</dt>
                  <dd className="font-mono text-[#E6EDF7]">{record.importId}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-[#94A3B8]">Dataset ID</dt>
                  <dd className="font-mono text-[#E6EDF7]">{record.datasetId}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-[#94A3B8]">Dataset Name</dt>
                  <dd className="text-[#E6EDF7] text-right">{record.datasetName}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-[#94A3B8]">Adapter ID</dt>
                  <dd className="font-mono text-[#E6EDF7]">{record.adapterId}</dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-[#94A3B8]">Source File Name</dt>
                  <dd className="font-mono text-[#E6EDF7] break-all text-right">
                    {record.sourceFileName}
                  </dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-[#94A3B8]">Source Identifier</dt>
                  <dd className="font-mono text-[#E6EDF7] break-all text-right">
                    {record.sourceIdentifier}
                  </dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-[#94A3B8]">Imported By</dt>
                  <dd className="text-[#E6EDF7] text-right">
                    {record.importedByAnalystName}{' '}
                    <span className="font-mono text-[#94A3B8]">
                      ({record.importedByAnalystId})
                    </span>
                  </dd>
                </div>
              </dl>
            </div>

            <div className="rounded-md bg-[#0B1220] border border-[#263449] p-4 space-y-2.5">
              <div className="flex items-center gap-2 font-semibold text-[#E6EDF7]">
                <Clock className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
                <span>Historical Timestamps &amp; Deduplication</span>
              </div>
              <dl className="space-y-1.5">
                <div className="flex justify-between gap-3">
                  <dt className="text-[#94A3B8]">Time Span Start</dt>
                  <dd className="font-mono text-[#E6EDF7] tabular-nums">
                    {formatUtcTimestamp(record.timeSpanStart)}
                  </dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-[#94A3B8]">Time Span End</dt>
                  <dd className="font-mono text-[#E6EDF7] tabular-nums">
                    {formatUtcTimestamp(record.timeSpanEnd)}
                  </dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-[#94A3B8]">Reference Year Used</dt>
                  <dd className="font-mono text-[#E6EDF7]">
                    {record.referenceYearUsed !== null
                      ? record.referenceYearUsed
                      : 'None (placeholder year)'}
                  </dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-[#94A3B8]">Events with Inferred Year</dt>
                  <dd className="font-mono text-[#F59E0B] tabular-nums">
                    {formatNumber(record.timestampYearInferredCount)}
                  </dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-[#94A3B8]">Stable Line Numbers</dt>
                  <dd className="font-mono text-[#E6EDF7]">
                    {record.hasStableSourceLineNumbers ? 'Yes (source_line_ref)' : 'No (content_occurrence)'}
                  </dd>
                </div>
                <div className="flex justify-between gap-3">
                  <dt className="text-[#94A3B8]">Source Line Offset</dt>
                  <dd className="font-mono text-[#E6EDF7] tabular-nums">
                    {formatNumber(record.sourceLineOffset)}
                  </dd>
                </div>
              </dl>
            </div>
          </div>

          {/* SHA-256 Digest */}
          <div className="rounded-md bg-[#0B1220] border border-[#263449] p-3.5 flex flex-col sm:flex-row sm:items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-[#E6EDF7]">
              <Hash className="w-3.5 h-3.5 text-[#06B6D4]" aria-hidden="true" />
              <span>Uploaded File SHA-256 Digest</span>
            </div>
            <code className="font-mono text-[11px] text-[#E6EDF7] break-all">
              {record.fileSha256}
            </code>
          </div>

          {/* Attribution & License Notice */}
          <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
            <div className="rounded-md bg-[#0B1220] border border-[#263449] p-3.5 space-y-1.5">
              <div className="flex items-center gap-1.5 font-semibold text-[#E6EDF7]">
                <Info className="w-3.5 h-3.5 text-[#06B6D4]" aria-hidden="true" />
                <span>Dataset Attribution</span>
              </div>
              <p className="text-[#94A3B8] leading-relaxed">{record.attribution}</p>
            </div>

            <div className="rounded-md bg-[#0B1220] border border-[#263449] p-3.5 space-y-1.5">
              <div className="flex items-center gap-1.5 font-semibold text-[#E6EDF7]">
                <Scale className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
                <span>License &amp; Redistribution Notice</span>
              </div>
              <p className="text-[#94A3B8] leading-relaxed">{record.licenseNotice}</p>
            </div>
          </div>

          {/* Warnings */}
          {record.warnings.length > 0 && (
            <div className="rounded-md bg-[#F59E0B]/10 border border-[#F59E0B]/35 p-3.5 space-y-1.5">
              <div className="flex items-center gap-2 font-semibold text-[#F59E0B]">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>Recorded Import Warnings ({record.warnings.length})</span>
              </div>
              <ul className="space-y-1 text-[#E6EDF7]/90 leading-relaxed">
                {record.warnings.map((warning, idx) => (
                  <li key={idx}>· {warning}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </ContentPanel>
  );
}
