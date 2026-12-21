import {
  CheckCircle2,
  ExternalLink,
  FileWarning,
  HardDrive,
  Info,
  RefreshCw,
  Scale,
  Upload,
} from 'lucide-react';
import type {
  DatasetCatalogItem,
  DatasetCatalogPayload,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState, ErrorState, LoadingState } from '../ui/StateViews';
import { OriginLabel } from '../ui/StatusIndicators';
import { formatByteSize, formatNumber } from './formatters';

interface DatasetCatalogSectionProps {
  catalog: DatasetCatalogPayload | null;
  loading: boolean;
  error: string | null;
  selectedDatasetId: string;
  onSelectDataset: (item: DatasetCatalogItem) => void;
  onRetry: () => void;
}

function isSafeHttpsUrl(url: string): boolean {
  try {
    const parsed = new URL(url);
    return parsed.protocol === 'https:';
  } catch {
    return false;
  }
}

export function DatasetCatalogSection({
  catalog,
  loading,
  error,
  selectedDatasetId,
  onSelectDataset,
  onRetry,
}: DatasetCatalogSectionProps) {
  const datasets = catalog?.datasets ?? [];
  const limits = catalog?.limits;

  return (
    <ContentPanel
      title="Supported Public Security Dataset Catalog"
      description="Catalog entries define supported log adapters, attribution notices, and ingestion guardrails. Public log files are not bundled with Querytel Sentinel — analysts supply their own downloaded copy during upload."
      actions={
        <button
          type="button"
          onClick={onRetry}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer disabled:opacity-60"
        >
          <RefreshCw
            className={`w-3.5 h-3.5 text-[#F59E0B] ${loading ? 'animate-spin' : ''}`}
            aria-hidden="true"
          />
          <span>Refresh Catalog</span>
        </button>
      }
    >
      {loading && (
        <LoadingState
          rows={3}
          label="Loading supported public dataset catalog and ingestion limits..."
        />
      )}

      {!loading && error && (
        <ErrorState
          title="Unable to load dataset catalog"
          message={error}
          onRetry={onRetry}
        />
      )}

      {!loading && !error && datasets.length === 0 && (
        <EmptyState
          title="No public dataset definitions returned"
          description="The server catalog did not return any registered public dataset adapters."
          action={
            <button
              type="button"
              onClick={onRetry}
              className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md cursor-pointer"
            >
              <RefreshCw className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
              <span>Retry Catalog</span>
            </button>
          }
        />
      )}

      {!loading && !error && datasets.length > 0 && (
        <div className="space-y-5">
          {/* Server Ingestion Guardrails & Limits */}
          {limits && (
            <div className="rounded-md bg-[#0B1220] border border-[#263449] p-4 space-y-2.5">
              <div className="flex items-center gap-2 text-xs font-semibold text-[#E6EDF7]">
                <HardDrive className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
                <span>Server-Enforced Ingestion Limits</span>
              </div>
              <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3 text-xs">
                <div>
                  <span className="block text-[11px] text-[#94A3B8]">Max File Size</span>
                  <span className="font-mono font-semibold text-[#E6EDF7] tabular-nums">
                    {formatByteSize(limits.maxFileBytes)}
                  </span>
                </div>
                <div>
                  <span className="block text-[11px] text-[#94A3B8]">Max Records / Import</span>
                  <span className="font-mono font-semibold text-[#E6EDF7] tabular-nums">
                    {formatNumber(limits.maxRecordsPerImport)}
                  </span>
                </div>
                <div>
                  <span className="block text-[11px] text-[#94A3B8]">Max Line Length</span>
                  <span className="font-mono font-semibold text-[#E6EDF7] tabular-nums">
                    {formatNumber(limits.maxLineLength)} chars
                  </span>
                </div>
                <div>
                  <span className="block text-[11px] text-[#94A3B8]">Raw Excerpt Cap</span>
                  <span className="font-mono font-semibold text-[#E6EDF7] tabular-nums">
                    {formatNumber(limits.maxRawExcerptLength)} chars
                  </span>
                </div>
                <div>
                  <span className="block text-[11px] text-[#94A3B8]">Stored Events Ceiling</span>
                  <span className="font-mono font-semibold text-[#E6EDF7] tabular-nums">
                    {formatNumber(limits.maxTotalStoredEvents)}
                  </span>
                </div>
                <div>
                  <span className="block text-[11px] text-[#94A3B8]">Allowed Extensions</span>
                  <span className="font-mono font-semibold text-[#F59E0B]">
                    {limits.allowedExtensions.join(', ')}
                  </span>
                </div>
              </div>
            </div>
          )}

          {/* Catalog Entries */}
          <div className="grid grid-cols-1 gap-4">
            {datasets.map((item) => {
              const isSelected = item.datasetId === selectedDatasetId;
              return (
                <article
                  key={item.datasetId}
                  className={`rounded-lg border p-4 sm:p-5 transition-colors space-y-4 ${
                    isSelected
                      ? 'bg-[#19263D]/45 border-[#F59E0B]/60'
                      : 'bg-[#0B1220]/70 border-[#263449]'
                  }`}
                >
                  <div className="flex flex-col lg:flex-row lg:items-start justify-between gap-4">
                    <div className="min-w-0 space-y-1.5">
                      <div className="flex flex-wrap items-center gap-2.5 text-xs">
                        <OriginLabel origin={item.origin} />
                        <span className="text-[#263449]" aria-hidden="true">
                          ·
                        </span>
                        <span className="font-mono text-[#E6EDF7] font-semibold">
                          {item.datasetId}
                        </span>
                        <span className="text-[#263449]" aria-hidden="true">
                          ·
                        </span>
                        <span
                          className={`inline-flex items-center gap-1 font-mono text-[11px] font-medium ${
                            item.adapterEnabled ? 'text-[#22C55E]' : 'text-[#EF4444]'
                          }`}
                        >
                          <CheckCircle2 className="w-3 h-3 shrink-0" aria-hidden="true" />
                          <span>
                            Adapter: {item.adapterDisplayName} ({item.adapterId}) —{' '}
                            {item.adapterEnabled ? 'Enabled' : 'Unavailable'}
                          </span>
                        </span>
                      </div>

                      <h3 className="font-display text-base font-semibold text-[#E6EDF7]">
                        {item.datasetName}
                      </h3>

                      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[#94A3B8]">
                        <span>
                          Historical Archive:{' '}
                          <strong className="text-[#F59E0B] font-medium">
                            {item.isHistorical ? 'Yes (Not Live Telemetry)' : 'No'}
                          </strong>
                        </span>
                        <span>
                          Supported Formats:{' '}
                          <code className="font-mono text-[#E6EDF7]">
                            {item.supportedExtensions.join(', ')}
                          </code>
                        </span>
                        {item.sourceUrl && (
                          <span className="inline-flex items-center gap-1">
                            <span>Source Repository:</span>
                            {isSafeHttpsUrl(item.sourceUrl) ? (
                              <a
                                href={item.sourceUrl}
                                target="_blank"
                                rel="noopener noreferrer"
                                className="inline-flex items-center gap-1 font-mono text-[#38BDF8] hover:underline break-all"
                              >
                                <span>{item.sourceUrl}</span>
                                <ExternalLink className="w-3 h-3 shrink-0" aria-hidden="true" />
                              </a>
                            ) : (
                              <code className="font-mono text-[#E6EDF7] break-all">
                                {item.sourceUrl}
                              </code>
                            )}
                          </span>
                        )}
                      </div>
                    </div>

                    <div className="shrink-0 flex items-center gap-2">
                      <button
                        type="button"
                        disabled={!item.adapterEnabled}
                        onClick={() => onSelectDataset(item)}
                        className={`inline-flex items-center gap-1.5 px-3.5 py-2 rounded-md text-xs font-medium border transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap ${
                          isSelected
                            ? 'bg-[#F59E0B]/15 border-[#F59E0B]/50 text-[#F59E0B]'
                            : 'bg-[#111C2E] hover:bg-[#19263D] border-[#263449] text-[#E6EDF7]'
                        }`}
                      >
                        <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                        <span>{isSelected ? 'Selected for Upload' : 'Select for Upload'}</span>
                      </button>
                    </div>
                  </div>

                  {/* Explicit User-Supplied File Requirement */}
                  {item.requiresUserSuppliedFile && (
                    <div className="rounded-md bg-[#F59E0B]/8 border border-[#F59E0B]/35 px-3.5 py-2.5 flex items-start gap-2.5 text-xs">
                      <FileWarning
                        className="w-4 h-4 text-[#F59E0B] shrink-0 mt-0.5"
                        aria-hidden="true"
                      />
                      <div className="space-y-0.5">
                        <p className="font-semibold text-[#F59E0B]">
                          User-Supplied Dataset File Required (Not Bundled)
                        </p>
                        <p className="text-[#E6EDF7]/90 leading-relaxed">
                          This catalog entry describes the schema and parser only. Obtain your own
                          copy of the public log file from the upstream source above, then upload it
                          using the import form below.
                        </p>
                      </div>
                    </div>
                  )}

                  {/* Attribution, License & Redistribution Details */}
                  <div className="grid grid-cols-1 lg:grid-cols-2 gap-3 text-xs">
                    <div className="rounded-md bg-[#111C2E] border border-[#263449] p-3.5 space-y-1.5">
                      <div className="flex items-center gap-1.5 font-semibold text-[#E6EDF7]">
                        <Info className="w-3.5 h-3.5 text-[#06B6D4]" aria-hidden="true" />
                        <span>Attribution &amp; Citation</span>
                      </div>
                      <p className="text-[#94A3B8] leading-relaxed">{item.attribution}</p>
                    </div>

                    <div className="rounded-md bg-[#111C2E] border border-[#263449] p-3.5 space-y-1.5">
                      <div className="flex items-center gap-1.5 font-semibold text-[#E6EDF7]">
                        <Scale className="w-3.5 h-3.5 text-[#F59E0B]" aria-hidden="true" />
                        <span>License &amp; Redistribution Policy</span>
                      </div>
                      <p className="text-[#E6EDF7] font-medium">{item.licenseSummary}</p>
                      <p className="text-[#94A3B8] leading-relaxed">{item.redistributionNote}</p>
                    </div>
                  </div>
                </article>
              );
            })}
          </div>
        </div>
      )}
    </ContentPanel>
  );
}
