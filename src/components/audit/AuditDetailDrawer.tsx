import { ArrowUpRight, Database, Lock, X } from 'lucide-react';
import { useEffect, useState } from 'react';
import {
  DATASET_IMPORT_STATUS_LABELS,
  DATASET_IMPORT_STATUS_TEXT_CLASSES,
} from '../../config/theme';
import { sentinelApi } from '../../services/apiClient';
import type {
  AuditLog,
  DatasetCatalogItem,
  DatasetImportRecord,
  ModuleId,
} from '../../shared/types/security';
import { formatFullUtcTimestamp } from '../detection/detectionFormatters';
import { HistoricalDatasetBanner } from '../ui/HistoricalDatasetBanner';
import { OriginLabel, OutcomeIndicator } from '../ui/StatusIndicators';

interface AuditDetailDrawerProps {
  log: AuditLog | null;
  datasetImportsById?: Map<string, DatasetImportRecord>;
  catalogById?: Map<string, DatasetCatalogItem>;
  onNavigate?: (moduleId: ModuleId) => void;
  onClose: () => void;
}

export function AuditDetailDrawer({
  log,
  datasetImportsById,
  catalogById,
  onNavigate,
  onClose,
}: AuditDetailDrawerProps) {
  const [fetchedImport, setFetchedImport] = useState<DatasetImportRecord | null>(null);
  const [importLookupLoading, setImportLookupLoading] = useState(false);
  const [importLookupUnavailable, setImportLookupUnavailable] = useState(false);

  const isDatasetImportResource = log?.resourceType === 'dataset_import';
  const isHistoricalDatasetAudit =
    log?.origin === 'PUBLIC_DATASET' || isDatasetImportResource;
  const cachedImport =
    log && isDatasetImportResource ? datasetImportsById?.get(log.resourceId) ?? null : null;
  const matchedCatalogDirect =
    log && isDatasetImportResource ? catalogById?.get(log.resourceId) ?? null : null;

  useEffect(() => {
    if (!log || !isDatasetImportResource || cachedImport || matchedCatalogDirect) {
      setFetchedImport(null);
      setImportLookupLoading(false);
      setImportLookupUnavailable(false);
      return;
    }

    // Only query /api/v1/datasets/imports/:importId when the resourceId follows the import ID format
    if (!log.resourceId.startsWith('DS-IMP-')) {
      setFetchedImport(null);
      setImportLookupLoading(false);
      setImportLookupUnavailable(false);
      return;
    }

    const controller = new AbortController();
    setImportLookupLoading(true);
    setImportLookupUnavailable(false);
    setFetchedImport(null);

    sentinelApi
      .getDatasetImportDetail(log.resourceId, controller.signal)
      .then((res) => {
        if (!controller.signal.aborted) {
          setFetchedImport(res.data);
          setImportLookupLoading(false);
        }
      })
      .catch((err: unknown) => {
        if (controller.signal.aborted || (err instanceof Error && err.name === 'AbortError')) {
          return;
        }
        setImportLookupUnavailable(true);
        setImportLookupLoading(false);
      });

    return () => controller.abort();
  }, [log, isDatasetImportResource, cachedImport, matchedCatalogDirect]);

  if (!log) return null;

  const resolvedImport = cachedImport ?? fetchedImport;
  const resolvedCatalog: DatasetCatalogItem | null =
    (resolvedImport ? catalogById?.get(resolvedImport.datasetId) : undefined) ??
    matchedCatalogDirect;

  return (
    <div
      className="fixed inset-0 z-40 flex justify-end bg-[#0B1220]/75 backdrop-blur-xs"
      role="dialog"
      aria-modal="true"
      aria-label={`Audit record ${log.id}`}
    >
      <div className="w-full max-w-lg bg-[#111C2E] border-l border-[#263449] h-full overflow-y-auto p-6 space-y-5 shadow-2xl">
        <div className="flex items-start justify-between gap-4 pb-4 border-b border-[#263449]">
          <div>
            <div className="flex items-center gap-2 text-xs text-[#94A3B8]">
              <span className="font-mono text-[#E6EDF7]">{log.id}</span>
              <span aria-hidden="true">·</span>
              <OriginLabel origin={log.origin} />
            </div>
            <h3 className="text-base font-semibold text-[#E6EDF7] mt-1 font-mono">
              {log.action}
            </h3>
          </div>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close audit detail drawer"
            className="p-1.5 rounded-md bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] text-[#94A3B8] hover:text-[#E6EDF7] cursor-pointer"
          >
            <X className="w-4 h-4" aria-hidden="true" />
          </button>
        </div>

        {isHistoricalDatasetAudit && (
          <HistoricalDatasetBanner
            compact
            detail="This audit entry documents historical public dataset import governance activity, distinct from live security operations or live infrastructure monitoring."
          />
        )}

        <div className="p-3 rounded-md bg-[#0B1220] border border-[#263449] flex items-center gap-2.5 text-xs text-[#94A3B8]">
          <Lock className="w-3.5 h-3.5 text-[#22C55E] shrink-0" aria-hidden="true" />
          <span>
            Immutable append-only audit entry. Historical governance logs cannot be modified or deleted.
          </span>
        </div>

        <dl className="grid grid-cols-1 sm:grid-cols-2 gap-4 text-xs">
          <div className="p-3 rounded-md bg-[#0B1220] border border-[#263449]">
            <dt className="text-[#94A3B8]">Audit Timestamp (UTC)</dt>
            <dd className="font-mono text-[#E6EDF7] mt-1">
              {formatFullUtcTimestamp(log.timestamp)}
            </dd>
            <dd className="font-mono text-[11px] text-[#94A3B8] mt-0.5 break-all">
              {log.timestamp}
            </dd>
          </div>
          <div className="p-3 rounded-md bg-[#0B1220] border border-[#263449]">
            <dt className="text-[#94A3B8]">Enforcement Outcome</dt>
            <dd className="mt-1">
              <OutcomeIndicator outcome={log.outcome} />
            </dd>
          </div>
          <div className="p-3 rounded-md bg-[#0B1220] border border-[#263449]">
            <dt className="text-[#94A3B8]">Actor</dt>
            <dd className="text-[#E6EDF7] font-medium mt-1">{log.actorName}</dd>
            <dd className="font-mono text-[11px] text-[#94A3B8] mt-0.5">{log.actorAnalystId}</dd>
          </div>
          <div className="p-3 rounded-md bg-[#0B1220] border border-[#263449]">
            <dt className="text-[#94A3B8]">Target Resource</dt>
            <dd className="font-mono text-[#E6EDF7] mt-1 break-all">{log.resourceId}</dd>
            <dd
              className={`font-mono text-[11px] mt-0.5 ${
                isDatasetImportResource ? 'text-[#F59E0B]' : 'text-[#06B6D4]'
              }`}
            >
              {log.resourceType}
            </dd>
          </div>
          <div className="p-3 rounded-md bg-[#0B1220] border border-[#263449] sm:col-span-2">
            <dt className="text-[#94A3B8]">Source Context</dt>
            <dd className="text-[#E6EDF7] mt-1">{log.sourceContext}</dd>
          </div>
        </dl>

        {/* Dataset Import Provenance Section (only verified API fields — never fabricated) */}
        {isHistoricalDatasetAudit && (
          <div className="p-4 rounded-md bg-[#0B1220] border border-[#F59E0B]/35 text-xs space-y-3">
            <div className="flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-[#F59E0B] font-semibold">
                <Database className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>Dataset Import Provenance</span>
              </div>
              {onNavigate && (
                <button
                  type="button"
                  onClick={() => {
                    onClose();
                    onNavigate('dataset-imports');
                  }}
                  className="inline-flex items-center gap-1 text-[11px] font-mono text-[#F59E0B] hover:underline cursor-pointer"
                >
                  <span>Dataset Imports</span>
                  <ArrowUpRight className="w-3 h-3" aria-hidden="true" />
                </button>
              )}
            </div>

            {importLookupLoading ? (
              <p className="text-[#94A3B8] font-mono">
                Loading linked dataset import metadata...
              </p>
            ) : (
              <dl className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <dt className="text-[#94A3B8]">Origin</dt>
                  <dd className="mt-0.5">
                    <OriginLabel origin={log.origin} />
                  </dd>
                </div>

                {resolvedImport && (
                  <div>
                    <dt className="text-[#94A3B8]">Import ID</dt>
                    <dd className="font-mono text-[#E6EDF7] mt-0.5">{resolvedImport.importId}</dd>
                  </div>
                )}

                {!resolvedImport && log.resourceId.startsWith('DS-IMP-') && (
                  <div>
                    <dt className="text-[#94A3B8]">Import ID (Audit Target)</dt>
                    <dd className="font-mono text-[#E6EDF7] mt-0.5">{log.resourceId}</dd>
                  </div>
                )}

                {(resolvedImport || resolvedCatalog) && (
                  <div className="sm:col-span-2">
                    <dt className="text-[#94A3B8]">Dataset Name &amp; ID</dt>
                    <dd className="text-[#E6EDF7] mt-0.5">
                      {resolvedImport?.datasetName ?? resolvedCatalog?.datasetName}{' '}
                      <span className="font-mono text-[#F59E0B]">
                        ({resolvedImport?.datasetId ?? resolvedCatalog?.datasetId})
                      </span>
                    </dd>
                  </div>
                )}

                {resolvedImport?.sourceIdentifier && (
                  <div className="sm:col-span-2">
                    <dt className="text-[#94A3B8]">Source Identifier</dt>
                    <dd className="font-mono text-[#E6EDF7] mt-0.5 break-all">
                      {resolvedImport.sourceIdentifier}
                    </dd>
                  </div>
                )}

                {resolvedImport?.sourceFileName && (
                  <div>
                    <dt className="text-[#94A3B8]">Source File</dt>
                    <dd className="font-mono text-[#E6EDF7] mt-0.5 break-all">
                      {resolvedImport.sourceFileName}
                    </dd>
                  </div>
                )}

                {resolvedImport && (
                  <div>
                    <dt className="text-[#94A3B8]">Import Status</dt>
                    <dd
                      className={`font-mono font-medium mt-0.5 ${
                        DATASET_IMPORT_STATUS_TEXT_CLASSES[resolvedImport.status]
                      }`}
                    >
                      {DATASET_IMPORT_STATUS_LABELS[resolvedImport.status]}
                    </dd>
                  </div>
                )}

                {resolvedImport && (
                  <div>
                    <dt className="text-[#94A3B8]">Imported At (UTC)</dt>
                    <dd className="font-mono text-[#E6EDF7] mt-0.5">
                      {formatFullUtcTimestamp(resolvedImport.importedAt)}
                    </dd>
                  </div>
                )}

                {resolvedImport && (resolvedImport.timeSpanStart || resolvedImport.timeSpanEnd) && (
                  <div>
                    <dt className="text-[#94A3B8]">Historical Log Span (UTC)</dt>
                    <dd className="font-mono text-[11px] text-[#E6EDF7] mt-0.5">
                      {formatFullUtcTimestamp(resolvedImport.timeSpanStart)} →{' '}
                      {formatFullUtcTimestamp(resolvedImport.timeSpanEnd)}
                    </dd>
                  </div>
                )}
              </dl>
            )}

            {!importLookupLoading && !resolvedImport && (
              <p className="text-[11px] text-[#94A3B8] leading-relaxed border-t border-[#263449] pt-2">
                {importLookupUnavailable || log.outcome === 'denied' || log.outcome === 'error'
                  ? 'No persisted import-history record exists for this target (rejected upload attempts are captured in the immutable audit log and are not persisted in successful Import History).'
                  : 'Additional dataset import metadata is not returned on the audit record itself.'}
              </p>
            )}
          </div>
        )}

        <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] text-xs space-y-1.5">
          <span className="text-[#94A3B8] block font-medium">Action Details &amp; Change Scope</span>
          <p className="text-[#E6EDF7] leading-relaxed whitespace-pre-wrap">{log.details}</p>
        </div>
      </div>
    </div>
  );
}
