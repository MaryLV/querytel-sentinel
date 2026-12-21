import {
  AlertTriangle,
  ChevronDown,
  ChevronUp,
  FileText,
  Loader2,
  RotateCcw,
  Upload,
} from 'lucide-react';
import { useEffect, useRef, useState } from 'react';
import { ApiClientError, sentinelApi } from '../../services/apiClient';
import { useAuth } from '../../context/AuthContext';
import type {
  DatasetCatalogPayload,
  DatasetImportApiPayload,
  DatasetImportFormInput,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { formatByteSize } from './formatters';

interface DatasetUploadPanelProps {
  catalog: DatasetCatalogPayload | null;
  selectedDatasetId: string;
  onSelectedDatasetIdChange: (datasetId: string) => void;
  onImportSuccess: (payload: DatasetImportApiPayload) => void;
}

type UploadOutcomeErrorKind = 'validation' | 'confirmed_rejection' | 'uncertain';

interface UploadErrorState {
  kind: UploadOutcomeErrorKind;
  message: string;
  errorCode?: string;
  status?: number;
  retryAfterSeconds?: number;
}

const CONFIRMED_REJECTION_STATUSES = new Set<number>([400, 404, 408, 413, 429]);
const ASCII_CONTROL_PATTERN = /[\x00-\x1f\x7f]/;

function isValidDatasetImportPayload(data: unknown): data is DatasetImportApiPayload {
  if (!data || typeof data !== 'object') {
    return false;
  }
  const candidate = data as Partial<DatasetImportApiPayload>;
  if (typeof candidate.idempotentDuplicate !== 'boolean') {
    return false;
  }
  const rec = candidate.importRecord as Partial<DatasetImportApiPayload['importRecord']> | undefined;
  const sum = candidate.summary as Partial<DatasetImportApiPayload['summary']> | undefined;
  if (!rec || typeof rec !== 'object' || !sum || typeof sum !== 'object') {
    return false;
  }
  return (
    typeof rec.importId === 'string' &&
    rec.importId.length > 0 &&
    typeof rec.datasetId === 'string' &&
    rec.datasetId.length > 0 &&
    typeof rec.adapterId === 'string' &&
    rec.adapterId.length > 0 &&
    typeof rec.sourceFileName === 'string' &&
    typeof rec.fileSha256 === 'string' &&
    typeof rec.importedAt === 'string' &&
    typeof rec.status === 'string' &&
    Array.isArray(rec.warnings) &&
    typeof sum.importId === 'string' &&
    sum.importId.length > 0 &&
    typeof sum.datasetId === 'string' &&
    sum.datasetId.length > 0 &&
    typeof sum.adapterId === 'string' &&
    sum.adapterId.length > 0 &&
    typeof sum.status === 'string'
  );
}

function getFileExtension(fileName: string): string {
  const trimmed = fileName.trim().toLowerCase();
  const lastDot = trimmed.lastIndexOf('.');
  return lastDot >= 0 ? trimmed.slice(lastDot) : '';
}

export function DatasetUploadPanel({
  catalog,
  selectedDatasetId,
  onSelectedDatasetIdChange,
  onImportSuccess,
}: DatasetUploadPanelProps) {
  const fileInputRef = useRef<HTMLInputElement>(null);

  const { handleAuthError } = useAuth();
  const [selectedFile, setSelectedFile] = useState<File | null>(null);
  const [adapterId, setAdapterId] = useState<string>('');
  const [sourceIdentifier, setSourceIdentifier] = useState<string>('');
  const [showAdvanced, setShowAdvanced] = useState<boolean>(false);
  const [hasStableSourceLineNumbers, setHasStableSourceLineNumbers] = useState<boolean>(false);
  const [sourceLineOffsetInput, setSourceLineOffsetInput] = useState<string>('');
  const [referenceYearInput, setReferenceYearInput] = useState<string>('');
  const [submitting, setSubmitting] = useState<boolean>(false);
  const [uploadError, setUploadError] = useState<UploadErrorState | null>(null);

  const datasets = catalog?.datasets ?? [];
  const limits = catalog?.limits;
  const activeDataset = datasets.find((d) => d.datasetId === selectedDatasetId) ?? null;

  const allowedExtensions =
    activeDataset?.supportedExtensions ?? limits?.allowedExtensions ?? ['.log', '.txt'];
  const maxFileBytes = limits?.maxFileBytes;

  // Keep adapter selection synchronized when the user switches catalog datasets
  useEffect(() => {
    if (activeDataset && adapterId && adapterId !== activeDataset.adapterId) {
      setAdapterId('');
    }
  }, [activeDataset, adapterId]);

  const handleFileChange = (event: React.ChangeEvent<HTMLInputElement>) => {
    const file = event.target.files?.[0] ?? null;
    setSelectedFile(file);
    setUploadError(null);
  };

  const handleClearSelection = () => {
    setSelectedFile(null);
    setUploadError(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const handleResetForm = () => {
    setSelectedFile(null);
    setAdapterId('');
    setSourceIdentifier('');
    setHasStableSourceLineNumbers(false);
    setSourceLineOffsetInput('');
    setReferenceYearInput('');
    setUploadError(null);
    if (fileInputRef.current) {
      fileInputRef.current.value = '';
    }
  };

  const validateBeforeSubmit = (): {
    error?: string;
    payload?: DatasetImportFormInput;
  } => {
    if (!selectedDatasetId && !adapterId) {
      return {
        error: 'Select a target public dataset or adapter before uploading a file.',
      };
    }

    if (activeDataset && !activeDataset.adapterEnabled) {
      return {
        error: `Adapter "${activeDataset.adapterId}" for ${activeDataset.datasetName} is currently unavailable on the server.`,
      };
    }

    if (!selectedFile) {
      return {
        error: 'Select a user-supplied dataset log file to upload.',
      };
    }

    if (selectedFile.size === 0) {
      return {
        error: 'The selected file is empty (0 bytes). Choose a non-empty plain-text log file.',
      };
    }

    if (allowedExtensions.length > 0) {
      const ext = getFileExtension(selectedFile.name);
      const normalizedAllowed = allowedExtensions.map((item) => item.toLowerCase());
      if (!normalizedAllowed.includes(ext)) {
        return {
          error: `Unsupported file extension "${ext || '(none)'}". Allowed extensions for this dataset: ${allowedExtensions.join(', ')}.`,
        };
      }
    }

    if (typeof maxFileBytes === 'number' && selectedFile.size > maxFileBytes) {
      return {
        error: `Selected file (${formatByteSize(selectedFile.size)}) exceeds the server maximum of ${formatByteSize(maxFileBytes)}.`,
      };
    }

    const trimmedSourceId = sourceIdentifier.trim();
    if (trimmedSourceId.length > 180) {
      return {
        error: 'Source identifier must be 180 characters or fewer.',
      };
    }
    if (ASCII_CONTROL_PATTERN.test(trimmedSourceId)) {
      return {
        error: 'Source identifier cannot contain control characters.',
      };
    }

    let parsedLineOffset: number | undefined;
    const trimmedOffset = sourceLineOffsetInput.trim();
    if (trimmedOffset.length > 0) {
      if (!/^\d+$/.test(trimmedOffset)) {
        return {
          error: 'Source line offset must be a non-negative integer between 0 and 10,000,000.',
        };
      }
      const num = Number.parseInt(trimmedOffset, 10);
      if (!Number.isSafeInteger(num) || num < 0 || num > 10_000_000) {
        return {
          error: 'Source line offset must be between 0 and 10,000,000.',
        };
      }
      parsedLineOffset = num;
    }

    let parsedReferenceYear: number | undefined;
    const trimmedYear = referenceYearInput.trim();
    if (trimmedYear.length > 0) {
      if (!/^\d{4}$/.test(trimmedYear)) {
        return {
          error: 'Reference year must be a 4-digit calendar year between 1970 and 2100.',
        };
      }
      const num = Number.parseInt(trimmedYear, 10);
      if (!Number.isSafeInteger(num) || num < 1970 || num > 2100) {
        return {
          error: 'Reference year must be an integer between 1970 and 2100.',
        };
      }
      parsedReferenceYear = num;
    }

    const payload: DatasetImportFormInput = {
      file: selectedFile,
      datasetId: selectedDatasetId || undefined,
      adapterId: adapterId || undefined,
      sourceIdentifier: trimmedSourceId || undefined,
      hasStableSourceLineNumbers: hasStableSourceLineNumbers ? true : undefined,
      sourceLineOffset: parsedLineOffset,
      referenceYear: parsedReferenceYear,
    };

    return { payload };
  };

  const handleSubmit = async (event: React.FormEvent) => {
    event.preventDefault();
    if (submitting) {
      return;
    }

    const validation = validateBeforeSubmit();
    if (validation.error || !validation.payload) {
      setUploadError({
        kind: 'validation',
        message: validation.error ?? 'Please correct the highlighted import settings.',
      });
      return;
    }

    setSubmitting(true);
    setUploadError(null);

    try {
      const response = await sentinelApi.importDataset(validation.payload);
      if (!isValidDatasetImportPayload(response?.data)) {
        // Do not claim success or clear form inputs when a 2xx payload cannot be validated
        setUploadError({
          kind: 'uncertain',
          message:
            'The server returned an HTTP 2xx response, but the import payload could not be validated.',
        });
        return;
      }

      // Clear file input only after a validated successful API response
      setSelectedFile(null);
      if (fileInputRef.current) {
        fileInputRef.current.value = '';
      }
      onImportSuccess(response.data);
    } catch (err: unknown) {
      // Preserve selectedFile and all entered fields; never auto-retry
      if (err instanceof ApiClientError) {
        if (err.status === 401 || err.status === 403) {
          handleAuthError(err);
        }
        const isConfirmedRejection = CONFIRMED_REJECTION_STATUSES.has(err.status);
        setUploadError({
          kind: isConfirmedRejection ? 'confirmed_rejection' : 'uncertain',
          message: err.message,
          errorCode: err.errorCode,
          status: err.status,
          retryAfterSeconds: isConfirmedRejection ? err.retryAfterSeconds : undefined,
        });
      } else {
        // Network failures with no response are uncertain because the server may have processed the upload
        setUploadError({
          kind: 'uncertain',
          message:
            err instanceof Error
              ? err.message
              : 'Network connection failed before a response was received.',
        });
      }
    } finally {
      setSubmitting(false);
    }
  };

  return (
    <ContentPanel
      title="Upload & Import Historical Dataset File"
      description="Submit a user-supplied plain-text security log file via multipart upload. The server validates UTF-8 text, size limits, and parsing rules synchronously before recording any events."
      actions={
        <button
          type="button"
          onClick={handleResetForm}
          disabled={submitting}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium text-[#94A3B8] hover:text-[#E6EDF7] bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer disabled:opacity-50"
        >
          <RotateCcw className="w-3.5 h-3.5" aria-hidden="true" />
          <span>Reset Form</span>
        </button>
      }
    >
      <form onSubmit={handleSubmit} className="space-y-5" noValidate>
        {uploadError && (
          <div
            role="alert"
            className={`rounded-md p-4 space-y-2 text-xs border ${
              uploadError.kind === 'uncertain'
                ? 'bg-[#F59E0B]/10 border-[#F59E0B]/40'
                : 'bg-[#EF4444]/10 border-[#EF4444]/40'
            }`}
          >
            <div
              className={`flex flex-wrap items-center gap-2 font-semibold ${
                uploadError.kind === 'uncertain' ? 'text-[#F59E0B]' : 'text-[#EF4444]'
              }`}
            >
              <AlertTriangle className="w-4 h-4 shrink-0" aria-hidden="true" />
              <span>
                {uploadError.kind === 'confirmed_rejection'
                  ? `Import Rejected by Server${uploadError.status ? ` (HTTP ${uploadError.status})` : ''}`
                  : uploadError.kind === 'uncertain'
                    ? `Import Outcome Uncertain${uploadError.status ? ` (HTTP ${uploadError.status})` : ''}`
                    : 'Validation Error'}
              </span>
              {uploadError.errorCode && (
                <code
                  className={`px-1.5 py-0.5 rounded bg-[#0B1220] border font-mono text-[11px] ${
                    uploadError.kind === 'uncertain'
                      ? 'border-[#F59E0B]/40 text-[#F59E0B]'
                      : 'border-[#EF4444]/40 text-[#EF4444]'
                  }`}
                >
                  {uploadError.errorCode}
                </code>
              )}
            </div>

            {uploadError.kind === 'uncertain' ? (
              <>
                <p className="text-[#E6EDF7] leading-relaxed font-medium">
                  Import outcome could not be confirmed. The server may have processed the file.
                  Refresh Import History and inspect existing records before retrying to avoid
                  duplicate submissions.
                </p>
                <p className="text-[#94A3B8] text-[11px] leading-relaxed">
                  Response detail: {uploadError.message}
                </p>
                <p className="text-[#94A3B8] text-[11px]">
                  Your file selection and metadata fields have been preserved below, and no
                  automatic retry was performed. Use the Refresh History control in Historical
                  Dataset Import History below to verify whether a batch was recorded.
                </p>
              </>
            ) : (
              <>
                <p className="text-[#E6EDF7] leading-relaxed">{uploadError.message}</p>
                {typeof uploadError.retryAfterSeconds === 'number' && (
                  <p className="text-[#F59E0B] font-mono text-[11px]">
                    Rate limit active: retry after {uploadError.retryAfterSeconds} second
                    {uploadError.retryAfterSeconds === 1 ? '' : 's'}.
                  </p>
                )}
                {uploadError.kind === 'confirmed_rejection' && (
                  <p className="text-[#94A3B8] text-[11px]">
                    No events were imported and no successful import-history record was created.
                    Your file selection and metadata fields have been preserved below.
                  </p>
                )}
              </>
            )}
          </div>
        )}

        {/* Target Dataset & Optional Adapter Selection */}
        <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs">
          <div>
            <label
              htmlFor="dataset-import-dataset-id"
              className="block font-medium text-[#E6EDF7] mb-1.5"
            >
              Target Public Dataset <span className="text-[#F59E0B]">*</span>
            </label>
            <select
              id="dataset-import-dataset-id"
              value={selectedDatasetId}
              disabled={submitting || datasets.length === 0}
              onChange={(e) => {
                onSelectedDatasetIdChange(e.target.value);
                setUploadError(null);
              }}
              className="w-full px-3 py-2 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#F59E0B] disabled:opacity-60"
            >
              {datasets.length === 0 ? (
                <option value="">No datasets available</option>
              ) : (
                datasets.map((entry) => (
                  <option key={entry.datasetId} value={entry.datasetId}>
                    {entry.datasetName} ({entry.datasetId})
                    {entry.adapterEnabled ? '' : ' — Adapter Unavailable'}
                  </option>
                ))
              )}
            </select>
            <p className="text-[11px] text-[#94A3B8] mt-1">
              Identifies the dataset catalog entry and attribution applied to imported records.
            </p>
          </div>

          <div>
            <label
              htmlFor="dataset-import-adapter-id"
              className="block font-medium text-[#E6EDF7] mb-1.5"
            >
              Log Parser Adapter <span className="text-[#94A3B8] font-normal">(Optional)</span>
            </label>
            <select
              id="dataset-import-adapter-id"
              value={adapterId}
              disabled={submitting || !activeDataset}
              onChange={(e) => {
                setAdapterId(e.target.value);
                setUploadError(null);
              }}
              className="w-full px-3 py-2 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#F59E0B] disabled:opacity-60"
            >
              <option value="">
                {activeDataset
                  ? `Use dataset default (${activeDataset.adapterId})`
                  : 'Use dataset default adapter'}
              </option>
              {activeDataset && activeDataset.adapterEnabled && (
                <option value={activeDataset.adapterId}>
                  Explicit: {activeDataset.adapterDisplayName} ({activeDataset.adapterId})
                </option>
              )}
            </select>
            <p className="text-[11px] text-[#94A3B8] mt-1">
              Optional explicit adapter override; must match the selected catalog dataset.
            </p>
          </div>
        </div>

        {/* File Picker */}
        <div className="space-y-2 text-xs">
          <label
            htmlFor="dataset-import-file"
            className="block font-medium text-[#E6EDF7]"
          >
            User-Supplied Log File <span className="text-[#F59E0B]">*</span>
          </label>
          <div className="rounded-lg border border-dashed border-[#263449] bg-[#0B1220]/70 p-4 space-y-3">
            <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-3">
              <div className="min-w-0 space-y-1">
                <p className="text-xs text-[#E6EDF7] font-medium">
                  Choose a plain-text UTF-8 log file from your local machine
                </p>
                <p className="text-[11px] text-[#94A3B8]">
                  Accepted extensions:{' '}
                  <code className="font-mono text-[#F59E0B]">{allowedExtensions.join(', ')}</code>
                  {typeof maxFileBytes === 'number' && (
                    <>
                      {' '}
                      · Max file size:{' '}
                      <code className="font-mono text-[#E6EDF7]">
                        {formatByteSize(maxFileBytes)}
                      </code>
                    </>
                  )}
                  {typeof limits?.maxRecordsPerImport === 'number' && (
                    <>
                      {' '}
                      · Max parsed records:{' '}
                      <code className="font-mono text-[#E6EDF7]">
                        {limits.maxRecordsPerImport.toLocaleString()}
                      </code>
                    </>
                  )}
                </p>
              </div>

              <div className="flex items-center gap-2 shrink-0">
                <input
                  ref={fileInputRef}
                  id="dataset-import-file"
                  type="file"
                  accept={allowedExtensions.join(',')}
                  disabled={submitting}
                  onChange={handleFileChange}
                  className="block w-full sm:w-auto text-xs text-[#94A3B8] file:mr-3 file:py-1.5 file:px-3 file:rounded-md file:border file:border-[#263449] file:bg-[#111C2E] file:text-xs file:font-medium file:text-[#E6EDF7] hover:file:bg-[#19263D] file:cursor-pointer cursor-pointer disabled:opacity-50"
                />
              </div>
            </div>

            {selectedFile && (
              <div className="pt-3 border-t border-[#263449] flex flex-wrap items-center justify-between gap-2 text-xs">
                <div className="flex items-center gap-2 min-w-0">
                  <FileText className="w-4 h-4 text-[#F59E0B] shrink-0" aria-hidden="true" />
                  <span className="font-mono text-[#E6EDF7] truncate">{selectedFile.name}</span>
                  <span className="font-mono text-[11px] text-[#94A3B8] tabular-nums shrink-0">
                    ({formatByteSize(selectedFile.size)})
                  </span>
                </div>
                <button
                  type="button"
                  disabled={submitting}
                  onClick={handleClearSelection}
                  className="text-[11px] text-[#94A3B8] hover:text-[#E6EDF7] underline cursor-pointer disabled:opacity-50"
                >
                  Clear File
                </button>
              </div>
            )}
          </div>
        </div>

        {/* Optional Source Identifier */}
        <div className="text-xs">
          <label
            htmlFor="dataset-import-source-id"
            className="block font-medium text-[#E6EDF7] mb-1.5"
          >
            Source Identifier <span className="text-[#94A3B8] font-normal">(Optional)</span>
          </label>
          <input
            id="dataset-import-source-id"
            type="text"
            maxLength={180}
            disabled={submitting}
            value={sourceIdentifier}
            onChange={(e) => {
              setSourceIdentifier(e.target.value);
              setUploadError(null);
            }}
            placeholder="e.g., loghub-openssh-2k:OpenSSH_2k.log (defaults to datasetId:filename)"
            className="w-full px-3 py-2 bg-[#0B1220] border border-[#263449] rounded-md text-xs font-mono text-[#E6EDF7] placeholder:text-[#94A3B8]/70 focus:outline-none focus:border-[#F59E0B] disabled:opacity-60"
          />
          <p className="text-[11px] text-[#94A3B8] mt-1">
            Optional provenance tag recorded on the import batch and normalized events (max 180
            characters).
          </p>
        </div>

        {/* Advanced Timestamp & Line-Number Options */}
        <div className="rounded-md border border-[#263449] bg-[#0B1220]/50">
          <button
            type="button"
            onClick={() => setShowAdvanced((prev) => !prev)}
            aria-expanded={showAdvanced}
            className="w-full px-4 py-3 flex items-center justify-between text-xs font-medium text-[#E6EDF7] hover:bg-[#19263D]/30 transition-colors cursor-pointer"
          >
            <span>Advanced Historical Timestamp &amp; Line-Number Options (Optional)</span>
            {showAdvanced ? (
              <ChevronUp className="w-4 h-4 text-[#94A3B8]" aria-hidden="true" />
            ) : (
              <ChevronDown className="w-4 h-4 text-[#94A3B8]" aria-hidden="true" />
            )}
          </button>

          {showAdvanced && (
            <div className="px-4 pb-4 pt-3 border-t border-[#263449] space-y-4 text-xs">
              <div className="grid grid-cols-1 md:grid-cols-2 gap-4">
                <div>
                  <label
                    htmlFor="dataset-import-reference-year"
                    className="block font-medium text-[#E6EDF7] mb-1.5"
                  >
                    Reference Year (1970–2100)
                  </label>
                  <input
                    id="dataset-import-reference-year"
                    type="number"
                    min={1970}
                    max={2100}
                    step={1}
                    disabled={submitting}
                    value={referenceYearInput}
                    onChange={(e) => {
                      setReferenceYearInput(e.target.value);
                      setUploadError(null);
                    }}
                    placeholder="Leave blank if year is undocumented"
                    className="w-full px-3 py-2 bg-[#0B1220] border border-[#263449] rounded-md text-xs font-mono tabular-nums text-[#E6EDF7] placeholder:text-[#94A3B8]/70 focus:outline-none focus:border-[#F59E0B] disabled:opacity-60"
                  />
                  <p className="text-[11px] text-[#94A3B8] mt-1 leading-relaxed">
                    RFC 3164 syslog lines (such as OpenSSH logs) omit the calendar year. If left
                    blank, the server preserves original timestamp strings and records an explicit{' '}
                    <code className="font-mono text-[#E6EDF7]">1970</code> placeholder year with{' '}
                    <code className="font-mono text-[#F59E0B]">timestampYearInferred=true</code>{' '}
                    instead of assuming the current year.
                  </p>
                </div>

                <div>
                  <label
                    htmlFor="dataset-import-line-offset"
                    className="block font-medium text-[#E6EDF7] mb-1.5"
                  >
                    Source Line Offset (0–10,000,000)
                  </label>
                  <input
                    id="dataset-import-line-offset"
                    type="number"
                    min={0}
                    max={10_000_000}
                    step={1}
                    disabled={submitting}
                    value={sourceLineOffsetInput}
                    onChange={(e) => {
                      setSourceLineOffsetInput(e.target.value);
                      setUploadError(null);
                    }}
                    placeholder="0"
                    className="w-full px-3 py-2 bg-[#0B1220] border border-[#263449] rounded-md text-xs font-mono tabular-nums text-[#E6EDF7] placeholder:text-[#94A3B8]/70 focus:outline-none focus:border-[#F59E0B] disabled:opacity-60"
                  />
                  <p className="text-[11px] text-[#94A3B8] mt-1 leading-relaxed">
                    0-based starting line offset if uploading a slice of a larger documented log
                    file (e.g., <code className="font-mono text-[#E6EDF7]">50</code> when line 1 of
                    the upload is line 51 of the original dataset).
                  </p>
                </div>
              </div>

              <label className="flex items-start gap-2.5 cursor-pointer select-none">
                <input
                  type="checkbox"
                  disabled={submitting}
                  checked={hasStableSourceLineNumbers}
                  onChange={(e) => setHasStableSourceLineNumbers(e.target.checked)}
                  className="mt-0.5 rounded border-[#263449] bg-[#0B1220] text-[#F59E0B] focus:ring-[#F59E0B]"
                />
                <span className="text-xs text-[#E6EDF7] leading-relaxed">
                  File has stable documented source line numbers{' '}
                  <span className="text-[#94A3B8]">
                    (enables source-line-reference deduplication mode; leave unchecked for ad-hoc
                    excerpts or re-ordered slices).
                  </span>
                </span>
              </label>
            </div>
          )}
        </div>

        {/* Submit Bar & Honest Synchronous Loading State */}
        <div className="pt-2 border-t border-[#263449] flex flex-col sm:flex-row sm:items-center justify-between gap-3">
          <div className="text-xs text-[#94A3B8]" aria-live="polite">
            {submitting ? (
              <span className="inline-flex items-center gap-2 text-[#F59E0B] font-medium">
                <Loader2 className="w-4 h-4 animate-spin shrink-0" aria-hidden="true" />
                <span>
                  Uploading, validating, and parsing dataset on server (synchronous request)...
                </span>
              </span>
            ) : (
              <span>
                Files are sent as <code className="font-mono text-[#E6EDF7]">multipart/form-data</code>{' '}
                and tagged as <strong className="text-[#F59E0B]">PUBLIC DATASET</strong> historical
                records.
              </span>
            )}
          </div>

          <button
            type="submit"
            disabled={submitting || !selectedFile || datasets.length === 0}
            className="inline-flex items-center justify-center gap-2 px-4 py-2 rounded-md text-xs font-semibold bg-[#F59E0B]/15 hover:bg-[#F59E0B]/25 border border-[#F59E0B]/50 text-[#F59E0B] transition-colors cursor-pointer disabled:opacity-50 disabled:cursor-not-allowed whitespace-nowrap"
          >
            {submitting ? (
              <>
                <Loader2 className="w-3.5 h-3.5 animate-spin" aria-hidden="true" />
                <span>Importing Dataset...</span>
              </>
            ) : (
              <>
                <Upload className="w-3.5 h-3.5" aria-hidden="true" />
                <span>Import Public Dataset</span>
              </>
            )}
          </button>
        </div>
      </form>
    </ContentPanel>
  );
}
