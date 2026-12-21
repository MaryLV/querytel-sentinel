import type {
  Analyst,
  DatasetCatalogEntry,
  DatasetImportRecord,
  SecurityEvent,
} from '../../src/shared/types/security.ts';

export const INGESTION_LIMITS = {
  maxFileBytes: 2 * 1024 * 1024, // 2 MB strict upper bound per import
  maxRecordsPerImport: 5_000, // 5,000 parsed security events per import
  maxLineLength: 2_048, // 2,048 characters per raw log line
  maxRawExcerptLength: 512, // 512 characters stored per event excerpt
  maxTotalStoredEvents: 10_000, // Global in-memory event safety ceiling
  allowedExtensions: ['.log', '.txt'] as const,
} as const;

export type IngestionErrorCode =
  | 'INVALID_INPUT'
  | 'UNSUPPORTED_ADAPTER'
  | 'UNSUPPORTED_EXTENSION'
  | 'PATH_TRAVERSAL_REJECTED'
  | 'FILE_TOO_LARGE'
  | 'BINARY_CONTENT_REJECTED'
  | 'INVALID_UTF8'
  | 'RECORD_LIMIT_EXCEEDED'
  | 'STORAGE_LIMIT_EXCEEDED'
  | 'INVALID_REFERENCE_YEAR'
  | 'INVALID_LINE_OFFSET'
  | 'UPLOAD_TIMEOUT'
  | 'UNAUTHORIZED_ACTOR';

export class DatasetIngestionError extends Error {
  public readonly statusCode: number;
  public readonly errorCode: IngestionErrorCode;

  constructor(message: string, errorCode: IngestionErrorCode, statusCode = 400) {
    super(message);
    this.name = 'DatasetIngestionError';
    this.errorCode = errorCode;
    this.statusCode = statusCode;
  }
}

export interface RawIngestionInput {
  importId: string;
  importedAt: string;
  datasetId: string;
  datasetName: string;
  sourceIdentifier: string;
  sourceFileName: string;
  attribution: string;
  normalizedText: string;
  /**
   * Set to true only when line numbers correspond to a known stable source file
   * (e.g. a documented dataset file with known starting `sourceLineOffset`).
   */
  hasStableSourceLineNumbers: boolean;
  /**
   * 0-based line offset in the original source file (e.g. 50 if line 1 of this
   * slice is line 51 of the original file). Defaults to 0.
   */
  sourceLineOffset: number;
  /**
   * Optional explicit calendar year for yearless RFC 3164 syslog timestamps.
   * Never defaults to current year; when omitted, an explicit epoch placeholder
   * year (1970) is used with timestampYearInferred=true.
   */
  referenceYear?: number;
}

export interface ParsedBatchResult {
  events: SecurityEvent[];
  totalLinesRead: number;
  parsedEventsCount: number;
  malformedLinesSkipped: number;
  ignoredNoiseLines: number;
  timestampYearInferredCount: number;
  referenceYearUsed: number | null;
  timeSpanStart: string | null;
  timeSpanEnd: string | null;
  warnings: string[];
}

/**
 * Replaceable log source adapter contract.
 * Implemented by OpenSshLogAdapter for PUBLIC_DATASET logs now, and designed
 * so future adapters (e.g., Linux syslog or LOCAL_TELEMETRY Wazuh alerts)
 * plug in cleanly without duplicating detection or repository layers.
 */
export interface ISecurityLogAdapter {
  readonly adapterId: string;
  readonly displayName: string;
  readonly targetOrigin: 'PUBLIC_DATASET' | 'LOCAL_TELEMETRY';
  readonly isHistoricalSource: boolean;
  readonly supportedExtensions: readonly string[];
  parseBatch(input: RawIngestionInput): ParsedBatchResult;
}

export interface DatasetImportRequest {
  adapterId: string;
  datasetId?: string;
  datasetName?: string;
  sourceIdentifier?: string;
  sourceFileName: string;
  content: Buffer | Uint8Array | string;
  hasStableSourceLineNumbers?: boolean;
  sourceLineOffset?: number;
  referenceYear?: number;
  attribution?: string;
  licenseNotice?: string;
  actorAnalyst?: Analyst;
}

export interface DatasetImportResult {
  importRecord: DatasetImportRecord;
  importedEvents: SecurityEvent[];
  idempotentDuplicate: boolean;
}

export const LOGHUB_OPENSSH_ATTRIBUTION =
  'Loghub OpenSSH Dataset (https://github.com/logpai/loghub). Citation: Jieming Zhu, Shilin He, Pinjia He, Jinyang Liu, Michael R. Lyu, "Loghub: A Large Collection of System Log Datasets for AI-driven Log Analytics," IEEE ISSRE 2023.';

export const LOGHUB_OPENSSH_LICENSE_NOTICE =
  'Loghub datasets are freely available for research and academic work with mandatory repository attribution and paper citation; they do not carry a standard permissive commercial redistribution license. Querytel Sentinel therefore does not bundle OpenSSH_2k.log and requires analysts to supply their own downloaded copy.';

export const PUBLIC_DATASET_CATALOG: readonly DatasetCatalogEntry[] = [
  {
    datasetId: 'loghub-openssh-2k',
    datasetName: 'Loghub OpenSSH Server Logs',
    adapterId: 'loghub_openssh',
    origin: 'PUBLIC_DATASET',
    sourceUrl: 'https://github.com/logpai/loghub',
    licenseSummary: 'Research & academic use with attribution/citation (non-redistributed)',
    redistributionNote: LOGHUB_OPENSSH_LICENSE_NOTICE,
    attribution: LOGHUB_OPENSSH_ATTRIBUTION,
    requiresUserSuppliedFile: true,
    supportedExtensions: ['.log', '.txt'],
    isHistorical: true,
  },
];
