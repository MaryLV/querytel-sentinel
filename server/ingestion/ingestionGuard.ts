import crypto from 'crypto';
import path from 'path';
import {
  DatasetIngestionError,
  INGESTION_LIMITS,
} from './types.ts';

interface BinarySignature {
  label: string;
  offset: number;
  bytes: number[];
}

const BINARY_SIGNATURES: readonly BinarySignature[] = [
  { label: 'ELF executable', offset: 0, bytes: [0x7f, 0x45, 0x4c, 0x46] },
  { label: 'Windows PE/MZ executable', offset: 0, bytes: [0x4d, 0x5a] },
  { label: 'ZIP/Office archive', offset: 0, bytes: [0x50, 0x4b, 0x03, 0x04] },
  { label: 'ZIP empty archive', offset: 0, bytes: [0x50, 0x4b, 0x05, 0x06] },
  { label: 'GZIP archive', offset: 0, bytes: [0x1f, 0x8b] },
  { label: 'BZIP2 archive', offset: 0, bytes: [0x42, 0x5a, 0x68] },
  { label: 'XZ archive', offset: 0, bytes: [0xfd, 0x37, 0x7a, 0x58, 0x5a, 0x00] },
  { label: '7-Zip archive', offset: 0, bytes: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c] },
  { label: 'PDF document', offset: 0, bytes: [0x25, 0x50, 0x44, 0x46, 0x2d] },
  { label: 'PNG image', offset: 0, bytes: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] },
  { label: 'JPEG image', offset: 0, bytes: [0xff, 0xd8, 0xff] },
  { label: 'GIF image', offset: 0, bytes: [0x47, 0x49, 0x46, 0x38] },
  { label: 'WebAssembly binary', offset: 0, bytes: [0x00, 0x61, 0x73, 0x6d] },
  { label: 'Mach-O 32-bit binary', offset: 0, bytes: [0xfe, 0xed, 0xfa, 0xce] },
  { label: 'Mach-O 64-bit binary', offset: 0, bytes: [0xfe, 0xed, 0xfa, 0xcf] },
  { label: 'Mach-O 64-bit LE binary', offset: 0, bytes: [0xcf, 0xfa, 0xed, 0xfe] },
  { label: 'SQLite database', offset: 0, bytes: [0x53, 0x51, 0x4c, 0x69, 0x74, 0x65, 0x20, 0x66] },
  { label: 'UTF-16 LE BOM', offset: 0, bytes: [0xff, 0xfe] },
  { label: 'UTF-16 BE BOM', offset: 0, bytes: [0xfe, 0xff] },
];

export interface ValidatedIngestionPayload {
  safeFileName: string;
  normalizedText: string;
  byteLength: number;
  fileSha256: string;
  sourceLineOffset: number;
  referenceYear?: number;
}

export function computeSha256(value: string | Buffer | Uint8Array): string {
  return crypto.createHash('sha256').update(value).digest('hex');
}

/**
 * Validates and sanitizes a user-supplied file name. Rejects path traversal,
 * directory separators, control characters, and unsupported extensions.
 */
export function validateSafeFileName(
  rawFileName: string,
  allowedExtensions: readonly string[] = INGESTION_LIMITS.allowedExtensions,
): string {
  if (typeof rawFileName !== 'string' || !rawFileName.trim()) {
    throw new DatasetIngestionError(
      'A valid source file name is required.',
      'INVALID_INPUT',
      400,
    );
  }

  const trimmed = rawFileName.trim();
  if (trimmed.length > 180) {
    throw new DatasetIngestionError(
      'Source file name exceeds maximum length of 180 characters.',
      'INVALID_INPUT',
      400,
    );
  }

  // Strictly block path traversal, directory separators, and NUL/control bytes
  if (
    trimmed.includes('..') ||
    trimmed.includes('/') ||
    trimmed.includes('\\') ||
    /[\x00-\x1f\x7f]/.test(trimmed)
  ) {
    throw new DatasetIngestionError(
      'Source file name must be a plain file name without path separators or traversal segments.',
      'PATH_TRAVERSAL_REJECTED',
      400,
    );
  }

  const baseName = path.basename(trimmed);
  if (baseName !== trimmed) {
    throw new DatasetIngestionError(
      'Source file name failed path normalization validation.',
      'PATH_TRAVERSAL_REJECTED',
      400,
    );
  }

  const ext = path.extname(baseName).toLowerCase();
  const normalizedAllowed = allowedExtensions.map((e) => e.toLowerCase());
  if (!ext || !normalizedAllowed.includes(ext)) {
    throw new DatasetIngestionError(
      `Unsupported file type "${ext || '(none)'}". Allowed extensions: ${normalizedAllowed.join(', ')}.`,
      'UNSUPPORTED_EXTENSION',
      400,
    );
  }

  return baseName;
}

/**
 * Inspects leading bytes and full byte stream for binary magic headers or NUL bytes.
 */
export function detectBinaryContent(bytes: Uint8Array): string | null {
  for (const sig of BINARY_SIGNATURES) {
    if (bytes.length >= sig.offset + sig.bytes.length) {
      let matched = true;
      for (let i = 0; i < sig.bytes.length; i++) {
        if (bytes[sig.offset + i] !== sig.bytes[i]) {
          matched = false;
          break;
        }
      }
      if (matched) {
        return sig.label;
      }
    }
  }

  // Scan full payload for NUL bytes or excessive non-printable control bytes
  let suspiciousControlCount = 0;
  for (let i = 0; i < bytes.length; i++) {
    const b = bytes[i];
    if (b === 0x00) {
      return 'NUL byte stream (binary content)';
    }
    if ((b < 0x09) || (b > 0x0d && b < 0x20 && b !== 0x1b)) {
      suspiciousControlCount += 1;
    }
  }

  if (bytes.length > 0 && suspiciousControlCount / bytes.length > 0.05) {
    return 'high concentration of non-text binary control bytes';
  }

  return null;
}

/**
 * Strips unsafe ASCII control characters from a single log line while preserving
 * printable text and collapsing tabs to single spaces.
 */
export function sanitizeLogLineText(rawLine: string): string {
  return rawLine
    .replace(/\t/g, ' ')
    .replace(/[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]/g, '')
    .trim();
}

/**
 * Produces a bounded, sanitized excerpt capped at INGESTION_LIMITS.maxRawExcerptLength (512 chars).
 */
export function buildSafeRawExcerpt(
  rawOrSanitizedLine: string,
  maxLength: number = INGESTION_LIMITS.maxRawExcerptLength,
): string {
  const sanitizedLine = sanitizeLogLineText(rawOrSanitizedLine);
  if (sanitizedLine.length <= maxLength) {
    return sanitizedLine;
  }
  const suffix = '...[truncated]';
  return `${sanitizedLine.slice(0, Math.max(0, maxLength - suffix.length))}${suffix}`;
}

/**
 * Full security validation gate for incoming public dataset payloads.
 * Enforces strict size limits (2 MB), extension allowlist, binary rejection,
 * strict UTF-8 decoding, line-ending normalization, and parameter bounds.
 */
export function validateIngestionPayload(params: {
  adapterId: string;
  datasetId: string;
  sourceFileName: string;
  content: Buffer | Uint8Array | string;
  allowedExtensions?: readonly string[];
  sourceLineOffset?: number;
  referenceYear?: number;
}): ValidatedIngestionPayload {
  const safeFileName = validateSafeFileName(
    params.sourceFileName,
    params.allowedExtensions ?? INGESTION_LIMITS.allowedExtensions,
  );

  const sourceLineOffset = params.sourceLineOffset ?? 0;
  if (
    !Number.isInteger(sourceLineOffset) ||
    sourceLineOffset < 0 ||
    sourceLineOffset > 10_000_000
  ) {
    throw new DatasetIngestionError(
      'sourceLineOffset must be a non-negative integer.',
      'INVALID_LINE_OFFSET',
      400,
    );
  }

  let referenceYear: number | undefined;
  if (params.referenceYear !== undefined) {
    if (
      !Number.isInteger(params.referenceYear) ||
      params.referenceYear < 1970 ||
      params.referenceYear > 2100
    ) {
      throw new DatasetIngestionError(
        'referenceYear must be an integer between 1970 and 2100.',
        'INVALID_REFERENCE_YEAR',
        400,
      );
    }
    referenceYear = params.referenceYear;
  }

  let bytes: Uint8Array;
  if (typeof params.content === 'string') {
    // Reject lone UTF-16 surrogates in JS strings
    if (/[\uD800-\uDBFF](?![\uDC00-\uDFFF])|(?:^|[^\uD800-\uDBFF])[\uDC00-\uDFFF]/.test(params.content)) {
      throw new DatasetIngestionError(
        'Input text contains invalid Unicode surrogate sequences.',
        'INVALID_UTF8',
        400,
      );
    }
    bytes = Buffer.from(params.content, 'utf8');
  } else if (params.content instanceof Uint8Array) {
    bytes = params.content;
  } else {
    throw new DatasetIngestionError(
      'Dataset content must be provided as a UTF-8 string or byte buffer.',
      'INVALID_INPUT',
      400,
    );
  }

  if (bytes.byteLength === 0) {
    throw new DatasetIngestionError(
      'Dataset content cannot be empty.',
      'INVALID_INPUT',
      400,
    );
  }

  if (bytes.byteLength > INGESTION_LIMITS.maxFileBytes) {
    throw new DatasetIngestionError(
      `Dataset payload (${bytes.byteLength} bytes) exceeds strict maximum limit of ${INGESTION_LIMITS.maxFileBytes} bytes (2 MB).`,
      'FILE_TOO_LARGE',
      413,
    );
  }

  const binaryReason = detectBinaryContent(bytes);
  if (binaryReason) {
    throw new DatasetIngestionError(
      `Binary or non-text file rejected: detected ${binaryReason}. Only plain UTF-8 text logs are permitted.`,
      'BINARY_CONTENT_REJECTED',
      400,
    );
  }

  let decoded: string;
  try {
    const decoder = new TextDecoder('utf-8', { fatal: true });
    decoded = decoder.decode(bytes);
  } catch {
    throw new DatasetIngestionError(
      'Dataset payload is not valid UTF-8 text and was rejected.',
      'INVALID_UTF8',
      400,
    );
  }

  // Strip optional UTF-8 BOM and normalize CRLF/CR line endings to LF
  const strippedBom = decoded.startsWith('\uFEFF') ? decoded.slice(1) : decoded;
  const normalizedText = strippedBom.replace(/\r\n/g, '\n').replace(/\r/g, '\n');

  if (!normalizedText.trim()) {
    throw new DatasetIngestionError(
      'Dataset payload contains only whitespace and no log records.',
      'INVALID_INPUT',
      400,
    );
  }

  const fileSha256 = computeSha256(
    `${params.adapterId}\n${params.datasetId}\n${normalizedText}`,
  );

  return {
    safeFileName,
    normalizedText,
    byteLength: bytes.byteLength,
    fileSha256,
    sourceLineOffset,
    referenceYear,
  };
}
