import type { Request } from 'express';
import { DatasetIngestionError, INGESTION_LIMITS } from './types.ts';

export interface ParsedMultipartFile {
  fieldName: string;
  fileName: string;
  contentType: string;
  buffer: Buffer;
}

export interface ParsedMultipartForm {
  fields: Record<string, string>;
  file: ParsedMultipartFile;
}

export interface MultipartUploadLimits {
  maxFileBytes: number;
  maxRequestBytes: number;
  maxFields: number;
  maxFieldValueBytes: number;
  maxHeaderBytes: number;
  maxFiles: number;
  uploadTimeoutMs: number;
  inactivityTimeoutMs: number;
}

export const DEFAULT_MULTIPART_LIMITS: MultipartUploadLimits = {
  maxFileBytes: INGESTION_LIMITS.maxFileBytes, // 2 MB strict file limit
  maxRequestBytes: INGESTION_LIMITS.maxFileBytes + 64 * 1024, // 2 MB + 64 KB multipart framing/metadata overhead
  maxFields: 16,
  maxFieldValueBytes: 8 * 1024,
  maxHeaderBytes: 4 * 1024,
  maxFiles: 1,
  uploadTimeoutMs: 15_000, // 15s total request upload deadline
  inactivityTimeoutMs: 5_000, // 5s max idle gap between incoming chunks
};

const CRLF_CRLF = Buffer.from('\r\n\r\n', 'latin1');
const HEADER_NAME_PATTERN = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;
const PARAM_NAME_PATTERN = /^[A-Za-z0-9!#$%&'*+.^_`|~-]+$/;
const STRICT_UTF8_DECODER = new TextDecoder('utf-8', { fatal: true });

function isLwsByte(byte: number | undefined): boolean {
  return byte === 0x20 || byte === 0x09; // SP or HTAB
}

function isTokenChar(ch: string): boolean {
  return /^[A-Za-z0-9!#$%&'*+.^_`|~-]$/.test(ch);
}

/**
 * Extracts and validates the multipart/form-data boundary parameter from the
 * Content-Type header, rejecting duplicate or malformed boundary declarations.
 */
function extractMultipartBoundary(contentTypeHeader: string | undefined): string | null {
  if (!contentTypeHeader || typeof contentTypeHeader !== 'string') {
    return null;
  }

  const semiIdx = contentTypeHeader.indexOf(';');
  if (semiIdx === -1) {
    return null;
  }

  const mediaType = contentTypeHeader.slice(0, semiIdx).trim().toLowerCase();
  if (mediaType !== 'multipart/form-data') {
    return null;
  }

  const params = parseHeaderParameters(contentTypeHeader.slice(semiIdx + 1), false);
  if (!params) {
    return null;
  }

  const boundary = params.get('boundary');
  if (
    !boundary ||
    boundary.length === 0 ||
    boundary.length > 200 ||
    /[\x00-\x1f\x7f]/.test(boundary)
  ) {
    return null;
  }

  return boundary;
}

/**
 * Quote-aware parameter parser for HTTP headers (Content-Type / Content-Disposition).
 * Never splits on semicolons inside quoted strings, and rejects duplicate parameters,
 * unclosed quotes, or trailing garbage after quoted values.
 */
function parseHeaderParameters(
  rawParams: string,
  throwOnError: boolean,
): Map<string, string> | null {
  const params = new Map<string, string>();
  const len = rawParams.length;
  let i = 0;

  const fail = (message: string): null => {
    if (throwOnError) {
      throw new DatasetIngestionError(message, 'INVALID_INPUT', 400);
    }
    return null;
  };

  while (i < len) {
    while (i < len && (rawParams[i] === ' ' || rawParams[i] === '\t' || rawParams[i] === ';')) {
      i += 1;
    }
    if (i >= len) break;

    const nameStart = i;
    while (i < len && rawParams[i] !== '=' && rawParams[i] !== ';') {
      i += 1;
    }
    const paramName = rawParams.slice(nameStart, i).trim().toLowerCase();
    if (!paramName || !PARAM_NAME_PATTERN.test(paramName)) {
      return fail('Malformed header parameter name in multipart upload.');
    }
    if (i >= len || rawParams[i] !== '=') {
      return fail(`Malformed header parameter "${paramName}": missing "=" value separator.`);
    }
    i += 1; // skip '='

    while (i < len && (rawParams[i] === ' ' || rawParams[i] === '\t')) {
      i += 1;
    }

    let value = '';
    if (i < len && rawParams[i] === '"') {
      i += 1; // skip opening '"'
      let closed = false;
      while (i < len) {
        const ch = rawParams[i];
        if (ch === '\\') {
          if (i + 1 >= len) {
            return fail(`Malformed quoted parameter "${paramName}": trailing escape character.`);
          }
          value += rawParams[i + 1];
          i += 2;
        } else if (ch === '"') {
          i += 1; // skip closing '"'
          closed = true;
          break;
        } else {
          value += ch;
          i += 1;
        }
      }
      if (!closed) {
        return fail(`Malformed quoted parameter "${paramName}": unclosed quote.`);
      }
      while (i < len && (rawParams[i] === ' ' || rawParams[i] === '\t')) {
        i += 1;
      }
      if (i < len && rawParams[i] !== ';') {
        return fail(`Malformed parameter "${paramName}": unexpected characters after closing quote.`);
      }
    } else {
      const valStart = i;
      while (i < len && rawParams[i] !== ';') {
        if (rawParams[i] === '"') {
          return fail(`Malformed unquoted parameter "${paramName}": unexpected quote character.`);
        }
        i += 1;
      }
      value = rawParams.slice(valStart, i).trim();
      if (value.length === 0) {
        return fail(`Malformed header parameter "${paramName}": empty unquoted value.`);
      }
      // Unquoted parameter tokens must not contain internal whitespace
      if (/\s/.test(value)) {
        return fail(`Malformed unquoted parameter "${paramName}": whitespace not permitted.`);
      }
    }

    if (params.has(paramName)) {
      return fail(`Duplicate header parameter "${paramName}" is not permitted.`);
    }
    params.set(paramName, value);

    if (i < len && rawParams[i] === ';') {
      i += 1;
    }
  }

  return params;
}

/**
 * Strictly decodes an RFC 5987 ext-value (e.g. UTF-8''encoded%20name.log).
 * Rejects unsupported charsets, malformed syntax, and invalid percent-encoding.
 */
function decodeRfc5987Filename(rawExtValue: string): string {
  const firstQuote = rawExtValue.indexOf("'");
  const secondQuote = firstQuote !== -1 ? rawExtValue.indexOf("'", firstQuote + 1) : -1;
  if (firstQuote === -1 || secondQuote === -1) {
    throw new DatasetIngestionError(
      'Malformed RFC 5987 filename* parameter: expected charset\'lang\'value format.',
      'INVALID_INPUT',
      400,
    );
  }

  const charset = rawExtValue.slice(0, firstQuote).trim().toLowerCase();
  if (charset !== 'utf-8') {
    throw new DatasetIngestionError(
      `Unsupported RFC 5987 filename* charset "${charset || '(empty)'}". Only UTF-8 is permitted.`,
      'INVALID_INPUT',
      400,
    );
  }

  const encoded = rawExtValue.slice(secondQuote + 1);
  if (!encoded) {
    throw new DatasetIngestionError(
      'Malformed RFC 5987 filename* parameter: encoded filename cannot be empty.',
      'INVALID_INPUT',
      400,
    );
  }

  // Strictly validate every percent-escape has exactly 2 hex digits
  for (let i = 0; i < encoded.length; i += 1) {
    if (encoded[i] === '%') {
      if (i + 2 >= encoded.length || !/^[0-9A-Fa-f]{2}$/.test(encoded.slice(i + 1, i + 3))) {
        throw new DatasetIngestionError(
          'Malformed RFC 5987 filename* percent-encoding.',
          'INVALID_INPUT',
          400,
        );
      }
      i += 2;
    } else if (!isTokenChar(encoded[i])) {
      throw new DatasetIngestionError(
        'Malformed RFC 5987 filename* parameter: contains disallowed unencoded character.',
        'INVALID_INPUT',
        400,
      );
    }
  }

  try {
    return decodeURIComponent(encoded);
  } catch {
    throw new DatasetIngestionError(
      'Malformed RFC 5987 filename* UTF-8 byte sequence.',
      'INVALID_INPUT',
      400,
    );
  }
}

function parseContentDisposition(headerValue: string): {
  name: string;
  fileName: string | null;
} {
  if (!headerValue || !headerValue.trim()) {
    throw new DatasetIngestionError(
      'Malformed multipart part: missing Content-Disposition header.',
      'INVALID_INPUT',
      400,
    );
  }

  const semiIdx = headerValue.indexOf(';');
  const dispositionType = (semiIdx === -1 ? headerValue : headerValue.slice(0, semiIdx))
    .trim()
    .toLowerCase();

  if (dispositionType !== 'form-data') {
    throw new DatasetIngestionError(
      `Malformed multipart part: Content-Disposition must be "form-data", got "${dispositionType || '(empty)'}".`,
      'INVALID_INPUT',
      400,
    );
  }

  const paramSection = semiIdx === -1 ? '' : headerValue.slice(semiIdx + 1);
  const params = parseHeaderParameters(paramSection, true)!;

  const name = params.get('name');
  if (!name || name.trim().length === 0) {
    throw new DatasetIngestionError(
      'Malformed multipart/form-data part: missing Content-Disposition field name.',
      'INVALID_INPUT',
      400,
    );
  }

  const hasExtFilename = params.has('filename*');
  const hasPlainFilename = params.has('filename');

  let fileName: string | null = null;
  if (hasExtFilename) {
    fileName = decodeRfc5987Filename(params.get('filename*')!);
    // When both filename and filename* are sent (RFC 6266 fallback), ensure the fallback
    // cannot smuggle path traversal or control bytes unnoticed.
    if (hasPlainFilename) {
      const plain = params.get('filename')!;
      if (
        plain.includes('..') ||
        plain.includes('/') ||
        plain.includes('\\') ||
        /[\x00-\x1f\x7f]/.test(plain)
      ) {
        throw new DatasetIngestionError(
          'Source file name must be a plain file name without path separators or traversal segments.',
          'PATH_TRAVERSAL_REJECTED',
          400,
        );
      }
    }
  } else if (hasPlainFilename) {
    fileName = params.get('filename')!;
  }

  return { name, fileName };
}

/**
 * Checks whether a candidate `--<boundary>` position in `body` is a valid RFC 2046
 * delimiter (followed by optional LWS + CRLF for a part start, or `--` + optional LWS +
 * EOF/CRLF for the closing delimiter). Returns null when the bytes are merely boundary-like
 * text inside part content.
 */
function inspectBoundaryAt(
  body: Buffer,
  boundaryStart: number,
  boundaryMarkerLen: number,
): { isClosing: boolean; nextPartStart: number } | null {
  const after = boundaryStart + boundaryMarkerLen;
  if (after >= body.byteLength) {
    // Truncated immediately after --<boundary> (missing both -- and CRLF)
    return null;
  }

  // Closing delimiter: --<boundary>-- followed by optional LWS and EOF or CRLF/LF (epilogue)
  if (after + 1 < body.byteLength && body[after] === 0x2d && body[after + 1] === 0x2d) {
    let pos = after + 2;
    while (pos < body.byteLength && isLwsByte(body[pos])) {
      pos += 1;
    }
    if (
      pos === body.byteLength ||
      (pos + 1 < body.byteLength && body[pos] === 0x0d && body[pos + 1] === 0x0a) ||
      body[pos] === 0x0a
    ) {
      return { isClosing: true, nextPartStart: pos };
    }
    return null;
  }

  // Next-part delimiter: --<boundary> followed by optional LWS and CRLF
  let pos = after;
  while (pos < body.byteLength && isLwsByte(body[pos])) {
    pos += 1;
  }
  if (pos + 1 < body.byteLength && body[pos] === 0x0d && body[pos + 1] === 0x0a) {
    return { isClosing: false, nextPartStart: pos + 2 };
  }

  return null;
}

/**
 * Finds the next valid RFC 2046 boundary delimiter (`\r\n--<boundary>` with a valid
 * CRLF or `--` suffix) starting from `searchFrom`, safely skipping over boundary-like
 * text appearing inside uploaded file content.
 */
function findNextPartDelimiter(
  body: Buffer,
  searchFrom: number,
  crlfBoundaryMarker: Buffer,
): { partEnd: number; isClosing: boolean; nextPartStart: number } | null {
  let pos = searchFrom;
  while (pos < body.byteLength) {
    const idx = body.indexOf(crlfBoundaryMarker, pos);
    if (idx === -1) {
      return null;
    }
    const boundaryStart = idx + 2; // skip leading \r\n
    const inspected = inspectBoundaryAt(body, boundaryStart, crlfBoundaryMarker.byteLength - 2);
    if (inspected) {
      return {
        partEnd: idx,
        isClosing: inspected.isClosing,
        nextPartStart: inspected.nextPartStart,
      };
    }
    // Boundary-like text inside content (not a valid delimiter) — keep scanning
    pos = idx + 1;
  }
  return null;
}

/**
 * Reads an incoming Express request body into memory while strictly enforcing
 * byte-count limits, total upload timeout, and inactivity timeout BEFORE memory
 * exhaustion or slow-upload slot exhaustion can occur. Never writes to disk.
 */
function readBoundedRequestBody(
  req: Request,
  limits: MultipartUploadLimits,
): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const contentLengthHeader = req.headers['content-length'];
    if (typeof contentLengthHeader === 'string') {
      const declaredLength = Number.parseInt(contentLengthHeader, 10);
      if (Number.isFinite(declaredLength) && declaredLength > limits.maxRequestBytes) {
        // Pause immediately rather than draining an unbounded body
        req.pause();
        reject(
          new DatasetIngestionError(
            `Uploaded payload exceeds the strict maximum limit of ${INGESTION_LIMITS.maxFileBytes} bytes (2 MB).`,
            'FILE_TOO_LARGE',
            413,
          ),
        );
        return;
      }
    }

    const chunks: Buffer[] = [];
    let totalBytes = 0;
    let settled = false;
    let uploadTimer: ReturnType<typeof setTimeout> | null = null;
    let inactivityTimer: ReturnType<typeof setTimeout> | null = null;

    const cleanup = () => {
      if (uploadTimer) {
        clearTimeout(uploadTimer);
        uploadTimer = null;
      }
      if (inactivityTimer) {
        clearTimeout(inactivityTimer);
        inactivityTimer = null;
      }
      req.removeListener('data', onData);
      req.removeListener('end', onEnd);
      req.removeListener('error', onError);
      req.removeListener('aborted', onAborted);
      req.removeListener('close', onClose);
    };

    const fail = (err: Error, pauseStream: boolean) => {
      if (settled) return;
      settled = true;
      chunks.length = 0;
      cleanup();
      if (pauseStream) {
        req.pause();
      }
      reject(err);
    };

    const resetInactivityTimer = () => {
      if (inactivityTimer) {
        clearTimeout(inactivityTimer);
      }
      inactivityTimer = setTimeout(() => {
        fail(
          new DatasetIngestionError(
            'Dataset upload timed out due to inactivity before completing.',
            'UPLOAD_TIMEOUT',
            408,
          ),
          true,
        );
      }, limits.inactivityTimeoutMs);
      inactivityTimer.unref?.();
    };

    uploadTimer = setTimeout(() => {
      fail(
        new DatasetIngestionError(
          'Dataset upload exceeded maximum allowed upload duration.',
          'UPLOAD_TIMEOUT',
          408,
        ),
        true,
      );
    }, limits.uploadTimeoutMs);
    uploadTimer.unref?.();

    resetInactivityTimer();

    const onData = (chunk: Buffer | string) => {
      if (settled) return;
      resetInactivityTimer();
      const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk);
      totalBytes += buf.byteLength;
      if (totalBytes > limits.maxRequestBytes) {
        fail(
          new DatasetIngestionError(
            `Uploaded payload exceeds the strict maximum limit of ${INGESTION_LIMITS.maxFileBytes} bytes (2 MB).`,
            'FILE_TOO_LARGE',
            413,
          ),
          true,
        );
        return;
      }
      chunks.push(buf);
    };

    const onEnd = () => {
      if (settled) return;
      settled = true;
      cleanup();
      const result = Buffer.concat(chunks, totalBytes);
      chunks.length = 0;
      resolve(result);
    };

    const onError = () => {
      fail(
        new DatasetIngestionError(
          'Failed to read multipart upload request stream.',
          'INVALID_INPUT',
          400,
        ),
        true,
      );
    };

    const onAborted = () => {
      fail(
        new DatasetIngestionError(
          'Upload request stream was aborted before completion.',
          'INVALID_INPUT',
          400,
        ),
        true,
      );
    };

    const onClose = () => {
      if (!settled && !req.complete) {
        fail(
          new DatasetIngestionError(
            'Upload connection closed before request body completed.',
            'INVALID_INPUT',
            400,
          ),
          true,
        );
      }
    };

    req.on('data', onData);
    req.on('end', onEnd);
    req.on('error', onError);
    req.on('aborted', onAborted);
    req.on('close', onClose);
  });
}

/**
 * Binary-safe, memory-only RFC 7578 / RFC 2046 multipart/form-data parser tailored
 * for public security dataset uploads.
 *
 * Security guarantees:
 * - Never writes uploaded bytes to disk or public directories.
 * - Enforces hard streaming size caps (2 MB file / 2 MB + 64 KB request), total upload
 *   timeout, and inactivity timeout before exhausting memory or concurrency slots.
 * - Requires an explicit closing `--<boundary>--` delimiter and skips boundary-like
 *   text inside file payloads safely.
 * - Rejects duplicate metadata fields and stores fields in a null-prototype object so
 *   `__proto__`, `constructor`, and `prototype` cannot bypass allowlists.
 * - Validates strict `form-data` Content-Disposition headers and RFC 5987 `filename*`
 *   encoding while preserving raw filenames for path-traversal and extension guards.
 */
export async function parseMultipartDatasetUpload(
  req: Request,
  overrides?: Partial<MultipartUploadLimits>,
): Promise<ParsedMultipartForm> {
  const limits: MultipartUploadLimits = {
    ...DEFAULT_MULTIPART_LIMITS,
    ...overrides,
  };

  const boundary = extractMultipartBoundary(req.headers['content-type']);
  if (!boundary) {
    throw new DatasetIngestionError(
      'Request must use Content-Type: multipart/form-data with a valid boundary.',
      'INVALID_INPUT',
      400,
    );
  }

  const body = await readBoundedRequestBody(req, limits);
  if (body.byteLength === 0) {
    throw new DatasetIngestionError(
      'Multipart upload request body cannot be empty.',
      'INVALID_INPUT',
      400,
    );
  }

  const boundaryMarker = Buffer.from(`--${boundary}`, 'latin1');
  const crlfBoundaryMarker = Buffer.from(`\r\n--${boundary}`, 'latin1');

  // Locate a valid opening delimiter either at byte 0 or after an RFC 2046 preamble CRLF
  let partStart = -1;
  let sawClosingDelimiter = false;

  if (
    body.byteLength >= boundaryMarker.byteLength &&
    body.subarray(0, boundaryMarker.byteLength).equals(boundaryMarker)
  ) {
    const opening = inspectBoundaryAt(body, 0, boundaryMarker.byteLength);
    if (!opening) {
      throw new DatasetIngestionError(
        'Malformed multipart/form-data payload: invalid opening boundary delimiter.',
        'INVALID_INPUT',
        400,
      );
    }
    if (opening.isClosing) {
      sawClosingDelimiter = true;
    } else {
      partStart = opening.nextPartStart;
    }
  } else {
    const firstDelim = findNextPartDelimiter(body, 0, crlfBoundaryMarker);
    if (!firstDelim) {
      throw new DatasetIngestionError(
        'Malformed multipart/form-data payload: opening boundary not found.',
        'INVALID_INPUT',
        400,
      );
    }
    if (firstDelim.isClosing) {
      sawClosingDelimiter = true;
    } else {
      partStart = firstDelim.nextPartStart;
    }
  }

  const fields: Record<string, string> = Object.create(null);
  const seenFieldNames = new Set<string>();
  let fieldCount = 0;
  let uploadedFile: ParsedMultipartFile | null = null;
  let fileCount = 0;

  while (partStart !== -1 && !sawClosingDelimiter) {
    const nextDelim = findNextPartDelimiter(body, partStart, crlfBoundaryMarker);
    if (!nextDelim) {
      throw new DatasetIngestionError(
        'Malformed multipart/form-data payload: missing closing boundary delimiter.',
        'INVALID_INPUT',
        400,
      );
    }

    const partBuf = body.subarray(partStart, nextDelim.partEnd);
    const headerEnd = partBuf.indexOf(CRLF_CRLF);
    if (headerEnd === -1) {
      throw new DatasetIngestionError(
        'Malformed multipart/form-data part: missing header separator.',
        'INVALID_INPUT',
        400,
      );
    }
    if (headerEnd > limits.maxHeaderBytes) {
      throw new DatasetIngestionError(
        'Multipart part headers exceed safety limit.',
        'INVALID_INPUT',
        400,
      );
    }

    let rawHeaders: string;
    try {
      rawHeaders = STRICT_UTF8_DECODER.decode(partBuf.subarray(0, headerEnd));
    } catch {
      throw new DatasetIngestionError(
        'Malformed multipart/form-data part: headers are not valid UTF-8.',
        'INVALID_UTF8',
        400,
      );
    }

    const partData = partBuf.subarray(headerEnd + 4);

    let dispositionHeader: string | null = null;
    let partContentType: string | null = null;

    for (const line of rawHeaders.split('\r\n')) {
      if (!line) continue;
      if (line[0] === ' ' || line[0] === '\t') {
        throw new DatasetIngestionError(
          'Malformed multipart/form-data part: folded headers are not supported.',
          'INVALID_INPUT',
          400,
        );
      }
      const colonIdx = line.indexOf(':');
      if (colonIdx <= 0) {
        throw new DatasetIngestionError(
          'Malformed multipart/form-data part: invalid header line.',
          'INVALID_INPUT',
          400,
        );
      }
      const key = line.slice(0, colonIdx).trim().toLowerCase();
      if (!HEADER_NAME_PATTERN.test(key)) {
        throw new DatasetIngestionError(
          'Malformed multipart/form-data part: invalid header name.',
          'INVALID_INPUT',
          400,
        );
      }
      const value = line.slice(colonIdx + 1).trim();
      if (key === 'content-disposition') {
        if (dispositionHeader !== null) {
          throw new DatasetIngestionError(
            'Malformed multipart/form-data part: duplicate Content-Disposition header.',
            'INVALID_INPUT',
            400,
          );
        }
        dispositionHeader = value;
      } else if (key === 'content-type') {
        if (partContentType !== null) {
          throw new DatasetIngestionError(
            'Malformed multipart/form-data part: duplicate Content-Type header.',
            'INVALID_INPUT',
            400,
          );
        }
        partContentType = value;
      }
    }

    if (dispositionHeader === null) {
      throw new DatasetIngestionError(
        'Malformed multipart/form-data part: missing Content-Disposition header.',
        'INVALID_INPUT',
        400,
      );
    }

    const { name, fileName } = parseContentDisposition(dispositionHeader);

    if (fileName !== null) {
      fileCount += 1;
      if (fileCount > limits.maxFiles) {
        throw new DatasetIngestionError(
          `Only ${limits.maxFiles} file may be uploaded per dataset import request.`,
          'INVALID_INPUT',
          400,
        );
      }
      if (partData.byteLength > limits.maxFileBytes) {
        throw new DatasetIngestionError(
          `Dataset file (${partData.byteLength} bytes) exceeds strict maximum limit of ${limits.maxFileBytes} bytes (2 MB).`,
          'FILE_TOO_LARGE',
          413,
        );
      }
      uploadedFile = {
        fieldName: name,
        fileName,
        contentType: partContentType ?? 'application/octet-stream',
        buffer: Buffer.from(partData),
      };
    } else {
      fieldCount += 1;
      if (fieldCount > limits.maxFields) {
        throw new DatasetIngestionError(
          `Multipart request exceeds maximum of ${limits.maxFields} metadata fields.`,
          'INVALID_INPUT',
          400,
        );
      }
      if (partData.byteLength > limits.maxFieldValueBytes) {
        throw new DatasetIngestionError(
          `Metadata field "${name}" exceeds maximum allowed length.`,
          'INVALID_INPUT',
          400,
        );
      }
      if (seenFieldNames.has(name)) {
        throw new DatasetIngestionError(
          `Duplicate multipart metadata field "${name}" is not permitted.`,
          'INVALID_INPUT',
          400,
        );
      }
      let decodedFieldValue: string;
      try {
        decodedFieldValue = STRICT_UTF8_DECODER.decode(partData).trim();
      } catch {
        throw new DatasetIngestionError(
          `Metadata field "${name}" contains invalid UTF-8 bytes.`,
          'INVALID_UTF8',
          400,
        );
      }
      seenFieldNames.add(name);
      fields[name] = decodedFieldValue;
    }

    if (nextDelim.isClosing) {
      sawClosingDelimiter = true;
      partStart = -1;
    } else {
      partStart = nextDelim.nextPartStart;
    }
  }

  if (!sawClosingDelimiter) {
    throw new DatasetIngestionError(
      'Malformed multipart/form-data payload: missing closing boundary delimiter.',
      'INVALID_INPUT',
      400,
    );
  }

  if (!uploadedFile) {
    throw new DatasetIngestionError(
      'No dataset log file was uploaded. Include a multipart file field (e.g. "file").',
      'INVALID_INPUT',
      400,
    );
  }

  return {
    fields,
    file: uploadedFile,
  };
}
