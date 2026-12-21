import dns from 'node:dns';
import http from 'node:http';
import https from 'node:https';
import type { SandboxInspectionPolicy } from './urlValidator.ts';
import {
  classifyIpAddress,
  getSandboxInspectionPolicy,
  isDomainAllowedByPolicy,
  redactSensitiveQueryParams,
  redactUrlsInText,
  validateAndNormalizeSandboxUrl,
} from './urlValidator.ts';

export interface DnsResolvedAddress {
  address: string;
  family: 4 | 6;
}

export type DnsLookupFn = (hostname: string) => Promise<DnsResolvedAddress[]>;

export interface SafeHttpHop {
  hopIndex: number;
  url: string;
  hostname: string;
  resolvedIp: string;
  statusCode: number;
  locationHeader?: string;
}

export interface LowLevelHttpRequestParams {
  url: URL;
  pinnedIp: string;
  pinnedFamily: 4 | 6;
  connectTimeoutMs: number;
  remainingTimeoutMs: number;
  maxResponseBytes: number;
  headers: Record<string, string>;
}

export interface LowLevelHttpResponse {
  statusCode: number;
  headers: Record<string, string>;
  bodyText: string;
  bytesRead: number;
  contentType: string;
  binarySkipped: boolean;
}

export type SafeHttpTransportFn = (
  params: LowLevelHttpRequestParams,
) => Promise<LowLevelHttpResponse>;

export interface SafeInspectionResult {
  outcome:
    | 'fetched'
    | 'policy_disabled'
    | 'policy_domain_blocked'
    | 'ssrf_blocked'
    | 'dns_rebinding_blocked'
    | 'redirect_blocked'
    | 'redirect_limit_exceeded'
    | 'timeout'
    | 'size_limit_exceeded'
    | 'binary_blocked'
    | 'network_error';
  finalUrl: string;
  resolvedIps: string[];
  pinnedIp: string | null;
  statusCode: number | null;
  contentType: string | null;
  headers: Record<string, string>;
  bodyText: string;
  bytesRead: number;
  redirectChain: SafeHttpHop[];
  reason: string;
  durationMs: number;
}

const TEXTUAL_MIME_PREFIXES = [
  'text/',
  'application/xhtml+xml',
  'application/xml',
  'application/json',
];

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

export class SafeHttpError extends Error {
  constructor(
    public readonly code:
      | 'TIMEOUT'
      | 'SIZE_LIMIT_EXCEEDED'
      | 'BINARY_BLOCKED'
      | 'NETWORK_ERROR',
    message: string,
  ) {
    super(message);
    this.name = 'SafeHttpError';
  }
}

export const defaultDnsLookup: DnsLookupFn = async (hostname: string) => {
  const results = await dns.promises.lookup(hostname, { all: true, verbatim: true });
  return results.map((entry) => ({
    address: entry.address,
    family: entry.family === 6 ? 6 : 4,
  }));
};

async function runWithDnsTimeout<T>(
  operation: () => Promise<T>,
  timeoutMs: number,
  label: string,
): Promise<T> {
  const boundedMs = Math.max(25, Math.floor(timeoutMs));
  let timer: ReturnType<typeof setTimeout> | null = null;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(
        `DNS ${label} timed out after ${boundedMs} ms`,
      ) as NodeJS.ErrnoException;
      err.code = 'ETIMEOUT';
      reject(err);
    }, boundedMs);
  });

  try {
    return await Promise.race([operation(), timeoutPromise]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

function isDnsTimeoutError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const code = (err as NodeJS.ErrnoException).code;
  return code === 'ETIMEOUT' || code === 'ETIMEDOUT';
}

export function isAttachmentContentDisposition(contentDisposition: string | undefined): boolean {
  if (!contentDisposition) return false;
  return /^\s*attachment(?:\s*;|$)/i.test(contentDisposition);
}

const BINARY_MAGIC_SIGNATURES: Array<{ label: string; bytes: number[] }> = [
  { label: 'PE/MZ executable', bytes: [0x4d, 0x5a] },
  { label: 'ELF executable', bytes: [0x7f, 0x45, 0x4c, 0x46] },
  { label: 'PDF document', bytes: [0x25, 0x50, 0x44, 0x46, 0x2d] },
  { label: 'ZIP/OOXML archive', bytes: [0x50, 0x4b, 0x03, 0x04] },
  { label: 'ZIP empty archive', bytes: [0x50, 0x4b, 0x05, 0x06] },
  { label: 'ZIP spanned archive', bytes: [0x50, 0x4b, 0x07, 0x08] },
  { label: 'GZIP archive', bytes: [0x1f, 0x8b] },
  { label: 'PNG image', bytes: [0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a] },
  { label: 'JPEG image', bytes: [0xff, 0xd8, 0xff] },
  { label: 'GIF87a image', bytes: [0x47, 0x49, 0x46, 0x38, 0x37, 0x61] },
  { label: 'GIF89a image', bytes: [0x47, 0x49, 0x46, 0x38, 0x39, 0x61] },
  { label: 'WebAssembly binary', bytes: [0x00, 0x61, 0x73, 0x6d] },
  { label: 'RAR archive', bytes: [0x52, 0x61, 0x72, 0x21, 0x1a, 0x07] },
  { label: '7z archive', bytes: [0x37, 0x7a, 0xbc, 0xaf, 0x27, 0x1c] },
  { label: 'Mach-O 32-bit binary', bytes: [0xfe, 0xed, 0xfa, 0xce] },
  { label: 'Mach-O 64-bit binary', bytes: [0xfe, 0xed, 0xfa, 0xcf] },
  { label: 'Mach-O 32-bit LE binary', bytes: [0xce, 0xfa, 0xed, 0xfe] },
  { label: 'Mach-O 64-bit LE binary', bytes: [0xcf, 0xfa, 0xed, 0xfe] },
  { label: 'Mach-O/Java class binary', bytes: [0xca, 0xfe, 0xba, 0xbe] },
];

export function detectBinaryMagicSignature(buf: Buffer): string | null {
  if (buf.length === 0) return null;
  for (const sig of BINARY_MAGIC_SIGNATURES) {
    if (buf.length < sig.bytes.length) continue;
    let matched = true;
    for (let i = 0; i < sig.bytes.length; i += 1) {
      if (buf[i] !== sig.bytes[i]) {
        matched = false;
        break;
      }
    }
    if (matched) return sig.label;
  }

  // NUL bytes in the initial sniff window indicate non-text binary payload
  const inspectLen = Math.min(buf.length, 512);
  for (let i = 0; i < inspectLen; i += 1) {
    if (buf[i] === 0x00) {
      return 'binary NUL-byte stream';
    }
  }
  return null;
}

function isAllowedTextualContentType(contentType: string): boolean {
  const normalized = contentType.toLowerCase().split(';')[0].trim();
  if (!normalized) return true; // Missing content-type is sniffed for binary magic bytes before accepting
  return TEXTUAL_MIME_PREFIXES.some((prefix) => normalized.startsWith(prefix));
}

function normalizeHeaders(rawHeaders: http.IncomingHttpHeaders): Record<string, string> {
  const normalized: Record<string, string> = {};
  for (const [key, value] of Object.entries(rawHeaders)) {
    if (value === undefined) continue;
    normalized[key.toLowerCase()] = Array.isArray(value) ? value.join(', ') : value;
  }
  return normalized;
}

export type PinnedLookupCallback = (
  err: NodeJS.ErrnoException | null,
  address: string | dns.LookupAddress[],
  family?: number,
) => void;

/**
 * Node.js 20+ compatible custom DNS lookup callback that strictly pins socket
 * connections to the pre-validated IP address. Handles both `{ all: true }`
 * (used by Node.js 20+ autoSelectFamily) and standard single-address callbacks
 * without ever delegating back to OS DNS resolution.
 */
export function createPinnedDnsLookup(
  pinnedIp: string,
  pinnedFamily: 4 | 6,
): (
  hostname: string,
  options: dns.LookupOptions | PinnedLookupCallback,
  callback?: PinnedLookupCallback,
) => void {
  return (_hostname, optionsOrCallback, maybeCallback) => {
    const cb = typeof optionsOrCallback === 'function' ? optionsOrCallback : maybeCallback;
    if (!cb) return;
    const wantAll =
      typeof optionsOrCallback === 'object' &&
      optionsOrCallback !== null &&
      Boolean(optionsOrCallback.all);
    if (wantAll) {
      cb(null, [{ address: pinnedIp, family: pinnedFamily }]);
    } else {
      cb(null, pinnedIp, pinnedFamily);
    }
  };
}

/**
 * Node.js HTTP/HTTPS transport that pins socket connection directly to `pinnedIp`,
 * preserving Host header and TLS SNI `servername` so the OS never performs a second
 * unvalidated DNS lookup (prevents DNS rebinding TOCTOU).
 */
export const defaultSafeHttpTransport: SafeHttpTransportFn = async (
  params: LowLevelHttpRequestParams,
): Promise<LowLevelHttpResponse> => {
  const isHttps = params.url.protocol === 'https:';
  const port = params.url.port ? Number(params.url.port) : isHttps ? 443 : 80;
  const pathWithQuery = `${params.url.pathname || '/'}${params.url.search || ''}`;

  return new Promise<LowLevelHttpResponse>((resolve, reject) => {
    let settled = false;
    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(totalTimer);
      clearTimeout(connectTimer);
      fn();
    };

    const transport = isHttps ? https : http;
    const pinnedLookup = createPinnedDnsLookup(params.pinnedIp, params.pinnedFamily);
    const req = transport.request(
      {
        host: params.pinnedIp,
        hostname: params.pinnedIp,
        port,
        path: pathWithQuery,
        method: 'GET',
        headers: {
          ...params.headers,
          Host: params.url.host,
        },
        servername: isHttps ? params.url.hostname : undefined,
        lookup: pinnedLookup as http.RequestOptions['lookup'],
        rejectUnauthorized: true,
      },
      (res) => {
        clearTimeout(connectTimer);
        const statusCode = res.statusCode ?? 0;
        const headers = normalizeHeaders(res.headers);
        const contentType = headers['content-type'] ?? '';

        // Redirect responses: drain/destroy without buffering body
        if (REDIRECT_STATUS_CODES.has(statusCode)) {
          res.destroy();
          finish(() =>
            resolve({
              statusCode,
              headers,
              bodyText: '',
              bytesRead: 0,
              contentType,
              binarySkipped: false,
            }),
          );
          return;
        }

        // Refuse Content-Disposition: attachment responses immediately before reading body
        if (isAttachmentContentDisposition(headers['content-disposition'])) {
          res.destroy();
          req.destroy();
          finish(() =>
            reject(
              new SafeHttpError(
                'BINARY_BLOCKED',
                "Response declares 'Content-Disposition: attachment'; Sandbox never downloads attachments.",
              ),
            ),
          );
          return;
        }

        // Refuse binary/executable downloads immediately before reading body
        if (!isAllowedTextualContentType(contentType)) {
          res.destroy();
          req.destroy();
          finish(() =>
            reject(
              new SafeHttpError(
                'BINARY_BLOCKED',
                `Non-textual content-type '${contentType}' blocked; Sandbox never downloads binaries or attachments.`,
              ),
            ),
          );
          return;
        }

        const declaredLength = headers['content-length']
          ? Number(headers['content-length'])
          : NaN;
        if (Number.isFinite(declaredLength) && declaredLength > params.maxResponseBytes) {
          res.destroy();
          req.destroy();
          finish(() =>
            reject(
              new SafeHttpError(
                'SIZE_LIMIT_EXCEEDED',
                `Declared Content-Length (${declaredLength} bytes) exceeds maximum limit of ${params.maxResponseBytes} bytes.`,
              ),
            ),
          );
          return;
        }

        const missingContentType = !contentType.split(';')[0].trim();
        const chunks: Buffer[] = [];
        let bytesRead = 0;
        let sniffedMissingContentType = false;

        res.on('data', (chunk: Buffer) => {
          bytesRead += chunk.length;
          if (bytesRead > params.maxResponseBytes) {
            res.destroy();
            req.destroy();
            finish(() =>
              reject(
                new SafeHttpError(
                  'SIZE_LIMIT_EXCEEDED',
                  `Response stream exceeded maximum allowed size of ${params.maxResponseBytes} bytes.`,
                ),
              ),
            );
            return;
          }
          chunks.push(chunk);

          // When Content-Type is missing, sniff initial bytes for binary magic signatures
          if (missingContentType && !sniffedMissingContentType && bytesRead >= 8) {
            sniffedMissingContentType = true;
            const probe = Buffer.concat(chunks);
            const binarySig = detectBinaryMagicSignature(probe);
            if (binarySig) {
              res.destroy();
              req.destroy();
              finish(() =>
                reject(
                  new SafeHttpError(
                    'BINARY_BLOCKED',
                    `Response omitted Content-Type and matched binary signature (${binarySig}); Sandbox never downloads binaries or attachments.`,
                  ),
                ),
              );
              return;
            }
          }
        });

        res.on('end', () => {
          const fullBuf = Buffer.concat(chunks);
          if (missingContentType && !sniffedMissingContentType && fullBuf.length > 0) {
            const binarySig = detectBinaryMagicSignature(fullBuf);
            if (binarySig) {
              finish(() =>
                reject(
                  new SafeHttpError(
                    'BINARY_BLOCKED',
                    `Response omitted Content-Type and matched binary signature (${binarySig}); Sandbox never downloads binaries or attachments.`,
                  ),
                ),
              );
              return;
            }
          }

          const bodyText = fullBuf.toString('utf8');
          finish(() =>
            resolve({
              statusCode,
              headers,
              bodyText,
              bytesRead,
              contentType,
              binarySkipped: false,
            }),
          );
        });

        res.on('error', (err) => {
          finish(() =>
            reject(
              new SafeHttpError(
                'NETWORK_ERROR',
                `Response stream failed: ${err.message}`,
              ),
            ),
          );
        });
      },
    );

    const connectTimer = setTimeout(() => {
      req.destroy();
      finish(() =>
        reject(
          new SafeHttpError(
            'TIMEOUT',
            `Connection timed out after ${params.connectTimeoutMs} ms.`,
          ),
        ),
      );
    }, params.connectTimeoutMs);

    const totalTimer = setTimeout(() => {
      req.destroy();
      finish(() =>
        reject(
          new SafeHttpError(
            'TIMEOUT',
            `Total inspection request timed out after ${params.remainingTimeoutMs} ms.`,
          ),
        ),
      );
    }, Math.max(50, params.remainingTimeoutMs));

    req.on('socket', (socket) => {
      socket.on('connect', () => {
        clearTimeout(connectTimer);
      });
    });

    req.on('error', (err) => {
      finish(() =>
        reject(
          new SafeHttpError(
            'NETWORK_ERROR',
            `Outbound connection error: ${err.message}`,
          ),
        ),
      );
    });

    req.end();
  });
};

export interface SafeFetchOptions {
  policy?: SandboxInspectionPolicy;
  dnsLookup?: DnsLookupFn;
  transport?: SafeHttpTransportFn;
  dnsTimeoutMs?: number;
}

/**
 * Executes a controlled, SSRF-hardened static HTTP/HTTPS inspection:
 * 1. Validates URL scheme, syntax, hostname, IP, and port against policy.
 * 2. Checks controlled inspection policy & optional domain allowlist.
 * 3. Resolves DNS and blocks if ANY resolved address is private/internal/metadata.
 * 4. Immediately revalidates DNS right before socket connect to detect DNS rebinding.
 * 5. Pins socket connection to the validated IP (never trusts OS re-lookup).
 * 6. Manually follows redirects up to `maxRedirects`, repeating full SSRF checks on every hop.
 * 7. Enforces connect timeout, total request timeout, response byte cap, and non-binary filter.
 */
export async function safeFetchStaticWebsite(
  initialUrl: string,
  options?: SafeFetchOptions,
): Promise<SafeInspectionResult> {
  const startedAt = Date.now();
  const policy = options?.policy ?? getSandboxInspectionPolicy();
  const dnsLookup = options?.dnsLookup ?? defaultDnsLookup;
  const transport = options?.transport ?? defaultSafeHttpTransport;

  const redirectChain: SafeHttpHop[] = [];
  let currentUrlStr = initialUrl;
  const allResolvedIps = new Set<string>();
  let lastPinnedIp: string | null = null;

  const initialValidation = validateAndNormalizeSandboxUrl(currentUrlStr, policy);
  if (!initialValidation.valid || !initialValidation.target) {
    return {
      outcome: 'ssrf_blocked',
      finalUrl: redactSensitiveQueryParams(currentUrlStr),
      resolvedIps: [],
      pinnedIp: null,
      statusCode: null,
      contentType: null,
      headers: {},
      bodyText: '',
      bytesRead: 0,
      redirectChain,
      reason: initialValidation.errorMessage ?? 'Target URL failed SSRF validation.',
      durationMs: Date.now() - startedAt,
    };
  }

  if (!policy.liveInspectionEnabled) {
    return {
      outcome: 'policy_disabled',
      finalUrl: initialValidation.target.normalizedUrl,
      resolvedIps: initialValidation.target.resolvedIps,
      pinnedIp: null,
      statusCode: null,
      contentType: null,
      headers: {},
      bodyText: '',
      bytesRead: 0,
      redirectChain,
      reason:
        'Live outbound website inspection is disabled by server policy (SANDBOX_LIVE_INSPECTION_ENABLED=false). Static URL analysis and simulated/external correlation still ran.',
      durationMs: Date.now() - startedAt,
    };
  }

  for (let hop = 0; hop <= policy.maxRedirects; hop += 1) {
    const hopValidation = validateAndNormalizeSandboxUrl(currentUrlStr, policy);
    if (!hopValidation.valid || !hopValidation.target) {
      return {
        outcome: hop === 0 ? 'ssrf_blocked' : 'redirect_blocked',
        finalUrl: redactSensitiveQueryParams(currentUrlStr),
        resolvedIps: [...allResolvedIps],
        pinnedIp: lastPinnedIp,
        statusCode: null,
        contentType: null,
        headers: {},
        bodyText: '',
        bytesRead: 0,
        redirectChain,
        reason:
          hop === 0
            ? hopValidation.errorMessage ?? 'Target blocked by SSRF validation.'
            : `Redirect hop #${hop} blocked by SSRF validation: ${hopValidation.errorMessage ?? 'unsafe target'}`,
        durationMs: Date.now() - startedAt,
      };
    }

    const target = hopValidation.target;
    const outboundUrlStr = hopValidation.outboundUrl ?? target.normalizedUrl;

    if (!isDomainAllowedByPolicy(target.hostname, policy)) {
      return {
        outcome: hop === 0 ? 'policy_domain_blocked' : 'redirect_blocked',
        finalUrl: target.normalizedUrl,
        resolvedIps: [...allResolvedIps],
        pinnedIp: lastPinnedIp,
        statusCode: null,
        contentType: null,
        headers: {},
        bodyText: '',
        bytesRead: 0,
        redirectChain,
        reason: `Host '${target.hostname}' is outside the configured SANDBOX_ALLOWED_DOMAINS inspection allowlist.`,
        durationMs: Date.now() - startedAt,
      };
    }

    // Step A: Resolve DNS (or use literal IP) and reject if ANY IP is unsafe
    let pinned: DnsResolvedAddress;
    if (target.isIpLiteral) {
      const ipCheck = classifyIpAddress(target.hostname);
      if (ipCheck.blockedForOutbound || !ipCheck.version) {
        return {
          outcome: hop === 0 ? 'ssrf_blocked' : 'redirect_blocked',
          finalUrl: target.normalizedUrl,
          resolvedIps: [...allResolvedIps],
          pinnedIp: lastPinnedIp,
          statusCode: null,
          contentType: null,
          headers: {},
          bodyText: '',
          bytesRead: 0,
          redirectChain,
          reason: ipCheck.reason ?? `IP literal '${target.hostname}' is blocked.`,
          durationMs: Date.now() - startedAt,
        };
      }
      pinned = { address: target.hostname, family: ipCheck.version };
      allResolvedIps.add(pinned.address);
    } else {
      const dnsRemainingMs = policy.totalTimeoutMs - (Date.now() - startedAt);
      if (dnsRemainingMs <= 0) {
        return {
          outcome: 'timeout',
          finalUrl: target.normalizedUrl,
          resolvedIps: [...allResolvedIps],
          pinnedIp: lastPinnedIp,
          statusCode: null,
          contentType: null,
          headers: {},
          bodyText: '',
          bytesRead: 0,
          redirectChain,
          reason: `Total inspection timeout (${policy.totalTimeoutMs} ms) exceeded before DNS lookup for '${target.hostname}'.`,
          durationMs: Date.now() - startedAt,
        };
      }
      const initialDnsTimeoutMs = Math.min(
        options?.dnsTimeoutMs ?? policy.connectTimeoutMs,
        dnsRemainingMs,
      );

      let firstLookup: DnsResolvedAddress[];
      try {
        firstLookup = await runWithDnsTimeout(
          () => dnsLookup(target.hostname),
          initialDnsTimeoutMs,
          `resolution for '${target.hostname}'`,
        );
      } catch (err) {
        const timedOut = isDnsTimeoutError(err);
        return {
          outcome: timedOut ? 'timeout' : 'network_error',
          finalUrl: target.normalizedUrl,
          resolvedIps: [...allResolvedIps],
          pinnedIp: lastPinnedIp,
          statusCode: null,
          contentType: null,
          headers: {},
          bodyText: '',
          bytesRead: 0,
          redirectChain,
          reason: redactUrlsInText(
            `DNS resolution ${timedOut ? 'timed out' : 'failed'} for '${target.hostname}': ${
              err instanceof Error ? err.message : 'unknown DNS error'
            }`,
          ),
          durationMs: Date.now() - startedAt,
        };
      }

      if (!firstLookup.length) {
        return {
          outcome: 'network_error',
          finalUrl: target.normalizedUrl,
          resolvedIps: [...allResolvedIps],
          pinnedIp: lastPinnedIp,
          statusCode: null,
          contentType: null,
          headers: {},
          bodyText: '',
          bytesRead: 0,
          redirectChain,
          reason: `DNS lookup returned zero addresses for '${target.hostname}'.`,
          durationMs: Date.now() - startedAt,
        };
      }

      for (const entry of firstLookup) {
        allResolvedIps.add(entry.address);
        const check = classifyIpAddress(entry.address);
        if (check.blockedForOutbound) {
          return {
            outcome: hop === 0 ? 'ssrf_blocked' : 'redirect_blocked',
            finalUrl: target.normalizedUrl,
            resolvedIps: [...allResolvedIps],
            pinnedIp: lastPinnedIp,
            statusCode: null,
            contentType: null,
            headers: {},
            bodyText: '',
            bytesRead: 0,
            redirectChain,
            reason: `DNS for '${target.hostname}' resolved to blocked IP ${entry.address}: ${
              check.reason ?? 'private/internal network'
            }`,
            durationMs: Date.now() - startedAt,
          };
        }
      }

      // Step B: Immediate DNS revalidation prior to socket connect (defeats DNS rebinding)
      const revalidateRemainingMs = policy.totalTimeoutMs - (Date.now() - startedAt);
      if (revalidateRemainingMs <= 0) {
        return {
          outcome: 'timeout',
          finalUrl: target.normalizedUrl,
          resolvedIps: [...allResolvedIps],
          pinnedIp: lastPinnedIp,
          statusCode: null,
          contentType: null,
          headers: {},
          bodyText: '',
          bytesRead: 0,
          redirectChain,
          reason: `Total inspection timeout (${policy.totalTimeoutMs} ms) exceeded before DNS revalidation for '${target.hostname}'.`,
          durationMs: Date.now() - startedAt,
        };
      }
      const revalidateDnsTimeoutMs = Math.min(
        options?.dnsTimeoutMs ?? policy.connectTimeoutMs,
        revalidateRemainingMs,
      );

      let revalidatedLookup: DnsResolvedAddress[];
      try {
        revalidatedLookup = await runWithDnsTimeout(
          () => dnsLookup(target.hostname),
          revalidateDnsTimeoutMs,
          `revalidation for '${target.hostname}'`,
        );
      } catch (err) {
        const timedOut = isDnsTimeoutError(err);
        return {
          outcome: timedOut ? 'timeout' : 'network_error',
          finalUrl: target.normalizedUrl,
          resolvedIps: [...allResolvedIps],
          pinnedIp: lastPinnedIp,
          statusCode: null,
          contentType: null,
          headers: {},
          bodyText: '',
          bytesRead: 0,
          redirectChain,
          reason: redactUrlsInText(
            `DNS revalidation ${timedOut ? 'timed out' : 'failed'} for '${target.hostname}': ${
              err instanceof Error ? err.message : 'unknown error'
            }`,
          ),
          durationMs: Date.now() - startedAt,
        };
      }

      if (!revalidatedLookup.length) {
        return {
          outcome: 'dns_rebinding_blocked',
          finalUrl: target.normalizedUrl,
          resolvedIps: [...allResolvedIps],
          pinnedIp: lastPinnedIp,
          statusCode: null,
          contentType: null,
          headers: {},
          bodyText: '',
          bytesRead: 0,
          redirectChain,
          reason: `DNS revalidation returned no addresses for '${target.hostname}'.`,
          durationMs: Date.now() - startedAt,
        };
      }

      for (const entry of revalidatedLookup) {
        allResolvedIps.add(entry.address);
        const check = classifyIpAddress(entry.address);
        if (check.blockedForOutbound) {
          return {
            outcome: 'dns_rebinding_blocked',
            finalUrl: target.normalizedUrl,
            resolvedIps: [...allResolvedIps],
            pinnedIp: lastPinnedIp,
            statusCode: null,
            contentType: null,
            headers: {},
            bodyText: '',
            bytesRead: 0,
            redirectChain,
            reason: `DNS rebinding detected: '${target.hostname}' revalidated to blocked IP ${entry.address} (${
              check.reason ?? 'internal address'
            }).`,
            durationMs: Date.now() - startedAt,
          };
        }
      }

      // Ensure consistent intersection between first and revalidated IP set
      const firstSet = new Set(firstLookup.map((item) => item.address));
      const stableMatch = revalidatedLookup.find((item) => firstSet.has(item.address));
      if (!stableMatch) {
        return {
          outcome: 'dns_rebinding_blocked',
          finalUrl: target.normalizedUrl,
          resolvedIps: [...allResolvedIps],
          pinnedIp: lastPinnedIp,
          statusCode: null,
          contentType: null,
          headers: {},
          bodyText: '',
          bytesRead: 0,
          redirectChain,
          reason: `Unstable DNS resolution detected for '${target.hostname}' between pre-check and connect revalidation (possible DNS rebinding).`,
          durationMs: Date.now() - startedAt,
        };
      }

      pinned = stableMatch;
    }

    lastPinnedIp = pinned.address;

    const elapsed = Date.now() - startedAt;
    const remainingTimeoutMs = policy.totalTimeoutMs - elapsed;
    if (remainingTimeoutMs <= 0) {
      return {
        outcome: 'timeout',
        finalUrl: target.normalizedUrl,
        resolvedIps: [...allResolvedIps],
        pinnedIp: lastPinnedIp,
        statusCode: null,
        contentType: null,
        headers: {},
        bodyText: '',
        bytesRead: 0,
        redirectChain,
        reason: `Total inspection timeout (${policy.totalTimeoutMs} ms) exceeded before hop #${hop}.`,
        durationMs: Date.now() - startedAt,
      };
    }

    let response: LowLevelHttpResponse;
    try {
      response = await transport({
        url: new URL(outboundUrlStr),
        pinnedIp: pinned.address,
        pinnedFamily: pinned.family,
        connectTimeoutMs: Math.min(policy.connectTimeoutMs, remainingTimeoutMs),
        remainingTimeoutMs,
        maxResponseBytes: policy.maxResponseBytes,
        headers: {
          'User-Agent': 'Querytel-Sentinel-ZeroDay-Sandbox/1.0 (+static-inspection)',
          Accept: 'text/html,application/xhtml+xml,text/plain;q=0.8,*/*;q=0.1',
          'Accept-Encoding': 'identity',
          Connection: 'close',
        },
      });
    } catch (err) {
      if (err instanceof SafeHttpError) {
        const outcomeMap = {
          TIMEOUT: 'timeout',
          SIZE_LIMIT_EXCEEDED: 'size_limit_exceeded',
          BINARY_BLOCKED: 'binary_blocked',
          NETWORK_ERROR: 'network_error',
        } as const;
        return {
          outcome: outcomeMap[err.code],
          finalUrl: target.normalizedUrl,
          resolvedIps: [...allResolvedIps],
          pinnedIp: lastPinnedIp,
          statusCode: null,
          contentType: null,
          headers: {},
          bodyText: '',
          bytesRead: 0,
          redirectChain,
          reason: redactUrlsInText(err.message),
          durationMs: Date.now() - startedAt,
        };
      }
      return {
        outcome: 'network_error',
        finalUrl: target.normalizedUrl,
        resolvedIps: [...allResolvedIps],
        pinnedIp: lastPinnedIp,
        statusCode: null,
        contentType: null,
        headers: {},
        bodyText: '',
        bytesRead: 0,
        redirectChain,
        reason: redactUrlsInText(
          err instanceof Error ? err.message : 'Unexpected network inspection failure.',
        ),
        durationMs: Date.now() - startedAt,
      };
    }

    const locationHeader = response.headers.location;
    redirectChain.push({
      hopIndex: hop,
      url: target.normalizedUrl,
      hostname: target.hostname,
      resolvedIp: pinned.address,
      statusCode: response.statusCode,
      locationHeader: locationHeader ? redactSensitiveQueryParams(locationHeader) : undefined,
    });

    if (REDIRECT_STATUS_CODES.has(response.statusCode) && locationHeader) {
      if (hop >= policy.maxRedirects) {
        return {
          outcome: 'redirect_limit_exceeded',
          finalUrl: target.normalizedUrl,
          resolvedIps: [...allResolvedIps],
          pinnedIp: lastPinnedIp,
          statusCode: response.statusCode,
          contentType: response.contentType || null,
          headers: response.headers,
          bodyText: '',
          bytesRead: 0,
          redirectChain,
          reason: `Redirect chain exceeded maximum allowed hops (${policy.maxRedirects}).`,
          durationMs: Date.now() - startedAt,
        };
      }

      try {
        currentUrlStr = new URL(locationHeader, outboundUrlStr).toString();
      } catch {
        return {
          outcome: 'redirect_blocked',
          finalUrl: target.normalizedUrl,
          resolvedIps: [...allResolvedIps],
          pinnedIp: lastPinnedIp,
          statusCode: response.statusCode,
          contentType: response.contentType || null,
          headers: response.headers,
          bodyText: '',
          bytesRead: 0,
          redirectChain,
          reason: `Malformed redirect Location header '${redactSensitiveQueryParams(locationHeader)}' rejected.`,
          durationMs: Date.now() - startedAt,
        };
      }
      continue;
    }

    // Defense-in-depth binary & attachment checks for non-redirect responses (covers injected transports too)
    if (isAttachmentContentDisposition(response.headers['content-disposition'])) {
      return {
        outcome: 'binary_blocked',
        finalUrl: target.normalizedUrl,
        resolvedIps: [...allResolvedIps],
        pinnedIp: lastPinnedIp,
        statusCode: response.statusCode,
        contentType: response.contentType || null,
        headers: response.headers,
        bodyText: '',
        bytesRead: 0,
        redirectChain,
        reason:
          "Response declares 'Content-Disposition: attachment'; Sandbox never downloads attachments.",
        durationMs: Date.now() - startedAt,
      };
    }

    const effectiveContentType = (response.contentType || response.headers['content-type'] || '')
      .split(';')[0]
      .trim();
    if (!effectiveContentType && response.bodyText.length > 0) {
      const binarySig = detectBinaryMagicSignature(Buffer.from(response.bodyText, 'latin1'));
      if (binarySig) {
        return {
          outcome: 'binary_blocked',
          finalUrl: target.normalizedUrl,
          resolvedIps: [...allResolvedIps],
          pinnedIp: lastPinnedIp,
          statusCode: response.statusCode,
          contentType: null,
          headers: response.headers,
          bodyText: '',
          bytesRead: 0,
          redirectChain,
          reason: `Response omitted Content-Type and matched binary signature (${binarySig}); Sandbox never downloads binaries or attachments.`,
          durationMs: Date.now() - startedAt,
        };
      }
    }

    return {
      outcome: 'fetched',
      finalUrl: target.normalizedUrl,
      resolvedIps: [...allResolvedIps],
      pinnedIp: lastPinnedIp,
      statusCode: response.statusCode,
      contentType: response.contentType || null,
      headers: response.headers,
      bodyText: response.bodyText,
      bytesRead: response.bytesRead,
      redirectChain,
      reason: `Static HTTP ${response.statusCode} response retrieved (${response.bytesRead} bytes).`,
      durationMs: Date.now() - startedAt,
    };
  }

  return {
    outcome: 'redirect_limit_exceeded',
    finalUrl: redactSensitiveQueryParams(currentUrlStr),
    resolvedIps: [...allResolvedIps],
    pinnedIp: lastPinnedIp,
    statusCode: null,
    contentType: null,
    headers: {},
    bodyText: '',
    bytesRead: 0,
    redirectChain,
    reason: `Redirect chain exceeded maximum allowed hops (${policy.maxRedirects}).`,
    durationMs: Date.now() - startedAt,
  };
}
