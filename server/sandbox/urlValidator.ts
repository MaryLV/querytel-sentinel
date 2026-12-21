import net from 'node:net';
import type { SandboxPolicySummary, SandboxTarget } from '../../src/shared/types/security.ts';

export interface SandboxInspectionPolicy {
  liveInspectionEnabled: boolean;
  allowedDomains: string[];
  allowedPorts: number[];
  maxRedirects: number;
  maxResponseBytes: number;
  connectTimeoutMs: number;
  totalTimeoutMs: number;
}

export interface UrlValidationResult {
  valid: boolean;
  errorCode?:
    | 'EMPTY_URL'
    | 'TOO_LONG'
    | 'MALFORMED_URL'
    | 'UNSUPPORTED_SCHEME'
    | 'EMBEDDED_CREDENTIALS'
    | 'AMBIGUOUS_HOSTNAME'
    | 'ALTERNATE_IP_ENCODING'
    | 'BLOCKED_HOST_OR_IP'
    | 'DISALLOWED_PORT';
  errorMessage?: string;
  target?: SandboxTarget;
  /**
   * Transient, unredacted canonical URL strictly for in-memory outbound HTTP
   * inspection. MUST NEVER be persisted, logged, audited, returned in API
   * responses, or passed to reports/external threat-intel/AI providers.
   */
  outboundUrl?: string;
}

const MAX_URL_LENGTH = 2048;

const BLOCKED_EXACT_HOSTNAMES = new Set([
  'localhost',
  'localhost.localdomain',
  'ip6-localhost',
  'ip6-loopback',
  'metadata.google.internal',
  'metadata.goog',
  'metadata',
  'instance-data',
  'instance-data.ec2.internal',
  'kubernetes.default',
  'kubernetes.default.svc',
]);

const BLOCKED_HOSTNAME_SUFFIXES = [
  '.localhost',
  '.local',
  '.internal',
  '.localdomain',
  '.lan',
  '.home.arpa',
  '.corp',
  '.intranet',
];

const RESERVED_DOCUMENTATION_CIDR_LABELS = [
  '192.0.2.',
  '198.51.100.',
  '203.0.113.',
];

const SENSITIVE_QUERY_PARAM_NAMES = new Set([
  'token',
  'access_token',
  'id_token',
  'refresh_token',
  'api_key',
  'apikey',
  'key',
  'secret',
  'password',
  'passwd',
  'auth',
  'authorization',
  'sig',
  'signature',
  'x-amz-signature',
  'x-amz-security-token',
  'code',
  'session',
  'sessionid',
  'jwt',
  'cookie',
]);

const MAX_REDACT_DECODE_DEPTH = 4;
const MAX_REDACT_NEST_DEPTH = 4;
const REDACTED_SENTINEL = '[REDACTED]';

function decodeValidPercentSequencesOnce(input: string): string {
  try {
    return decodeURIComponent(input);
  } catch {
    return input.replace(/%([0-9a-fA-F]{2})/g, (_match, hex: string) => {
      const code = Number.parseInt(hex, 16);
      return code >= 0x20 && code <= 0x7e ? String.fromCharCode(code) : `%${hex}`;
    });
  }
}

function safeDecodeRepeatedly(
  input: string,
  options?: { plusAsSpace?: boolean; maxDepth?: number },
): { decoded: string; layers: number; hadMalformed: boolean } {
  const maxDepth = options?.maxDepth ?? MAX_REDACT_DECODE_DEPTH;
  let current = options?.plusAsSpace ? input.replace(/\+/g, ' ') : input;
  let layers = 0;
  let hadMalformed = false;

  for (let i = 0; i < maxDepth; i += 1) {
    if (!current.includes('%')) break;
    let next: string;
    try {
      next = decodeURIComponent(current);
    } catch {
      hadMalformed = true;
      next = decodeValidPercentSequencesOnce(current);
    }
    if (next === current) break;
    current = next;
    layers += 1;
  }

  return { decoded: current, layers, hadMalformed };
}

function encodePreservingSentinel(input: string, layers: number): string {
  let current = input;
  for (let i = 0; i < layers; i += 1) {
    current = current
      .split(REDACTED_SENTINEL)
      .map((part) => encodeURIComponent(part))
      .join(REDACTED_SENTINEL);
  }
  return current;
}

function isSensitiveParamName(rawKey: string): boolean {
  const { decoded, hadMalformed } = safeDecodeRepeatedly(rawKey, { plusAsSpace: true });
  const normalized = decoded.trim().toLowerCase();
  if (!normalized) return false;

  if (SENSITIVE_QUERY_PARAM_NAMES.has(normalized)) {
    return true;
  }

  // Handle bracketed/dotted/array forms (e.g., token[0], user[password], auth[nested][api_key])
  const bracketParts = normalized.split(/[\[\].]+/).map((p) => p.trim()).filter(Boolean);
  for (const part of bracketParts) {
    if (SENSITIVE_QUERY_PARAM_NAMES.has(part)) {
      return true;
    }
  }

  // Conservative handling for malformed/ambiguous percent-encoding (e.g., token%ZZ, %61pi_key%2)
  if (hadMalformed || normalized.includes('%')) {
    const conservativeParts = normalized
      .split(/[\[\].]+|%(?![0-9a-fA-F]{2})|[^a-z0-9_-]+/)
      .map((p) => p.trim())
      .filter(Boolean);
    for (const part of conservativeParts) {
      if (SENSITIVE_QUERY_PARAM_NAMES.has(part)) {
        return true;
      }
    }
  }

  return false;
}

function redactParamValue(rawValue: string, depth: number): string {
  if (!rawValue || depth >= MAX_REDACT_NEST_DEPTH) return rawValue;

  // Unencoded nested URL or query/fragment structure
  if (rawValue.includes('?') || rawValue.includes('#')) {
    return redactSensitiveQueryParamsInternal(rawValue, depth + 1);
  }

  // Percent-encoded nested URL or query/fragment structure (bounded iterative decode)
  if (rawValue.includes('%')) {
    let candidate = rawValue;
    for (let layer = 1; layer <= MAX_REDACT_DECODE_DEPTH; layer += 1) {
      if (!candidate.includes('%')) break;
      let next: string;
      try {
        next = decodeURIComponent(candidate);
      } catch {
        next = decodeValidPercentSequencesOnce(candidate);
      }
      if (next === candidate) break;
      candidate = next;

      if (candidate.includes('?') || candidate.includes('#')) {
        const redactedDecoded = redactSensitiveQueryParamsInternal(candidate, depth + 1);
        if (redactedDecoded !== candidate) {
          return encodePreservingSentinel(redactedDecoded, layer);
        }
        // Decoded cleanly into a URL/query with no sensitive params — leave original untouched.
        break;
      }
    }
  }

  return rawValue;
}

function redactQueryStringInternal(rawQuery: string, depth: number): string {
  if (!rawQuery) return '';
  const hasLeadingQuestion = rawQuery.startsWith('?');
  const body = hasLeadingQuestion ? rawQuery.slice(1) : rawQuery;
  if (!body) return hasLeadingQuestion ? '?' : '';

  const redactedParts = body.split('&').map((segment) => {
    if (!segment) return segment;
    const eqIdx = segment.indexOf('=');
    if (eqIdx === -1) {
      if (isSensitiveParamName(segment)) {
        return `${segment}=${REDACTED_SENTINEL}`;
      }
      if (segment.includes('?') || segment.includes('#') || segment.includes('%')) {
        return redactParamValue(segment, depth);
      }
      return segment;
    }

    const rawKey = segment.slice(0, eqIdx);
    const rawValue = segment.slice(eqIdx + 1);
    if (isSensitiveParamName(rawKey)) {
      return `${rawKey}=${REDACTED_SENTINEL}`;
    }
    const safeValue = redactParamValue(rawValue, depth);
    return `${rawKey}=${safeValue}`;
  });

  return `${hasLeadingQuestion ? '?' : ''}${redactedParts.join('&')}`;
}

function redactFragmentInternal(hashPart: string, depth: number): string {
  if (!hashPart || !hashPart.startsWith('#')) return hashPart;
  const body = hashPart.slice(1);
  if (!body) return hashPart;

  // SPA hash route with query string, e.g. #/auth?token=SECRET&tab=overview
  const qIdx = body.indexOf('?');
  if (qIdx !== -1) {
    const routePart = body.slice(0, qIdx);
    const queryPart = body.slice(qIdx);
    const safeRoutePart = routePart.includes('=')
      ? redactQueryStringInternal(routePart, depth)
      : routePart;
    const safeQueryPart = redactQueryStringInternal(queryPart, depth);
    return `#${safeRoutePart}${safeQueryPart}`;
  }

  // Query-style fragment, e.g. #access_token=SECRET&token_type=bearer&state=ok
  if (body.includes('=')) {
    return `#${redactQueryStringInternal(body, depth)}`;
  }

  // Percent-encoded fragment carrying query/fragment secrets
  if (body.includes('%')) {
    let candidate = body;
    for (let layer = 1; layer <= MAX_REDACT_DECODE_DEPTH; layer += 1) {
      if (!candidate.includes('%')) break;
      let next: string;
      try {
        next = decodeURIComponent(candidate);
      } catch {
        next = decodeValidPercentSequencesOnce(candidate);
      }
      if (next === candidate) break;
      candidate = next;
      if (candidate.includes('?') || candidate.includes('=')) {
        const redactedFrag = redactFragmentInternal(`#${candidate}`, depth + 1).slice(1);
        if (redactedFrag !== candidate) {
          return `#${encodePreservingSentinel(redactedFrag, layer)}`;
        }
        break;
      }
    }
  }

  return hashPart;
}

function redactSensitiveQueryParamsInternal(rawUrl: string, depth: number): string {
  if (!rawUrl || depth >= MAX_REDACT_NEST_DEPTH) return rawUrl;
  if (!rawUrl.includes('?') && !rawUrl.includes('#')) {
    return rawUrl;
  }

  const hashIdx = rawUrl.indexOf('#');
  const beforeHash = hashIdx === -1 ? rawUrl : rawUrl.slice(0, hashIdx);
  const hashPart = hashIdx === -1 ? '' : rawUrl.slice(hashIdx);
  const safeHash = hashPart ? redactFragmentInternal(hashPart, depth) : '';

  const queryIdx = beforeHash.indexOf('?');
  if (queryIdx === -1) {
    return `${beforeHash}${safeHash}`;
  }

  const basePart = beforeHash.slice(0, queryIdx);
  const queryPart = beforeHash.slice(queryIdx);
  return `${basePart}${redactQueryStringInternal(queryPart, depth)}${safeHash}`;
}

/**
 * Redacts values of known sensitive query parameters (case-insensitive,
 * double-encoded, bracketed, and nested URLs) while preserving parameter names,
 * order, and non-sensitive query pairs. Keeps the literal '[REDACTED]' sentinel
 * unencoded for deterministic display and storage.
 */
export function redactQueryString(rawQuery: string): string {
  return redactQueryStringInternal(rawQuery, 0);
}

/**
 * Deterministically redacts sensitive query-parameter and fragment values
 * (including OAuth fragments like #access_token=..., SPA hash routes like
 * #/auth?token=..., nested URLs, percent-encoded nested URLs, relative URLs,
 * and malformed URLs) before durable storage, reporting, or audit logging.
 */
export function redactSensitiveQueryParams(rawUrl: string): string {
  return redactSensitiveQueryParamsInternal(rawUrl, 0);
}

/**
 * Redacts sensitive query and fragment parameters on absolute http(s) URLs and
 * relative URLs carrying query/fragment delimiters embedded inside prose/error text.
 */
export function redactUrlsInText(text: string): string {
  if (!text || (!text.includes('?') && !text.includes('#'))) return text;

  const sanitizeMatch = (match: string): string => {
    const trailingPunct = match.match(/[.,;!?]+$/)?.[0] ?? '';
    const urlPart = trailingPunct ? match.slice(0, -trailingPunct.length) : match;
    return `${redactSensitiveQueryParams(urlPart)}${trailingPunct}`;
  };

  return text.replace(
    /https?:\/\/[^\s'"<>()]+|(^|[\s'"`(:=,])(\/[^\s'"<>()]*[?#][^\s'"<>()]+)/gi,
    (fullMatch, prefix?: string, relativeUrl?: string) => {
      if (relativeUrl !== undefined) {
        return `${prefix ?? ''}${sanitizeMatch(relativeUrl)}`;
      }
      return sanitizeMatch(fullMatch);
    },
  );
}

export function getSandboxInspectionPolicy(): SandboxInspectionPolicy {
  const liveRaw = (process.env.SANDBOX_LIVE_INSPECTION_ENABLED ?? 'false').trim().toLowerCase();
  const liveInspectionEnabled = liveRaw === 'true' || liveRaw === '1';

  const allowedDomainsRaw = process.env.SANDBOX_ALLOWED_DOMAINS ?? '';
  const allowedDomains = allowedDomainsRaw
    .split(',')
    .map((entry) => entry.trim().toLowerCase().replace(/^\.+/, ''))
    .filter(Boolean);

  return {
    liveInspectionEnabled,
    allowedDomains,
    allowedPorts: [80, 443],
    maxRedirects: 3,
    maxResponseBytes: 512 * 1024, // 512 KB hard cap
    connectTimeoutMs: 4000,
    totalTimeoutMs: 8000,
  };
}

export function buildPolicySummary(
  policy: SandboxInspectionPolicy,
  configuredThreatIntelProviders: SandboxPolicySummary['configuredThreatIntelProviders'],
): SandboxPolicySummary {
  return {
    liveInspectionEnabled: policy.liveInspectionEnabled,
    allowedDomainsConfigured: policy.allowedDomains.length > 0,
    allowedDomainsCount: policy.allowedDomains.length,
    allowedPorts: [...policy.allowedPorts],
    maxRedirects: policy.maxRedirects,
    maxResponseBytes: policy.maxResponseBytes,
    connectTimeoutMs: policy.connectTimeoutMs,
    totalTimeoutMs: policy.totalTimeoutMs,
    aiConfigured: Boolean((process.env.GEMINI_API_KEY ?? '').trim()),
    configuredThreatIntelProviders,
  };
}

function parseIpv4Octets(ip: string): number[] | null {
  const parts = ip.split('.');
  if (parts.length !== 4) return null;
  const nums: number[] = [];
  for (const part of parts) {
    if (!/^\d{1,3}$/.test(part)) return null;
    if (part.length > 1 && part.startsWith('0')) return null; // Reject octal ambiguity
    const n = Number(part);
    if (!Number.isInteger(n) || n < 0 || n > 255) return null;
    nums.push(n);
  }
  return nums;
}

function extractMappedIpv4FromIpv6(rawIpv6: string): string | null {
  const lower = rawIpv6.toLowerCase();
  const v4Dotted = lower.match(/^::ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (v4Dotted) return v4Dotted[1];

  const v4Hex = lower.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (v4Hex) {
    const hi = parseInt(v4Hex[1], 16);
    const lo = parseInt(v4Hex[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }

  // Handle expanded 0:0:0:0:0:ffff:... form
  const expandedDotted = lower.match(
    /^(?:0{1,4}:){5}ffff:(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/,
  );
  if (expandedDotted) return expandedDotted[1];

  const expandedHex = lower.match(/^(?:0{1,4}:){5}ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
  if (expandedHex) {
    const hi = parseInt(expandedHex[1], 16);
    const lo = parseInt(expandedHex[2], 16);
    return `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
  }

  // IPv4-compatible deprecated ::a.b.c.d
  const compatDotted = lower.match(/^::(\d{1,3}\.\d{1,3}\.\d{1,3}\.\d{1,3})$/);
  if (compatDotted) return compatDotted[1];

  return null;
}

export function isDocumentationIp(ip: string): boolean {
  const trimmed = ip.trim().toLowerCase();
  return (
    RESERVED_DOCUMENTATION_CIDR_LABELS.some((prefix) => trimmed.startsWith(prefix)) ||
    trimmed.startsWith('2001:db8:')
  );
}

/**
 * Comprehensive SSRF IP classification for IPv4 & IPv6.
 * Blocks loopback, RFC1918 private, link-local / cloud metadata (169.254.0.0/16),
 * CGNAT (100.64.0.0/10), unspecified (0.0.0.0/8), multicast, broadcast, benchmark,
 * reserved ranges, IPv6 ULA/link-local/multicast/loopback, and IPv4-mapped IPv6.
 */
export function classifyIpAddress(rawIp: string): {
  valid: boolean;
  version: 4 | 6 | null;
  blockedForOutbound: boolean;
  reason?: string;
} {
  const clean = rawIp.trim().replace(/^\[|\]$/g, '').split('%')[0];
  const ipVersion = net.isIP(clean);
  if (ipVersion === 0) {
    return {
      valid: false,
      version: null,
      blockedForOutbound: true,
      reason: 'Not a valid canonical IPv4 or IPv6 address.',
    };
  }

  if (ipVersion === 4) {
    const octets = parseIpv4Octets(clean);
    if (!octets) {
      return {
        valid: false,
        version: null,
        blockedForOutbound: true,
        reason: 'Non-canonical IPv4 representation rejected.',
      };
    }
    const [a, b, c, d] = octets;

    if (a === 0) {
      return { valid: true, version: 4, blockedForOutbound: true, reason: 'Unspecified network 0.0.0.0/8 is blocked.' };
    }
    if (a === 10) {
      return { valid: true, version: 4, blockedForOutbound: true, reason: 'Private RFC1918 range 10.0.0.0/8 is blocked.' };
    }
    if (a === 100 && b >= 64 && b <= 127) {
      return { valid: true, version: 4, blockedForOutbound: true, reason: 'Shared CGNAT range 100.64.0.0/10 is blocked.' };
    }
    if (a === 127) {
      return { valid: true, version: 4, blockedForOutbound: true, reason: 'Loopback range 127.0.0.0/8 is blocked.' };
    }
    if (a === 169 && b === 254) {
      return {
        valid: true,
        version: 4,
        blockedForOutbound: true,
        reason:
          c === 169 && d === 254
            ? 'Cloud metadata endpoint 169.254.169.254 is strictly blocked.'
            : 'Link-local range 169.254.0.0/16 is blocked.',
      };
    }
    if (a === 172 && b >= 16 && b <= 31) {
      return { valid: true, version: 4, blockedForOutbound: true, reason: 'Private RFC1918 range 172.16.0.0/12 is blocked.' };
    }
    if (a === 192 && b === 0 && c === 0) {
      return { valid: true, version: 4, blockedForOutbound: true, reason: 'IETF protocol assignment range 192.0.0.0/24 is blocked.' };
    }
    if (a === 192 && b === 168) {
      return { valid: true, version: 4, blockedForOutbound: true, reason: 'Private RFC1918 range 192.168.0.0/16 is blocked.' };
    }
    if (a === 198 && (b === 18 || b === 19)) {
      return { valid: true, version: 4, blockedForOutbound: true, reason: 'Benchmark/internal range 198.18.0.0/15 is blocked.' };
    }
    if (a >= 224) {
      return { valid: true, version: 4, blockedForOutbound: true, reason: 'Multicast, reserved, or broadcast range (>= 224.0.0.0) is blocked.' };
    }
    // Documentation ranges (RFC 5737) cannot be contacted over live internet
    if (
      (a === 192 && b === 0 && c === 2) ||
      (a === 198 && b === 51 && c === 100) ||
      (a === 203 && b === 0 && c === 113)
    ) {
      return {
        valid: true,
        version: 4,
        blockedForOutbound: true,
        reason: 'RFC 5737 documentation/simulated IP range is blocked for outbound network connections.',
      };
    }
    return { valid: true, version: 4, blockedForOutbound: false };
  }

  // IPv6 checks
  const lower = clean.toLowerCase();
  const mappedV4 = extractMappedIpv4FromIpv6(lower);
  if (mappedV4) {
    const inner = classifyIpAddress(mappedV4);
    if (inner.blockedForOutbound) {
      return {
        valid: true,
        version: 6,
        blockedForOutbound: true,
        reason: `IPv4-mapped IPv6 address maps to blocked IPv4 target (${inner.reason ?? mappedV4}).`,
      };
    }
  }

  // Normalize all-zero / loopback forms
  const expanded = expandIpv6(lower);
  if (expanded === '0000:0000:0000:0000:0000:0000:0000:0000') {
    return { valid: true, version: 6, blockedForOutbound: true, reason: 'IPv6 unspecified address (::) is blocked.' };
  }
  if (expanded === '0000:0000:0000:0000:0000:0000:0000:0001') {
    return { valid: true, version: 6, blockedForOutbound: true, reason: 'IPv6 loopback address (::1) is blocked.' };
  }

  // Canonical check for IPv4-mapped IPv6 (::ffff:0:0/96), catching non-canonical compressed forms like 0::ffff:127.0.0.1
  if (expanded.startsWith('0000:0000:0000:0000:0000:ffff:')) {
    const tail = expanded.slice('0000:0000:0000:0000:0000:ffff:'.length).split(':');
    if (tail.length === 2) {
      const hi = parseInt(tail[0], 16);
      const lo = parseInt(tail[1], 16);
      const embeddedV4 = `${(hi >> 8) & 0xff}.${hi & 0xff}.${(lo >> 8) & 0xff}.${lo & 0xff}`;
      const inner = classifyIpAddress(embeddedV4);
      if (inner.blockedForOutbound) {
        return {
          valid: true,
          version: 6,
          blockedForOutbound: true,
          reason: `IPv4-mapped IPv6 address maps to blocked IPv4 target (${inner.reason ?? embeddedV4}).`,
        };
      }
    }
  }

  // RFC 2765 SIIT IPv4-translated IPv6 range (::ffff:0:0/96)
  if (expanded.startsWith('0000:0000:0000:0000:ffff:0000:')) {
    return {
      valid: true,
      version: 6,
      blockedForOutbound: true,
      reason: 'IPv6 SIIT IPv4-translated range (::ffff:0:0/96) is blocked to prevent SSRF bypass.',
    };
  }

  // Deprecated RFC 4291 IPv4-compatible IPv6 range (::/96)
  if (expanded.startsWith('0000:0000:0000:0000:0000:0000:')) {
    return {
      valid: true,
      version: 6,
      blockedForOutbound: true,
      reason: 'Deprecated IPv4-compatible IPv6 range (::/96) is blocked to prevent SSRF bypass.',
    };
  }

  const firstHextet = parseInt(expanded.slice(0, 4), 16);
  // Unique Local Addresses fc00::/7
  if ((firstHextet & 0xfe00) === 0xfc00) {
    return { valid: true, version: 6, blockedForOutbound: true, reason: 'IPv6 unique local range (fc00::/7) is blocked.' };
  }
  // Link-local fe80::/10
  if ((firstHextet & 0xffc0) === 0xfe80) {
    return { valid: true, version: 6, blockedForOutbound: true, reason: 'IPv6 link-local range (fe80::/10) is blocked.' };
  }
  // Deprecated site-local fec0::/10
  if ((firstHextet & 0xffc0) === 0xfec0) {
    return { valid: true, version: 6, blockedForOutbound: true, reason: 'IPv6 site-local range (fec0::/10) is blocked.' };
  }
  // Multicast ff00::/8
  if ((firstHextet & 0xff00) === 0xff00) {
    return { valid: true, version: 6, blockedForOutbound: true, reason: 'IPv6 multicast range (ff00::/8) is blocked.' };
  }
  // Documentation 2001:db8::/32
  if (expanded.startsWith('2001:0db8:')) {
    return { valid: true, version: 6, blockedForOutbound: true, reason: 'IPv6 documentation range (2001:db8::/32) is blocked for outbound connections.' };
  }
  // Teredo tunneling 2001:0000::/32 (RFC 4380)
  if (expanded.startsWith('2001:0000:')) {
    return { valid: true, version: 6, blockedForOutbound: true, reason: 'IPv6 Teredo tunneling range (2001:0000::/32) is blocked to prevent SSRF bypass.' };
  }
  // Discard-only address block 100::/64 (RFC 6666)
  if (expanded.startsWith('0100:0000:0000:0000:')) {
    return { valid: true, version: 6, blockedForOutbound: true, reason: 'IPv6 discard-only range (100::/64) is blocked for outbound connections.' };
  }
  // Local-use NAT64 64:ff9b:1::/48 (RFC 8215)
  if (expanded.startsWith('0064:ff9b:0001:')) {
    return { valid: true, version: 6, blockedForOutbound: true, reason: 'IPv6 local-use NAT64 range (64:ff9b:1::/48) is blocked to prevent SSRF bypass.' };
  }
  // Well-known NAT64 (64:ff9b::/96) and 6to4 (2002::/16) transition ranges
  if (expanded.startsWith('0064:ff9b:') || expanded.startsWith('2002:')) {
    return { valid: true, version: 6, blockedForOutbound: true, reason: 'IPv6 transition/NAT64 range is blocked to prevent SSRF bypass.' };
  }

  return { valid: true, version: 6, blockedForOutbound: false };
}

function expandIpv6(address: string): string {
  // Handle embedded IPv4 tail if present
  let work = address;
  const lastColon = work.lastIndexOf(':');
  if (work.includes('.') && lastColon !== -1) {
    const v4Part = work.slice(lastColon + 1);
    const octets = parseIpv4Octets(v4Part);
    if (octets) {
      const hi = ((octets[0] << 8) | octets[1]).toString(16);
      const lo = ((octets[2] << 8) | octets[3]).toString(16);
      work = `${work.slice(0, lastColon)}:${hi}:${lo}`;
    }
  }

  const halves = work.split('::');
  if (halves.length > 2) return '0000:0000:0000:0000:0000:0000:0000:0000';

  const left = halves[0] ? halves[0].split(':').filter(Boolean) : [];
  const right = halves.length === 2 && halves[1] ? halves[1].split(':').filter(Boolean) : [];
  const missing = Math.max(0, 8 - left.length - right.length);
  const full = [...left, ...Array.from({ length: missing }, () => '0'), ...right].slice(0, 8);
  return full.map((h) => h.padStart(4, '0')).join(':');
}

export function isBlockedIpAddress(ip: string): boolean {
  return classifyIpAddress(ip).blockedForOutbound;
}

/**
 * Detects alternate or obfuscated IP encodings in raw authority host strings
 * BEFORE WHATWG URL normalizes them (e.g., 2130706433, 0x7f000001, 0177.0.0.1, 127.1).
 */
function hasAlternateIpEncoding(rawAuthorityHost: string): boolean {
  const host = rawAuthorityHost.trim().toLowerCase();
  if (!host || host.startsWith('[')) return false;

  // Single integer decimal or hex or octal (e.g. 2130706433, 0x7f000001, 017700000001)
  if (/^(?:0x[0-9a-f]+|0[0-7]+|\d+)$/i.test(host)) {
    return true;
  }

  // Dot-separated segments that are all numeric/hex/octal (e.g. 127.1, 0177.0.0.1, 0x7f.0.0.1)
  const parts = host.split('.');
  if (parts.length >= 2 && parts.length <= 4) {
    const allNumericLike = parts.every((p) => /^(?:0x[0-9a-f]+|0[0-7]*|\d+)$/i.test(p));
    if (allNumericLike) {
      if (parts.length !== 4) return true; // shorthand 127.1 or 127.0.1
      // Any hex or leading-zero octal octet
      if (parts.some((p) => /^0x/i.test(p) || (p.length > 1 && p.startsWith('0')))) {
        return true;
      }
    }
  }

  return false;
}

function extractRawAuthorityHost(rawUrl: string): string | null {
  const schemeMatch = rawUrl.match(/^[a-zA-Z][a-zA-Z0-9+.-]*:\/\/([^/?#]*)/);
  if (!schemeMatch) return null;
  let authority = schemeMatch[1];
  // Reject if @ present (handled separately as credentials check, strip defensively here)
  const atIdx = authority.lastIndexOf('@');
  if (atIdx !== -1) {
    authority = authority.slice(atIdx + 1);
  }
  if (authority.startsWith('[')) {
    const endBracket = authority.indexOf(']');
    return endBracket !== -1 ? authority.slice(0, endBracket + 1) : authority;
  }
  const colonIdx = authority.indexOf(':');
  return colonIdx !== -1 ? authority.slice(0, colonIdx) : authority;
}

export function isBlockedHostname(hostname: string): { blocked: boolean; reason?: string } {
  const lower = hostname.trim().toLowerCase().replace(/\.+$/, '');
  if (!lower) {
    return { blocked: true, reason: 'Empty hostname is not permitted.' };
  }
  if (BLOCKED_EXACT_HOSTNAMES.has(lower)) {
    return { blocked: true, reason: `Hostname '${lower}' refers to a local or cloud metadata service and is blocked.` };
  }
  for (const suffix of BLOCKED_HOSTNAME_SUFFIXES) {
    if (lower.endsWith(suffix)) {
      return {
        blocked: true,
        reason: `Internal hostname suffix '${suffix}' is blocked by SSRF policy.`,
      };
    }
  }
  return { blocked: false };
}

export function isDomainAllowedByPolicy(
  hostname: string,
  policy: SandboxInspectionPolicy,
): boolean {
  if (!policy.liveInspectionEnabled) return false;
  if (policy.allowedDomains.length === 0) return true;
  const lower = hostname.toLowerCase().replace(/\.+$/, '');
  return policy.allowedDomains.some(
    (allowed) => lower === allowed || lower.endsWith(`.${allowed}`),
  );
}

/**
 * Validates and normalizes a user-supplied URL for Zero-Day Sandbox investigation.
 * Rejects malformed URLs, unsupported schemes, embedded credentials, alternate IP
 * encodings, ambiguous hostnames, private/internal/loopback/metadata hosts and IPs,
 * and unexpected ports outside the active policy.
 */
export function validateAndNormalizeSandboxUrl(
  rawInput: string,
  policy: SandboxInspectionPolicy = getSandboxInspectionPolicy(),
  options?: { allowDocumentationIpForSimulatedCorrelation?: boolean },
): UrlValidationResult {
  const trimmed = rawInput.trim();
  if (!trimmed) {
    return {
      valid: false,
      errorCode: 'EMPTY_URL',
      errorMessage: 'URL is required.',
    };
  }

  if (trimmed.length > MAX_URL_LENGTH) {
    return {
      valid: false,
      errorCode: 'TOO_LONG',
      errorMessage: `URL exceeds maximum allowed length of ${MAX_URL_LENGTH} characters.`,
    };
  }

  // Reject ASCII control characters, null bytes, newlines, or embedded whitespace
  if (/[\u0000-\u001F\u007F\s]/.test(trimmed)) {
    return {
      valid: false,
      errorCode: 'MALFORMED_URL',
      errorMessage: 'URL contains control characters or whitespace.',
    };
  }

  // Explicit scheme check before parsing so non-http(s) schemes are clearly classified
  const schemePrefix = trimmed.match(/^([a-zA-Z][a-zA-Z0-9+.-]*):/);
  if (!schemePrefix) {
    return {
      valid: false,
      errorCode: 'MALFORMED_URL',
      errorMessage: 'URL must include an explicit http:// or https:// scheme.',
    };
  }
  const rawScheme = schemePrefix[1].toLowerCase();
  if (rawScheme !== 'http' && rawScheme !== 'https') {
    return {
      valid: false,
      errorCode: 'UNSUPPORTED_SCHEME',
      errorMessage: `Scheme '${rawScheme}:' is not supported. Only http:// and https:// URLs are permitted.`,
    };
  }

  // Reject backslashes in authority (browser/parser ambiguity vector)
  const afterScheme = trimmed.slice(`${rawScheme}://`.length);
  if (!trimmed.toLowerCase().startsWith(`${rawScheme}://`) || !afterScheme) {
    return {
      valid: false,
      errorCode: 'MALFORMED_URL',
      errorMessage: 'URL authority must begin with http:// or https:// followed by a valid host.',
    };
  }
  const authorityPart = afterScheme.split(/[/?#]/)[0] ?? '';
  if (authorityPart.includes('\\')) {
    return {
      valid: false,
      errorCode: 'AMBIGUOUS_HOSTNAME',
      errorMessage: 'Backslash characters in URL authority are rejected.',
    };
  }
  if (authorityPart.includes('@')) {
    return {
      valid: false,
      errorCode: 'EMBEDDED_CREDENTIALS',
      errorMessage: 'URLs with embedded credentials (user:pass@host) are rejected.',
    };
  }

  const rawAuthorityHost = extractRawAuthorityHost(trimmed);
  if (!rawAuthorityHost) {
    return {
      valid: false,
      errorCode: 'MALFORMED_URL',
      errorMessage: 'URL does not contain a parseable hostname.',
    };
  }

  // Reject percent-encoding inside raw hostname
  if (rawAuthorityHost.includes('%')) {
    return {
      valid: false,
      errorCode: 'AMBIGUOUS_HOSTNAME',
      errorMessage: 'Percent-encoded hostnames are rejected.',
    };
  }

  if (hasAlternateIpEncoding(rawAuthorityHost)) {
    return {
      valid: false,
      errorCode: 'ALTERNATE_IP_ENCODING',
      errorMessage: `Alternate or obfuscated IP encoding '${rawAuthorityHost}' is rejected.`,
    };
  }

  let parsed: URL;
  try {
    parsed = new URL(trimmed);
  } catch {
    return {
      valid: false,
      errorCode: 'MALFORMED_URL',
      errorMessage: 'Input could not be parsed as a valid HTTP/HTTPS URL.',
    };
  }

  if (parsed.username || parsed.password) {
    return {
      valid: false,
      errorCode: 'EMBEDDED_CREDENTIALS',
      errorMessage: 'URLs containing credentials are rejected.',
    };
  }

  const scheme = parsed.protocol === 'https:' ? 'https' : 'http';
  const defaultPort = scheme === 'https' ? 443 : 80;
  const port = parsed.port ? Number(parsed.port) : defaultPort;

  if (!Number.isInteger(port) || port < 1 || port > 65535) {
    return {
      valid: false,
      errorCode: 'DISALLOWED_PORT',
      errorMessage: 'URL port number is invalid.',
    };
  }

  if (!policy.allowedPorts.includes(port)) {
    return {
      valid: false,
      errorCode: 'DISALLOWED_PORT',
      errorMessage: `Port ${port} is not permitted by Sandbox policy. Allowed ports: ${policy.allowedPorts.join(', ')}.`,
    };
  }

  const normalizedHost = parsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
  if (!normalizedHost) {
    return {
      valid: false,
      errorCode: 'MALFORMED_URL',
      errorMessage: 'URL hostname is empty.',
    };
  }

  const validationNotes: string[] = [];
  const ipVersionNum = net.isIP(normalizedHost);
  const isIpLiteral = ipVersionNum === 4 || ipVersionNum === 6;

  if (isIpLiteral) {
    const ipCheck = classifyIpAddress(normalizedHost);
    const isDocIp = isDocumentationIp(normalizedHost);
    if (
      ipCheck.blockedForOutbound &&
      !(isDocIp && options?.allowDocumentationIpForSimulatedCorrelation)
    ) {
      return {
        valid: false,
        errorCode: 'BLOCKED_HOST_OR_IP',
        errorMessage: ipCheck.reason ?? `IP address '${normalizedHost}' is blocked by SSRF policy.`,
      };
    }
    if (isDocIp) {
      validationNotes.push(
        'Target uses an RFC 5737 / RFC 3849 documentation IP range; outbound live inspection remains blocked while simulated corpus correlation is permitted.',
      );
    }
  } else {
    // Reject trailing-dot tricks and non-hostname chars after punycode ASCII conversion
    const hostCheck = isBlockedHostname(normalizedHost);
    if (hostCheck.blocked) {
      return {
        valid: false,
        errorCode: 'BLOCKED_HOST_OR_IP',
        errorMessage: hostCheck.reason ?? `Hostname '${normalizedHost}' is blocked.`,
      };
    }

    if (!normalizedHost.includes('.')) {
      return {
        valid: false,
        errorCode: 'BLOCKED_HOST_OR_IP',
        errorMessage: `Single-label internal hostname '${normalizedHost}' is blocked by SSRF policy.`,
      };
    }

    const labels = normalizedHost.replace(/\.+$/, '').split('.');
    const validDnsHostname = labels.every(
      (label) =>
        label.length >= 1 &&
        label.length <= 63 &&
        /^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label),
    );
    if (!validDnsHostname || normalizedHost.length > 253) {
      return {
        valid: false,
        errorCode: 'AMBIGUOUS_HOSTNAME',
        errorMessage: `Hostname '${normalizedHost}' does not conform to strict DNS label syntax.`,
      };
    }

    if (labels.some((label) => label.startsWith('xn--'))) {
      validationNotes.push('Internationalized domain name (punycode xn-- label) detected.');
    }
  }

  // Canonicalize normalizedUrl without hash fragment and without default port
  const canonical = new URL(parsed.toString());
  canonical.hash = '';
  if ((scheme === 'http' && port === 80) || (scheme === 'https' && port === 443)) {
    canonical.port = '';
  }

  const outboundUrl = canonical.toString();
  const redactedRawInput = redactSensitiveQueryParams(trimmed);
  const redactedNormalizedUrl = redactSensitiveQueryParams(outboundUrl);
  const redactedQuery = redactQueryString(canonical.search || '');

  return {
    valid: true,
    outboundUrl,
    target: {
      rawInput: redactedRawInput,
      normalizedUrl: redactedNormalizedUrl,
      scheme,
      hostname: normalizedHost,
      port,
      pathname: canonical.pathname || '/',
      query: redactedQuery,
      isIpLiteral,
      ipVersion: isIpLiteral ? (ipVersionNum as 4 | 6) : null,
      resolvedIps: isIpLiteral ? [normalizedHost] : [],
      validationStatus: 'valid',
      validationNotes,
    },
  };
}
