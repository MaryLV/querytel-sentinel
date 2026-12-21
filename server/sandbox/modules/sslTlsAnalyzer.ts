import crypto from 'node:crypto';
import net from 'node:net';
import tls from 'node:tls';
import type {
  SandboxAnalysisModule,
  SandboxEvidence,
  SandboxFinding,
  SandboxTarget,
} from '../../../src/shared/types/security.ts';
import type { SandboxInspectionPolicy } from '../urlValidator.ts';
import {
  classifyIpAddress,
  isDomainAllowedByPolicy,
} from '../urlValidator.ts';
import { createPinnedDnsLookup } from '../safeHttpClient.ts';

function makeId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex')}`;
}

export const MAX_CERT_CHAIN_DEPTH = 8;
export const EXPIRING_SOON_DAYS = 14;
export const NEWLY_ISSUED_DAYS = 7;

export type TlsPublicKeyType = 'RSA' | 'EC' | 'Ed25519' | 'Ed448' | 'DSA' | 'unknown';

export interface TlsCertificateChainEntry {
  depth: number;
  subjectCN: string | null;
  subjectO: string | null;
  issuerCN: string | null;
  issuerO: string | null;
  validFrom: string | null;
  validTo: string | null;
  fingerprint256: string | null;
  serialNumber: string | null;
  keyType: TlsPublicKeyType | null;
  keySizeBits: number | null;
  ecCurve: string | null;
  isSelfSigned: boolean;
  isCa: boolean | null;
}

export interface TlsHandshakeSummary {
  authorized: boolean;
  authorizationError: string | null;
  protocol: string | null;
  cipherName: string | null;
  cipherStandardName: string | null;
  cipherVersion: string | null;
  subjectCN: string | null;
  issuerCN: string | null;
  validFrom: string | null;
  validTo: string | null;
  subjectAltNames: string[];
  fingerprint256: string | null;
  keyType: TlsPublicKeyType | null;
  keySizeBits: number | null;
  ecCurve: string | null;
  selfSigned: boolean;
  chain: TlsCertificateChainEntry[];
  cycleDetected: boolean;
  depthLimitExceeded: boolean;
}

export type TlsProbeFn = (params: {
  pinnedIp: string;
  port: number;
  servername: string;
  timeoutMs: number;
}) => Promise<TlsHandshakeSummary>;

const TLS_CERT_VERIFICATION_ERROR_CODES = new Set([
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_CRL',
  'UNABLE_TO_DECRYPT_CERT_SIGNATURE',
  'UNABLE_TO_DECRYPT_CRL_SIGNATURE',
  'UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY',
  'CERT_SIGNATURE_FAILURE',
  'CRL_SIGNATURE_FAILURE',
  'CERT_NOT_YET_VALID',
  'CERT_HAS_EXPIRED',
  'CRL_NOT_YET_VALID',
  'CRL_HAS_EXPIRED',
  'ERROR_IN_CERT_NOT_BEFORE_FIELD',
  'ERROR_IN_CERT_NOT_AFTER_FIELD',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'CERT_CHAIN_TOO_LONG',
  'CERT_REVOKED',
  'INVALID_CA',
  'PATH_LENGTH_EXCEEDED',
  'INVALID_PURPOSE',
  'CERT_UNTRUSTED',
  'CERT_REJECTED',
  'HOSTNAME_MISMATCH',
  'ERR_TLS_CERT_ALTNAME_INVALID',
]);

const INCOMPLETE_CHAIN_ERROR_CODES = new Set([
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
]);

function extractDnField(
  dn: tls.PeerCertificate['subject'] | undefined,
  field: 'CN' | 'O',
): string | null {
  if (!dn) return null;
  const val = dn[field];
  if (typeof val === 'string') {
    const trimmed = val.trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  if (Array.isArray(val) && val.length > 0 && typeof val[0] === 'string') {
    const trimmed = val[0].trim();
    return trimmed.length > 0 ? trimmed : null;
  }
  return null;
}

function normalizeFingerprint256(cert: Partial<tls.DetailedPeerCertificate>): string | null {
  if (typeof cert.fingerprint256 === 'string' && cert.fingerprint256.trim().length > 0) {
    return cert.fingerprint256.trim().toUpperCase();
  }
  if (Buffer.isBuffer(cert.raw) && cert.raw.length > 0) {
    const hex = crypto.createHash('sha256').update(cert.raw).digest('hex').toUpperCase();
    return hex.match(/.{1,2}/g)?.join(':') ?? hex;
  }
  return null;
}

function inferCurveBits(curve: string | null): number | null {
  if (!curve) return null;
  const lower = curve.toLowerCase();
  if (lower.includes('192')) return 192;
  if (lower.includes('224')) return 224;
  if (lower.includes('256') || lower === 'prime256v1' || lower === 'p-256') return 256;
  if (lower.includes('384') || lower === 'p-384') return 384;
  if (lower.includes('521') || lower === 'p-521') return 521;
  return null;
}

function extractPublicKeyMetadata(cert: Partial<tls.DetailedPeerCertificate>): {
  keyType: TlsPublicKeyType | null;
  keySizeBits: number | null;
  ecCurve: string | null;
  isCa: boolean | null;
} {
  let keyType: TlsPublicKeyType | null = null;
  let keySizeBits: number | null =
    typeof cert.bits === 'number' && Number.isFinite(cert.bits) && cert.bits > 0
      ? cert.bits
      : null;
  let ecCurve: string | null =
    (typeof cert.nistCurve === 'string' && cert.nistCurve.trim()) ||
    (typeof cert.asn1Curve === 'string' && cert.asn1Curve.trim()) ||
    null;
  let isCa: boolean | null = null;

  // Prefer authoritative X509Certificate DER parsing when raw bytes are present
  if (Buffer.isBuffer(cert.raw) && cert.raw.length > 0) {
    try {
      const x509 = new crypto.X509Certificate(cert.raw);
      isCa = x509.ca;
      const pub = x509.publicKey;
      const asymType = pub.asymmetricKeyType;
      const details = pub.asymmetricKeyDetails;

      if (asymType === 'rsa' || asymType === 'rsa-pss') {
        keyType = 'RSA';
        if (typeof details?.modulusLength === 'number') {
          keySizeBits = details.modulusLength;
        }
      } else if (asymType === 'ec') {
        keyType = 'EC';
        if (typeof details?.namedCurve === 'string') {
          ecCurve = details.namedCurve;
          if (keySizeBits === null) {
            keySizeBits = inferCurveBits(ecCurve);
          }
        }
      } else if (asymType === 'ed25519') {
        keyType = 'Ed25519';
        keySizeBits = 256;
      } else if (asymType === 'ed448') {
        keyType = 'Ed448';
        keySizeBits = 448;
      } else if (asymType === 'dsa') {
        keyType = 'DSA';
        if (typeof details?.modulusLength === 'number') {
          keySizeBits = details.modulusLength;
        }
      } else if (asymType) {
        keyType = 'unknown';
      }
    } catch {
      // Fall back to Node PeerCertificate properties without fabricating data
    }
  }

  if (keyType === null) {
    if (ecCurve) {
      keyType = 'EC';
      if (keySizeBits === null) {
        keySizeBits = inferCurveBits(ecCurve);
      }
    } else if (
      (typeof cert.modulus === 'string' && cert.modulus.length > 0) ||
      (typeof cert.exponent === 'string' && cert.exponent.length > 0)
    ) {
      keyType = 'RSA';
    } else if (keySizeBits !== null) {
      // Only label RSA/EC if key size is paired with curve/modulus; otherwise keep unknown
      keyType = 'unknown';
    }
  }

  return { keyType, keySizeBits, ecCurve, isCa };
}

function isEmptyPeerCert(cert: unknown): boolean {
  if (!cert || typeof cert !== 'object') return true;
  const obj = cert as Record<string, unknown>;
  return (
    !obj.subject &&
    !obj.issuer &&
    !obj.fingerprint256 &&
    !obj.fingerprint &&
    !obj.valid_from &&
    !obj.valid_to &&
    !obj.raw
  );
}

function computeCertIdentityKey(cert: Partial<tls.DetailedPeerCertificate>): string | null {
  const fp256 = normalizeFingerprint256(cert);
  if (fp256) return `fp256:${fp256}`;
  if (typeof cert.fingerprint === 'string' && cert.fingerprint.trim()) {
    return `fp1:${cert.fingerprint.trim().toUpperCase()}`;
  }
  const serial = typeof cert.serialNumber === 'string' ? cert.serialNumber.trim() : '';
  const sub = extractDnField(cert.subject, 'CN') ?? '';
  const iss = extractDnField(cert.issuer, 'CN') ?? '';
  if (serial || sub || iss) {
    return `meta:${serial}|${sub}|${iss}`;
  }
  return null;
}

function subjectsEqual(
  a: tls.PeerCertificate['subject'] | undefined,
  b: tls.PeerCertificate['issuer'] | undefined,
): boolean {
  if (!a || !b) return false;
  const aCn = extractDnField(a, 'CN');
  const bCn = extractDnField(b, 'CN');
  const aO = extractDnField(a, 'O');
  const bO = extractDnField(b, 'O');
  if (aCn && bCn) {
    return aCn === bCn && (aO === bO || !aO || !bO);
  }
  return Boolean(aO && bO && aO === bO);
}

export interface ExtractedCertificateChain {
  chain: TlsCertificateChainEntry[];
  cycleDetected: boolean;
  depthLimitExceeded: boolean;
  leafSubjectAltNames: string[];
}

/**
 * Safely traverses a Node.js `getPeerCertificate(true)` chain with strict cycle
 * detection and maximum chain depth bounds. Distinguishes normal self-signed/root
 * termination (`cert.issuerCertificate === cert`) from invalid multi-node cycles
 * (`A -> B -> A`).
 */
export function extractCertificateChain(
  peerCert: Partial<tls.DetailedPeerCertificate> | null | undefined,
  maxDepth: number = MAX_CERT_CHAIN_DEPTH,
): ExtractedCertificateChain {
  if (isEmptyPeerCert(peerCert)) {
    return {
      chain: [],
      cycleDetected: false,
      depthLimitExceeded: false,
      leafSubjectAltNames: [],
    };
  }

  const effectiveMaxDepth = Math.max(1, maxDepth);
  const chain: TlsCertificateChainEntry[] = [];
  const seenRefs = new Set<object>();
  const seenKeys = new Set<string>();
  let cycleDetected = false;
  let depthLimitExceeded = false;

  const sanRaw =
    typeof peerCert?.subjectaltname === 'string' ? peerCert.subjectaltname : '';
  const leafSubjectAltNames = sanRaw
    .split(',')
    .map((s) => s.trim())
    .filter(Boolean)
    .slice(0, 32);

  let current: Partial<tls.DetailedPeerCertificate> | undefined = peerCert ?? undefined;
  let depth = 0;

  while (current && !isEmptyPeerCert(current)) {
    const currentKey = computeCertIdentityKey(current);
    seenRefs.add(current);
    if (currentKey) {
      seenKeys.add(currentKey);
    }

    const subjectCN = extractDnField(current.subject, 'CN');
    const subjectO = extractDnField(current.subject, 'O');
    const issuerCN = extractDnField(current.issuer, 'CN');
    const issuerO = extractDnField(current.issuer, 'O');
    const fingerprint256 = normalizeFingerprint256(current);
    const keyMeta = extractPublicKeyMetadata(current);

    const next = current.issuerCertificate as
      | Partial<tls.DetailedPeerCertificate>
      | undefined;
    const nextKey = next && !isEmptyPeerCert(next) ? computeCertIdentityKey(next) : null;
    const isSelfTerminating =
      Boolean(next && (next === current || (currentKey && nextKey && nextKey === currentKey))) ||
      subjectsEqual(current.subject, current.issuer);

    chain.push({
      depth,
      subjectCN,
      subjectO,
      issuerCN,
      issuerO,
      validFrom: typeof current.valid_from === 'string' ? current.valid_from : null,
      validTo: typeof current.valid_to === 'string' ? current.valid_to : null,
      fingerprint256,
      serialNumber:
        typeof current.serialNumber === 'string' && current.serialNumber.trim()
          ? current.serialNumber.trim()
          : null,
      keyType: keyMeta.keyType,
      keySizeBits: keyMeta.keySizeBits,
      ecCurve: keyMeta.ecCurve,
      isSelfSigned: isSelfTerminating,
      isCa: keyMeta.isCa,
    });

    if (!next || isEmptyPeerCert(next)) {
      break;
    }

    // Normal self-signed or root CA termination (self-reference)
    if (next === current || (currentKey && nextKey && nextKey === currentKey)) {
      break;
    }

    // Multi-node cycle (points back to an ancestor certificate already visited)
    if (seenRefs.has(next) || (nextKey && seenKeys.has(nextKey))) {
      cycleDetected = true;
      break;
    }

    depth += 1;
    if (depth >= effectiveMaxDepth) {
      depthLimitExceeded = true;
      break;
    }

    current = next;
  }

  return {
    chain,
    cycleDetected,
    depthLimitExceeded,
    leafSubjectAltNames,
  };
}

export interface CertificateValidityAnalysis {
  parseable: boolean;
  validFromIso: string | null;
  validToIso: string | null;
  isExpired: boolean;
  isNotYetValid: boolean;
  isExpiringSoon: boolean;
  isNewlyIssued: boolean;
  daysUntilExpiry: number | null;
  certificateAgeDays: number | null;
}

export function evaluateCertificateValidity(
  validFrom: string | null,
  validTo: string | null,
  nowMs: number = Date.now(),
): CertificateValidityAnalysis {
  const fromMs = validFrom ? Date.parse(validFrom) : NaN;
  const toMs = validTo ? Date.parse(validTo) : NaN;
  if (!Number.isFinite(fromMs) || !Number.isFinite(toMs)) {
    return {
      parseable: false,
      validFromIso: Number.isFinite(fromMs) ? new Date(fromMs).toISOString() : null,
      validToIso: Number.isFinite(toMs) ? new Date(toMs).toISOString() : null,
      isExpired: false,
      isNotYetValid: false,
      isExpiringSoon: false,
      isNewlyIssued: false,
      daysUntilExpiry: null,
      certificateAgeDays: null,
    };
  }

  const DAY_MS = 24 * 60 * 60 * 1000;
  const daysUntilExpiry = Number(((toMs - nowMs) / DAY_MS).toFixed(2));
  const certificateAgeDays = Number(((nowMs - fromMs) / DAY_MS).toFixed(2));
  const isExpired = nowMs > toMs;
  const isNotYetValid = nowMs < fromMs;
  const isExpiringSoon = !isExpired && !isNotYetValid && daysUntilExpiry <= EXPIRING_SOON_DAYS;
  const isNewlyIssued = !isNotYetValid && certificateAgeDays >= 0 && certificateAgeDays < NEWLY_ISSUED_DAYS;

  return {
    parseable: true,
    validFromIso: new Date(fromMs).toISOString(),
    validToIso: new Date(toMs).toISOString(),
    isExpired,
    isNotYetValid,
    isExpiringSoon,
    isNewlyIssued,
    daysUntilExpiry,
    certificateAgeDays,
  };
}

function matchDnsPattern(hostname: string, pattern: string): boolean {
  const host = hostname.trim().toLowerCase().replace(/\.+$/, '');
  const pat = pattern.trim().toLowerCase().replace(/\.+$/, '');
  if (!host || !pat) return false;
  if (host === pat) return true;

  // RFC 6125 single-label leftmost wildcard matching (*.example.com)
  if (pat.startsWith('*.')) {
    const suffix = pat.slice(2);
    // Reject overly broad wildcards like '*.com' or '*'
    if (!suffix.includes('.') || suffix.includes('*')) return false;
    const hostLabels = host.split('.');
    const suffixLabels = suffix.split('.');
    if (hostLabels.length !== suffixLabels.length + 1) return false;
    if (!hostLabels[0] || hostLabels[0].startsWith('xn--')) return false;
    return hostLabels.slice(1).join('.') === suffix;
  }
  return false;
}

export interface HostnameValidationResult {
  evaluated: boolean;
  matched: boolean;
  matchedEntry: string | null;
  checkedEntries: string[];
  usedLegacyCnFallback: boolean;
  detail: string;
}

export function validateCertificateHostname(
  hostname: string,
  subjectCN: string | null,
  subjectAltNames: string[],
  isIpLiteral: boolean,
): HostnameValidationResult {
  const cleanHost = hostname.trim().toLowerCase().replace(/^\[|\]$/g, '').replace(/\.+$/, '');
  const dnsSans: string[] = [];
  const ipSans: string[] = [];

  for (const rawEntry of subjectAltNames) {
    const trimmed = rawEntry.trim();
    if (/^DNS:/i.test(trimmed)) {
      const val = trimmed.slice(4).trim();
      if (val) dnsSans.push(val);
    } else if (/^IP(?:\s+Address)?:/i.test(trimmed)) {
      const val = trimmed.replace(/^IP(?:\s+Address)?:/i, '').trim().replace(/^\[|\]$/g, '');
      if (val) ipSans.push(val);
    } else if (trimmed && !trimmed.includes(':')) {
      dnsSans.push(trimmed);
    }
  }

  if (isIpLiteral) {
    const checked = ipSans.length > 0 ? ipSans : subjectCN ? [subjectCN] : [];
    if (checked.length === 0) {
      return {
        evaluated: false,
        matched: false,
        matchedEntry: null,
        checkedEntries: [],
        usedLegacyCnFallback: false,
        detail: 'Certificate provided no IP Subject Alternative Names or CN to match against IP literal.',
      };
    }
    const matchedIp = ipSans.find((ip) => ip.toLowerCase() === cleanHost);
    if (matchedIp) {
      return {
        evaluated: true,
        matched: true,
        matchedEntry: `IP:${matchedIp}`,
        checkedEntries: ipSans.map((i) => `IP:${i}`),
        usedLegacyCnFallback: false,
        detail: `IP literal '${cleanHost}' matched IP SAN '${matchedIp}'.`,
      };
    }
    return {
      evaluated: true,
      matched: false,
      matchedEntry: null,
      checkedEntries: checked,
      usedLegacyCnFallback: ipSans.length === 0,
      detail: `IP literal '${cleanHost}' did not match certificate IP SANs (${ipSans.join(', ') || 'none'}).`,
    };
  }

  // RFC 6125: when DNS SANs exist, match strictly against SANs (ignore CN)
  if (dnsSans.length > 0) {
    const match = dnsSans.find((entry) => matchDnsPattern(cleanHost, entry));
    if (match) {
      return {
        evaluated: true,
        matched: true,
        matchedEntry: `DNS:${match}`,
        checkedEntries: dnsSans.map((d) => `DNS:${d}`),
        usedLegacyCnFallback: false,
        detail: `Hostname '${cleanHost}' matched certificate SAN 'DNS:${match}'.`,
      };
    }
    return {
      evaluated: true,
      matched: false,
      matchedEntry: null,
      checkedEntries: dnsSans.map((d) => `DNS:${d}`),
      usedLegacyCnFallback: false,
      detail: `Hostname '${cleanHost}' does not match any certificate SAN (${dnsSans.slice(0, 8).join(', ')}).`,
    };
  }

  // Legacy CN fallback when SAN extension is absent
  if (subjectCN) {
    const matched = matchDnsPattern(cleanHost, subjectCN);
    return {
      evaluated: true,
      matched,
      matchedEntry: matched ? `CN:${subjectCN}` : null,
      checkedEntries: [`CN:${subjectCN}`],
      usedLegacyCnFallback: true,
      detail: matched
        ? `Hostname '${cleanHost}' matched legacy Subject CN '${subjectCN}', but certificate lacks SAN extension.`
        : `Hostname '${cleanHost}' does not match Subject CN '${subjectCN}' (no SAN extension present).`,
    };
  }

  return {
    evaluated: false,
    matched: false,
    matchedEntry: null,
    checkedEntries: [],
    usedLegacyCnFallback: false,
    detail: 'Certificate exposed neither Subject Alternative Names nor Subject CN.',
  };
}

export interface ProtocolCipherEvaluation {
  protocolStatus: 'modern' | 'deprecated' | 'broken' | 'unknown';
  protocolDetail: string;
  cipherStrength: 'strong' | 'weak' | 'broken' | 'unknown';
  cipherDetail: string;
}

export function evaluateTlsProtocolAndCipher(
  protocol: string | null,
  cipherName: string | null,
  cipherStandardName: string | null,
): ProtocolCipherEvaluation {
  let protocolStatus: ProtocolCipherEvaluation['protocolStatus'] = 'unknown';
  let protocolDetail = 'Negotiated TLS protocol version was not reported.';

  if (protocol) {
    if (/^SSLv[23]$/i.test(protocol)) {
      protocolStatus = 'broken';
      protocolDetail = `Endpoint negotiated obsolete protocol ${protocol}, which is cryptographically broken.`;
    } else if (/^TLSv1(?:\.0|\.1)?$/i.test(protocol)) {
      protocolStatus = 'deprecated';
      protocolDetail = `Endpoint negotiated deprecated protocol ${protocol} (RFC 8996 deprecates TLS 1.0/1.1).`;
    } else if (/^TLSv1\.[23]$/i.test(protocol)) {
      protocolStatus = 'modern';
      protocolDetail = `Negotiated modern transport protocol ${protocol}.`;
    } else {
      protocolStatus = 'unknown';
      protocolDetail = `Observed unrecognized protocol identifier '${protocol}'.`;
    }
  }

  const effectiveCipher = (cipherStandardName || cipherName || '').trim();
  const cipherUpper = effectiveCipher.toUpperCase();
  let cipherStrength: ProtocolCipherEvaluation['cipherStrength'] = 'unknown';
  let cipherDetail = 'Negotiated cipher suite was not reported.';

  if (cipherUpper) {
    const isBroken =
      /(?:^|[_-])(?:NULL|ENULL|ANULL|ADH|AECDH|EXP|EXPORT|RC4|RC2|MD5)(?:$|[_-])/.test(
        cipherUpper,
      ) ||
      (/(?:^|[_-])DES(?:$|[_-])/.test(cipherUpper) && !cipherUpper.includes('3DES') && !cipherUpper.includes('CBC3'));

    const isWeak =
      !isBroken &&
      (/(?:3DES|DES-CBC3|SEED|IDEA)/.test(cipherUpper) ||
        /^TLS_RSA_WITH_/.test(cipherUpper) ||
        /^(?:AES128|AES256|CAMELLIA128|CAMELLIA256)-(?:SHA|SHA256|GCM)/.test(cipherUpper) ||
        (/(?:CBC|SHA$)/.test(cipherUpper) &&
          !/(?:GCM|CHACHA20|CCM|SHA256|SHA384)/.test(cipherUpper)));

    if (isBroken) {
      cipherStrength = 'broken';
      cipherDetail = `Negotiated broken cipher suite '${effectiveCipher}' (null/export/anonymous/RC4/DES/MD5 primitive).`;
    } else if (isWeak) {
      cipherStrength = 'weak';
      cipherDetail = `Negotiated weak or legacy cipher suite '${effectiveCipher}' (lacks forward secrecy or relies on legacy CBC/3DES/SHA-1 primitives).`;
    } else {
      cipherStrength = 'strong';
      cipherDetail = `Negotiated modern cipher suite '${effectiveCipher}'.`;
    }
  }

  return {
    protocolStatus,
    protocolDetail,
    cipherStrength,
    cipherDetail,
  };
}

export interface PublicKeyEvaluation {
  status: 'strong' | 'weak' | 'insufficient' | 'unknown';
  detail: string;
}

export function evaluatePublicKeyStrength(
  keyType: TlsPublicKeyType | null,
  keySizeBits: number | null,
  ecCurve: string | null,
): PublicKeyEvaluation {
  if (!keyType && keySizeBits === null) {
    return {
      status: 'unknown',
      detail: 'Leaf certificate public key type and size were not exposed by the TLS handshake.',
    };
  }

  if (keyType === 'RSA') {
    if (keySizeBits === null) {
      return { status: 'unknown', detail: 'RSA public key detected, but key size in bits was unavailable.' };
    }
    if (keySizeBits < 2048) {
      return {
        status: 'insufficient',
        detail: `RSA public key is ${keySizeBits} bits, below the 2048-bit minimum cryptographic standard.`,
      };
    }
    return {
      status: 'strong',
      detail: `RSA ${keySizeBits}-bit public key meets modern strength guidelines (>= 2048 bits).`,
    };
  }

  if (keyType === 'EC') {
    const bits = keySizeBits ?? inferCurveBits(ecCurve);
    if (bits === null) {
      return {
        status: 'unknown',
        detail: `Elliptic-curve public key (${ecCurve ?? 'unspecified curve'}) detected; key bit length unavailable.`,
      };
    }
    if (bits < 224) {
      return {
        status: 'insufficient',
        detail: `Elliptic-curve key (${ecCurve ?? `${bits}-bit`}) is ${bits} bits, below minimum recommended 256-bit ECDSA strength.`,
      };
    }
    if (bits < 256) {
      return {
        status: 'weak',
        detail: `Elliptic-curve key (${ecCurve ?? `${bits}-bit`}) uses legacy ${bits}-bit curve strength (256-bit P-256+ recommended).`,
      };
    }
    return {
      status: 'strong',
      detail: `Elliptic-curve ${bits}-bit public key${ecCurve ? ` (${ecCurve})` : ''} meets modern strength guidelines.`,
    };
  }

  if (keyType === 'Ed25519' || keyType === 'Ed448') {
    return {
      status: 'strong',
      detail: `Modern ${keyType} public key (${keySizeBits ?? (keyType === 'Ed25519' ? 256 : 448)}-bit).`,
    };
  }

  if (keyType === 'DSA') {
    if (keySizeBits !== null && keySizeBits < 2048) {
      return {
        status: 'insufficient',
        detail: `DSA public key is ${keySizeBits} bits, below the 2048-bit minimum standard.`,
      };
    }
    return {
      status: 'weak',
      detail: `Legacy DSA public key${keySizeBits ? ` (${keySizeBits}-bit)` : ''} observed.`,
    };
  }

  if (keySizeBits !== null && keySizeBits < 256) {
    return {
      status: 'unknown',
      detail: `Observed ${keySizeBits}-bit public key of unrecognized algorithm type.`,
    };
  }

  return {
    status: 'unknown',
    detail: `Public key algorithm '${keyType ?? 'unknown'}'${keySizeBits ? ` (${keySizeBits}-bit)` : ''}.`,
  };
}

function buildSummaryFromSocketState(params: {
  peerCert: Partial<tls.DetailedPeerCertificate> | null | undefined;
  authorized: boolean;
  authorizationError: string | null;
  protocol: string | null;
  cipher: tls.CipherNameAndProtocol | null;
}): TlsHandshakeSummary {
  const extracted = extractCertificateChain(params.peerCert, MAX_CERT_CHAIN_DEPTH);
  const leaf = extracted.chain[0] ?? null;
  const authErr = params.authorizationError;
  const selfSigned =
    Boolean(leaf?.isSelfSigned && extracted.chain.length === 1) ||
    Boolean(authErr && /SELF_SIGNED/i.test(authErr));

  return {
    authorized: params.authorized,
    authorizationError: authErr,
    protocol: params.protocol,
    cipherName: params.cipher?.name ?? null,
    cipherStandardName: params.cipher?.standardName ?? null,
    cipherVersion: params.cipher?.version ?? null,
    subjectCN: leaf?.subjectCN ?? null,
    issuerCN: leaf?.issuerCN ?? null,
    validFrom: leaf?.validFrom ?? null,
    validTo: leaf?.validTo ?? null,
    subjectAltNames: extracted.leafSubjectAltNames,
    fingerprint256: leaf?.fingerprint256 ?? null,
    keyType: leaf?.keyType ?? null,
    keySizeBits: leaf?.keySizeBits ?? null,
    ecCurve: leaf?.ecCurve ?? null,
    selfSigned,
    chain: extracted.chain,
    cycleDetected: extracted.cycleDetected,
    depthLimitExceeded: extracted.depthLimitExceeded,
  };
}

/**
 * Strict, SSRF-hardened pinned TLS probe:
 * - Connects strictly to `pinnedIp` via Node.js 20+ compatible `createPinnedDnsLookup`
 *   (no secondary OS DNS resolution / DNS rebinding possible).
 * - Enforces `rejectUnauthorized: true` unconditionally (never weakens TLS verification).
 * - Inspects `socket.getPeerCertificate(true)` on verified handshakes and captures
 *   certificate verification failures cleanly without ever transmitting application data.
 */
export const defaultTlsProbe: TlsProbeFn = async ({
  pinnedIp,
  port,
  servername,
  timeoutMs,
}): Promise<TlsHandshakeSummary> => {
  const ipCheck = classifyIpAddress(pinnedIp);
  if (!ipCheck.valid || ipCheck.blockedForOutbound || !ipCheck.version) {
    throw new Error(ipCheck.reason ?? `Refused TLS connection to blocked IP '${pinnedIp}'.`);
  }
  const pinnedFamily = ipCheck.version;

  return new Promise<TlsHandshakeSummary>((resolve, reject) => {
    let settled = false;
    let capturedIdentityCert: Partial<tls.DetailedPeerCertificate> | null = null;

    const finish = (fn: () => void) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      fn();
    };

    const pinnedLookup = createPinnedDnsLookup(pinnedIp, pinnedFamily);
    const socket = tls.connect(
      {
        host: pinnedIp,
        port,
        servername: net.isIP(servername) ? undefined : servername,
        lookup: pinnedLookup as tls.ConnectionOptions['lookup'],
        rejectUnauthorized: true,
        checkServerIdentity: (host, cert) => {
          capturedIdentityCert = cert as Partial<tls.DetailedPeerCertificate>;
          return tls.checkServerIdentity(host, cert);
        },
      },
      () => {
        const peerCert = socket.getPeerCertificate(true);
        const authorized = socket.authorized;
        const authErr = socket.authorizationError ? String(socket.authorizationError) : null;
        const protocol = socket.getProtocol();
        const cipher = socket.getCipher() ?? null;

        socket.end();
        finish(() =>
          resolve(
            buildSummaryFromSocketState({
              peerCert,
              authorized,
              authorizationError: authErr,
              protocol,
              cipher,
            }),
          ),
        );
      },
    );

    const timer = setTimeout(() => {
      socket.destroy();
      finish(() => reject(new Error(`TLS handshake timed out after ${timeoutMs} ms.`)));
    }, timeoutMs);

    socket.on('error', (err: NodeJS.ErrnoException & { cert?: Partial<tls.DetailedPeerCertificate> }) => {
      const errCode = typeof err.code === 'string' ? err.code : '';
      const socketAuthErr = socket.authorizationError ? String(socket.authorizationError) : '';
      const isCertVerificationError =
        TLS_CERT_VERIFICATION_ERROR_CODES.has(errCode) ||
        TLS_CERT_VERIFICATION_ERROR_CODES.has(socketAuthErr);

      if (isCertVerificationError) {
        let peerCert: Partial<tls.DetailedPeerCertificate> | null = null;
        let protocol: string | null = null;
        let cipher: tls.CipherNameAndProtocol | null = null;
        try {
          const fromSocket = socket.getPeerCertificate(true);
          if (!isEmptyPeerCert(fromSocket)) {
            peerCert = fromSocket;
          }
        } catch {
          // Socket may already be tearing down
        }
        if (!peerCert && err.cert && !isEmptyPeerCert(err.cert)) {
          peerCert = err.cert;
        }
        if (!peerCert && capturedIdentityCert && !isEmptyPeerCert(capturedIdentityCert)) {
          peerCert = capturedIdentityCert;
        }
        try {
          protocol = socket.getProtocol();
        } catch {
          protocol = null;
        }
        try {
          cipher = socket.getCipher() ?? null;
        } catch {
          cipher = null;
        }

        socket.destroy();
        finish(() =>
          resolve(
            buildSummaryFromSocketState({
              peerCert,
              authorized: false,
              authorizationError: socketAuthErr || errCode || err.message,
              protocol,
              cipher,
            }),
          ),
        );
        return;
      }

      socket.destroy();
      finish(() => reject(err));
    });
  });
};

export interface SslTlsAnalyzerInput {
  target: SandboxTarget;
  pinnedIp: string | null;
  policy: SandboxInspectionPolicy;
  tlsProbe?: TlsProbeFn;
  nowMs?: number;
}

export async function runSslTlsAnalysisModule(
  input: SslTlsAnalyzerInput,
): Promise<SandboxAnalysisModule> {
  const startedAt = new Date().toISOString();
  const { target, pinnedIp, policy } = input;
  const tlsProbe = input.tlsProbe ?? defaultTlsProbe;
  const nowMs = input.nowMs ?? Date.now();
  const findings: SandboxFinding[] = [];

  if (target.scheme !== 'https') {
    const completedAt = new Date().toISOString();
    return {
      moduleId: 'ssl_tls_analysis',
      name: 'SSL/TLS Analysis',
      status: 'unavailable',
      provenance: 'LOCAL_TELEMETRY',
      startedAt,
      completedAt,
      summary: 'Target uses plaintext HTTP; no SSL/TLS certificate is negotiated on this URL.',
      limitations: [
        'Plaintext HTTP URLs do not expose a TLS certificate. No certificate attributes were inferred or fabricated.',
      ],
      findings,
      metadata: {
        scheme: target.scheme,
        certificateInspected: false,
      },
    };
  }

  if (!policy.liveInspectionEnabled || !isDomainAllowedByPolicy(target.hostname, policy)) {
    const completedAt = new Date().toISOString();
    return {
      moduleId: 'ssl_tls_analysis',
      name: 'SSL/TLS Analysis',
      status: 'unavailable',
      provenance: 'LOCAL_TELEMETRY',
      startedAt,
      completedAt,
      summary:
        'Live TLS certificate inspection is disabled or target is outside the server allowlist. No certificate data fabricated.',
      limitations: [
        !policy.liveInspectionEnabled
          ? 'SANDBOX_LIVE_INSPECTION_ENABLED=false disables live TLS handshakes.'
          : `Hostname '${target.hostname}' is outside SANDBOX_ALLOWED_DOMAINS allowlist.`,
      ],
      findings,
      metadata: {
        scheme: target.scheme,
        certificateInspected: false,
      },
    };
  }

  if (!pinnedIp) {
    const completedAt = new Date().toISOString();
    return {
      moduleId: 'ssl_tls_analysis',
      name: 'SSL/TLS Analysis',
      status: 'unavailable',
      provenance: 'LOCAL_TELEMETRY',
      startedAt,
      completedAt,
      summary: 'No validated public IP was available for pinned TLS handshake.',
      limitations: ['TLS inspection requires a validated public IP address from DNS or IP literal check.'],
      findings,
      metadata: { certificateInspected: false },
    };
  }

  const ipCheck = classifyIpAddress(pinnedIp);
  if (ipCheck.blockedForOutbound) {
    const completedAt = new Date().toISOString();
    return {
      moduleId: 'ssl_tls_analysis',
      name: 'SSL/TLS Analysis',
      status: 'blocked',
      provenance: 'LOCAL_TELEMETRY',
      startedAt,
      completedAt,
      summary: `TLS handshake blocked by SSRF guard for IP ${pinnedIp}.`,
      limitations: [ipCheck.reason ?? 'Blocked internal/reserved IP address.'],
      findings,
      metadata: { certificateInspected: false, blockedIp: pinnedIp },
    };
  }

  try {
    const cert = await tlsProbe({
      pinnedIp,
      port: target.port,
      servername: target.hostname,
      timeoutMs: policy.connectTimeoutMs,
    });

    const ts = new Date().toISOString();
    const chain = cert.chain ?? [];
    const leaf = chain[0] ?? null;
    const authErr = cert.authorizationError ?? null;
    const effectiveSubjectCN = cert.subjectCN ?? leaf?.subjectCN ?? null;
    const effectiveIssuerCN = cert.issuerCN ?? leaf?.issuerCN ?? null;
    const effectiveValidFrom = cert.validFrom ?? leaf?.validFrom ?? null;
    const effectiveValidTo = cert.validTo ?? leaf?.validTo ?? null;
    const effectiveFp256 = cert.fingerprint256 ?? leaf?.fingerprint256 ?? null;
    const effectiveKeyType = cert.keyType ?? leaf?.keyType ?? null;
    const effectiveKeyBits = cert.keySizeBits ?? leaf?.keySizeBits ?? null;
    const effectiveEcCurve = cert.ecCurve ?? leaf?.ecCurve ?? null;
    const effectiveSans = cert.subjectAltNames ?? [];

    const validity = evaluateCertificateValidity(effectiveValidFrom, effectiveValidTo, nowMs);
    const hostnameCheck = validateCertificateHostname(
      target.hostname,
      effectiveSubjectCN,
      effectiveSans,
      target.isIpLiteral,
    );
    const protoCipher = evaluateTlsProtocolAndCipher(
      cert.protocol,
      cert.cipherName ?? null,
      cert.cipherStandardName ?? null,
    );
    const keyEval = evaluatePublicKeyStrength(
      effectiveKeyType,
      effectiveKeyBits,
      effectiveEcCurve,
    );

    const authErrCode = authErr ? authErr.trim().toUpperCase() : '';
    const isAuthExpired = authErrCode.includes('CERT_HAS_EXPIRED');
    const isAuthNotYetValid = authErrCode.includes('CERT_NOT_YET_VALID');
    const isAuthHostnameMismatch =
      authErrCode.includes('ERR_TLS_CERT_ALTNAME_INVALID') ||
      authErrCode.includes('HOSTNAME_MISMATCH');
    const isAuthSelfSignedLeaf = authErrCode.includes('DEPTH_ZERO_SELF_SIGNED_CERT');
    const isAuthSelfSignedInChain = authErrCode.includes('SELF_SIGNED_CERT_IN_CHAIN');
    const isAuthIncompleteChain = INCOMPLETE_CHAIN_ERROR_CODES.has(authErrCode);

    const isExpired = validity.isExpired || isAuthExpired;
    const isNotYetValid = validity.isNotYetValid || isAuthNotYetValid;
    const isHostnameMismatch =
      (hostnameCheck.evaluated && !hostnameCheck.matched) || isAuthHostnameMismatch;
    const isSelfSignedLeaf =
      isAuthSelfSignedLeaf ||
      (cert.selfSigned && !isAuthSelfSignedInChain && chain.length <= 1);
    const isSelfSignedChain =
      isAuthSelfSignedInChain || (cert.selfSigned && chain.length > 1);
    const isIncompleteChain =
      isAuthIncompleteChain ||
      (!cert.authorized &&
        !isSelfSignedLeaf &&
        !isSelfSignedChain &&
        ((chain.length === 1 && leaf !== null && !leaf.isSelfSigned) ||
          (chain.length > 1 && !chain[chain.length - 1].isSelfSigned)));

    // Core structured evidence records
    const leafCertEv: SandboxEvidence = {
      id: makeId('EV-TLS'),
      type: 'tls_certificate',
      label: 'Leaf TLS Certificate & SHA-256 Fingerprint',
      value: `Subject=${effectiveSubjectCN ?? 'unknown'} | Issuer=${effectiveIssuerCN ?? 'unknown'}${
        effectiveFp256 ? ` | SHA256=${effectiveFp256}` : ''
      }`,
      detail: `Authorized=${cert.authorized}${authErr ? ` (${authErr})` : ''}, ValidFrom=${
        effectiveValidFrom ?? 'n/a'
      }, ValidTo=${effectiveValidTo ?? 'n/a'}, SANs=${effectiveSans.length}.`,
      provenance: 'LOCAL_TELEMETRY',
      reliability: 'high',
      collectedAt: ts,
    };

    const chainSubjects = chain.map(
      (entry) => entry.subjectCN ?? entry.subjectO ?? `Depth-${entry.depth}`,
    );
    const chainFingerprints = chain
      .map((entry) => entry.fingerprint256)
      .filter((fp): fp is string => Boolean(fp));

    const chainEv: SandboxEvidence | null =
      chain.length > 0
        ? {
            id: makeId('EV-TLS'),
            type: 'tls_certificate',
            label: `Certificate Chain (${chain.length} Certificate(s))`,
            value: chainSubjects.join(' -> ').slice(0, 400),
            detail: `Depth=${chain.length}/${MAX_CERT_CHAIN_DEPTH}, CycleDetected=${Boolean(
              cert.cycleDetected,
            )}, DepthLimitExceeded=${Boolean(cert.depthLimitExceeded)}, Fingerprints=${chainFingerprints.length}.`,
            provenance: 'LOCAL_TELEMETRY',
            reliability: 'high',
            collectedAt: ts,
          }
        : null;

    const cipherLabel = cert.cipherStandardName ?? cert.cipherName ?? 'unavailable';
    const protoCipherEv: SandboxEvidence = {
      id: makeId('EV-TLS'),
      type: 'tls_certificate',
      label: 'Negotiated TLS Protocol & Cipher Suite',
      value: `Protocol=${cert.protocol ?? 'unavailable'} | Cipher=${cipherLabel}`,
      detail: `${protoCipher.protocolDetail} ${protoCipher.cipherDetail}`,
      provenance: 'LOCAL_TELEMETRY',
      reliability: 'high',
      collectedAt: ts,
    };

    const keyEv: SandboxEvidence = {
      id: makeId('EV-TLS'),
      type: 'tls_certificate',
      label: 'Leaf Public Key Strength',
      value: `${effectiveKeyType ?? 'unknown'}${
        effectiveKeyBits !== null ? ` ${effectiveKeyBits}-bit` : ''
      }${effectiveEcCurve ? ` (${effectiveEcCurve})` : ''}`,
      detail: keyEval.detail,
      provenance: 'LOCAL_TELEMETRY',
      reliability: 'high',
      collectedAt: ts,
    };

    const sanEv: SandboxEvidence = {
      id: makeId('EV-TLS'),
      type: 'tls_certificate',
      label: 'Hostname / SAN Validation',
      value: isHostnameMismatch
        ? `MISMATCH for '${target.hostname}'`
        : hostnameCheck.evaluated
          ? `MATCHED (${hostnameCheck.matchedEntry ?? target.hostname})`
          : 'UNAVAILABLE',
      detail: hostnameCheck.detail,
      provenance: 'LOCAL_TELEMETRY',
      reliability: 'high',
      collectedAt: ts,
    };

    let explainedAuthorizationFailure = false;
    let hasConfirmedSecurityFailure = false;

    // 1. Validity: Expired certificate (confirmed problem)
    if (isExpired) {
      explainedAuthorizationFailure = true;
      hasConfirmedSecurityFailure = true;
      const expiredAgo =
        validity.daysUntilExpiry !== null
          ? ` (expired ${Math.abs(validity.daysUntilExpiry).toFixed(1)} day(s) ago on ${effectiveValidTo})`
          : '';
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title: 'Expired TLS Certificate Observed',
        description: `Leaf certificate for '${target.hostname}' has expired${expiredAgo}. Expired certificates fail strict TLS verification.`,
        severity: 'high',
        confidence: 95,
        evidence: [leafCertEv],
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    // 2. Validity: Not-yet-valid certificate (confirmed problem)
    if (isNotYetValid) {
      explainedAuthorizationFailure = true;
      hasConfirmedSecurityFailure = true;
      const validIn =
        validity.certificateAgeDays !== null
          ? ` (not valid until ${effectiveValidFrom}, ${Math.abs(validity.certificateAgeDays).toFixed(1)} day(s) in the future)`
          : '';
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title: 'TLS Certificate Is Not Yet Valid',
        description: `Leaf certificate for '${target.hostname}' has a future validity start date${validIn}.`,
        severity: 'high',
        confidence: 95,
        evidence: [leafCertEv],
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    // 3. Validity: Expiring within 14 days (operational hygiene warning — low severity)
    if (validity.isExpiringSoon) {
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title: `TLS Certificate Expiring Soon (${Math.max(0, validity.daysUntilExpiry ?? 0).toFixed(1)} Day(s) Remaining)`,
        description: `Leaf certificate for '${target.hostname}' expires on ${effectiveValidTo}, within the ${EXPIRING_SOON_DAYS}-day warning threshold.`,
        severity: 'low',
        confidence: 92,
        evidence: [leafCertEv],
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    // 4. Validity: Newly issued (< 7 days old) — informational context ONLY (never treated as malicious alone)
    if (validity.isNewlyIssued) {
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title: `Newly Issued TLS Certificate (${(validity.certificateAgeDays ?? 0).toFixed(1)} Day(s) Old)`,
        description: `Leaf certificate for '${target.hostname}' was issued within the last ${NEWLY_ISSUED_DAYS} days (${effectiveValidFrom}). Automated renewals (e.g., ACME/Let's Encrypt) are common on legitimate sites; this is an informational context signal and is NOT treated as malicious on its own.`,
        severity: 'info',
        confidence: 90,
        evidence: [leafCertEv],
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    // 5. Intermediate / Chain certificate validity checks
    const invalidIntermediates = chain.slice(1).filter((entry) => {
      const ev = evaluateCertificateValidity(entry.validFrom, entry.validTo, nowMs);
      return ev.parseable && (ev.isExpired || ev.isNotYetValid);
    });
    if (invalidIntermediates.length > 0) {
      explainedAuthorizationFailure = true;
      hasConfirmedSecurityFailure = true;
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title: `Expired or Not-Yet-Valid Certificate in TLS Chain (${invalidIntermediates.length})`,
        description: `${invalidIntermediates.length} issuer/intermediate certificate(s) in the presented chain are outside their validity period: ${invalidIntermediates
          .map((c) => c.subjectCN ?? c.subjectO ?? `depth-${c.depth}`)
          .join(', ')}.`,
        severity: 'medium',
        confidence: 92,
        evidence: chainEv ? [chainEv] : [leafCertEv],
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    // 6. Hostname / SAN mismatch (confirmed problem)
    if (isHostnameMismatch) {
      explainedAuthorizationFailure = true;
      hasConfirmedSecurityFailure = true;
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title: 'TLS Certificate Hostname / SAN Mismatch',
        description: `Investigated hostname '${target.hostname}' does not match the certificate Subject Alternative Names or Subject CN. ${hostnameCheck.detail}`,
        severity: 'high',
        confidence: 95,
        evidence: [sanEv, leafCertEv],
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    // 7. Self-signed certificate detection (confirmed problem)
    if (isSelfSignedLeaf || isSelfSignedChain) {
      explainedAuthorizationFailure = true;
      hasConfirmedSecurityFailure = true;
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title: isSelfSignedLeaf
          ? 'Self-Signed TLS Certificate Observed'
          : 'Untrusted Self-Signed Root CA in Certificate Chain',
        description: isSelfSignedLeaf
          ? `Endpoint '${target.hostname}' presented a self-signed leaf certificate (Subject='${effectiveSubjectCN ?? 'unknown'}', Issuer='${effectiveIssuerCN ?? 'unknown'}') not trusted by system root CAs.`
          : `Certificate chain for '${target.hostname}' terminates in an untrusted self-signed CA (${authErr ?? 'SELF_SIGNED_CERT_IN_CHAIN'}).`,
        severity: 'high',
        confidence: 94,
        evidence: chainEv ? [leafCertEv, chainEv] : [leafCertEv],
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    // 8. Incomplete certificate-chain detection (medium severity — never classifies site as malicious alone)
    if (isIncompleteChain) {
      explainedAuthorizationFailure = true;
      hasConfirmedSecurityFailure = true;
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title: 'Incomplete TLS Certificate Chain',
        description: `Server for '${target.hostname}' failed to present intermediate certificate(s) required to chain to a trusted root CA (${authErr ?? 'missing intermediate issuer'}). Certificate-chain misconfigurations are operational defects and do not by themselves establish malicious intent.`,
        severity: 'medium',
        confidence: 90,
        evidence: chainEv ? [chainEv, leafCertEv] : [leafCertEv],
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    // 9. Certificate-chain cycle or depth limit protection
    if (cert.cycleDetected) {
      hasConfirmedSecurityFailure = true;
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title: 'TLS Certificate Chain Cycle Detected',
        description: `Presented certificate chain for '${target.hostname}' contained a circular issuer reference; chain traversal was safely halted at ${chain.length} certificate(s).`,
        severity: 'medium',
        confidence: 90,
        evidence: chainEv ? [chainEv] : [leafCertEv],
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    if (cert.depthLimitExceeded) {
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title: `TLS Certificate Chain Exceeded Maximum Depth (${MAX_CERT_CHAIN_DEPTH})`,
        description: `Presented certificate chain for '${target.hostname}' exceeded the strict maximum inspection depth of ${MAX_CERT_CHAIN_DEPTH} certificates and was truncated safely.`,
        severity: 'low',
        confidence: 88,
        evidence: chainEv ? [chainEv] : [leafCertEv],
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    // 10. Other unexplained TLS trust/authorization failure (e.g., revoked, untrusted CA, bad signature)
    if (!cert.authorized && !explainedAuthorizationFailure) {
      hasConfirmedSecurityFailure = true;
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title: 'Untrusted or Invalid TLS Certificate Chain',
        description: `Strict TLS verification failed for '${target.hostname}' (${authErr ?? 'certificate not trusted by system CA store'}).`,
        severity: 'high',
        confidence: 92,
        evidence: chainEv ? [leafCertEv, chainEv] : [leafCertEv],
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    // 11. Negotiated TLS protocol weakness
    if (protoCipher.protocolStatus === 'broken' || protoCipher.protocolStatus === 'deprecated') {
      hasConfirmedSecurityFailure = true;
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title:
          protoCipher.protocolStatus === 'broken'
            ? `Broken SSL/TLS Protocol Negotiated (${cert.protocol})`
            : `Deprecated TLS Protocol Negotiated (${cert.protocol})`,
        description: protoCipher.protocolDetail,
        severity: protoCipher.protocolStatus === 'broken' ? 'high' : 'medium',
        confidence: 92,
        evidence: [protoCipherEv],
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    // 12. Negotiated cipher-suite weakness
    if (protoCipher.cipherStrength === 'broken' || protoCipher.cipherStrength === 'weak') {
      hasConfirmedSecurityFailure = true;
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title:
          protoCipher.cipherStrength === 'broken'
            ? `Broken TLS Cipher Suite Negotiated (${cipherLabel})`
            : `Weak TLS Cipher Suite Negotiated (${cipherLabel})`,
        description: protoCipher.cipherDetail,
        severity: protoCipher.cipherStrength === 'broken' ? 'high' : 'medium',
        confidence: 90,
        evidence: [protoCipherEv],
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    // 13. Leaf public-key strength check
    if (keyEval.status === 'insufficient' || keyEval.status === 'weak') {
      hasConfirmedSecurityFailure = true;
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title:
          keyEval.status === 'insufficient'
            ? `Insufficient TLS Public Key Strength (${effectiveKeyType ?? 'Key'} ${effectiveKeyBits ?? '?'} bits)`
            : `Weak Legacy TLS Public Key (${effectiveKeyType ?? 'Key'})`,
        description: keyEval.detail,
        severity: keyEval.status === 'insufficient' ? 'high' : 'medium',
        confidence: 94,
        evidence: [keyEv, leafCertEv],
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    // 14. Informational verified summary when certificate passed strict verification with no confirmed security failures
    if (cert.authorized && !hasConfirmedSecurityFailure) {
      const infoEvidence: SandboxEvidence[] = [leafCertEv, protoCipherEv, keyEv, sanEv];
      if (chainEv) infoEvidence.push(chainEv);
      findings.push({
        id: makeId('FND-TLS'),
        moduleId: 'ssl_tls_analysis',
        title: 'Valid TLS Certificate Chain Verified',
        description: `Verified trusted TLS certificate for '${effectiveSubjectCN ?? target.hostname}' issued by '${
          effectiveIssuerCN ?? 'unknown CA'
        }' over ${cert.protocol ?? 'TLS'} (${cipherLabel}, chain depth ${chain.length}). Note: a valid TLS certificate confirms transport encryption only and does not guarantee site legitimacy.`,
        severity: 'info',
        confidence: 92,
        evidence: infoEvidence,
        source: 'Node TLS Certificate Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }

    const limitations: string[] = [
      'Valid CA-signed certificates are commonly used on phishing domains; TLS validity confirms transport encryption only, not benign intent.',
    ];
    if (!cert.authorized && chain.length === 0) {
      limitations.push(
        'Strict TLS verification aborted the handshake before peer certificate details were available; TLS verification was never weakened to bypass rejection.',
      );
    }
    if (hostnameCheck.usedLegacyCnFallback && hostnameCheck.matched) {
      limitations.push(
        'Certificate lacked Subject Alternative Name (SAN) entries and matched only legacy Subject CN.',
      );
    }

    const completedAt = new Date().toISOString();
    return {
      moduleId: 'ssl_tls_analysis',
      name: 'SSL/TLS Analysis',
      status: 'completed',
      provenance: 'LOCAL_TELEMETRY',
      startedAt,
      completedAt,
      summary: `Completed pinned TLS inspection for ${target.hostname}:${target.port} (${
        cert.protocol ?? 'TLS'
      }, cipher=${cipherLabel}, authorized=${cert.authorized}, chain=${chain.length} cert(s), issuer=${
        effectiveIssuerCN ?? 'unknown'
      }).`,
      limitations,
      findings,
      metadata: {
        certificateInspected: true,
        inspectedHost: target.hostname,
        inspectedPort: target.port,
        authorized: cert.authorized,
        authorizationError: authErr,
        protocol: cert.protocol,
        cipherName: cert.cipherName ?? null,
        cipherStandardName: cert.cipherStandardName ?? null,
        cipherStrength: protoCipher.cipherStrength,
        subjectCN: effectiveSubjectCN,
        issuerCN: effectiveIssuerCN,
        validFrom: effectiveValidFrom,
        validTo: effectiveValidTo,
        fingerprint256: effectiveFp256,
        keyType: effectiveKeyType,
        keySizeBits: effectiveKeyBits,
        ecCurve: effectiveEcCurve,
        selfSigned: isSelfSignedLeaf || isSelfSignedChain,
        incompleteChain: isIncompleteChain,
        chainDepth: chain.length,
        chainSubjects,
        chainFingerprints,
        cycleDetected: Boolean(cert.cycleDetected),
        depthLimitExceeded: Boolean(cert.depthLimitExceeded),
        hostnameMatched: hostnameCheck.evaluated ? hostnameCheck.matched : !isAuthHostnameMismatch,
        isExpired: validity.parseable ? isExpired : isAuthExpired ? true : null,
        isNotYetValid: validity.parseable ? isNotYetValid : isAuthNotYetValid ? true : null,
        isExpiringSoon: validity.parseable ? validity.isExpiringSoon : null,
        isNewlyIssued: validity.parseable ? validity.isNewlyIssued : null,
        daysUntilExpiry: validity.daysUntilExpiry,
        certificateAgeDays: validity.certificateAgeDays,
        subjectAltNames: effectiveSans,
      },
    };
  } catch (err) {
    const completedAt = new Date().toISOString();
    const msg = err instanceof Error ? err.message : 'TLS handshake failed';
    return {
      moduleId: 'ssl_tls_analysis',
      name: 'SSL/TLS Analysis',
      status: 'error',
      provenance: 'LOCAL_TELEMETRY',
      startedAt,
      completedAt,
      summary: `TLS connection failed against ${pinnedIp}:${target.port} (${msg}).`,
      limitations: [
        `TLS probe failed due to a connection or timeout error (distinct from a verified certificate rejection); no certificate details were fabricated: ${msg}`,
      ],
      findings,
      metadata: {
        certificateInspected: false,
        inspectedHost: target.hostname,
        inspectedPort: target.port,
        error: msg,
      },
    };
  }
}
