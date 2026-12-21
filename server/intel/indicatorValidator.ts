import net from 'node:net';
import type { ThreatIndicatorType } from '../../src/shared/types/security.ts';
import { redactSensitiveQueryParams } from '../sandbox/urlValidator.ts';

export interface IndicatorValidationResult {
  valid: boolean;
  normalizedValue: string;
  normalizedType: ThreatIndicatorType;
  error?: string;
}

const DOMAIN_REGEX =
  /^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$/;
const MD5_REGEX = /^[a-f0-9]{32}$/;
const SHA1_REGEX = /^[a-f0-9]{40}$/;
const SHA256_REGEX = /^[a-f0-9]{64}$/;
const CVE_REGEX = /^CVE-\d{4}-\d{4,7}(?:-SIM)?$/i;

export function isPrivateOrReservedIp(ip: string): boolean {
  if (net.isIPv4(ip)) {
    const parts = ip.split('.').map((n) => Number.parseInt(n, 10));
    if (parts[0] === 10) return true;
    if (parts[0] === 127) return true;
    if (parts[0] === 0) return true;
    if (parts[0] === 169 && parts[1] === 254) return true;
    if (parts[0] === 172 && parts[1] >= 16 && parts[1] <= 31) return true;
    if (parts[0] === 192 && parts[1] === 168) return true;
    return false;
  }
  if (net.isIPv6(ip)) {
    const lower = ip.toLowerCase();
    return (
      lower === '::1' ||
      lower === '::' ||
      lower.startsWith('fe80:') ||
      lower.startsWith('fc') ||
      lower.startsWith('fd')
    );
  }
  return false;
}

export function validateAndNormalizeIndicator(
  type: ThreatIndicatorType,
  rawValue: string,
): IndicatorValidationResult {
  const trimmed = rawValue.trim();
  if (!trimmed) {
    return {
      valid: false,
      normalizedValue: '',
      normalizedType: type,
      error: 'Indicator value must not be empty.',
    };
  }
  if (trimmed.length > 500) {
    return {
      valid: false,
      normalizedValue: '',
      normalizedType: type,
      error: 'Indicator value exceeds maximum allowed length (500 characters).',
    };
  }
  // Reject control characters or embedded whitespace
  if (/[\s\u0000-\u001F\u007F]/.test(trimmed)) {
    return {
      valid: false,
      normalizedValue: '',
      normalizedType: type,
      error: 'Indicator value must not contain whitespace or control characters.',
    };
  }

  switch (type) {
    case 'ipv4': {
      if (!net.isIPv4(trimmed)) {
        return {
          valid: false,
          normalizedValue: '',
          normalizedType: type,
          error: 'Invalid IPv4 address format (expected dotted-quad such as 198.51.100.44).',
        };
      }
      return { valid: true, normalizedValue: trimmed, normalizedType: 'ipv4' };
    }

    case 'ipv6': {
      const stripped =
        trimmed.startsWith('[') && trimmed.endsWith(']')
          ? trimmed.slice(1, -1)
          : trimmed;
      if (!net.isIPv6(stripped)) {
        return {
          valid: false,
          normalizedValue: '',
          normalizedType: type,
          error: 'Invalid IPv6 address format (expected valid colon-hex IPv6 address).',
        };
      }
      return {
        valid: true,
        normalizedValue: stripped.toLowerCase(),
        normalizedType: 'ipv6',
      };
    }

    case 'ip': {
      if (net.isIPv4(trimmed)) {
        return { valid: true, normalizedValue: trimmed, normalizedType: 'ipv4' };
      }
      const stripped =
        trimmed.startsWith('[') && trimmed.endsWith(']')
          ? trimmed.slice(1, -1)
          : trimmed;
      if (net.isIPv6(stripped)) {
        return {
          valid: true,
          normalizedValue: stripped.toLowerCase(),
          normalizedType: 'ipv6',
        };
      }
      return {
        valid: false,
        normalizedValue: '',
        normalizedType: type,
        error: 'Invalid IP address format (expected valid IPv4 or IPv6 address).',
      };
    }

    case 'domain': {
      const lower = trimmed.toLowerCase().replace(/\.$/, '');
      if (
        lower.includes('://') ||
        lower.includes('/') ||
        !DOMAIN_REGEX.test(lower)
      ) {
        return {
          valid: false,
          normalizedValue: '',
          normalizedType: type,
          error:
            'Invalid domain name (provide a bare hostname without protocol or path, e.g., telemetry-sync-demo.example).',
        };
      }
      return { valid: true, normalizedValue: lower, normalizedType: 'domain' };
    }

    case 'url': {
      let parsed: URL;
      try {
        parsed = new URL(trimmed);
      } catch {
        return {
          valid: false,
          normalizedValue: '',
          normalizedType: type,
          error: 'Invalid URL format (must be a valid http:// or https:// URL).',
        };
      }
      if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
        return {
          valid: false,
          normalizedValue: '',
          normalizedType: type,
          error: 'Only http:// and https:// URL schemes are permitted for URL indicators.',
        };
      }
      if (parsed.username || parsed.password) {
        return {
          valid: false,
          normalizedValue: '',
          normalizedType: type,
          error: 'URL indicators must not contain embedded username or password credentials.',
        };
      }
      const host = parsed.hostname.toLowerCase();
      if (!host || (!DOMAIN_REGEX.test(host) && !net.isIP(host))) {
        return {
          valid: false,
          normalizedValue: '',
          normalizedType: type,
          error: 'URL indicator must contain a valid hostname or IP literal.',
        };
      }
      const redactedUrl = redactSensitiveQueryParams(parsed.toString());
      return {
        valid: true,
        normalizedValue: redactedUrl,
        normalizedType: 'url',
      };
    }

    case 'hash_md5': {
      const lower = trimmed.toLowerCase();
      if (!MD5_REGEX.test(lower)) {
        return {
          valid: false,
          normalizedValue: '',
          normalizedType: type,
          error: 'Invalid MD5 hash (expected exactly 32 hexadecimal characters).',
        };
      }
      return { valid: true, normalizedValue: lower, normalizedType: 'hash_md5' };
    }

    case 'hash_sha1': {
      const lower = trimmed.toLowerCase();
      if (!SHA1_REGEX.test(lower)) {
        return {
          valid: false,
          normalizedValue: '',
          normalizedType: type,
          error: 'Invalid SHA-1 hash (expected exactly 40 hexadecimal characters).',
        };
      }
      return { valid: true, normalizedValue: lower, normalizedType: 'hash_sha1' };
    }

    case 'hash_sha256': {
      const lower = trimmed.toLowerCase();
      if (!SHA256_REGEX.test(lower)) {
        return {
          valid: false,
          normalizedValue: '',
          normalizedType: type,
          error: 'Invalid SHA-256 hash (expected exactly 64 hexadecimal characters).',
        };
      }
      return { valid: true, normalizedValue: lower, normalizedType: 'hash_sha256' };
    }

    case 'cve': {
      if (!CVE_REGEX.test(trimmed)) {
        return {
          valid: false,
          normalizedValue: '',
          normalizedType: type,
          error: 'Invalid CVE identifier format (expected CVE-YYYY-NNNN).',
        };
      }
      return {
        valid: true,
        normalizedValue: trimmed.toUpperCase(),
        normalizedType: 'cve',
      };
    }

    default:
      return {
        valid: false,
        normalizedValue: '',
        normalizedType: type,
        error: 'Unsupported indicator type.',
      };
  }
}

export function extractUrlHostname(urlValue: string): string | null {
  try {
    const parsed = new URL(urlValue);
    return parsed.hostname.toLowerCase();
  } catch {
    return null;
  }
}
