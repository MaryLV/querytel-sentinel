import type {
  ExternalIntelligenceProviderId,
  ExternalProviderLookupResult,
  ExternalProviderStatus,
  ThreatIndicatorType,
  ThreatReputation,
} from '../../src/shared/types/security.ts';
import { redactSensitiveQueryParams } from '../sandbox/urlValidator.ts';

export const DEFAULT_PROVIDER_CACHE_TTL_MS = 5 * 60 * 1000; // 5 minutes (within 5–10 min policy)
export const MAX_PROVIDER_CACHE_ENTRIES = 500;

export type ProviderFetchFn = (
  input: string | URL | Request,
  init?: RequestInit,
) => Promise<Response>;

export interface ExternalProviderAdapterOptions {
  cacheTtlMs?: number;
  maxCacheEntries?: number;
  minIntervalMs?: number;
  nowFn?: () => number;
  fetchFn?: ProviderFetchFn;
  apiKeyOverride?: string | null;
}

export interface ExternalThreatIntelRegistryOptions {
  cacheTtlMs?: number;
  maxCacheEntries?: number;
  nowFn?: () => number;
  fetchFn?: ProviderFetchFn;
  apiKeyOverrides?: Partial<Record<ExternalIntelligenceProviderId, string | null>>;
  minIntervalOverrides?: Partial<Record<ExternalIntelligenceProviderId, number>>;
}

export interface IExternalThreatIntelProvider {
  readonly providerId: ExternalIntelligenceProviderId;
  readonly name: string;
  readonly envVarName: string;
  readonly supportedTypes: ThreatIndicatorType[];
  readonly rateLimitPolicy: string;
  readonly termsNote: string;
  getStatus(): ExternalProviderStatus;
  lookupIndicator(
    value: string,
    type: ThreatIndicatorType,
  ): Promise<ExternalProviderLookupResult>;
  clearCache(): void;
  getCacheSize(): number;
}

export function normalizeIndicatorValue(
  type: ThreatIndicatorType,
  value: string,
): string {
  const trimmed = value.trim();
  if (!trimmed) return '';

  if (type === 'domain') {
    return trimmed.toLowerCase().replace(/\.+$/, '');
  }

  if (type === 'ipv4' || type === 'ipv6' || type === 'ip') {
    return trimmed.toLowerCase().replace(/^\[|\]$/g, '');
  }

  if (type === 'url') {
    try {
      const parsed = new URL(trimmed);
      const protocol = parsed.protocol.toLowerCase();
      if (protocol === 'http:' || protocol === 'https:') {
        parsed.protocol = protocol;
        parsed.username = '';
        parsed.password = '';
        parsed.hostname = parsed.hostname.toLowerCase().replace(/\.+$/, '');
        if (
          (protocol === 'http:' && parsed.port === '80') ||
          (protocol === 'https:' && parsed.port === '443')
        ) {
          parsed.port = '';
        }
        parsed.hash = '';
        return redactSensitiveQueryParams(parsed.toString());
      }
      return redactSensitiveQueryParams(trimmed);
    } catch {
      return redactSensitiveQueryParams(trimmed);
    }
  }

  if (type === 'cve') {
    return trimmed.toUpperCase();
  }

  if (
    type === 'hash_md5' ||
    type === 'hash_sha1' ||
    type === 'hash_sha256' ||
    type === 'email'
  ) {
    return trimmed.toLowerCase();
  }

  return trimmed;
}

export function buildProviderCacheKey(
  providerId: ExternalIntelligenceProviderId,
  type: ThreatIndicatorType,
  value: string,
): string {
  return `${providerId}:${type}:${normalizeIndicatorValue(type, value)}`;
}

function cloneLookupResult(
  result: ExternalProviderLookupResult,
  extraMetadata?: Record<string, string | number | boolean>,
): ExternalProviderLookupResult {
  const clonedMetadata =
    result.metadata || extraMetadata
      ? { ...(result.metadata ?? {}), ...(extraMetadata ?? {}) }
      : undefined;
  return {
    ...result,
    ...(clonedMetadata ? { metadata: clonedMetadata } : {}),
  };
}

function readConfiguredSecret(envVarName: string): string | null {
  const raw = process.env[envVarName];
  if (!raw) return null;
  const trimmed = raw.trim();
  if (!trimmed || trimmed.startsWith('MY_')) return null;
  return trimmed;
}

class RateLimitGate {
  private lastCallMs = Number.NEGATIVE_INFINITY;

  constructor(
    private readonly minIntervalMs: number,
    private readonly nowFn: () => number,
  ) {}

  public tryAcquire(): boolean {
    const now = this.nowFn();
    if (now - this.lastCallMs < this.minIntervalMs) {
      return false;
    }
    this.lastCallMs = now;
    return true;
  }
}

interface ProviderCacheEntry {
  expiresAt: number;
  result: ExternalProviderLookupResult;
}

abstract class BaseExternalProviderAdapter implements IExternalThreatIntelProvider {
  public abstract readonly providerId: ExternalIntelligenceProviderId;
  public abstract readonly name: string;
  public abstract readonly envVarName: string;
  public abstract readonly supportedTypes: ThreatIndicatorType[];
  public abstract readonly rateLimitPolicy: string;
  public abstract readonly termsNote: string;

  protected readonly rateGate: RateLimitGate;
  protected readonly cacheTtlMs: number;
  protected readonly maxCacheEntries: number;
  protected readonly nowFn: () => number;
  protected readonly fetchFn: ProviderFetchFn;
  private readonly apiKeyOverride?: string | null;
  private readonly cache = new Map<string, ProviderCacheEntry>();
  private readonly inFlight = new Map<string, Promise<ExternalProviderLookupResult>>();

  constructor(defaultMinIntervalMs: number, options: ExternalProviderAdapterOptions = {}) {
    this.nowFn = options.nowFn ?? (() => Date.now());
    this.fetchFn = options.fetchFn ?? ((input, init) => globalThis.fetch(input, init));
    this.cacheTtlMs =
      options.cacheTtlMs !== undefined && options.cacheTtlMs >= 0
        ? options.cacheTtlMs
        : DEFAULT_PROVIDER_CACHE_TTL_MS;
    this.maxCacheEntries = Math.max(
      1,
      options.maxCacheEntries ?? MAX_PROVIDER_CACHE_ENTRIES,
    );
    this.apiKeyOverride = options.apiKeyOverride;
    const minIntervalMs =
      options.minIntervalMs !== undefined && options.minIntervalMs >= 0
        ? options.minIntervalMs
        : defaultMinIntervalMs;
    this.rateGate = new RateLimitGate(minIntervalMs, this.nowFn);
  }

  protected getApiKey(): string | null {
    if (this.apiKeyOverride !== undefined) {
      const trimmed = this.apiKeyOverride?.trim() ?? '';
      return trimmed && !trimmed.startsWith('MY_') ? trimmed : null;
    }
    return readConfiguredSecret(this.envVarName);
  }

  public clearCache(): void {
    this.cache.clear();
  }

  public getCacheSize(): number {
    this.pruneExpiredEntries(this.nowFn());
    return this.cache.size;
  }

  private pruneExpiredEntries(now: number): void {
    for (const [key, entry] of this.cache.entries()) {
      if (entry.expiresAt <= now) {
        this.cache.delete(key);
      }
    }
  }

  private getCachedResult(
    cacheKey: string,
    now: number,
  ): ExternalProviderLookupResult | null {
    const entry = this.cache.get(cacheKey);
    if (!entry) return null;
    if (entry.expiresAt <= now) {
      this.cache.delete(cacheKey);
      return null;
    }
    return entry.result;
  }

  private storeCachedResult(
    cacheKey: string,
    result: ExternalProviderLookupResult,
    now: number,
  ): void {
    if (this.cacheTtlMs <= 0 || !result.available) return;
    this.pruneExpiredEntries(now);
    if (this.cache.size >= this.maxCacheEntries && !this.cache.has(cacheKey)) {
      const oldestKey = this.cache.keys().next().value;
      if (oldestKey !== undefined) {
        this.cache.delete(oldestKey);
      }
    }
    this.cache.set(cacheKey, {
      expiresAt: now + this.cacheTtlMs,
      result: cloneLookupResult(result),
    });
  }

  public getStatus(): ExternalProviderStatus {
    const configured = Boolean(this.getApiKey());
    return {
      providerId: this.providerId,
      name: this.name,
      supportedTypes: [...this.supportedTypes],
      configured,
      envVarName: this.envVarName,
      mode: configured ? 'configured_optional' : 'unavailable_no_key',
      rateLimitPolicy: this.rateLimitPolicy,
      termsNote: this.termsNote,
      statusMessage: configured
        ? `Server-side API key detected in ${this.envVarName}. Optional external lookups enabled within rate limits.`
        : `No ${this.envVarName} configured. Running safely in simulated mode without external API billing or credential requirements.`,
    };
  }

  public async lookupIndicator(
    value: string,
    type: ThreatIndicatorType,
  ): Promise<ExternalProviderLookupResult> {
    const now = this.nowFn();
    const retrievedAt = new Date(now).toISOString();
    const apiKey = this.getApiKey();
    const normalizedValue = normalizeIndicatorValue(type, value);
    const displayValue = type === 'url' ? normalizedValue : value;

    if (!apiKey) {
      return {
        providerId: this.providerId,
        providerName: this.name,
        indicatorValue: displayValue,
        indicatorType: type,
        origin: 'EXTERNAL_THREAT_INTEL',
        isSimulated: false,
        available: false,
        retrievedAt,
        errorCode: 'NOT_CONFIGURED',
        summary: `${this.name} lookup unavailable: server environment variable ${this.envVarName} is not configured.`,
      };
    }

    if (!this.supportedTypes.includes(type)) {
      return {
        providerId: this.providerId,
        providerName: this.name,
        indicatorValue: displayValue,
        indicatorType: type,
        origin: 'EXTERNAL_THREAT_INTEL',
        isSimulated: false,
        available: false,
        retrievedAt,
        errorCode: 'UNSUPPORTED_TYPE',
        summary: `${this.name} adapter does not support indicator type "${type}".`,
      };
    }

    const cacheKey = buildProviderCacheKey(this.providerId, type, normalizedValue);

    // 1. Serve valid cached response before checking cooldown so cached lookups never burn rate limits
    const cached = this.getCachedResult(cacheKey, now);
    if (cached) {
      return cloneLookupResult(cached, {
        cacheHit: true,
        cacheTtlMs: this.cacheTtlMs,
      });
    }

    // 2. Coalesce concurrent identical in-flight requests (single-flight deduplication)
    const existingFlight = this.inFlight.get(cacheKey);
    if (existingFlight) {
      const shared = await existingFlight;
      return cloneLookupResult(
        shared,
        shared.available ? { coalescedInFlight: true } : undefined,
      );
    }

    // 3. Enforce per-provider cooldown strictly on uncached upstream requests
    if (!this.rateGate.tryAcquire()) {
      return {
        providerId: this.providerId,
        providerName: this.name,
        indicatorValue: normalizedValue,
        indicatorType: type,
        origin: 'EXTERNAL_THREAT_INTEL',
        isSimulated: false,
        available: false,
        retrievedAt,
        errorCode: 'RATE_LIMITED',
        summary: `${this.name} lookup deferred to respect configured provider rate limit (${this.rateLimitPolicy}).`,
      };
    }

    const flightPromise = (async (): Promise<ExternalProviderLookupResult> => {
      try {
        const res = await this.executeProviderLookup(
          normalizedValue,
          type,
          apiKey,
          retrievedAt,
        );
        // Only cache available responses (positive hits and valid negative/not-indexed responses).
        // Transient network errors, auth failures (401/403), and rate-limit errors are never cached.
        if (res.available) {
          this.storeCachedResult(cacheKey, res, this.nowFn());
        }
        return res;
      } catch (err: unknown) {
        const reason =
          err instanceof Error ? err.message : 'Upstream provider request failed.';
        return {
          providerId: this.providerId,
          providerName: this.name,
          indicatorValue: normalizedValue,
          indicatorType: type,
          origin: 'EXTERNAL_THREAT_INTEL',
          isSimulated: false,
          available: false,
          retrievedAt,
          errorCode: 'UPSTREAM_ERROR',
          summary: `${this.name} lookup could not be completed: ${reason}`,
        };
      }
    })();

    this.inFlight.set(cacheKey, flightPromise);
    try {
      const result = await flightPromise;
      return cloneLookupResult(
        result,
        result.available ? { cacheHit: false, cacheTtlMs: this.cacheTtlMs } : undefined,
      );
    } finally {
      if (this.inFlight.get(cacheKey) === flightPromise) {
        this.inFlight.delete(cacheKey);
      }
    }
  }

  protected abstract executeProviderLookup(
    value: string,
    type: ThreatIndicatorType,
    apiKey: string,
    retrievedAt: string,
  ): Promise<ExternalProviderLookupResult>;
}

export class VirusTotalAdapter extends BaseExternalProviderAdapter {
  public readonly providerId = 'virustotal' as const;
  public readonly name = 'VirusTotal';
  public readonly envVarName = 'VIRUSTOTAL_API_KEY';
  public readonly supportedTypes: ThreatIndicatorType[] = [
    'ipv4',
    'ipv6',
    'ip',
    'domain',
    'url',
    'hash_md5',
    'hash_sha1',
    'hash_sha256',
  ];
  public readonly rateLimitPolicy = 'Public API v3: max 4 requests/min (15s cooldown)';
  public readonly termsNote = 'Non-commercial evaluation / valid API key terms apply.';

  constructor(options: ExternalProviderAdapterOptions = {}) {
    super(15000, options);
  }

  protected async executeProviderLookup(
    value: string,
    type: ThreatIndicatorType,
    apiKey: string,
    retrievedAt: string,
  ): Promise<ExternalProviderLookupResult> {
    let endpoint = '';
    if (type === 'ipv4' || type === 'ipv6' || type === 'ip') {
      endpoint = `https://www.virustotal.com/api/v3/ip_addresses/${encodeURIComponent(value)}`;
    } else if (type === 'domain') {
      endpoint = `https://www.virustotal.com/api/v3/domains/${encodeURIComponent(value)}`;
    } else if (type === 'url') {
      const urlId = Buffer.from(value).toString('base64url');
      endpoint = `https://www.virustotal.com/api/v3/urls/${encodeURIComponent(urlId)}`;
    } else {
      endpoint = `https://www.virustotal.com/api/v3/files/${encodeURIComponent(value)}`;
    }

    const res = await this.fetchFn(endpoint, {
      headers: { 'x-apikey': apiKey, Accept: 'application/json' },
      signal: AbortSignal.timeout(6000),
    });

    // HTTP 404 from VirusTotal indicates the URL/indicator has not been indexed yet —
    // NOT an upstream service error and NOT proof that the indicator is benign.
    if (res.status === 404) {
      return {
        providerId: this.providerId,
        providerName: this.name,
        indicatorValue: value,
        indicatorType: type,
        origin: 'EXTERNAL_THREAT_INTEL',
        isSimulated: false,
        available: true,
        retrievedAt,
        reputation: 'unknown',
        reputationScore: null,
        confidence: 35,
        summary: `VirusTotal has no indexed record for this ${type} indicator (HTTP 404 — not indexed; absence of a record does not verify safety).`,
        metadata: {
          notIndexed: true,
          httpStatus: 404,
          malicious: 0,
          suspicious: 0,
          harmless: 0,
          totalEngines: 0,
        },
      };
    }

    if (!res.ok) {
      const authError = res.status === 401 || res.status === 403;
      return {
        providerId: this.providerId,
        providerName: this.name,
        indicatorValue: value,
        indicatorType: type,
        origin: 'EXTERNAL_THREAT_INTEL',
        isSimulated: false,
        available: false,
        retrievedAt,
        errorCode: res.status === 429 ? 'RATE_LIMITED' : 'UPSTREAM_ERROR',
        summary: authError
          ? `VirusTotal authentication failed (HTTP ${res.status}). Check VIRUSTOTAL_API_KEY configuration.`
          : `VirusTotal returned HTTP ${res.status}.`,
        metadata: {
          httpStatus: res.status,
          ...(authError ? { authError: true } : {}),
        },
      };
    }

    const json = (await res.json()) as {
      data?: { attributes?: { last_analysis_stats?: Record<string, number> } };
    };
    const stats = json.data?.attributes?.last_analysis_stats ?? {};
    const malicious = stats.malicious ?? 0;
    const suspicious = stats.suspicious ?? 0;
    const harmless = stats.harmless ?? 0;
    const undetected = stats.undetected ?? 0;
    const rawTotal = malicious + suspicious + harmless + undetected;
    const total = Math.max(1, rawTotal);

    let reputation: ThreatReputation = 'unknown';
    if (malicious > 0) reputation = 'malicious';
    else if (suspicious > 0) reputation = 'suspicious';
    else if (harmless > 0) reputation = 'clean';

    const score =
      reputation === 'unknown'
        ? null
        : Math.min(100, Math.round(((malicious * 1.0 + suspicious * 0.5) / total) * 100));

    return {
      providerId: this.providerId,
      providerName: this.name,
      indicatorValue: value,
      indicatorType: type,
      origin: 'EXTERNAL_THREAT_INTEL',
      isSimulated: false,
      available: true,
      retrievedAt,
      reputation,
      reputationScore: score,
      confidence: reputation === 'unknown' ? 40 : Math.min(95, 50 + rawTotal),
      summary: `VirusTotal engines: ${malicious} malicious, ${suspicious} suspicious, ${harmless} harmless out of ${rawTotal || total}.`,
      metadata: {
        malicious,
        suspicious,
        harmless,
        undetected,
        totalEngines: rawTotal,
        notIndexed: false,
        httpStatus: res.status,
      },
    };
  }
}

export class AbuseIpDbAdapter extends BaseExternalProviderAdapter {
  public readonly providerId = 'abuseipdb' as const;
  public readonly name = 'AbuseIPDB';
  public readonly envVarName = 'ABUSEIPDB_API_KEY';
  public readonly supportedTypes: ThreatIndicatorType[] = ['ipv4', 'ipv6', 'ip'];
  public readonly rateLimitPolicy = 'Free tier: 1,000 checks/day (5s cooldown)';
  public readonly termsNote = 'Applies solely to IPv4/IPv6 reputation checks.';

  constructor(options: ExternalProviderAdapterOptions = {}) {
    super(5000, options);
  }

  protected async executeProviderLookup(
    value: string,
    type: ThreatIndicatorType,
    apiKey: string,
    retrievedAt: string,
  ): Promise<ExternalProviderLookupResult> {
    const endpoint = `https://api.abuseipdb.com/api/v2/check?ipAddress=${encodeURIComponent(value)}&maxAgeInDays=90`;
    const res = await this.fetchFn(endpoint, {
      headers: { Key: apiKey, Accept: 'application/json' },
      signal: AbortSignal.timeout(6000),
    });

    if (!res.ok) {
      const authError = res.status === 401 || res.status === 403;
      return {
        providerId: this.providerId,
        providerName: this.name,
        indicatorValue: value,
        indicatorType: type,
        origin: 'EXTERNAL_THREAT_INTEL',
        isSimulated: false,
        available: false,
        retrievedAt,
        errorCode: res.status === 429 ? 'RATE_LIMITED' : 'UPSTREAM_ERROR',
        summary: authError
          ? `AbuseIPDB authentication failed (HTTP ${res.status}). Check ABUSEIPDB_API_KEY configuration.`
          : `AbuseIPDB returned HTTP ${res.status}.`,
        metadata: {
          httpStatus: res.status,
          ...(authError ? { authError: true } : {}),
        },
      };
    }

    const json = (await res.json()) as {
      data?: { abuseConfidenceScore?: number; totalReports?: number; isp?: string };
    };
    const score = json.data?.abuseConfidenceScore ?? 0;
    const reports = json.data?.totalReports ?? 0;

    let reputation: ThreatReputation = 'unknown';
    if (score >= 70) reputation = 'malicious';
    else if (score >= 25) reputation = 'suspicious';
    else if (reports === 0) reputation = 'clean';

    return {
      providerId: this.providerId,
      providerName: this.name,
      indicatorValue: value,
      indicatorType: type,
      origin: 'EXTERNAL_THREAT_INTEL',
      isSimulated: false,
      available: true,
      retrievedAt,
      reputation,
      reputationScore: score,
      confidence: Math.min(95, 55 + Math.min(reports, 40)),
      summary: `AbuseIPDB confidence score ${score}% across ${reports} community reports.`,
      metadata: {
        abuseConfidenceScore: score,
        totalReports: reports,
        isp: json.data?.isp ?? 'unknown',
        httpStatus: res.status,
      },
    };
  }
}

export class UrlhausAdapter extends BaseExternalProviderAdapter {
  public readonly providerId = 'urlhaus' as const;
  public readonly name = 'URLhaus';
  public readonly envVarName = 'URLHAUS_AUTH_KEY';
  public readonly supportedTypes: ThreatIndicatorType[] = [
    'url',
    'domain',
    'ipv4',
    'hash_md5',
    'hash_sha256',
  ];
  public readonly rateLimitPolicy = 'Abuse.ch Auth-Key API: max 1 req / 3s';
  public readonly termsNote = 'Requires registered Abuse.ch Auth-Key for API queries.';

  constructor(options: ExternalProviderAdapterOptions = {}) {
    super(3000, options);
  }

  protected async executeProviderLookup(
    value: string,
    type: ThreatIndicatorType,
    apiKey: string,
    retrievedAt: string,
  ): Promise<ExternalProviderLookupResult> {
    let endpoint = 'https://urlhaus-api.abuse.ch/v1/url/';
    const form = new URLSearchParams();
    if (type === 'url') {
      endpoint = 'https://urlhaus-api.abuse.ch/v1/url/';
      form.set('url', value);
    } else if (type === 'domain' || type === 'ipv4') {
      endpoint = 'https://urlhaus-api.abuse.ch/v1/host/';
      form.set('host', value);
    } else if (type === 'hash_md5') {
      endpoint = 'https://urlhaus-api.abuse.ch/v1/payload/';
      form.set('md5_hash', value);
    } else {
      endpoint = 'https://urlhaus-api.abuse.ch/v1/payload/';
      form.set('sha256_hash', value);
    }

    const res = await this.fetchFn(endpoint, {
      method: 'POST',
      headers: {
        'Auth-Key': apiKey,
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      body: form.toString(),
      signal: AbortSignal.timeout(6000),
    });

    if (!res.ok) {
      const authError = res.status === 401 || res.status === 403;
      return {
        providerId: this.providerId,
        providerName: this.name,
        indicatorValue: value,
        indicatorType: type,
        origin: 'EXTERNAL_THREAT_INTEL',
        isSimulated: false,
        available: false,
        retrievedAt,
        errorCode: res.status === 429 ? 'RATE_LIMITED' : 'UPSTREAM_ERROR',
        summary: authError
          ? `URLhaus authentication failed (HTTP ${res.status}). Check URLHAUS_AUTH_KEY configuration.`
          : `URLhaus returned HTTP ${res.status}.`,
        metadata: {
          httpStatus: res.status,
          ...(authError ? { authError: true } : {}),
        },
      };
    }

    const json = (await res.json()) as {
      query_status?: string;
      threat?: string;
      url_status?: string;
      url_count?: string | number;
    };

    if (json.query_status === 'ok') {
      return {
        providerId: this.providerId,
        providerName: this.name,
        indicatorValue: value,
        indicatorType: type,
        origin: 'EXTERNAL_THREAT_INTEL',
        isSimulated: false,
        available: true,
        retrievedAt,
        reputation: 'malicious',
        reputationScore: 90,
        confidence: 90,
        summary:
          type === 'domain' || type === 'ipv4'
            ? `URLhaus host record matched active malware distribution listings (url_count: ${json.url_count ?? 'listed'}).`
            : `URLhaus matched active entry (${json.threat ?? 'malware distribution'}, status: ${json.url_status ?? 'listed'}).`,
        metadata: {
          queryStatus: json.query_status,
          threat: json.threat ?? 'unknown',
          notIndexed: false,
          httpStatus: res.status,
        },
      };
    }

    const queryStatus = json.query_status ?? 'no_results';
    return {
      providerId: this.providerId,
      providerName: this.name,
      indicatorValue: value,
      indicatorType: type,
      origin: 'EXTERNAL_THREAT_INTEL',
      isSimulated: false,
      available: true,
      retrievedAt,
      reputation: 'unknown',
      reputationScore: null,
      confidence: 50,
      summary: `URLhaus returned status "${queryStatus}"; absence of match does not verify safety.`,
      metadata: {
        queryStatus,
        notIndexed: queryStatus === 'no_results',
        httpStatus: res.status,
      },
    };
  }
}

export class AlienVaultOtxAdapter extends BaseExternalProviderAdapter {
  public readonly providerId = 'alienvault_otx' as const;
  public readonly name = 'AlienVault OTX';
  public readonly envVarName = 'ALIENVAULT_OTX_API_KEY';
  public readonly supportedTypes: ThreatIndicatorType[] = [
    'ipv4',
    'ipv6',
    'ip',
    'domain',
    'url',
    'hash_md5',
    'hash_sha1',
    'hash_sha256',
    'cve',
  ];
  public readonly rateLimitPolicy = 'OTX DirectConnect API: 3s cooldown per query';
  public readonly termsNote = 'OTX API key required for authenticated pulse retrieval.';

  constructor(options: ExternalProviderAdapterOptions = {}) {
    super(3000, options);
  }

  protected async executeProviderLookup(
    value: string,
    type: ThreatIndicatorType,
    apiKey: string,
    retrievedAt: string,
  ): Promise<ExternalProviderLookupResult> {
    let sectionPath = '';
    if (type === 'ipv4' || type === 'ip') {
      sectionPath = `IPv4/${encodeURIComponent(value)}/general`;
    } else if (type === 'ipv6') {
      sectionPath = `IPv6/${encodeURIComponent(value)}/general`;
    } else if (type === 'domain') {
      sectionPath = `domain/${encodeURIComponent(value)}/general`;
    } else if (type === 'url') {
      sectionPath = `url/${encodeURIComponent(value)}/general`;
    } else if (type === 'cve') {
      sectionPath = `cve/${encodeURIComponent(value)}/general`;
    } else {
      sectionPath = `file/${encodeURIComponent(value)}/general`;
    }

    const endpoint = `https://otx.alienvault.com/api/v1/indicators/${sectionPath}`;
    const res = await this.fetchFn(endpoint, {
      headers: { 'X-OTX-API-KEY': apiKey, Accept: 'application/json' },
      signal: AbortSignal.timeout(6000),
    });

    if (!res.ok) {
      const authError = res.status === 401 || res.status === 403;
      return {
        providerId: this.providerId,
        providerName: this.name,
        indicatorValue: value,
        indicatorType: type,
        origin: 'EXTERNAL_THREAT_INTEL',
        isSimulated: false,
        available: false,
        retrievedAt,
        errorCode: res.status === 429 ? 'RATE_LIMITED' : 'UPSTREAM_ERROR',
        summary: authError
          ? `AlienVault OTX authentication failed (HTTP ${res.status}). Check ALIENVAULT_OTX_API_KEY configuration.`
          : `AlienVault OTX returned HTTP ${res.status}.`,
        metadata: {
          httpStatus: res.status,
          ...(authError ? { authError: true } : {}),
        },
      };
    }

    const json = (await res.json()) as { pulse_info?: { count?: number } };
    const pulseCount = json.pulse_info?.count ?? 0;

    let reputation: ThreatReputation = 'unknown';
    if (pulseCount >= 3) reputation = 'malicious';
    else if (pulseCount >= 1) reputation = 'suspicious';

    return {
      providerId: this.providerId,
      providerName: this.name,
      indicatorValue: value,
      indicatorType: type,
      origin: 'EXTERNAL_THREAT_INTEL',
      isSimulated: false,
      available: true,
      retrievedAt,
      reputation,
      reputationScore: pulseCount > 0 ? Math.min(95, 45 + pulseCount * 10) : null,
      confidence: pulseCount > 0 ? Math.min(90, 55 + pulseCount * 5) : 40,
      summary:
        pulseCount > 0
          ? `AlienVault OTX references indicator across ${pulseCount} threat pulse(s).`
          : 'No AlienVault OTX pulses found for indicator (classified as unknown).',
      metadata: {
        pulseCount,
        notIndexed: pulseCount === 0,
        httpStatus: res.status,
      },
    };
  }
}

export class ExternalThreatIntelRegistry {
  private readonly providers: Map<ExternalIntelligenceProviderId, IExternalThreatIntelProvider>;

  constructor(options: ExternalThreatIntelRegistryOptions = {}) {
    const makeOpts = (
      id: ExternalIntelligenceProviderId,
    ): ExternalProviderAdapterOptions => ({
      cacheTtlMs: options.cacheTtlMs,
      maxCacheEntries: options.maxCacheEntries,
      nowFn: options.nowFn,
      fetchFn: options.fetchFn,
      apiKeyOverride:
        options.apiKeyOverrides && id in options.apiKeyOverrides
          ? options.apiKeyOverrides[id]
          : undefined,
      minIntervalMs:
        options.minIntervalOverrides && id in options.minIntervalOverrides
          ? options.minIntervalOverrides[id]
          : undefined,
    });

    const adapters: IExternalThreatIntelProvider[] = [
      new VirusTotalAdapter(makeOpts('virustotal')),
      new AbuseIpDbAdapter(makeOpts('abuseipdb')),
      new UrlhausAdapter(makeOpts('urlhaus')),
      new AlienVaultOtxAdapter(makeOpts('alienvault_otx')),
    ];
    this.providers = new Map(adapters.map((adapter) => [adapter.providerId, adapter]));
  }

  public getAllStatuses(): ExternalProviderStatus[] {
    return Array.from(this.providers.values()).map((provider) => provider.getStatus());
  }

  public getProvider(
    providerId: ExternalIntelligenceProviderId,
  ): IExternalThreatIntelProvider | null {
    return this.providers.get(providerId) ?? null;
  }

  public clearAllCaches(): void {
    for (const provider of this.providers.values()) {
      provider.clearCache();
    }
  }
}

/**
 * Lightweight per-investigation deduplicator to avoid repeating identical
 * (providerId, indicatorType, normalizedValue) queries across modules within
 * a single Sandbox investigation.
 */
export class InvestigationQueryDeduplicator {
  private readonly completed = new Map<string, ExternalProviderLookupResult>();
  private readonly pending = new Map<string, Promise<ExternalProviderLookupResult | null>>();

  public async lookup(
    registry: ExternalThreatIntelRegistry,
    providerId: ExternalIntelligenceProviderId,
    value: string,
    type: ThreatIndicatorType,
  ): Promise<{
    result: ExternalProviderLookupResult;
    deduplicatedInInvestigation: boolean;
  } | null> {
    const provider = registry.getProvider(providerId);
    if (!provider) return null;

    const key = buildProviderCacheKey(providerId, type, value);
    const existing = this.completed.get(key);
    if (existing) {
      return {
        result: cloneLookupResult(existing, {
          investigationDeduplicated: true,
        }),
        deduplicatedInInvestigation: true,
      };
    }

    const inFlight = this.pending.get(key);
    if (inFlight) {
      const awaited = await inFlight;
      if (!awaited) return null;
      return {
        result: cloneLookupResult(awaited, {
          investigationDeduplicated: true,
        }),
        deduplicatedInInvestigation: true,
      };
    }

    const promise = provider.lookupIndicator(value, type);
    this.pending.set(key, promise);
    try {
      const result = await promise;
      this.completed.set(key, cloneLookupResult(result));
      return {
        result,
        deduplicatedInInvestigation: false,
      };
    } finally {
      this.pending.delete(key);
    }
  }

  public hasQueried(
    providerId: ExternalIntelligenceProviderId,
    value: string,
    type: ThreatIndicatorType,
  ): boolean {
    return this.completed.has(buildProviderCacheKey(providerId, type, value));
  }
}
