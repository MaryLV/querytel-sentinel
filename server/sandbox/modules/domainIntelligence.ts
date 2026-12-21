import crypto from 'node:crypto';
import dns from 'node:dns';
import type {
  SandboxAnalysisModule,
  SandboxEvidence,
  SandboxFinding,
  SandboxTarget,
  ThreatIndicator,
} from '../../../src/shared/types/security.ts';
import type { SandboxInspectionPolicy } from '../urlValidator.ts';
import {
  classifyIpAddress,
  isDomainAllowedByPolicy,
} from '../urlValidator.ts';
import type { DnsLookupFn } from '../safeHttpClient.ts';
import { defaultDnsLookup } from '../safeHttpClient.ts';

function makeId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex')}`;
}

export const MAX_CNAME_CHAIN_DEPTH = 5;
export const DEFAULT_DNS_QUERY_TIMEOUT_MS = 3500;

export interface DnsMxRecord {
  exchange: string;
  priority: number;
}

export interface DnsCaaRecord {
  critical: number;
  issue?: string;
  issuewild?: string;
  iodef?: string;
  contactemail?: string;
  contactphone?: string;
}

export interface DnsRecordResolver {
  resolve4?: (hostname: string) => Promise<string[]>;
  resolve6?: (hostname: string) => Promise<string[]>;
  resolveCname?: (hostname: string) => Promise<string[]>;
  resolveMx?: (hostname: string) => Promise<DnsMxRecord[]>;
  resolveNs?: (hostname: string) => Promise<string[]>;
  resolveTxt?: (hostname: string) => Promise<string[][]>;
  resolveCaa?: (hostname: string) => Promise<DnsCaaRecord[]>;
}

export type DnsQueryStatus = 'ok' | 'enodata' | 'nxdomain' | 'timeout' | 'resolver_error';

export interface DnsQueryResult<T> {
  status: DnsQueryStatus;
  records: T[];
  queriedDomain: string;
  usedParentFallback: boolean;
  errorCode: string | null;
  errorMessage: string | null;
}

export interface SpfAnalysisResult {
  present: boolean;
  recordCount: number;
  records: string[];
  policyStatus:
    | 'missing'
    | 'valid_hardfail'
    | 'valid_softfail'
    | 'neutral_or_incomplete'
    | 'overly_permissive'
    | 'malformed'
    | 'multiple_records';
  allQualifier: '-all' | '~all' | '?all' | '+all' | 'none';
  dnsLookupCount: number;
  issues: string[];
}

export interface DmarcAnalysisResult {
  present: boolean;
  recordCount: number;
  records: string[];
  policyStatus:
    | 'missing'
    | 'enforcing_reject'
    | 'enforcing_quarantine'
    | 'monitoring_none'
    | 'malformed'
    | 'multiple_records';
  policy: string | null;
  subdomainPolicy: string | null;
  pct: number | null;
  issues: string[];
}

export interface CaaAnalysisResult {
  present: boolean;
  recordCount: number;
  issueAuthorities: string[];
  issueWildAuthorities: string[];
  iodefTargets: string[];
  wildcardProhibited: boolean;
  criticalCount: number;
  summary: string;
}

export interface DomainIntelligenceInput {
  target: SandboxTarget;
  policy: SandboxInspectionPolicy;
  internalIndicators: ThreatIndicator[];
  dnsLookup?: DnsLookupFn;
  dnsResolver?: DnsRecordResolver;
  dnsTimeoutMs?: number;
}

export interface DomainIntelligenceOutput {
  module: SandboxAnalysisModule;
  resolvedIps: string[];
}

const MULTI_LABEL_PUBLIC_SUFFIXES = new Set([
  'co.uk',
  'org.uk',
  'gov.uk',
  'ac.uk',
  'net.uk',
  'com.au',
  'net.au',
  'org.au',
  'edu.au',
  'gov.au',
  'co.jp',
  'ne.jp',
  'or.jp',
  'go.jp',
  'ac.jp',
  'com.br',
  'net.br',
  'org.br',
  'gov.br',
  'com.cn',
  'net.cn',
  'org.cn',
  'gov.cn',
  'co.nz',
  'net.nz',
  'org.nz',
  'co.za',
  'org.za',
  'co.in',
  'net.in',
  'org.in',
  'com.sg',
  'com.mx',
  'co.kr',
  'com.hk',
  'com.tw',
  'com.tr',
  'com.ar',
  'co.il',
  'com.ua',
  'com.pl',
  'com.es',
]);

/**
 * Derives candidate parent domains from a subdomain up to its registrable/apex
 * domain, stopping before single-label TLDs or known multi-label public suffixes.
 */
export function deriveParentDomainCandidates(hostname: string): string[] {
  const clean = hostname.trim().toLowerCase().replace(/\.+$/, '');
  const labels = clean.split('.').filter(Boolean);
  if (labels.length <= 2) return [];

  const lastTwo = `${labels[labels.length - 2]}.${labels[labels.length - 1]}`;
  const minLabels = MULTI_LABEL_PUBLIC_SUFFIXES.has(lastTwo) ? 3 : 2;
  if (labels.length <= minLabels) return [];

  const parents: string[] = [];
  for (let i = 1; i <= labels.length - minLabels && parents.length < 3; i += 1) {
    parents.push(labels.slice(i).join('.'));
  }
  return parents;
}

export function createDefaultDnsRecordResolver(): Required<DnsRecordResolver> {
  return {
    resolve4: (host) => dns.promises.resolve4(host),
    resolve6: (host) => dns.promises.resolve6(host),
    resolveCname: (host) => dns.promises.resolveCname(host),
    resolveMx: (host) => dns.promises.resolveMx(host),
    resolveNs: (host) => dns.promises.resolveNs(host),
    resolveTxt: (host) => dns.promises.resolveTxt(host),
    resolveCaa: (host) => dns.promises.resolveCaa(host),
  };
}

export function classifyDnsError(err: unknown): {
  status: Exclude<DnsQueryStatus, 'ok'>;
  code: string;
  message: string;
} {
  const code =
    err && typeof err === 'object' && 'code' in err && typeof (err as { code?: unknown }).code === 'string'
      ? (err as { code: string }).code.toUpperCase()
      : '';
  const message = err instanceof Error ? err.message : String(err ?? 'DNS query failed');
  const upperMsg = message.toUpperCase();

  if (code === 'ENODATA' || code === 'NODATA' || upperMsg.includes('ENODATA')) {
    return { status: 'enodata', code: code || 'ENODATA', message };
  }
  if (
    code === 'ENOTFOUND' ||
    code === 'NXDOMAIN' ||
    code === 'NOTFOUND' ||
    upperMsg.includes('NXDOMAIN') ||
    upperMsg.includes('ENOTFOUND')
  ) {
    return { status: 'nxdomain', code: code || 'NXDOMAIN', message };
  }
  if (
    code === 'ETIMEOUT' ||
    code === 'TIMEOUT' ||
    code === 'EAI_AGAIN' ||
    upperMsg.includes('TIMEOUT') ||
    upperMsg.includes('TIMED OUT')
  ) {
    return { status: 'timeout', code: code || 'ETIMEOUT', message };
  }
  return { status: 'resolver_error', code: code || 'RESOLVER_ERROR', message };
}

async function runWithDnsTimeout<T>(
  operation: () => Promise<T>,
  timeoutMs: number,
  label: string,
): Promise<T> {
  let timer: ReturnType<typeof setTimeout> | null = null;
  const timeoutPromise = new Promise<never>((_, reject) => {
    timer = setTimeout(() => {
      const err = new Error(`DNS ${label} query timed out after ${timeoutMs}ms`) as NodeJS.ErrnoException;
      err.code = 'ETIMEOUT';
      reject(err);
    }, timeoutMs);
  });

  try {
    return await Promise.race([operation(), timeoutPromise]);
  } finally {
    if (timer) clearTimeout(timer);
  }
}

async function queryRecords<T>(
  fn: ((host: string) => Promise<T[]>) | undefined,
  host: string,
  rrtype: string,
  timeoutMs: number,
): Promise<DnsQueryResult<T>> {
  if (!fn) {
    return {
      status: 'enodata',
      records: [],
      queriedDomain: host,
      usedParentFallback: false,
      errorCode: 'ENODATA',
      errorMessage: null,
    };
  }
  try {
    const records = await runWithDnsTimeout(() => fn(host), timeoutMs, `${rrtype} ${host}`);
    if (!records || records.length === 0) {
      return {
        status: 'enodata',
        records: [],
        queriedDomain: host,
        usedParentFallback: false,
        errorCode: 'ENODATA',
        errorMessage: null,
      };
    }
    return {
      status: 'ok',
      records,
      queriedDomain: host,
      usedParentFallback: false,
      errorCode: null,
      errorMessage: null,
    };
  } catch (err) {
    const classified = classifyDnsError(err);
    return {
      status: classified.status,
      records: [],
      queriedDomain: host,
      usedParentFallback: false,
      errorCode: classified.code,
      errorMessage: classified.message,
    };
  }
}

async function queryWithParentFallback<T>(
  fn: ((host: string) => Promise<T[]>) | undefined,
  exactHost: string,
  parentCandidates: string[],
  rrtype: string,
  timeoutMs: number,
  formatDomain: (domain: string) => string = (d) => d,
): Promise<DnsQueryResult<T>> {
  const exactDomain = formatDomain(exactHost);
  const exactRes = await queryRecords(fn, exactDomain, rrtype, timeoutMs);
  if (exactRes.status === 'ok' || exactRes.status === 'timeout' || exactRes.status === 'resolver_error') {
    return exactRes;
  }

  for (const parent of parentCandidates) {
    const parentQueryDomain = formatDomain(parent);
    const parentRes = await queryRecords(fn, parentQueryDomain, rrtype, timeoutMs);
    if (parentRes.status === 'ok') {
      return {
        ...parentRes,
        queriedDomain: parentQueryDomain,
        usedParentFallback: true,
      };
    }
    if (parentRes.status === 'timeout' || parentRes.status === 'resolver_error') {
      return {
        ...parentRes,
        queriedDomain: parentQueryDomain,
        usedParentFallback: true,
      };
    }
  }

  return exactRes;
}

/**
 * Inspects TXT records for SPF policy posture using conservative RFC 7208 rules.
 */
export function analyzeSpfRecords(txtStrings: string[]): SpfAnalysisResult {
  const spfRecords = txtStrings
    .map((s) => s.trim())
    .filter((s) => /^v=spf1(?:\s|$)/i.test(s));

  if (spfRecords.length === 0) {
    return {
      present: false,
      recordCount: 0,
      records: [],
      policyStatus: 'missing',
      allQualifier: 'none',
      dnsLookupCount: 0,
      issues: [],
    };
  }

  if (spfRecords.length > 1) {
    return {
      present: true,
      recordCount: spfRecords.length,
      records: spfRecords,
      policyStatus: 'multiple_records',
      allQualifier: 'none',
      dnsLookupCount: 0,
      issues: [
        `Found ${spfRecords.length} SPF records; RFC 7208 allows at most one v=spf1 record (multiple records cause SPF permerror).`,
      ],
    };
  }

  const rec = spfRecords[0];
  const tokens = rec.split(/\s+/).slice(1).filter(Boolean);
  const issues: string[] = [];
  let allQualifier: SpfAnalysisResult['allQualifier'] = 'none';
  let hasRedirect = false;
  let dnsLookupCount = 0;
  let malformed = false;

  const validMechanismPattern =
    /^(?:[+\-~?])?(?:all|include:[^\s]+|a(?::[^\s/]+)?(?:\/\d+)?|mx(?::[^\s/]+)?(?:\/\d+)?|ptr(?::[^\s]+)?|ip4:[0-9a-f.:/]+|ip6:[0-9a-f.:/]+|exists:[^\s]+)$/i;
  const validModifierPattern = /^(?:redirect|exp)=[^\s]+$/i;

  for (const token of tokens) {
    const lower = token.toLowerCase();
    if (lower === 'all' || lower === '+all') {
      allQualifier = '+all';
    } else if (lower === '-all') {
      allQualifier = '-all';
    } else if (lower === '~all') {
      allQualifier = '~all';
    } else if (lower === '?all') {
      allQualifier = '?all';
    }

    if (lower.startsWith('redirect=')) {
      hasRedirect = true;
      dnsLookupCount += 1;
    } else if (
      /^(?:[+\-~?])?(?:include:|a(?::|\/|$)|mx(?::|\/|$)|ptr(?::|$)|exists:)/i.test(lower)
    ) {
      dnsLookupCount += 1;
    }

    if (/^(?:[+\-~?])?ptr(?::|$)/i.test(lower)) {
      issues.push('SPF record uses deprecated "ptr" mechanism.');
    }

    if (!validMechanismPattern.test(token) && !validModifierPattern.test(token)) {
      malformed = true;
      issues.push(`Unrecognized or malformed SPF token "${token}".`);
    }
  }

  if (dnsLookupCount > 10) {
    malformed = true;
    issues.push(
      `SPF record requires ${dnsLookupCount} DNS-lookup mechanisms, exceeding the RFC 7208 limit of 10.`,
    );
  }

  if (allQualifier === '+all') {
    issues.push(
      'SPF uses "+all" (or bare "all"), authorizing any IP address on the Internet to send mail for this domain.',
    );
    return {
      present: true,
      recordCount: 1,
      records: spfRecords,
      policyStatus: 'overly_permissive',
      allQualifier,
      dnsLookupCount,
      issues,
    };
  }

  if (malformed) {
    return {
      present: true,
      recordCount: 1,
      records: spfRecords,
      policyStatus: 'malformed',
      allQualifier,
      dnsLookupCount,
      issues,
    };
  }

  if (allQualifier === '-all') {
    return {
      present: true,
      recordCount: 1,
      records: spfRecords,
      policyStatus: 'valid_hardfail',
      allQualifier,
      dnsLookupCount,
      issues,
    };
  }

  if (allQualifier === '~all') {
    return {
      present: true,
      recordCount: 1,
      records: spfRecords,
      policyStatus: 'valid_softfail',
      allQualifier,
      dnsLookupCount,
      issues,
    };
  }

  if (allQualifier === '?all' || !hasRedirect) {
    issues.push(
      allQualifier === '?all'
        ? 'SPF uses neutral "?all" qualifier without enforcement.'
        : 'SPF record lacks an explicit "all" terminator or "redirect=" modifier.',
    );
  }

  return {
    present: true,
    recordCount: 1,
    records: spfRecords,
    policyStatus: 'neutral_or_incomplete',
    allQualifier,
    dnsLookupCount,
    issues,
  };
}

/**
 * Inspects _dmarc TXT records for DMARC policy posture using conservative RFC 7489 rules.
 */
export function analyzeDmarcRecords(txtStrings: string[]): DmarcAnalysisResult {
  const dmarcRecords = txtStrings
    .map((s) => s.trim())
    .filter((s) => /^v=DMARC1(?:\s*;|$|\s)/i.test(s));

  if (dmarcRecords.length === 0) {
    return {
      present: false,
      recordCount: 0,
      records: [],
      policyStatus: 'missing',
      policy: null,
      subdomainPolicy: null,
      pct: null,
      issues: [],
    };
  }

  if (dmarcRecords.length > 1) {
    return {
      present: true,
      recordCount: dmarcRecords.length,
      records: dmarcRecords,
      policyStatus: 'multiple_records',
      policy: null,
      subdomainPolicy: null,
      pct: null,
      issues: [
        `Found ${dmarcRecords.length} DMARC records; RFC 7489 requires a single v=DMARC1 record.`,
      ],
    };
  }

  const rec = dmarcRecords[0];
  const tags = new Map<string, string>();
  const issues: string[] = [];
  let malformed = false;

  const parts = rec
    .split(';')
    .map((p) => p.trim())
    .filter(Boolean);

  for (const part of parts) {
    const eqIdx = part.indexOf('=');
    if (eqIdx <= 0) {
      malformed = true;
      issues.push(`Malformed DMARC tag "${part}" (missing key=value syntax).`);
      continue;
    }
    const key = part.slice(0, eqIdx).trim().toLowerCase();
    const val = part.slice(eqIdx + 1).trim();
    tags.set(key, val);
  }

  if (tags.get('v') !== 'DMARC1') {
    malformed = true;
    issues.push('DMARC version tag must be exactly "v=DMARC1".');
  }

  const policy = tags.get('p')?.toLowerCase() ?? null;
  const subdomainPolicy = tags.get('sp')?.toLowerCase() ?? null;
  const pctRaw = tags.get('pct');
  let pct: number | null = null;

  if (!policy || !['none', 'quarantine', 'reject'].includes(policy)) {
    malformed = true;
    issues.push(
      policy
        ? `Invalid DMARC policy value "p=${policy}" (expected none, quarantine, or reject).`
        : 'DMARC record is missing required "p=" policy tag.',
    );
  }

  if (subdomainPolicy && !['none', 'quarantine', 'reject'].includes(subdomainPolicy)) {
    malformed = true;
    issues.push(`Invalid DMARC subdomain policy value "sp=${subdomainPolicy}".`);
  }

  if (pctRaw !== undefined) {
    const parsedPct = Number(pctRaw);
    if (!Number.isInteger(parsedPct) || parsedPct < 0 || parsedPct > 100) {
      malformed = true;
      issues.push(`Invalid DMARC percentage value "pct=${pctRaw}" (expected integer 0–100).`);
    } else {
      pct = parsedPct;
      if (pct === 0 && (policy === 'quarantine' || policy === 'reject')) {
        issues.push('DMARC enforcement policy has pct=0 (effectively monitoring-only).');
      }
    }
  }

  if (malformed) {
    return {
      present: true,
      recordCount: 1,
      records: dmarcRecords,
      policyStatus: 'malformed',
      policy,
      subdomainPolicy,
      pct,
      issues,
    };
  }

  if (policy === 'reject' && pct !== 0) {
    return {
      present: true,
      recordCount: 1,
      records: dmarcRecords,
      policyStatus: 'enforcing_reject',
      policy,
      subdomainPolicy,
      pct,
      issues,
    };
  }

  if (policy === 'quarantine' && pct !== 0) {
    return {
      present: true,
      recordCount: 1,
      records: dmarcRecords,
      policyStatus: 'enforcing_quarantine',
      policy,
      subdomainPolicy,
      pct,
      issues,
    };
  }

  return {
    present: true,
    recordCount: 1,
    records: dmarcRecords,
    policyStatus: 'monitoring_none',
    policy,
    subdomainPolicy,
    pct,
    issues,
  };
}

/**
 * Inspects CAA records and summarizes certificate-authority issuance restrictions.
 */
export function analyzeCaaRecords(records: DnsCaaRecord[]): CaaAnalysisResult {
  if (records.length === 0) {
    return {
      present: false,
      recordCount: 0,
      issueAuthorities: [],
      issueWildAuthorities: [],
      iodefTargets: [],
      wildcardProhibited: false,
      criticalCount: 0,
      summary: 'No CAA records published.',
    };
  }

  const issueAuthorities: string[] = [];
  const issueWildAuthorities: string[] = [];
  const iodefTargets: string[] = [];
  let wildcardProhibited = false;
  let criticalCount = 0;

  for (const r of records) {
    if (r.critical && r.critical > 0) {
      criticalCount += 1;
    }
    if (typeof r.issue === 'string') {
      const val = r.issue.trim();
      issueAuthorities.push(val || ';');
    }
    if (typeof r.issuewild === 'string') {
      const val = r.issuewild.trim();
      if (val === ';' || val === '') {
        wildcardProhibited = true;
      } else {
        issueWildAuthorities.push(val);
      }
    }
    if (typeof r.iodef === 'string' && r.iodef.trim()) {
      iodefTargets.push(r.iodef.trim());
    }
  }

  const parts: string[] = [];
  if (issueAuthorities.length > 0) {
    parts.push(`issue=[${issueAuthorities.join(', ')}]`);
  }
  if (wildcardProhibited) {
    parts.push('issuewild=prohibited (";")');
  } else if (issueWildAuthorities.length > 0) {
    parts.push(`issuewild=[${issueWildAuthorities.join(', ')}]`);
  }
  if (iodefTargets.length > 0) {
    parts.push(`iodef=[${iodefTargets.join(', ')}]`);
  }

  return {
    present: true,
    recordCount: records.length,
    issueAuthorities,
    issueWildAuthorities,
    iodefTargets,
    wildcardProhibited,
    criticalCount,
    summary:
      parts.length > 0
        ? `CAA restricts certificate issuance (${parts.join('; ')}).`
        : `Published ${records.length} CAA record(s).`,
  };
}

function isInternalOrBlockedAliasHostname(hostname: string): boolean {
  const lower = hostname.trim().toLowerCase().replace(/\.+$/, '');
  if (!lower) return false;
  if (
    lower === 'localhost' ||
    lower.endsWith('.localhost') ||
    lower.endsWith('.local') ||
    lower.endsWith('.internal') ||
    lower.endsWith('.lan') ||
    lower.endsWith('.home.arpa') ||
    lower === 'metadata.google.internal'
  ) {
    return true;
  }
  const ipCheck = classifyIpAddress(lower);
  return ipCheck.version !== null && ipCheck.blockedForOutbound;
}

export async function runDomainIntelligenceModule(
  input: DomainIntelligenceInput,
): Promise<DomainIntelligenceOutput> {
  const startedAt = new Date().toISOString();
  const { target, policy, internalIndicators } = input;
  const dnsTimeoutMs =
    input.dnsTimeoutMs ?? Math.min(policy.connectTimeoutMs, DEFAULT_DNS_QUERY_TIMEOUT_MS);
  const findings: SandboxFinding[] = [];
  const limitations: string[] = [
    'Optional domain-registration intelligence (WHOIS/RDAP domain age and registrar records) is not queried and is never fabricated.',
  ];

  if (target.isIpLiteral) {
    const completedAt = new Date().toISOString();
    return {
      resolvedIps: [target.hostname],
      module: {
        moduleId: 'domain_intelligence',
        name: 'Domain Intelligence',
        status: 'unavailable',
        provenance: 'LOCAL_TELEMETRY',
        startedAt,
        completedAt,
        summary: `Target uses an IP literal (${target.hostname}); domain DNS intelligence is not applicable.`,
        limitations: [
          ...limitations,
          'Target is an IP literal rather than a DNS domain name.',
        ],
        findings,
        metadata: {
          hostname: target.hostname,
          isIpLiteral: true,
          liveDnsPerformed: false,
          dnsInspectionOutcome: 'not_applicable_ip_literal',
          whoisAvailable: false,
          rdapAvailable: false,
          registrationIntelStatus: 'unavailable_not_implemented',
        },
      },
    };
  }

  // 1. Check simulated internal corpus domain/URL matches first (never makes outbound calls)
  const hostLower = target.hostname.toLowerCase();
  const matchedInternalDomains = internalIndicators.filter((ioc) => {
    const val = ioc.value.toLowerCase();
    return (
      (ioc.type === 'domain' && (val === hostLower || hostLower.endsWith(`.${val}`))) ||
      (ioc.type === 'url' && val.includes(hostLower))
    );
  });

  for (const match of matchedInternalDomains) {
    const ts = new Date().toISOString();
    const ev: SandboxEvidence = {
      id: makeId('EV-DOM'),
      type: 'threat_intel_match',
      label: 'Internal Corpus Domain Match',
      value: `${match.id} (${match.value})`,
      detail: `Reputation=${match.reputation}, severity=${match.severity}, feed=${match.sourceFeed}.`,
      provenance: match.origin,
      reliability: match.origin === 'EXTERNAL_THREAT_INTEL' ? 'high' : 'medium',
      collectedAt: ts,
    };
    findings.push({
      id: makeId('FND-DOM'),
      moduleId: 'domain_intelligence',
      title: `Domain Matched Internal Indicator (${match.reputation.toUpperCase()})`,
      description: `Hostname '${target.hostname}' correlates with Sentinel indicator ${match.id} (${match.sourceFeed}): ${match.description}`,
      severity: match.severity,
      confidence: match.confidence,
      evidence: [ev],
      source: match.sourceFeed,
      provenance: match.origin,
      timestamp: ts,
      analysisStatus: match.isSimulated ? 'simulated' : 'completed',
      correlationKey: `internal_ioc:${match.id}`,
    });
  }

  // 2. Policy gates: separate global live-inspection-disabled from allowlist-blocked
  if (!policy.liveInspectionEnabled) {
    limitations.push('Live outbound DNS lookup disabled by SANDBOX_LIVE_INSPECTION_ENABLED=false.');
    const completedAt = new Date().toISOString();
    return {
      resolvedIps: [],
      module: {
        moduleId: 'domain_intelligence',
        name: 'Domain Intelligence',
        status: matchedInternalDomains.length > 0 ? 'simulated' : 'unavailable',
        provenance: matchedInternalDomains.length > 0 ? 'SIMULATED' : 'LOCAL_TELEMETRY',
        startedAt,
        completedAt,
        summary:
          matchedInternalDomains.length > 0
            ? `Correlated '${target.hostname}' with ${matchedInternalDomains.length} simulated internal indicator(s). Live DNS lookup disabled by policy.`
            : `Live DNS resolution for '${target.hostname}' is disabled by server inspection policy.`,
        limitations,
        findings,
        metadata: {
          hostname: target.hostname,
          liveDnsPerformed: false,
          dnsInspectionOutcome: 'disabled_by_policy',
          whoisAvailable: false,
          rdapAvailable: false,
          registrationIntelStatus: 'unavailable_not_implemented',
          internalMatchesCount: matchedInternalDomains.length,
        },
      },
    };
  }

  if (!isDomainAllowedByPolicy(target.hostname, policy)) {
    const reason = `Hostname '${target.hostname}' is blocked by SANDBOX_ALLOWED_DOMAINS allowlist policy.`;
    limitations.push(reason);
    const completedAt = new Date().toISOString();
    return {
      resolvedIps: [],
      module: {
        moduleId: 'domain_intelligence',
        name: 'Domain Intelligence',
        status: 'blocked',
        provenance: 'LOCAL_TELEMETRY',
        startedAt,
        completedAt,
        summary: `DNS inspection blocked by domain allowlist policy for '${target.hostname}'.`,
        limitations,
        findings,
        metadata: {
          hostname: target.hostname,
          liveDnsPerformed: false,
          dnsInspectionOutcome: 'blocked_by_allowlist',
          whoisAvailable: false,
          rdapAvailable: false,
          registrationIntelStatus: 'unavailable_not_implemented',
          internalMatchesCount: matchedInternalDomains.length,
        },
      },
    };
  }

  // 3. Determine DNS resolver strategy
  // - Explicit dnsResolver -> full 7-record inspection (A, AAAA, CNAME, MX, NS, TXT, CAA)
  // - Neither dnsResolver nor custom dnsLookup -> live Node DNS resolver (full 7-record inspection)
  // - Custom dnsLookup only (no dnsResolver) -> basic A/AAAA lookup only (extendedRecordsInspected=false)
  const useFullRecordResolver = Boolean(input.dnsResolver) || !input.dnsLookup;
  const activeResolver: DnsRecordResolver = input.dnsResolver
    ? input.dnsResolver
    : !input.dnsLookup
      ? createDefaultDnsRecordResolver()
      : {};
  const fallbackLookup = input.dnsLookup ?? defaultDnsLookup;

  const parentCandidates = deriveParentDomainCandidates(target.hostname);

  // 3a. Primary address records (A and AAAA)
  let aRes: DnsQueryResult<string>;
  let aaaaRes: DnsQueryResult<string>;

  if (activeResolver.resolve4 || activeResolver.resolve6) {
    [aRes, aaaaRes] = await Promise.all([
      queryRecords(activeResolver.resolve4, target.hostname, 'A', dnsTimeoutMs),
      queryRecords(activeResolver.resolve6, target.hostname, 'AAAA', dnsTimeoutMs),
    ]);
  } else {
    try {
      const addresses = await runWithDnsTimeout(
        () => fallbackLookup(target.hostname),
        dnsTimeoutMs,
        `lookup ${target.hostname}`,
      );
      const ipv4s = [
        ...new Set(
          addresses
            .filter((a) => a.family === 4 || (!a.address.includes(':') && a.address.includes('.')))
            .map((a) => a.address),
        ),
      ];
      const ipv6s = [
        ...new Set(
          addresses
            .filter((a) => a.family === 6 || a.address.includes(':'))
            .map((a) => a.address),
        ),
      ];
      aRes =
        ipv4s.length > 0
          ? {
              status: 'ok',
              records: ipv4s,
              queriedDomain: target.hostname,
              usedParentFallback: false,
              errorCode: null,
              errorMessage: null,
            }
          : {
              status: 'enodata',
              records: [],
              queriedDomain: target.hostname,
              usedParentFallback: false,
              errorCode: 'ENODATA',
              errorMessage: null,
            };
      aaaaRes =
        ipv6s.length > 0
          ? {
              status: 'ok',
              records: ipv6s,
              queriedDomain: target.hostname,
              usedParentFallback: false,
              errorCode: null,
              errorMessage: null,
            }
          : {
              status: 'enodata',
              records: [],
              queriedDomain: target.hostname,
              usedParentFallback: false,
              errorCode: 'ENODATA',
              errorMessage: null,
            };
    } catch (err) {
      const classified = classifyDnsError(err);
      aRes = {
        status: classified.status,
        records: [],
        queriedDomain: target.hostname,
        usedParentFallback: false,
        errorCode: classified.code,
        errorMessage: classified.message,
      };
      aaaaRes = { ...aRes };
    }
  }

  const aRecords = [...new Set(aRes.records)];
  const aaaaRecords = [...new Set(aaaaRes.records)];
  const resolvedIps = [...new Set([...aRecords, ...aaaaRecords])];
  const blockedResolvedIps = resolvedIps.filter((ip) => classifyIpAddress(ip).blockedForOutbound);

  // 3b. SSRF Guard: if resolved IPs hit private/loopback/link-local/metadata/reserved ranges, block immediately
  if (blockedResolvedIps.length > 0) {
    const ts = new Date().toISOString();
    findings.push({
      id: makeId('FND-DOM'),
      moduleId: 'domain_intelligence',
      title: 'Domain Resolves to Private or Internal IP Space (SSRF Blocked)',
      description: `DNS resolution for '${target.hostname}' returned internal/reserved IP address(es): ${blockedResolvedIps.join(', ')}. Outbound inspection was blocked.`,
      severity: 'high',
      confidence: 95,
      evidence: [
        {
          id: makeId('EV-DOM'),
          type: 'policy_guard',
          label: 'Blocked DNS A/AAAA Resolution',
          value: blockedResolvedIps.join(', '),
          detail: 'Resolved address falls in loopback, private RFC1918, link-local, metadata, or reserved space.',
          provenance: 'LOCAL_TELEMETRY',
          reliability: 'high',
          collectedAt: ts,
        },
      ],
      source: 'Querytel Sentinel SSRF DNS Guard',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'blocked',
    });

    const completedAt = new Date().toISOString();
    return {
      resolvedIps: [],
      module: {
        moduleId: 'domain_intelligence',
        name: 'Domain Intelligence',
        status: 'blocked',
        provenance: 'LOCAL_TELEMETRY',
        startedAt,
        completedAt,
        summary: `Blocked '${target.hostname}' because DNS resolved to private/internal IP(s).`,
        limitations,
        findings,
        metadata: {
          hostname: target.hostname,
          liveDnsPerformed: true,
          dnsInspectionOutcome: 'blocked_ssrf_ip',
          aRecords,
          aaaaRecords,
          resolvedIps,
          whoisAvailable: false,
          rdapAvailable: false,
          registrationIntelStatus: 'unavailable_not_implemented',
        },
      },
    };
  }

  // 3c. Extended DNS records (CNAME chain, MX, NS, TXT/SPF, _dmarc TXT, CAA) with parent-domain fallback
  let cnameChain: string[] = [];
  let cnameCycleDetected = false;
  let cnameDepthExceeded = false;
  let cnameBlockedAlias: string | null = null;
  let cnameStatus: DnsQueryStatus = 'enodata';

  let mxRes: DnsQueryResult<DnsMxRecord> = {
    status: 'enodata',
    records: [],
    queriedDomain: target.hostname,
    usedParentFallback: false,
    errorCode: 'ENODATA',
    errorMessage: null,
  };
  let nsRes: DnsQueryResult<string> = {
    status: 'enodata',
    records: [],
    queriedDomain: target.hostname,
    usedParentFallback: false,
    errorCode: 'ENODATA',
    errorMessage: null,
  };
  let txtRes: DnsQueryResult<string[]> = {
    status: 'enodata',
    records: [],
    queriedDomain: target.hostname,
    usedParentFallback: false,
    errorCode: 'ENODATA',
    errorMessage: null,
  };
  let dmarcTxtRes: DnsQueryResult<string[]> = {
    status: 'enodata',
    records: [],
    queriedDomain: `_dmarc.${target.hostname}`,
    usedParentFallback: false,
    errorCode: 'ENODATA',
    errorMessage: null,
  };
  let caaRes: DnsQueryResult<DnsCaaRecord> = {
    status: 'enodata',
    records: [],
    queriedDomain: target.hostname,
    usedParentFallback: false,
    errorCode: 'ENODATA',
    errorMessage: null,
  };

  if (useFullRecordResolver) {
    // Follow CNAME chain conservatively with cycle & depth protection
    if (activeResolver.resolveCname) {
      const visited = new Set<string>([hostLower]);
      let currentAliasHost = target.hostname;
      for (let hop = 0; hop <= MAX_CNAME_CHAIN_DEPTH; hop += 1) {
        const hopRes = await queryRecords(
          activeResolver.resolveCname,
          currentAliasHost,
          'CNAME',
          dnsTimeoutMs,
        );
        if (hop === 0) {
          cnameStatus = hopRes.status;
        }
        if (hopRes.status !== 'ok' || hopRes.records.length === 0) {
          break;
        }
        const nextTarget = hopRes.records[0].trim().replace(/\.+$/, '');
        const nextLower = nextTarget.toLowerCase();
        if (hop >= MAX_CNAME_CHAIN_DEPTH) {
          cnameDepthExceeded = true;
          break;
        }
        if (visited.has(nextLower)) {
          cnameCycleDetected = true;
          cnameChain.push(nextTarget);
          break;
        }
        visited.add(nextLower);
        cnameChain.push(nextTarget);
        if (isInternalOrBlockedAliasHostname(nextTarget)) {
          cnameBlockedAlias = nextTarget;
          break;
        }
        currentAliasHost = nextTarget;
      }
    }

    // Run MX, NS, TXT (SPF), _dmarc TXT, and CAA in parallel with RFC-aligned parent fallback
    [mxRes, nsRes, txtRes, dmarcTxtRes, caaRes] = await Promise.all([
      queryWithParentFallback(
        activeResolver.resolveMx,
        target.hostname,
        parentCandidates,
        'MX',
        dnsTimeoutMs,
      ),
      queryWithParentFallback(
        activeResolver.resolveNs,
        target.hostname,
        parentCandidates,
        'NS',
        dnsTimeoutMs,
      ),
      queryWithParentFallback(
        activeResolver.resolveTxt,
        target.hostname,
        parentCandidates,
        'TXT',
        dnsTimeoutMs,
      ),
      queryWithParentFallback(
        activeResolver.resolveTxt,
        target.hostname,
        parentCandidates,
        'TXT(DMARC)',
        dnsTimeoutMs,
        (d) => `_dmarc.${d}`,
      ),
      queryWithParentFallback(
        activeResolver.resolveCaa,
        target.hostname,
        parentCandidates,
        'CAA',
        dnsTimeoutMs,
      ),
    ]);
  } else {
    limitations.push(
      'Extended DNS record inspection (CNAME, MX, NS, TXT/SPF, DMARC, CAA) was skipped because only a basic A/AAAA lookup function was provided.',
    );
  }

  // 4. Analyze DNS outcomes & build structured, evidence-backed findings
  const mxRecords = mxRes.records
    .slice()
    .sort((a, b) => a.priority - b.priority)
    .map((m) => m.exchange.replace(/\.+$/, ''))
    .slice(0, 10);
  const nsRecords = nsRes.records.map((n) => n.replace(/\.+$/, '')).slice(0, 10);
  const txtStrings = txtRes.records.map((chunks) => chunks.join(''));
  const dmarcTxtStrings = dmarcTxtRes.records.map((chunks) => chunks.join(''));

  const spfAnalysis = analyzeSpfRecords(txtStrings);
  const dmarcAnalysis = analyzeDmarcRecords(dmarcTxtStrings);
  const caaAnalysis = analyzeCaaRecords(caaRes.records);

  const parentFallbackUsedFor: string[] = [];
  if (mxRes.usedParentFallback && mxRes.status === 'ok') {
    parentFallbackUsedFor.push(`MX(${mxRes.queriedDomain})`);
  }
  if (nsRes.usedParentFallback && nsRes.status === 'ok') {
    parentFallbackUsedFor.push(`NS(${nsRes.queriedDomain})`);
  }
  if (txtRes.usedParentFallback && txtRes.status === 'ok') {
    parentFallbackUsedFor.push(`TXT(${txtRes.queriedDomain})`);
  }
  if (dmarcTxtRes.usedParentFallback && dmarcTxtRes.status === 'ok') {
    parentFallbackUsedFor.push(`DMARC(${dmarcTxtRes.queriedDomain})`);
  }
  if (caaRes.usedParentFallback && caaRes.status === 'ok') {
    parentFallbackUsedFor.push(`CAA(${caaRes.queriedDomain})`);
  }

  // Track primary address failures vs supplemental query errors distinctly
  const primaryBothNxdomain =
    resolvedIps.length === 0 &&
    (aRes.status === 'nxdomain' || aaaaRes.status === 'nxdomain') &&
    (aRes.status === 'nxdomain' || aRes.status === 'enodata') &&
    (aaaaRes.status === 'nxdomain' || aaaaRes.status === 'enodata') &&
    cnameChain.length === 0;

  const primaryTimeout =
    resolvedIps.length === 0 &&
    (aRes.status === 'timeout' || aaaaRes.status === 'timeout') &&
    aRes.status !== 'ok' &&
    aaaaRes.status !== 'ok';

  const primaryResolverError =
    resolvedIps.length === 0 &&
    !primaryTimeout &&
    (aRes.status === 'resolver_error' || aaaaRes.status === 'resolver_error');

  const supplementalFailureDetails: string[] = [];
  const checkSupplementalFailure = (label: string, status: DnsQueryStatus, msg: string | null) => {
    if (status === 'timeout') {
      supplementalFailureDetails.push(`${label} query timed out (${msg ?? 'ETIMEOUT'})`);
    } else if (status === 'resolver_error') {
      supplementalFailureDetails.push(`${label} query failed (${msg ?? 'resolver error'})`);
    }
  };

  if (useFullRecordResolver) {
    checkSupplementalFailure('CNAME', cnameStatus, null);
    checkSupplementalFailure('MX', mxRes.status, mxRes.errorMessage);
    checkSupplementalFailure('NS', nsRes.status, nsRes.errorMessage);
    checkSupplementalFailure('TXT/SPF', txtRes.status, txtRes.errorMessage);
    checkSupplementalFailure('DMARC', dmarcTxtRes.status, dmarcTxtRes.errorMessage);
    checkSupplementalFailure('CAA', caaRes.status, caaRes.errorMessage);
  }
  if (resolvedIps.length > 0) {
    // If one address family resolved while the other timed out or errored, note partiality
    if (aRes.status === 'timeout' || aRes.status === 'resolver_error') {
      checkSupplementalFailure('A', aRes.status, aRes.errorMessage);
    }
    if (aaaaRes.status === 'timeout' || aaaaRes.status === 'resolver_error') {
      checkSupplementalFailure('AAAA', aaaaRes.status, aaaaRes.errorMessage);
    }
  }

  for (const detail of supplementalFailureDetails) {
    limitations.push(`Partial DNS telemetry: ${detail}.`);
  }

  const ts = new Date().toISOString();

  // Emit primary DNS resolution findings / outcomes
  if (primaryBothNxdomain) {
    limitations.push(
      `DNS lookup returned ${aRes.errorCode ?? aaaaRes.errorCode ?? 'NXDOMAIN'} for '${target.hostname}'; domain does not exist or could not be found.`,
    );
  } else if (primaryTimeout) {
    limitations.push(
      `Live DNS lookup timed out for '${target.hostname}': ${aRes.errorMessage ?? aaaaRes.errorMessage ?? 'ETIMEOUT'}.`,
    );
  } else if (primaryResolverError) {
    limitations.push(
      `Live DNS resolver error for '${target.hostname}': ${aRes.errorMessage ?? aaaaRes.errorMessage ?? 'RESOLVER_ERROR'}.`,
    );
  } else if (resolvedIps.length > 0) {
    const dnsEvidence: SandboxEvidence[] = [
      {
        id: makeId('EV-DOM'),
        type: 'dns_record',
        label: 'DNS A/AAAA Records',
        value: resolvedIps.join(', '),
        detail: `Original host=${target.hostname}; A=${aRecords.length}, AAAA=${aaaaRecords.length}, CNAME=${cnameChain.length}, MX=${mxRecords.length}, NS=${nsRecords.length}, CAA=${caaAnalysis.recordCount}.`,
        provenance: 'LOCAL_TELEMETRY',
        reliability: 'high',
        collectedAt: ts,
      },
    ];

    if (cnameChain.length > 0) {
      dnsEvidence.push({
        id: makeId('EV-DOM'),
        type: 'dns_record',
        label: 'DNS CNAME Alias Chain',
        value: `${target.hostname} -> ${cnameChain.join(' -> ')}`,
        detail: `Observed ${cnameChain.length} CNAME hop(s) from investigated hostname '${target.hostname}'.`,
        provenance: 'LOCAL_TELEMETRY',
        reliability: 'high',
        collectedAt: ts,
      });
    }

    if (mxRecords.length > 0) {
      dnsEvidence.push({
        id: makeId('EV-DOM'),
        type: 'dns_record',
        label: mxRes.usedParentFallback
          ? `DNS MX Records (Parent Fallback: ${mxRes.queriedDomain})`
          : 'DNS MX Records',
        value: mxRecords.join(', '),
        detail: mxRes.usedParentFallback
          ? `Resolved from parent domain '${mxRes.queriedDomain}' (original hostname: '${target.hostname}').`
          : `Resolved directly for '${target.hostname}'.`,
        provenance: 'LOCAL_TELEMETRY',
        reliability: 'high',
        collectedAt: ts,
      });
    }

    if (nsRecords.length > 0) {
      dnsEvidence.push({
        id: makeId('EV-DOM'),
        type: 'dns_record',
        label: nsRes.usedParentFallback
          ? `DNS NS Records (Parent Fallback: ${nsRes.queriedDomain})`
          : 'DNS NS Records',
        value: nsRecords.join(', '),
        detail: nsRes.usedParentFallback
          ? `Resolved from parent domain '${nsRes.queriedDomain}' (original hostname: '${target.hostname}').`
          : `Resolved directly for '${target.hostname}'.`,
        provenance: 'LOCAL_TELEMETRY',
        reliability: 'high',
        collectedAt: ts,
      });
    }

    if (caaAnalysis.present) {
      dnsEvidence.push({
        id: makeId('EV-DOM'),
        type: 'dns_record',
        label: caaRes.usedParentFallback
          ? `DNS CAA Records (Parent Fallback: ${caaRes.queriedDomain})`
          : 'DNS CAA Records',
        value: caaAnalysis.summary,
        detail: caaRes.usedParentFallback
          ? `Resolved from parent domain '${caaRes.queriedDomain}' (original hostname: '${target.hostname}').`
          : `Resolved directly for '${target.hostname}'.`,
        provenance: 'LOCAL_TELEMETRY',
        reliability: 'high',
        collectedAt: ts,
      });
    }

    findings.push({
      id: makeId('FND-DOM'),
      moduleId: 'domain_intelligence',
      title: 'Live DNS Resolution Recorded',
      description: `Resolved '${target.hostname}' to ${resolvedIps.length} public IP address(es): ${resolvedIps.join(', ')}.${
        parentFallbackUsedFor.length > 0
          ? ` Parent-domain fallback supplied: ${parentFallbackUsedFor.join(', ')}.`
          : ''
      }`,
      severity: 'info',
      confidence: 92,
      evidence: dnsEvidence,
      source: 'Querytel Sentinel DNS Intelligence Resolver',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  } else {
    limitations.push(
      `No DNS A or AAAA address records were returned (ENODATA) for '${target.hostname}'.`,
    );
  }

  // Emit CNAME security / hygiene findings (strictly evidence-based)
  if (cnameBlockedAlias) {
    findings.push({
      id: makeId('FND-DOM'),
      moduleId: 'domain_intelligence',
      title: 'CNAME Alias Targets Internal or Reserved Hostname',
      description: `Hostname '${target.hostname}' defines a CNAME alias pointing toward internal/reserved target '${cnameBlockedAlias}'.`,
      severity: 'high',
      confidence: 92,
      evidence: [
        {
          id: makeId('EV-DOM'),
          type: 'policy_guard',
          label: 'Suspicious CNAME Target',
          value: `${target.hostname} -> ${cnameChain.join(' -> ')}`,
          detail: `Alias target '${cnameBlockedAlias}' matches internal/reserved naming or blocked IP range.`,
          provenance: 'LOCAL_TELEMETRY',
          reliability: 'high',
          collectedAt: ts,
        },
      ],
      source: 'Querytel Sentinel DNS Intelligence Resolver',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  }

  if (cnameCycleDetected) {
    findings.push({
      id: makeId('FND-DOM'),
      moduleId: 'domain_intelligence',
      title: 'Circular DNS CNAME Alias Chain Detected',
      description: `CNAME resolution for '${target.hostname}' encountered a loop (${cnameChain.join(' -> ')}).`,
      severity: 'medium',
      confidence: 88,
      evidence: [
        {
          id: makeId('EV-DOM'),
          type: 'dns_record',
          label: 'Circular CNAME Chain',
          value: `${target.hostname} -> ${cnameChain.join(' -> ')}`,
          detail: 'Aborted alias traversal upon detecting a repeated hostname.',
          provenance: 'LOCAL_TELEMETRY',
          reliability: 'high',
          collectedAt: ts,
        },
      ],
      source: 'Querytel Sentinel DNS Intelligence Resolver',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  }

  // Emit SPF findings (conservative, evidence-based; missing optional SPF is NEVER malicious)
  if (useFullRecordResolver && spfAnalysis.present) {
    const spfScopeLabel = txtRes.usedParentFallback
      ? `parent domain '${txtRes.queriedDomain}' (fallback for '${target.hostname}')`
      : `'${target.hostname}'`;

    if (spfAnalysis.policyStatus === 'overly_permissive') {
      findings.push({
        id: makeId('FND-DOM'),
        moduleId: 'domain_intelligence',
        title: 'Overly Permissive SPF Policy (+all) Detected',
        description: `SPF TXT record on ${spfScopeLabel} permits all senders (+all). This weakens email spoofing protection but does not alone prove the website is malicious.`,
        severity: 'medium',
        confidence: 86,
        evidence: [
          {
            id: makeId('EV-DOM'),
            type: 'dns_record',
            label: txtRes.usedParentFallback
              ? `SPF TXT Record (Parent Fallback: ${txtRes.queriedDomain})`
              : 'SPF TXT Record',
            value: spfAnalysis.records[0],
            detail: spfAnalysis.issues.join(' '),
            provenance: 'LOCAL_TELEMETRY',
            reliability: 'high',
            collectedAt: ts,
          },
        ],
        source: 'Querytel Sentinel DNS Intelligence Resolver',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    } else if (
      spfAnalysis.policyStatus === 'malformed' ||
      spfAnalysis.policyStatus === 'multiple_records'
    ) {
      findings.push({
        id: makeId('FND-DOM'),
        moduleId: 'domain_intelligence',
        title:
          spfAnalysis.policyStatus === 'multiple_records'
            ? 'Multiple Conflicting SPF Records Detected'
            : 'Malformed or Non-Compliant SPF Record Detected',
        description: `SPF policy on ${spfScopeLabel} has configuration defect(s): ${spfAnalysis.issues.join(' ')}`,
        severity: 'low',
        confidence: 84,
        evidence: [
          {
            id: makeId('EV-DOM'),
            type: 'dns_record',
            label: txtRes.usedParentFallback
              ? `SPF TXT Record (Parent Fallback: ${txtRes.queriedDomain})`
              : 'SPF TXT Record',
            value: spfAnalysis.records.join(' | '),
            detail: spfAnalysis.issues.join(' '),
            provenance: 'LOCAL_TELEMETRY',
            reliability: 'high',
            collectedAt: ts,
          },
        ],
        source: 'Querytel Sentinel DNS Intelligence Resolver',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    } else {
      findings.push({
        id: makeId('FND-DOM'),
        moduleId: 'domain_intelligence',
        title: `SPF Policy Observed (${spfAnalysis.policyStatus})`,
        description: `Published SPF TXT record on ${spfScopeLabel} (${spfAnalysis.allQualifier}, ${spfAnalysis.dnsLookupCount} DNS lookup mechanism(s)).`,
        severity: 'info',
        confidence: 90,
        evidence: [
          {
            id: makeId('EV-DOM'),
            type: 'dns_record',
            label: txtRes.usedParentFallback
              ? `SPF TXT Record (Parent Fallback: ${txtRes.queriedDomain})`
              : 'SPF TXT Record',
            value: spfAnalysis.records[0],
            detail:
              spfAnalysis.issues.length > 0
                ? spfAnalysis.issues.join(' ')
                : `SPF posture: ${spfAnalysis.policyStatus}.`,
            provenance: 'LOCAL_TELEMETRY',
            reliability: 'high',
            collectedAt: ts,
          },
        ],
        source: 'Querytel Sentinel DNS Intelligence Resolver',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }
  }

  // Emit DMARC findings (conservative, evidence-based; missing optional DMARC or p=none is NEVER malicious)
  if (useFullRecordResolver && dmarcAnalysis.present) {
    const dmarcScopeLabel = dmarcTxtRes.usedParentFallback
      ? `parent record '${dmarcTxtRes.queriedDomain}' (fallback for '${target.hostname}')`
      : `'${dmarcTxtRes.queriedDomain}'`;

    if (
      dmarcAnalysis.policyStatus === 'malformed' ||
      dmarcAnalysis.policyStatus === 'multiple_records'
    ) {
      findings.push({
        id: makeId('FND-DOM'),
        moduleId: 'domain_intelligence',
        title:
          dmarcAnalysis.policyStatus === 'multiple_records'
            ? 'Multiple Conflicting DMARC Records Detected'
            : 'Malformed DMARC Policy Record Detected',
        description: `DMARC TXT record on ${dmarcScopeLabel} has configuration defect(s): ${dmarcAnalysis.issues.join(' ')}`,
        severity: 'low',
        confidence: 84,
        evidence: [
          {
            id: makeId('EV-DOM'),
            type: 'dns_record',
            label: dmarcTxtRes.usedParentFallback
              ? `DMARC TXT Record (Parent Fallback: ${dmarcTxtRes.queriedDomain})`
              : 'DMARC TXT Record',
            value: dmarcAnalysis.records.join(' | '),
            detail: dmarcAnalysis.issues.join(' '),
            provenance: 'LOCAL_TELEMETRY',
            reliability: 'high',
            collectedAt: ts,
          },
        ],
        source: 'Querytel Sentinel DNS Intelligence Resolver',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    } else {
      findings.push({
        id: makeId('FND-DOM'),
        moduleId: 'domain_intelligence',
        title: `DMARC Policy Observed (p=${dmarcAnalysis.policy ?? 'unknown'})`,
        description: `Published DMARC TXT record on ${dmarcScopeLabel} (${dmarcAnalysis.policyStatus}${
          dmarcAnalysis.pct !== null ? `, pct=${dmarcAnalysis.pct}%` : ''
        }).`,
        severity: 'info',
        confidence: 90,
        evidence: [
          {
            id: makeId('EV-DOM'),
            type: 'dns_record',
            label: dmarcTxtRes.usedParentFallback
              ? `DMARC TXT Record (Parent Fallback: ${dmarcTxtRes.queriedDomain})`
              : 'DMARC TXT Record',
            value: dmarcAnalysis.records[0],
            detail:
              dmarcAnalysis.issues.length > 0
                ? dmarcAnalysis.issues.join(' ')
                : `DMARC posture: ${dmarcAnalysis.policyStatus}.`,
            provenance: 'LOCAL_TELEMETRY',
            reliability: 'high',
            collectedAt: ts,
          },
        ],
        source: 'Querytel Sentinel DNS Intelligence Resolver',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'completed',
      });
    }
  }

  // 5. Accurate Module Completion Semantics
  // Absence of WHOIS/RDAP NEVER downgrades an otherwise successful live DNS inspection to 'partial'.
  let dnsInspectionOutcome: string;
  let status: SandboxAnalysisModule['status'];

  if (primaryBothNxdomain) {
    dnsInspectionOutcome = 'nxdomain';
    status = matchedInternalDomains.length > 0 ? 'partial' : 'error';
  } else if (primaryTimeout) {
    dnsInspectionOutcome = 'timeout';
    status = matchedInternalDomains.length > 0 ? 'partial' : 'error';
  } else if (primaryResolverError) {
    dnsInspectionOutcome = 'resolver_error';
    status = matchedInternalDomains.length > 0 ? 'partial' : 'error';
  } else if (resolvedIps.length === 0) {
    dnsInspectionOutcome = 'partial_dns';
    status = 'partial';
  } else if (!useFullRecordResolver || supplementalFailureDetails.length > 0) {
    dnsInspectionOutcome = 'partial_dns';
    status = 'partial';
  } else {
    dnsInspectionOutcome = 'completed_live_dns';
    status = 'completed';
  }

  const completedAt = new Date().toISOString();
  const summary =
    dnsInspectionOutcome === 'nxdomain'
      ? `DNS lookup for '${target.hostname}' returned NXDOMAIN/ENOTFOUND (domain not found).`
      : dnsInspectionOutcome === 'timeout'
        ? `DNS lookup for '${target.hostname}' timed out.`
        : dnsInspectionOutcome === 'resolver_error'
          ? `DNS lookup for '${target.hostname}' failed due to a resolver error.`
          : dnsInspectionOutcome === 'partial_dns'
            ? `Partial DNS inspection for '${target.hostname}': resolved ${resolvedIps.length} public IP(s) with incomplete supplemental record coverage.`
            : `Completed live DNS inspection for '${target.hostname}' (${aRecords.length} A, ${aaaaRecords.length} AAAA, ${cnameChain.length} CNAME, ${mxRecords.length} MX, ${nsRecords.length} NS, SPF=${spfAnalysis.policyStatus}, DMARC=${dmarcAnalysis.policyStatus}, CAA=${caaAnalysis.recordCount}).`;

  return {
    resolvedIps,
    module: {
      moduleId: 'domain_intelligence',
      name: 'Domain Intelligence',
      status,
      provenance: 'LOCAL_TELEMETRY',
      startedAt,
      completedAt,
      summary,
      limitations,
      findings,
      metadata: {
        hostname: target.hostname,
        liveDnsPerformed: true,
        extendedRecordsInspected: useFullRecordResolver,
        dnsInspectionOutcome,
        aRecords,
        aaaaRecords,
        resolvedIps,
        cnameRecords: cnameChain,
        cnameCycleDetected,
        cnameDepthExceeded,
        mxRecords,
        nsRecords,
        spfStatus: spfAnalysis.policyStatus,
        spfQueriedDomain: txtRes.queriedDomain,
        spfUsedParentFallback: txtRes.usedParentFallback && spfAnalysis.present,
        dmarcStatus: dmarcAnalysis.policyStatus,
        dmarcPolicy: dmarcAnalysis.policy,
        dmarcQueriedDomain: dmarcTxtRes.queriedDomain,
        dmarcUsedParentFallback: dmarcTxtRes.usedParentFallback && dmarcAnalysis.present,
        caaPresent: caaAnalysis.present,
        caaRecordCount: caaAnalysis.recordCount,
        caaIssueAuthorities: caaAnalysis.issueAuthorities,
        caaWildcardProhibited: caaAnalysis.wildcardProhibited,
        caaQueriedDomain: caaRes.queriedDomain,
        caaUsedParentFallback: caaRes.usedParentFallback && caaAnalysis.present,
        parentFallbackUsedFor,
        supplementalFailuresCount: supplementalFailureDetails.length,
        whoisAvailable: false,
        rdapAvailable: false,
        registrationIntelStatus: 'unavailable_not_implemented',
      },
    },
  };
}
