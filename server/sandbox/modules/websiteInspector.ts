import crypto from 'node:crypto';
import type {
  SandboxAnalysisModule,
  SandboxEvidence,
  SandboxFinding,
  SandboxTarget,
} from '../../../src/shared/types/security.ts';
import type { SandboxInspectionPolicy } from '../urlValidator.ts';
import { redactSensitiveQueryParams, redactUrlsInText } from '../urlValidator.ts';
import type {
  DnsLookupFn,
  SafeHttpHop,
  SafeHttpTransportFn,
  SafeInspectionResult,
} from '../safeHttpClient.ts';
import { safeFetchStaticWebsite } from '../safeHttpClient.ts';
import { inspectStaticHtml } from '../htmlInspector.ts';

function makeId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex')}`;
}

const REDIRECT_STATUS_CODES = new Set([301, 302, 303, 307, 308]);

export interface AnalyzedRedirectHop {
  redirectNumber: number;
  statusCode: number;
  fromUrl: string;
  toUrl: string;
  fromHostname: string;
  resolvedIp: string;
  fromProtocol: string;
  toProtocol: string;
  isHttpsToHttpDowngrade: boolean;
  evidence: SandboxEvidence;
}

export function analyzeRedirectHops(
  redirectChain: SafeHttpHop[],
  collectedAt: string,
): AnalyzedRedirectHop[] {
  const analyzed: AnalyzedRedirectHop[] = [];
  let redirectNumber = 0;

  for (const hop of redirectChain) {
    if (!REDIRECT_STATUS_CODES.has(hop.statusCode) || !hop.locationHeader) {
      continue;
    }
    redirectNumber += 1;

    let fromProtocol = 'unknown';
    let toProtocol = 'unknown';
    let resolvedTarget = hop.locationHeader;

    try {
      const fromParsed = new URL(hop.url);
      fromProtocol = fromParsed.protocol;
      const toParsed = new URL(hop.locationHeader, hop.url);
      toProtocol = toParsed.protocol;
      resolvedTarget = toParsed.toString();
    } catch {
      // Malformed Location header — preserve raw value safely
    }

    const safeFromUrl = redactSensitiveQueryParams(hop.url);
    const safeToUrl = redactSensitiveQueryParams(resolvedTarget);
    const isHttpsToHttpDowngrade = fromProtocol === 'https:' && toProtocol === 'http:';
    const ev: SandboxEvidence = {
      id: makeId('EV-WEB'),
      type: 'redirect_hop',
      label: `HTTP ${hop.statusCode} Redirect (${hop.hostname})${
        isHttpsToHttpDowngrade ? ' [HTTPS->HTTP Downgrade]' : ''
      }`,
      value: `${safeFromUrl} -> ${safeToUrl}`.slice(0, 400),
      detail: `Redirect #${redirectNumber} from ${hop.hostname} (${hop.resolvedIp}), status=${hop.statusCode}, scheme ${fromProtocol.replace(':', '')} -> ${toProtocol.replace(':', '')}${
        isHttpsToHttpDowngrade
          ? '. Security alert: downgraded from HTTPS to plaintext HTTP.'
          : '.'
      }`,
      provenance: 'LOCAL_TELEMETRY',
      reliability: 'high',
      collectedAt,
    };

    analyzed.push({
      redirectNumber,
      statusCode: hop.statusCode,
      fromUrl: safeFromUrl,
      toUrl: safeToUrl,
      fromHostname: hop.hostname,
      resolvedIp: hop.resolvedIp,
      fromProtocol,
      toProtocol,
      isHttpsToHttpDowngrade,
      evidence: ev,
    });
  }

  return analyzed;
}

export type SecurityHeaderEvaluationStatus =
  | 'present'
  | 'weak'
  | 'missing'
  | 'not_applicable_http'
  | 'satisfied_by_csp';

export interface SecurityHeaderCheckResult {
  headerName:
    | 'Strict-Transport-Security'
    | 'Content-Security-Policy'
    | 'X-Frame-Options'
    | 'X-Content-Type-Options';
  status: SecurityHeaderEvaluationStatus;
  rawValue: string | null;
  detail: string;
}

export interface HttpSecurityHeadersEvaluation {
  finalUrlIsHttps: boolean;
  checks: SecurityHeaderCheckResult[];
  presentHeaders: string[];
  missingHeaders: string[];
  weakHeaders: string[];
}

export function evaluateHttpSecurityHeaders(
  headers: Record<string, string>,
  finalUrl: string,
): HttpSecurityHeadersEvaluation {
  let finalUrlIsHttps = false;
  try {
    finalUrlIsHttps = new URL(finalUrl).protocol === 'https:';
  } catch {
    finalUrlIsHttps = finalUrl.toLowerCase().startsWith('https://');
  }

  const normalized: Record<string, string> = {};
  for (const [k, v] of Object.entries(headers)) {
    normalized[k.toLowerCase()] = v;
  }

  const checks: SecurityHeaderCheckResult[] = [];
  const presentHeaders: string[] = [];
  const missingHeaders: string[] = [];
  const weakHeaders: string[] = [];

  // 1. Strict-Transport-Security (HSTS)
  const hstsRaw = normalized['strict-transport-security']?.trim() ?? null;
  if (!finalUrlIsHttps) {
    checks.push({
      headerName: 'Strict-Transport-Security',
      status: 'not_applicable_http',
      rawValue: hstsRaw,
      detail: 'Final response was served over plaintext HTTP; HSTS only applies to HTTPS origins (RFC 6797).',
    });
  } else if (!hstsRaw) {
    missingHeaders.push('Strict-Transport-Security');
    checks.push({
      headerName: 'Strict-Transport-Security',
      status: 'missing',
      rawValue: null,
      detail: 'HTTPS response omits Strict-Transport-Security (HSTS), allowing protocol downgrade risk.',
    });
  } else {
    const maxAgeMatch = hstsRaw.match(/max-age\s*=\s*(\d+)/i);
    const maxAge = maxAgeMatch ? Number(maxAgeMatch[1]) : 0;
    if (!maxAgeMatch || !Number.isFinite(maxAge) || maxAge <= 0) {
      weakHeaders.push('Strict-Transport-Security');
      checks.push({
        headerName: 'Strict-Transport-Security',
        status: 'weak',
        rawValue: hstsRaw,
        detail: 'HSTS header is present but lacks a positive max-age directive.',
      });
    } else {
      presentHeaders.push('Strict-Transport-Security');
      checks.push({
        headerName: 'Strict-Transport-Security',
        status: 'present',
        rawValue: hstsRaw,
        detail: `HSTS enforced with max-age=${maxAge}${
          /includesubdomains/i.test(hstsRaw) ? ' (includeSubDomains)' : ''
        }.`,
      });
    }
  }

  // 2. Content-Security-Policy (CSP)
  const cspRaw = normalized['content-security-policy']?.trim() ?? null;
  const cspHasFrameAncestors = Boolean(cspRaw && /\bframe-ancestors\b/i.test(cspRaw));
  if (!cspRaw) {
    missingHeaders.push('Content-Security-Policy');
    checks.push({
      headerName: 'Content-Security-Policy',
      status: 'missing',
      rawValue: null,
      detail: 'Response omits Content-Security-Policy (CSP), leaving script/framing restrictions undefined.',
    });
  } else if (/'unsafe-inline'|'unsafe-eval'/i.test(cspRaw)) {
    weakHeaders.push('Content-Security-Policy');
    checks.push({
      headerName: 'Content-Security-Policy',
      status: 'weak',
      rawValue: cspRaw,
      detail: "CSP is present but permits 'unsafe-inline' or 'unsafe-eval', weakening XSS mitigation.",
    });
  } else {
    presentHeaders.push('Content-Security-Policy');
    checks.push({
      headerName: 'Content-Security-Policy',
      status: 'present',
      rawValue: cspRaw,
      detail: 'Content-Security-Policy header is present without unsafe-inline/unsafe-eval directives.',
    });
  }

  // 3. X-Frame-Options
  const xfoRaw = normalized['x-frame-options']?.trim() ?? null;
  if (!xfoRaw) {
    if (cspHasFrameAncestors) {
      presentHeaders.push('X-Frame-Options');
      checks.push({
        headerName: 'X-Frame-Options',
        status: 'satisfied_by_csp',
        rawValue: null,
        detail: 'X-Frame-Options absent, but clickjacking defense is enforced by CSP frame-ancestors.',
      });
    } else {
      missingHeaders.push('X-Frame-Options');
      checks.push({
        headerName: 'X-Frame-Options',
        status: 'missing',
        rawValue: null,
        detail: 'Response omits X-Frame-Options (and CSP frame-ancestors), exposing pages to clickjacking.',
      });
    }
  } else if (/^(deny|sameorigin)$/i.test(xfoRaw)) {
    presentHeaders.push('X-Frame-Options');
    checks.push({
      headerName: 'X-Frame-Options',
      status: 'present',
      rawValue: xfoRaw,
      detail: `Clickjacking defense configured via X-Frame-Options: ${xfoRaw.toUpperCase()}.`,
    });
  } else {
    weakHeaders.push('X-Frame-Options');
    checks.push({
      headerName: 'X-Frame-Options',
      status: 'weak',
      rawValue: xfoRaw,
      detail: `X-Frame-Options value '${xfoRaw}' is non-standard or deprecated (expected DENY or SAMEORIGIN).`,
    });
  }

  // 4. X-Content-Type-Options
  const xctoRaw = normalized['x-content-type-options']?.trim() ?? null;
  if (!xctoRaw) {
    missingHeaders.push('X-Content-Type-Options');
    checks.push({
      headerName: 'X-Content-Type-Options',
      status: 'missing',
      rawValue: null,
      detail: "Response omits X-Content-Type-Options ('nosniff'), permitting browser MIME sniffing.",
    });
  } else if (xctoRaw.toLowerCase() === 'nosniff') {
    presentHeaders.push('X-Content-Type-Options');
    checks.push({
      headerName: 'X-Content-Type-Options',
      status: 'present',
      rawValue: xctoRaw,
      detail: "MIME-sniffing protection enforced via X-Content-Type-Options: nosniff.",
    });
  } else {
    weakHeaders.push('X-Content-Type-Options');
    checks.push({
      headerName: 'X-Content-Type-Options',
      status: 'weak',
      rawValue: xctoRaw,
      detail: `X-Content-Type-Options value '${xctoRaw}' is invalid (expected 'nosniff').`,
    });
  }

  return {
    finalUrlIsHttps,
    checks,
    presentHeaders,
    missingHeaders,
    weakHeaders,
  };
}

export interface WebsiteInspectorInput {
  target: SandboxTarget;
  /** Transient unredacted canonical URL strictly for in-memory outbound fetch. */
  outboundUrl?: string;
  policy: SandboxInspectionPolicy;
  dnsLookup?: DnsLookupFn;
  transport?: SafeHttpTransportFn;
}

export interface WebsiteInspectorOutput {
  module: SandboxAnalysisModule;
  fetchResult: SafeInspectionResult;
}

export async function runWebsiteInspectionModule(
  input: WebsiteInspectorInput,
): Promise<WebsiteInspectorOutput> {
  const startedAt = new Date().toISOString();
  const { target, outboundUrl, policy, dnsLookup, transport } = input;
  const findings: SandboxFinding[] = [];
  const limitations: string[] = [
    'Static HTML inspection never executes JavaScript, renders DOM scripts, submits forms, or downloads binary attachments.',
  ];

  const fetchResult = await safeFetchStaticWebsite(outboundUrl ?? target.normalizedUrl, {
    policy,
    dnsLookup,
    transport,
  });
  const safeFinalUrl = redactSensitiveQueryParams(fetchResult.finalUrl);
  const safeReason = redactUrlsInText(fetchResult.reason);

  if (fetchResult.outcome !== 'fetched') {
    const ts = new Date().toISOString();
    const analyzedRedirects = analyzeRedirectHops(fetchResult.redirectChain, ts);
    const downgradeHops = analyzedRedirects.filter((h) => h.isHttpsToHttpDowngrade);

    const isBlockedOutcome =
      fetchResult.outcome === 'ssrf_blocked' ||
      fetchResult.outcome === 'dns_rebinding_blocked' ||
      fetchResult.outcome === 'redirect_blocked' ||
      fetchResult.outcome === 'policy_domain_blocked' ||
      fetchResult.outcome === 'binary_blocked';

    const status: SandboxAnalysisModule['status'] =
      fetchResult.outcome === 'policy_disabled'
        ? 'unavailable'
        : isBlockedOutcome
          ? 'blocked'
          : 'error';

    if (
      fetchResult.outcome === 'ssrf_blocked' ||
      fetchResult.outcome === 'dns_rebinding_blocked' ||
      fetchResult.outcome === 'redirect_blocked' ||
      fetchResult.outcome === 'binary_blocked'
    ) {
      findings.push({
        id: makeId('FND-WEB'),
        moduleId: 'website_inspection',
        title:
          fetchResult.outcome === 'dns_rebinding_blocked'
            ? 'DNS Rebinding Blocked During Website Inspection'
            : fetchResult.outcome === 'redirect_blocked'
              ? 'Unsafe Redirect Destination Blocked'
              : fetchResult.outcome === 'binary_blocked'
                ? 'Non-Textual Binary Response Blocked'
                : 'Outbound Website Fetch Blocked by SSRF Policy',
        description: safeReason,
        severity:
          fetchResult.outcome === 'dns_rebinding_blocked' ||
          fetchResult.outcome === 'redirect_blocked'
            ? 'high'
            : 'medium',
        confidence: 95,
        evidence: [
          {
            id: makeId('EV-WEB'),
            type: 'policy_guard',
            label: `Guard Outcome: ${fetchResult.outcome}`,
            value: safeFinalUrl,
            detail: safeReason,
            provenance: 'LOCAL_TELEMETRY',
            reliability: 'high',
            collectedAt: ts,
          },
          ...analyzedRedirects.map((r) => r.evidence),
        ],
        source: 'Querytel Sentinel SSRF Safe HTTP Client',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'blocked',
      });
    } else if (
      fetchResult.outcome === 'redirect_limit_exceeded' ||
      fetchResult.outcome === 'size_limit_exceeded' ||
      fetchResult.outcome === 'timeout'
    ) {
      findings.push({
        id: makeId('FND-WEB'),
        moduleId: 'website_inspection',
        title:
          fetchResult.outcome === 'redirect_limit_exceeded'
            ? 'Excessive Redirect Chain Aborted'
            : fetchResult.outcome === 'size_limit_exceeded'
              ? 'Oversized Response Stream Aborted'
              : 'Website Inspection Timed Out',
        description: safeReason,
        severity: fetchResult.outcome === 'redirect_limit_exceeded' ? 'medium' : 'low',
        confidence: 88,
        evidence: [
          {
            id: makeId('EV-WEB'),
            type: 'policy_guard',
            label: `Safety Limit: ${fetchResult.outcome}`,
            value: safeFinalUrl,
            detail: safeReason,
            provenance: 'LOCAL_TELEMETRY',
            reliability: 'high',
            collectedAt: ts,
          },
          ...analyzedRedirects.map((r) => r.evidence),
        ],
        source: 'Querytel Sentinel SSRF Safe HTTP Client',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: 'error',
      });
    }

    if (downgradeHops.length > 0) {
      findings.push({
        id: makeId('FND-WEB'),
        moduleId: 'website_inspection',
        title: 'HTTPS-to-HTTP Protocol Downgrade Redirect Detected',
        description: `Observed ${downgradeHops.length} redirect hop(s) downgrading transport security from HTTPS to plaintext HTTP: ${downgradeHops
          .map((h) => `${h.fromUrl} -> ${h.toUrl}`)
          .join('; ')}.`,
        severity: 'high',
        confidence: 92,
        evidence: downgradeHops.map((h) => ({
          id: makeId('EV-WEB'),
          type: 'policy_guard',
          label: `HTTPS->HTTP Downgrade (Hop #${h.redirectNumber})`,
          value: `${h.fromUrl} -> ${h.toUrl}`.slice(0, 400),
          detail: `HTTP ${h.statusCode} downgraded from https:// to plaintext http://.`,
          provenance: 'LOCAL_TELEMETRY',
          reliability: 'high',
          collectedAt: ts,
        })),
        source: 'Querytel Sentinel Safe HTTP Inspector',
        provenance: 'LOCAL_TELEMETRY',
        timestamp: ts,
        analysisStatus: status,
      });
    }

    limitations.push(
      `Website body was NOT inspected (${fetchResult.outcome}): ${safeReason}`,
    );

    const completedAt = new Date().toISOString();
    return {
      fetchResult,
      module: {
        moduleId: 'website_inspection',
        name: 'Website Inspection',
        status,
        provenance: 'LOCAL_TELEMETRY',
        startedAt,
        completedAt,
        summary: safeReason,
        limitations,
        findings,
        metadata: {
          outcome: fetchResult.outcome,
          inspected: false,
          redirectHops: analyzedRedirects.length,
          httpsDowngradeDetected: downgradeHops.length > 0,
          httpsDowngradeCount: downgradeHops.length,
          durationMs: fetchResult.durationMs,
        },
      },
    };
  }

  // Static HTML analysis on retrieved textual body
  const report = inspectStaticHtml(fetchResult.bodyText, fetchResult.finalUrl);
  const ts = new Date().toISOString();

  // Per-hop redirect chain observation & HTTPS->HTTP downgrade detection
  const analyzedRedirects = analyzeRedirectHops(fetchResult.redirectChain, ts);
  const downgradeHops = analyzedRedirects.filter((h) => h.isHttpsToHttpDowngrade);

  if (analyzedRedirects.length > 0) {
    findings.push({
      id: makeId('FND-WEB'),
      moduleId: 'website_inspection',
      title: `Multi-Hop HTTP Redirect Chain (${analyzedRedirects.length} Redirect(s))`,
      description: `Request traversed ${analyzedRedirects.length} redirect hop(s) before arriving at ${safeFinalUrl}.`,
      severity: analyzedRedirects.length >= 2 ? 'medium' : 'low',
      confidence: 85,
      evidence: analyzedRedirects.map((h) => h.evidence),
      source: 'Querytel Sentinel Safe HTTP Inspector',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  }

  if (downgradeHops.length > 0) {
    findings.push({
      id: makeId('FND-WEB'),
      moduleId: 'website_inspection',
      title: 'HTTPS-to-HTTP Protocol Downgrade Redirect Detected',
      description: `Redirect chain downgraded transport security from HTTPS to plaintext HTTP on ${downgradeHops.length} hop(s): ${downgradeHops
        .map((h) => `${h.fromUrl} -> ${h.toUrl}`)
        .join('; ')}. Plaintext redirection exposes sessions and credentials to interception.`,
      severity: 'high',
      confidence: 92,
      evidence: downgradeHops.map((h) => ({
        id: makeId('EV-WEB'),
        type: 'policy_guard',
        label: `HTTPS->HTTP Downgrade (Hop #${h.redirectNumber})`,
        value: `${h.fromUrl} -> ${h.toUrl}`.slice(0, 400),
        detail: `HTTP ${h.statusCode} downgraded protocol from https:// to http://.`,
        provenance: 'LOCAL_TELEMETRY',
        reliability: 'high',
        collectedAt: ts,
      })),
      source: 'Querytel Sentinel Safe HTTP Inspector',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  }

  // Credential harvesting / suspicious form analysis
  const crossOriginPasswordForms = report.forms.filter(
    (f) => f.hasPasswordInput && f.isCrossOriginAction,
  );
  if (crossOriginPasswordForms.length > 0) {
    const safeFormActions = crossOriginPasswordForms
      .map((f) => (f.action ? redactSensitiveQueryParams(f.action) : null))
      .filter(Boolean);
    findings.push({
      id: makeId('FND-WEB'),
      moduleId: 'website_inspection',
      title: 'Cross-Origin Password Submission Form Detected',
      description: `Page contains ${crossOriginPasswordForms.length} form(s) with password input fields submitting to a different origin (${safeFormActions.join(', ')}). Strong credential harvesting indicator.`,
      severity: 'critical',
      confidence: 90,
      evidence: [
        {
          id: makeId('EV-WEB'),
          type: 'html_artifact',
          label: 'Cross-Origin Credential Form',
          value: crossOriginPasswordForms
            .map((f) => `${f.method} ${f.action ? redactSensitiveQueryParams(f.action) : ''}`)
            .join('; '),
          detail: redactUrlsInText(report.credentialHarvestingIndicators.join(' ')),
          provenance: 'LOCAL_TELEMETRY',
          reliability: 'high',
          collectedAt: ts,
        },
      ],
      source: 'Querytel Sentinel Static HTML Inspector',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  } else if (report.credentialHarvestingIndicators.length > 0) {
    const safeCredDetails = redactUrlsInText(report.credentialHarvestingIndicators.join(' '));
    findings.push({
      id: makeId('FND-WEB'),
      moduleId: 'website_inspection',
      title: 'Credential Collection Form Elements Observed',
      description: safeCredDetails,
      severity: 'medium',
      confidence: 72,
      evidence: [
        {
          id: makeId('EV-WEB'),
          type: 'html_artifact',
          label: 'HTML Form Credential Indicators',
          value: `${report.forms.length} form(s) inspected`,
          detail: safeCredDetails,
          provenance: 'LOCAL_TELEMETRY',
          reliability: 'medium',
          collectedAt: ts,
        },
      ],
      source: 'Querytel Sentinel Static HTML Inspector',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  }

  // Inline script obfuscation
  if (report.inlineObfuscationHits.length > 0) {
    findings.push({
      id: makeId('FND-WEB'),
      moduleId: 'website_inspection',
      title: 'Obfuscated Inline JavaScript Patterns Detected (Static)',
      description: `Static inspection identified dynamic evaluation/decoding primitives in inline <script> blocks: ${report.inlineObfuscationHits.join(', ')}. Scripts were NOT executed.`,
      severity: report.inlineObfuscationHits.length >= 2 ? 'high' : 'medium',
      confidence: 78,
      evidence: [
        {
          id: makeId('EV-WEB'),
          type: 'html_artifact',
          label: 'Inline Script Primitives',
          value: report.inlineObfuscationHits.join(', '),
          detail: 'Matched statically without executing JavaScript.',
          provenance: 'LOCAL_TELEMETRY',
          reliability: 'medium',
          collectedAt: ts,
        },
      ],
      source: 'Querytel Sentinel Static HTML Inspector',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  }

  // Hidden iframes
  if (report.hiddenIframeCount > 0) {
    findings.push({
      id: makeId('FND-WEB'),
      moduleId: 'website_inspection',
      title: `Hidden Iframe Element(s) Detected (${report.hiddenIframeCount})`,
      description: `Observed ${report.hiddenIframeCount} hidden or zero-dimension <iframe> tag(s), which may indicate silent redirect, clickjacking, or drive-by staging.`,
      severity: 'medium',
      confidence: 76,
      evidence: [
        {
          id: makeId('EV-WEB'),
          type: 'html_artifact',
          label: 'Hidden Iframe Count',
          value: String(report.hiddenIframeCount),
          detail: 'Detected display:none, visibility:hidden, opacity:0, or 0px dimensions.',
          provenance: 'LOCAL_TELEMETRY',
          reliability: 'medium',
          collectedAt: ts,
        },
      ],
      source: 'Querytel Sentinel Static HTML Inspector',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  }

  // Suspicious download links
  if (report.suspiciousDownloadLinks.length > 0) {
    const safeDownloadLinks = report.suspiciousDownloadLinks
      .slice(0, 5)
      .map((href) => redactSensitiveQueryParams(href));
    findings.push({
      id: makeId('FND-WEB'),
      moduleId: 'website_inspection',
      title: 'Suspicious Executable or Script Download Links Found',
      description: `HTML contains ${report.suspiciousDownloadLinks.length} link(s) pointing to high-risk executable/script/archive extensions. Files were NOT downloaded.`,
      severity: 'high',
      confidence: 84,
      evidence: [
        {
          id: makeId('EV-WEB'),
          type: 'html_artifact',
          label: 'High-Risk Download Hrefs',
          value: safeDownloadLinks.join(', '),
          detail: 'Identified statically from <a href> attributes.',
          provenance: 'LOCAL_TELEMETRY',
          reliability: 'high',
          collectedAt: ts,
        },
      ],
      source: 'Querytel Sentinel Static HTML Inspector',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  }

  // Meta refresh redirect
  if (report.metaRefreshTarget) {
    const safeMetaTarget = redactSensitiveQueryParams(report.metaRefreshTarget);
    findings.push({
      id: makeId('FND-WEB'),
      moduleId: 'website_inspection',
      title: 'HTML Meta-Refresh Redirect Tag Present',
      description: `Document declares a <meta http-equiv="refresh"> redirect pointing to '${safeMetaTarget}'.`,
      severity: 'low',
      confidence: 80,
      evidence: [
        {
          id: makeId('EV-WEB'),
          type: 'html_artifact',
          label: 'Meta Refresh Target',
          value: safeMetaTarget,
          detail: 'Static HTML meta refresh directive observed.',
          provenance: 'LOCAL_TELEMETRY',
          reliability: 'high',
          collectedAt: ts,
        },
      ],
      source: 'Querytel Sentinel Static HTML Inspector',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  }

  const hasSuspiciousHtmlOrRedirectFindings = findings.length > 0;

  // Evaluate HTTP security headers (HSTS, CSP, X-Frame-Options, X-Content-Type-Options)
  const headerEval = evaluateHttpSecurityHeaders(fetchResult.headers, safeFinalUrl);
  const headerEvidence: SandboxEvidence[] = headerEval.checks.map((check) => ({
    id: makeId('EV-WEB'),
    type: 'http_header',
    label: `HTTP Header: ${check.headerName}`,
    value:
      check.rawValue !== null
        ? `${check.status.toUpperCase()}: ${check.rawValue.slice(0, 240)}`
        : check.status.toUpperCase(),
    detail: check.detail,
    provenance: 'LOCAL_TELEMETRY',
    reliability: 'high',
    collectedAt: ts,
  }));

  const missingCount = headerEval.missingHeaders.length;
  const weakCount = headerEval.weakHeaders.length;
  if (missingCount === 0 && weakCount === 0) {
    findings.push({
      id: makeId('FND-WEB'),
      moduleId: 'website_inspection',
      title: 'HTTP Security Headers Properly Configured',
      description: `All applicable HTTP security headers evaluated cleanly on ${safeFinalUrl}: ${headerEval.presentHeaders.join(', ')}.`,
      severity: 'info',
      confidence: 90,
      evidence: headerEvidence,
      source: 'Querytel Sentinel HTTP Header Inspector',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  } else {
    const gapParts: string[] = [];
    if (missingCount > 0) {
      gapParts.push(`missing: ${headerEval.missingHeaders.join(', ')}`);
    }
    if (weakCount > 0) {
      gapParts.push(`weak: ${headerEval.weakHeaders.join(', ')}`);
    }
    findings.push({
      id: makeId('FND-WEB'),
      moduleId: 'website_inspection',
      title:
        missingCount >= 3
          ? `Missing Critical HTTP Security Headers (${missingCount} Absent)`
          : `HTTP Security Header Gaps Detected (${missingCount + weakCount} Finding(s))`,
      description: `Evaluated standard browser security headers on ${safeFinalUrl} (${gapParts.join('; ')}).`,
      severity: missingCount >= 3 ? 'low' : 'info',
      confidence: 88,
      evidence: headerEvidence,
      source: 'Querytel Sentinel HTTP Header Inspector',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  }

  // Always include clean static HTML summary if no suspicious HTML/redirect artifacts emerged
  if (!hasSuspiciousHtmlOrRedirectFindings) {
    const headerEv: SandboxEvidence = {
      id: makeId('EV-WEB'),
      type: 'http_header',
      label: 'Static HTTP Response Summary',
      value: `HTTP ${fetchResult.statusCode} | ${fetchResult.bytesRead} bytes`,
      detail: `Title="${report.title ? redactUrlsInText(report.title) : 'none'}", Content-Type="${fetchResult.contentType ?? 'unknown'}", ExternalScripts=${report.externalScriptDomains.length}`,
      provenance: 'LOCAL_TELEMETRY',
      reliability: 'high',
      collectedAt: ts,
    };
    findings.push({
      id: makeId('FND-WEB'),
      moduleId: 'website_inspection',
      title: 'Static Website Content Retrieved Without Suspicious HTML Artifacts',
      description: `Retrieved HTTP ${fetchResult.statusCode} (${fetchResult.bytesRead} bytes). No suspicious credential forms, obfuscated inline scripts, hidden iframes, or executable downloads were detected statically.`,
      severity: 'info',
      confidence: 75,
      evidence: [headerEv],
      source: 'Querytel Sentinel Static HTML Inspector',
      provenance: 'LOCAL_TELEMETRY',
      timestamp: ts,
      analysisStatus: 'completed',
    });
  }

  if (report.malformedHtmlNotes.length > 0) {
    limitations.push(...report.malformedHtmlNotes);
  }

  const completedAt = new Date().toISOString();
  return {
    fetchResult,
    module: {
      moduleId: 'website_inspection',
      name: 'Website Inspection',
      status: 'completed',
      provenance: 'LOCAL_TELEMETRY',
      startedAt,
      completedAt,
      summary: `Static HTTP ${fetchResult.statusCode} inspection completed (${fetchResult.bytesRead} bytes, ${findings.length} finding(s)).`,
      limitations,
      findings,
      metadata: {
        outcome: fetchResult.outcome,
        inspected: true,
        statusCode: fetchResult.statusCode,
        bytesRead: fetchResult.bytesRead,
        contentType: fetchResult.contentType,
        title: report.title ? redactUrlsInText(report.title) : null,
        formsCount: report.forms.length,
        externalScriptDomains: report.externalScriptDomains,
        redirectHops: analyzedRedirects.length,
        httpsDowngradeDetected: downgradeHops.length > 0,
        httpsDowngradeCount: downgradeHops.length,
        securityHeadersPresent: headerEval.presentHeaders,
        securityHeadersMissing: headerEval.missingHeaders,
        securityHeadersWeak: headerEval.weakHeaders,
        durationMs: fetchResult.durationMs,
      },
    },
  };
}
