import crypto from 'node:crypto';
import type {
  DetectionAlert,
  ExternalIntelligenceProviderId,
  Incident,
  SandboxAnalysisModule,
  SandboxEvidence,
  SandboxFinding,
  SandboxProviderResult,
  SandboxTarget,
  SecurityEvent,
  ThreatIndicator,
} from '../../../src/shared/types/security.ts';
import type { ExternalThreatIntelRegistry } from '../../intel/providers.ts';
import { InvestigationQueryDeduplicator } from '../../intel/providers.ts';
import { redactSensitiveQueryParams, redactUrlsInText } from '../urlValidator.ts';

function makeId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex')}`;
}

export interface ThreatIntelCorrelationInput {
  target: SandboxTarget;
  resolvedIps: string[];
  internalIndicators: ThreatIndicator[];
  internalEvents: SecurityEvent[];
  internalDetections: DetectionAlert[];
  internalIncidents: Incident[];
  providerRegistry: ExternalThreatIntelRegistry;
  allowExternalProviders: boolean;
  queryDeduplicator?: InvestigationQueryDeduplicator;
}

export interface ThreatIntelCorrelationOutput {
  module: SandboxAnalysisModule;
  providerResults: SandboxProviderResult[];
  matchedIndicatorIds: string[];
  matchedEventIds: string[];
  relatedIncidentIds: string[];
}

export async function runThreatIntelCorrelationModule(
  input: ThreatIntelCorrelationInput,
): Promise<ThreatIntelCorrelationOutput> {
  const startedAt = new Date().toISOString();
  const {
    target,
    resolvedIps,
    internalIndicators,
    internalEvents,
    internalDetections,
    internalIncidents,
    providerRegistry,
    allowExternalProviders,
    queryDeduplicator = new InvestigationQueryDeduplicator(),
  } = input;

  const findings: SandboxFinding[] = [];
  const providerResults: SandboxProviderResult[] = [];
  const matchedIndicatorIds = new Set<string>();
  const matchedEventIds = new Set<string>();
  const relatedIncidentIds = new Set<string>();
  const limitations: string[] = [];

  const normUrlLower = target.normalizedUrl.toLowerCase();
  const hostLower = target.hostname.toLowerCase();
  const ipSet = new Set(resolvedIps.map((ip) => ip.toLowerCase()));

  // 1. Internal Sentinel IOC correlation (URL, domain, or resolved IP)
  const matchedIndicators = internalIndicators.filter((ioc) => {
    const val = ioc.value.toLowerCase();
    if (ioc.type === 'url') {
      return val === normUrlLower || val.includes(hostLower) || normUrlLower.includes(val);
    }
    if (ioc.type === 'domain') {
      return val === hostLower || hostLower.endsWith(`.${val}`);
    }
    if (ioc.type === 'ipv4' || ioc.type === 'ipv6' || ioc.type === 'ip') {
      return val === hostLower || ipSet.has(val);
    }
    return false;
  });

  for (const ioc of matchedIndicators) {
    matchedIndicatorIds.add(ioc.id);
    const ts = new Date().toISOString();
    const safeIocValue = ioc.type === 'url' ? redactSensitiveQueryParams(ioc.value) : ioc.value;
    const ev: SandboxEvidence = {
      id: makeId('EV-TI'),
      type: 'threat_intel_match',
      label: `Sentinel IOC ${ioc.id}`,
      value: `${ioc.type.toUpperCase()}: ${safeIocValue}`,
      detail: `Reputation=${ioc.reputation}, score=${ioc.reputationScore ?? 'n/a'}, actor=${ioc.threatActor ?? 'unattributed'}, campaign=${ioc.campaign ?? 'none'}.`,
      provenance: ioc.origin,
      reliability: ioc.origin === 'EXTERNAL_THREAT_INTEL' ? 'high' : 'medium',
      collectedAt: ts,
    };

    findings.push({
      id: makeId('FND-TI'),
      moduleId: 'threat_intel_correlation',
      title: `Correlated With Internal Threat Indicator ${ioc.id} (${ioc.reputation.toUpperCase()})`,
      description: `${redactUrlsInText(ioc.description)} Source: ${ioc.sourceFeed}.`,
      severity: ioc.severity,
      confidence: ioc.confidence,
      evidence: [ev],
      source: ioc.sourceFeed,
      provenance: ioc.origin,
      timestamp: ts,
      analysisStatus: ioc.isSimulated ? 'simulated' : 'completed',
      correlationKey: `internal_ioc:${ioc.id}`,
    });

    providerResults.push({
      providerId: 'internal_sentinel_corpus',
      providerName: 'Querytel Sentinel Threat Intelligence Store',
      queriedValue: safeIocValue,
      indicatorType: ioc.type,
      status: ioc.isSimulated ? 'simulated' : 'available',
      provenance: ioc.origin,
      reputation: ioc.reputation,
      reputationScore: ioc.reputationScore,
      confidence: ioc.confidence,
      summary: `${ioc.id}: ${redactUrlsInText(ioc.description)}`,
      retrievedAt: ts,
    });
  }

  // 2. Internal Security Events, Detections, and Incidents referencing host/URL/IOC
  for (const evt of internalEvents) {
    const haystack = `${evt.summary} ${evt.rawPayloadSummary} ${evt.sourceIp} ${evt.destinationIp}`.toLowerCase();
    if (
      haystack.includes(hostLower) ||
      haystack.includes(normUrlLower) ||
      ipSet.has(evt.sourceIp.toLowerCase()) ||
      ipSet.has(evt.destinationIp.toLowerCase())
    ) {
      matchedEventIds.add(evt.id);
    }
  }

  for (const det of internalDetections) {
    if (
      det.relatedIndicatorIds.some((id) => matchedIndicatorIds.has(id)) ||
      det.associatedEventIds.some((id) => matchedEventIds.has(id))
    ) {
      if (det.linkedIncidentId) {
        relatedIncidentIds.add(det.linkedIncidentId);
      }
    }
  }

  for (const inc of internalIncidents) {
    const haystack = `${inc.title} ${inc.description}`.toLowerCase();
    if (
      inc.indicatorIds.some((id) => matchedIndicatorIds.has(id)) ||
      inc.relatedEventIds.some((id) => matchedEventIds.has(id)) ||
      haystack.includes(hostLower)
    ) {
      relatedIncidentIds.add(inc.id);
    }
  }

  if (relatedIncidentIds.size > 0) {
    const ts = new Date().toISOString();
    const idsList = [...relatedIncidentIds];
    findings.push({
      id: makeId('FND-TI'),
      moduleId: 'threat_intel_correlation',
      title: `Target Correlates With ${idsList.length} Existing SOC Incident(s)`,
      description: `Indicators or telemetry associated with '${target.hostname}' appear in existing incident record(s): ${idsList.join(', ')}.`,
      severity: 'high',
      confidence: 82,
      evidence: [
        {
          id: makeId('EV-TI'),
          type: 'threat_intel_match',
          label: 'Correlated Incidents',
          value: idsList.join(', '),
          detail: `Linked via ${matchedIndicatorIds.size} IOC(s) and ${matchedEventIds.size} security event(s).`,
          provenance: 'SIMULATED',
          reliability: 'medium',
          collectedAt: ts,
        },
      ],
      source: 'Querytel Sentinel Incident Correlation Engine',
      provenance: 'SIMULATED',
      timestamp: ts,
      analysisStatus: 'simulated',
    });
  }

  let domainFallbacksAttempted = 0;
  let domainFallbacksAvailable = 0;

  // 3. External Threat Intelligence Providers (prioritizing investigated URL & domain)
  if (allowExternalProviders) {
    const queries: Array<{
      providerId: ExternalIntelligenceProviderId;
      value: string;
      indicatorType: 'url' | 'domain';
      supportsDomainFallback: boolean;
    }> = [
      {
        providerId: 'virustotal',
        value: target.normalizedUrl,
        indicatorType: 'url',
        supportsDomainFallback: true,
      },
      {
        providerId: 'urlhaus',
        value: target.normalizedUrl,
        indicatorType: 'url',
        supportsDomainFallback: true,
      },
    ];
    if (!target.isIpLiteral) {
      queries.push({
        providerId: 'alienvault_otx',
        value: target.hostname,
        indicatorType: 'domain',
        supportsDomainFallback: false,
      });
    }

    for (const q of queries) {
      const provider = providerRegistry.getProvider(q.providerId);
      if (!provider) continue;

      const lookupOut = await queryDeduplicator.lookup(
        providerRegistry,
        q.providerId,
        q.value,
        q.indicatorType,
      );
      if (!lookupOut) continue;
      const { result: res } = lookupOut;

      const status: SandboxProviderResult['status'] = res.available
        ? 'available'
        : res.errorCode === 'NOT_CONFIGURED'
          ? 'not_configured'
          : res.errorCode === 'RATE_LIMITED'
            ? 'rate_limited'
            : res.errorCode === 'UNSUPPORTED_TYPE'
              ? 'unsupported'
              : 'error';

      const lookupScope = q.indicatorType === 'url' ? 'exact_url' : 'target_domain';
      const safeQueriedValue =
        q.indicatorType === 'url' ? redactSensitiveQueryParams(q.value) : q.value;
      const safeTargetUrl = redactSensitiveQueryParams(target.normalizedUrl);
      const safeSummary = redactUrlsInText(res.summary);

      providerResults.push({
        providerId: q.providerId,
        providerName: res.providerName,
        queriedValue: safeQueriedValue,
        indicatorType: q.indicatorType,
        status,
        provenance: 'EXTERNAL_THREAT_INTEL',
        reputation: res.reputation ?? 'unknown',
        reputationScore: res.reputationScore ?? null,
        confidence: res.confidence ?? 0,
        summary: safeSummary,
        retrievedAt: res.retrievedAt,
        metadata: {
          ...(res.metadata ?? {}),
          lookupScope,
          originalQueriedUrl: safeTargetUrl,
        },
      });

      if (res.available) {
        const rep = res.reputation ?? 'unknown';
        const severity =
          rep === 'malicious' ? 'critical' : rep === 'suspicious' ? 'high' : 'info';
        findings.push({
          id: makeId('FND-TI'),
          moduleId: 'threat_intel_correlation',
          title: `${res.providerName} Verdict: ${rep.toUpperCase()}`,
          description: safeSummary,
          severity,
          confidence: res.confidence ?? 85,
          evidence: [
            {
              id: makeId('EV-TI'),
              type: 'threat_intel_match',
              label: `${res.providerName} (${q.indicatorType})`,
              value: `reputation=${rep}, score=${res.reputationScore ?? 'n/a'}`,
              detail: safeSummary,
              provenance: 'EXTERNAL_THREAT_INTEL',
              reliability: 'high',
              collectedAt: res.retrievedAt,
            },
          ],
          source: res.providerName,
          provenance: 'EXTERNAL_THREAT_INTEL',
          timestamp: res.retrievedAt,
          analysisStatus: 'completed',
        });

        // 4. Optional URL-to-Domain Fallback when an exact URL is unindexed / unknown
        // Only for non-IP-literal hosts where the provider natively supports 'domain'.
        // Respects provider caching and cooldowns without weakening rate limits.
        if (
          q.supportsDomainFallback &&
          q.indicatorType === 'url' &&
          !target.isIpLiteral &&
          rep === 'unknown' &&
          provider.supportedTypes.includes('domain')
        ) {
          domainFallbacksAttempted += 1;
          const fbOut = await queryDeduplicator.lookup(
            providerRegistry,
            q.providerId,
            target.hostname,
            'domain',
          );
          if (fbOut) {
            const fbRes = fbOut.result;
            if (fbRes.available) {
              domainFallbacksAvailable += 1;
              const fbRep = fbRes.reputation ?? 'unknown';
              const safeFbResSummary = redactUrlsInText(fbRes.summary);
              const fbSummary = `[Domain-level fallback for ${target.hostname}; exact URL ${safeTargetUrl} not indexed] ${safeFbResSummary}`;

              providerResults.push({
                providerId: q.providerId,
                providerName: fbRes.providerName,
                queriedValue: target.hostname,
                indicatorType: 'domain',
                status: 'available',
                provenance: 'EXTERNAL_THREAT_INTEL',
                reputation: fbRep,
                reputationScore: fbRes.reputationScore ?? null,
                confidence: fbRes.confidence ?? 0,
                summary: fbSummary,
                retrievedAt: fbRes.retrievedAt,
                metadata: {
                  ...(fbRes.metadata ?? {}),
                  lookupScope: 'domain_fallback',
                  originalQueriedUrl: safeTargetUrl,
                  fallbackDomain: target.hostname,
                },
              });

              // Domain-level reputation indicates host risk; it never alone proves the exact URL path is malicious.
              const fbSeverity =
                fbRep === 'malicious' ? 'high' : fbRep === 'suspicious' ? 'medium' : 'info';
              const fbConfidence =
                fbRep === 'malicious'
                  ? Math.min(78, Math.max(40, (fbRes.confidence ?? 75) - 10))
                  : fbRep === 'suspicious'
                    ? Math.min(70, Math.max(35, (fbRes.confidence ?? 65) - 10))
                    : Math.min(50, fbRes.confidence ?? 40);

              findings.push({
                id: makeId('FND-TI'),
                moduleId: 'threat_intel_correlation',
                title: `${fbRes.providerName} Domain Fallback Verdict: ${fbRep.toUpperCase()} (Host-Level Only)`,
                description:
                  fbRep === 'malicious' || fbRep === 'suspicious'
                    ? `Exact URL (${safeTargetUrl}) was not indexed; domain-level fallback for '${target.hostname}' reported ${fbRep} reputation. Domain-level reputation indicates host risk and does not alone prove the exact URL path is malicious. ${safeFbResSummary}`
                    : `Exact URL (${safeTargetUrl}) was not indexed; domain-level fallback for '${target.hostname}' returned ${fbRep}. Host-level status does not verify the unindexed URL path is benign. ${safeFbResSummary}`,
                severity: fbSeverity,
                confidence: fbConfidence,
                evidence: [
                  {
                    id: makeId('EV-TI'),
                    type: 'threat_intel_match',
                    label: `${fbRes.providerName} (domain_fallback: ${target.hostname})`,
                    value: `reputation=${fbRep}, score=${fbRes.reputationScore ?? 'n/a'}, originalUrl=${safeTargetUrl}`,
                    detail: fbSummary,
                    provenance: 'EXTERNAL_THREAT_INTEL',
                    reliability: fbRep === 'malicious' || fbRep === 'suspicious' ? 'medium' : 'low',
                    collectedAt: fbRes.retrievedAt,
                  },
                ],
                source: `${fbRes.providerName} (Domain Fallback)`,
                provenance: 'EXTERNAL_THREAT_INTEL',
                timestamp: fbRes.retrievedAt,
                analysisStatus: 'completed',
              });
            } else if (fbRes.errorCode === 'RATE_LIMITED') {
              limitations.push(
                `${provider.name} domain-level fallback for '${target.hostname}' was deferred to respect provider cooldown (${provider.rateLimitPolicy}).`,
              );
            } else if (fbRes.errorCode === 'UNSUPPORTED_TYPE') {
              // UNSUPPORTED_TYPE is never treated as an upstream error
              limitations.push(
                `${provider.name} does not support domain-level fallback for '${target.hostname}'.`,
              );
            } else if (fbRes.errorCode === 'UPSTREAM_ERROR') {
              limitations.push(
                `${provider.name} domain-level fallback for '${target.hostname}' could not be completed (${redactUrlsInText(fbRes.summary)}).`,
              );
            }
          }
        }
      }
    }
  } else {
    limitations.push('External threat intelligence provider lookups were disabled for this run.');
  }

  const externalResults = providerResults.filter(
    (p) => p.provenance === 'EXTERNAL_THREAT_INTEL',
  );
  const availableExternal = externalResults.filter((p) => p.status === 'available');
  const externalAvailableCount = availableExternal.length;
  const externalNotConfiguredCount = externalResults.filter(
    (p) => p.status === 'not_configured',
  ).length;
  const externalErrorCount = externalResults.filter((p) => p.status === 'error').length;
  const externalRateLimitedCount = externalResults.filter(
    (p) => p.status === 'rate_limited',
  ).length;

  // Substantive verdicts: any malicious/suspicious verdict (exact or domain fallback),
  // OR an exact/target-domain 'clean' verdict. Unknown/not-indexed results (or a clean
  // domain fallback for an unindexed exact URL) never confirm the exact URL is benign.
  const substantiveExternalCount = availableExternal.filter((p) => {
    if (p.reputation === 'malicious' || p.reputation === 'suspicious') return true;
    if (p.reputation === 'clean' && p.metadata?.lookupScope !== 'domain_fallback') {
      return true;
    }
    return false;
  }).length;
  const externalUnknownOnly =
    externalAvailableCount > 0 && substantiveExternalCount === 0;
  const hasInternalFindings = findings.some((f) => f.provenance !== 'EXTERNAL_THREAT_INTEL');

  if (externalNotConfiguredCount > 0) {
    limitations.push(
      `${externalNotConfiguredCount} external threat intelligence provider(s) lack server API keys (NOT_CONFIGURED); no external verdicts were fabricated.`,
    );
  }
  if (externalRateLimitedCount > 0) {
    limitations.push(
      `${externalRateLimitedCount} external threat intelligence provider query(s) were deferred by provider rate limits.`,
    );
  }
  if (externalErrorCount > 0) {
    limitations.push(
      `${externalErrorCount} external threat intelligence provider(s) returned an error and were excluded from positive verdicts.`,
    );
  }
  if (externalUnknownOnly) {
    limitations.push(
      'External threat intelligence providers had no indexed reputation verdict for the exact target (unknown / not indexed); absence of a record does not confirm the target is benign.',
    );
  }

  const status: SandboxAnalysisModule['status'] =
    substantiveExternalCount > 0
      ? 'completed'
      : hasInternalFindings
        ? 'simulated'
        : externalUnknownOnly
          ? 'partial'
          : externalNotConfiguredCount > 0 && externalErrorCount === 0
            ? 'not_configured'
            : externalErrorCount > 0
              ? 'error'
              : 'partial';

  const completedAt = new Date().toISOString();
  return {
    providerResults,
    matchedIndicatorIds: [...matchedIndicatorIds],
    matchedEventIds: [...matchedEventIds],
    relatedIncidentIds: [...relatedIncidentIds],
    module: {
      moduleId: 'threat_intel_correlation',
      name: 'Threat Intelligence Correlation',
      status,
      provenance:
        externalAvailableCount > 0
          ? 'EXTERNAL_THREAT_INTEL'
          : hasInternalFindings
            ? 'SIMULATED'
            : 'LOCAL_TELEMETRY',
      startedAt,
      completedAt,
      summary: `Correlated ${matchedIndicatorIds.size} internal IOC(s), ${matchedEventIds.size} event(s), ${relatedIncidentIds.size} incident(s), and ${externalAvailableCount}/${externalResults.length} configured external provider record(s).`,
      limitations,
      findings,
      metadata: {
        internalIocMatches: matchedIndicatorIds.size,
        internalEventMatches: matchedEventIds.size,
        relatedIncidentsCount: relatedIncidentIds.size,
        externalProvidersResponded: externalAvailableCount,
        externalProvidersNotConfigured: externalNotConfiguredCount,
        domainFallbacksAttempted,
        domainFallbacksAvailable,
      },
    },
  };
}
