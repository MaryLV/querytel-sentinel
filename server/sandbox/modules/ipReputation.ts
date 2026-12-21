import crypto from 'node:crypto';
import type {
  ExternalIntelligenceProviderId,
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
import { classifyIpAddress } from '../urlValidator.ts';

function makeId(prefix: string): string {
  return `${prefix}-${crypto.randomBytes(4).toString('hex')}`;
}

export interface IpReputationInput {
  target: SandboxTarget;
  candidateIps: string[];
  primaryIp?: string | null;
  internalIndicators: ThreatIndicator[];
  internalEvents: SecurityEvent[];
  providerRegistry: ExternalThreatIntelRegistry;
  allowExternalProviders: boolean;
  queryDeduplicator?: InvestigationQueryDeduplicator;
}

export interface IpReputationOutput {
  module: SandboxAnalysisModule;
  providerResults: SandboxProviderResult[];
  matchedEventIds: string[];
  matchedIndicatorIds: string[];
}

const IP_PROVIDERS: ExternalIntelligenceProviderId[] = [
  'abuseipdb',
  'virustotal',
  'alienvault_otx',
];

export async function runIpReputationModule(
  input: IpReputationInput,
): Promise<IpReputationOutput> {
  const startedAt = new Date().toISOString();
  const {
    candidateIps,
    primaryIp,
    internalIndicators,
    internalEvents,
    providerRegistry,
    allowExternalProviders,
    queryDeduplicator = new InvestigationQueryDeduplicator(),
  } = input;

  const uniqueIps = [...new Set(candidateIps.filter(Boolean))];
  const findings: SandboxFinding[] = [];
  const providerResults: SandboxProviderResult[] = [];
  const matchedEventIds = new Set<string>();
  const matchedIndicatorIds = new Set<string>();
  const limitations: string[] = [];

  if (uniqueIps.length === 0) {
    const completedAt = new Date().toISOString();
    return {
      providerResults,
      matchedEventIds: [],
      matchedIndicatorIds: [],
      module: {
        moduleId: 'ip_reputation',
        name: 'IP Reputation',
        status: 'unavailable',
        provenance: 'LOCAL_TELEMETRY',
        startedAt,
        completedAt,
        summary: 'No target IP address was resolved or supplied for IP reputation correlation.',
        limitations: [
          'IP reputation requires either an IP literal target or live DNS resolution; no IP address was fabricated.',
        ],
        findings,
        metadata: { ipsEvaluated: 0 },
      },
    };
  }

  // 1. Internal Sentinel IOC & telemetry correlation across all resolved unique IPs (zero external quota cost)
  for (const ip of uniqueIps) {
    const matchingIocs = internalIndicators.filter(
      (ioc) =>
        (ioc.type === 'ipv4' || ioc.type === 'ipv6' || ioc.type === 'ip') &&
        ioc.value.toLowerCase() === ip.toLowerCase(),
    );

    for (const ioc of matchingIocs) {
      matchedIndicatorIds.add(ioc.id);
      const ts = new Date().toISOString();
      const ev: SandboxEvidence = {
        id: makeId('EV-IP'),
        type: 'ip_correlation',
        label: 'Internal IOC IP Match',
        value: `${ip} -> ${ioc.id}`,
        detail: `Reputation=${ioc.reputation}, score=${ioc.reputationScore ?? 'n/a'}, feed=${ioc.sourceFeed}.`,
        provenance: ioc.origin,
        reliability: ioc.origin === 'EXTERNAL_THREAT_INTEL' ? 'high' : 'medium',
        collectedAt: ts,
      };
      findings.push({
        id: makeId('FND-IP'),
        moduleId: 'ip_reputation',
        title: `IP Address ${ip} Matched Sentinel IOC (${ioc.reputation.toUpperCase()})`,
        description: `Correlated target IP ${ip} with indicator ${ioc.id}: ${ioc.description}`,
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
        providerName: 'Querytel Sentinel Internal IOC Store',
        queriedValue: ip,
        indicatorType: ip.includes(':') ? 'ipv6' : 'ipv4',
        status: ioc.isSimulated ? 'simulated' : 'available',
        provenance: ioc.origin,
        reputation: ioc.reputation,
        reputationScore: ioc.reputationScore,
        confidence: ioc.confidence,
        summary: ioc.description,
        retrievedAt: ts,
      });
    }

    const matchingEvents = internalEvents.filter(
      (evt) => evt.sourceIp === ip || evt.destinationIp === ip,
    );
    if (matchingEvents.length > 0) {
      matchingEvents.forEach((e) => matchedEventIds.add(e.id));
      const ts = new Date().toISOString();
      const highestSev = matchingEvents.some((e) => e.severity === 'critical')
        ? 'critical'
        : matchingEvents.some((e) => e.severity === 'high')
          ? 'high'
          : 'medium';
      findings.push({
        id: makeId('FND-IP'),
        moduleId: 'ip_reputation',
        title: `IP ${ip} Observed in ${matchingEvents.length} Sentinel Security Event(s)`,
        description: `Target IP appears in existing SOC security telemetry (${matchingEvents
          .slice(0, 3)
          .map((e) => e.id)
          .join(', ')}).`,
        severity: highestSev,
        confidence: 78,
        evidence: [
          {
            id: makeId('EV-IP'),
            type: 'ip_correlation',
            label: 'Security Event Correlation',
            value: matchingEvents.map((e) => e.id).join(', '),
            detail: `Matched ${matchingEvents.length} security event(s) in repository.`,
            provenance: matchingEvents[0].origin,
            reliability: matchingEvents[0].isSimulated ? 'medium' : 'high',
            collectedAt: ts,
          },
        ],
        source: 'Querytel Sentinel Event Repository',
        provenance: matchingEvents[0].origin,
        timestamp: ts,
        analysisStatus: matchingEvents[0].isSimulated ? 'simulated' : 'completed',
      });
    }
  }

  // 2. External threat intelligence providers: prioritize ONLY the primary public IP
  // to avoid exhausting shared provider cooldowns across multiple resolved CDN/LB IPs.
  let primaryExternalIp: string | null = null;
  const skippedSecondaryPublicIps: string[] = [];

  if (!allowExternalProviders) {
    limitations.push('External IP provider lookups skipped by request option.');
  } else {
    const publicIps: string[] = [];
    for (const ip of uniqueIps) {
      const ipCheck = classifyIpAddress(ip);
      if (ipCheck.blockedForOutbound) {
        limitations.push(
          `External IP provider lookup skipped for ${ip}: ${ipCheck.reason ?? 'non-public/documentation IP range'}.`,
        );
      } else {
        publicIps.push(ip);
      }
    }

    if (primaryIp && !classifyIpAddress(primaryIp).blockedForOutbound) {
      primaryExternalIp = primaryIp;
    } else if (publicIps.length > 0) {
      primaryExternalIp = publicIps[0];
    }

    for (const ip of publicIps) {
      if (primaryExternalIp && ip.toLowerCase() !== primaryExternalIp.toLowerCase()) {
        skippedSecondaryPublicIps.push(ip);
      }
    }

    if (primaryExternalIp && skippedSecondaryPublicIps.length > 0) {
      limitations.push(
        `External IP reputation prioritized primary public IP ${primaryExternalIp}; ${skippedSecondaryPublicIps.length} secondary resolved IP(s) (${skippedSecondaryPublicIps.join(', ')}) were not queried externally to respect provider rate limits.`,
      );
    }

    if (primaryExternalIp) {
      const ipCheck = classifyIpAddress(primaryExternalIp);
      const indicatorType = ipCheck.version === 6 ? 'ipv6' : 'ipv4';

      for (const providerId of IP_PROVIDERS) {
        const lookupOut = await queryDeduplicator.lookup(
          providerRegistry,
          providerId,
          primaryExternalIp,
          indicatorType,
        );
        if (!lookupOut) continue;
        const { result } = lookupOut;

        const status: SandboxProviderResult['status'] = result.available
          ? 'available'
          : result.errorCode === 'NOT_CONFIGURED'
            ? 'not_configured'
            : result.errorCode === 'RATE_LIMITED'
              ? 'rate_limited'
              : result.errorCode === 'UNSUPPORTED_TYPE'
                ? 'unsupported'
                : 'error';

        providerResults.push({
          providerId,
          providerName: result.providerName,
          queriedValue: primaryExternalIp,
          indicatorType,
          status,
          provenance: 'EXTERNAL_THREAT_INTEL',
          reputation: result.reputation ?? 'unknown',
          reputationScore: result.reputationScore ?? null,
          confidence: result.confidence ?? 0,
          summary: result.summary,
          retrievedAt: result.retrievedAt,
          metadata: {
            ...(result.metadata ?? {}),
            lookupScope: 'primary_ip',
          },
        });

        if (result.available) {
          const rep = result.reputation ?? 'unknown';
          const severity =
            rep === 'malicious' ? 'high' : rep === 'suspicious' ? 'medium' : 'info';
          findings.push({
            id: makeId('FND-IP'),
            moduleId: 'ip_reputation',
            title: `${result.providerName} IP Reputation: ${rep.toUpperCase()}`,
            description: result.summary,
            severity,
            confidence: result.confidence ?? 75,
            evidence: [
              {
                id: makeId('EV-IP'),
                type: 'threat_intel_match',
                label: `${result.providerName} (${primaryExternalIp})`,
                value: `reputation=${rep}, score=${result.reputationScore ?? 'n/a'}`,
                detail: result.summary,
                provenance: 'EXTERNAL_THREAT_INTEL',
                reliability: 'high',
                collectedAt: result.retrievedAt,
              },
            ],
            source: result.providerName,
            provenance: 'EXTERNAL_THREAT_INTEL',
            timestamp: result.retrievedAt,
            analysisStatus: 'completed',
          });
        }
      }
    }
  }

  const externalResults = providerResults.filter(
    (p) => p.provenance === 'EXTERNAL_THREAT_INTEL',
  );
  const availableExternal = externalResults.filter((p) => p.status === 'available');
  const hasAvailableExternal = availableExternal.length > 0;
  const substantiveExternalCount = availableExternal.filter(
    (p) => p.reputation !== 'unknown',
  ).length;
  const externalUnknownOnly = hasAvailableExternal && substantiveExternalCount === 0;
  const allExternalUnconfigured =
    externalResults.length > 0 &&
    externalResults.every((p) => p.status === 'not_configured');
  const hasExternalError = externalResults.some((p) => p.status === 'error');
  const hasRateLimited = externalResults.some((p) => p.status === 'rate_limited');
  const hasInternalFindings = findings.some((f) => f.provenance !== 'EXTERNAL_THREAT_INTEL');

  if (allExternalUnconfigured) {
    limitations.push(
      'External IP reputation providers (AbuseIPDB, VirusTotal, AlienVault OTX) are not configured via server API keys.',
    );
  }
  if (hasRateLimited) {
    limitations.push(
      'One or more external IP reputation providers were deferred by configured provider cooldowns.',
    );
  }
  if (hasExternalError) {
    limitations.push(
      'One or more external IP reputation providers returned an upstream error; no verdicts were fabricated.',
    );
  }
  if (externalUnknownOnly) {
    limitations.push(
      'External IP reputation providers returned no indexed verdict (unknown only); absence of a record does not confirm the IP is benign.',
    );
  }

  const status: SandboxAnalysisModule['status'] =
    substantiveExternalCount > 0
      ? 'completed'
      : hasInternalFindings
        ? 'simulated'
        : externalUnknownOnly
          ? 'partial'
          : allExternalUnconfigured
            ? 'not_configured'
            : hasExternalError
              ? 'error'
              : 'partial';

  const completedAt = new Date().toISOString();
  return {
    providerResults,
    matchedEventIds: [...matchedEventIds],
    matchedIndicatorIds: [...matchedIndicatorIds],
    module: {
      moduleId: 'ip_reputation',
      name: 'IP Reputation',
      status,
      provenance: hasAvailableExternal
        ? 'EXTERNAL_THREAT_INTEL'
        : hasInternalFindings
          ? 'SIMULATED'
          : 'LOCAL_TELEMETRY',
      startedAt,
      completedAt,
      summary: `Evaluated ${uniqueIps.length} IP address(es) (${findings.length} finding(s), ${providerResults.length} provider record(s)).`,
      limitations,
      findings,
      metadata: {
        ipsEvaluated: uniqueIps.length,
        ips: uniqueIps,
        primaryExternalIp,
        skippedSecondaryPublicIps,
        externalAvailable: hasAvailableExternal,
      },
    },
  };
}
