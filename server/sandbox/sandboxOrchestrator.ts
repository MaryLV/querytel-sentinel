import type {
  DetectionAlert,
  Incident,
  SandboxAiAnalysis,
  SandboxAnalysisModule,
  SandboxEvidence,
  SandboxFinding,
  SandboxInvestigation,
  SandboxInvestigationStatus,
  SandboxProvenance,
  SandboxProviderResult,
  SandboxReport,
  SecurityEvent,
  ThreatIndicator,
} from '../../src/shared/types/security.ts';
import type { ExternalThreatIntelRegistry } from '../intel/providers.ts';
import {
  InvestigationQueryDeduplicator,
  normalizeIndicatorValue,
} from '../intel/providers.ts';
import type { SandboxInspectionPolicy } from './urlValidator.ts';
import {
  getSandboxInspectionPolicy,
  redactQueryString,
  redactSensitiveQueryParams,
} from './urlValidator.ts';
import type { DnsLookupFn, SafeHttpTransportFn } from './safeHttpClient.ts';
import { runUrlScannerModule } from './modules/urlScanner.ts';
import type { DnsRecordResolver } from './modules/domainIntelligence.ts';
import { runDomainIntelligenceModule } from './modules/domainIntelligence.ts';
import type { TlsProbeFn } from './modules/sslTlsAnalyzer.ts';
import { runSslTlsAnalysisModule } from './modules/sslTlsAnalyzer.ts';
import { runIpReputationModule } from './modules/ipReputation.ts';
import { runWebsiteInspectionModule } from './modules/websiteInspector.ts';
import { runThreatIntelCorrelationModule } from './modules/threatIntelCorrelation.ts';
import { calculateSandboxRiskAssessment } from './riskEngine.ts';
import type { GeminiAnalystOptions } from './geminiAnalyst.ts';
import { runGeminiSandboxAnalysis } from './geminiAnalyst.ts';

export interface RunSandboxInvestigationInput {
  investigation: SandboxInvestigation;
  /** Transient unredacted canonical URL strictly for in-memory outbound HTTP inspection. */
  outboundUrl?: string;
  internalIndicators: ThreatIndicator[];
  internalEvents: SecurityEvent[];
  internalDetections: DetectionAlert[];
  internalIncidents: Incident[];
  providerRegistry: ExternalThreatIntelRegistry;
  allowExternalProviders?: boolean;
  allowAiAnalysis?: boolean;
  policy?: SandboxInspectionPolicy;
  dnsLookup?: DnsLookupFn;
  dnsResolver?: DnsRecordResolver;
  transport?: SafeHttpTransportFn;
  tlsProbe?: TlsProbeFn;
  geminiOptions?: GeminiAnalystOptions;
}

function determineOverallProvenance(
  findings: SandboxFinding[],
  providerResults: SandboxProviderResult[],
): SandboxProvenance {
  if (
    findings.some((f) => f.provenance === 'EXTERNAL_THREAT_INTEL') ||
    providerResults.some(
      (p) => p.provenance === 'EXTERNAL_THREAT_INTEL' && p.status === 'available',
    )
  ) {
    return 'EXTERNAL_THREAT_INTEL';
  }
  if (findings.some((f) => f.provenance === 'SIMULATED')) {
    return 'SIMULATED';
  }
  return 'LOCAL_TELEMETRY';
}

function determineInvestigationStatus(
  modules: SandboxAnalysisModule[],
): SandboxInvestigationStatus {
  const coreModules = modules.filter((m) => m.moduleId !== 'ai_explanation');
  const websiteMod = coreModules.find((m) => m.moduleId === 'website_inspection');
  const domainMod = coreModules.find((m) => m.moduleId === 'domain_intelligence');

  if (websiteMod?.status === 'blocked' || domainMod?.status === 'blocked') {
    return 'blocked';
  }
  const completedCount = coreModules.filter(
    (m) => m.status === 'completed' || m.status === 'simulated',
  ).length;
  if (completedCount === coreModules.length) {
    return 'completed';
  }
  if (completedCount > 0) {
    return 'partial';
  }
  return 'failed';
}

export async function executeSandboxInvestigation(
  input: RunSandboxInvestigationInput,
): Promise<SandboxInvestigation> {
  const policy = input.policy ?? getSandboxInspectionPolicy();
  const allowExternalProviders = input.allowExternalProviders ?? true;
  const allowAiAnalysis = input.allowAiAnalysis ?? true;
  const target = { ...input.investigation.target };

  // Module 1: URL Scanner (always runs statically)
  const urlModule = runUrlScannerModule(target);

  // Module 2: Domain Intelligence
  const domainOut = await runDomainIntelligenceModule({
    target,
    policy,
    internalIndicators: input.internalIndicators,
    dnsLookup: input.dnsLookup,
    dnsResolver: input.dnsResolver,
  });

  // Module 5: Website Inspection (SSRF-hardened static HTTP/HTTPS fetch + static HTML parser)
  const websiteOut = await runWebsiteInspectionModule({
    target,
    outboundUrl: input.outboundUrl,
    policy,
    dnsLookup: input.dnsLookup,
    transport: input.transport,
  });

  // Merge validated resolved IPs across target, domain lookup, and HTTP fetch
  const resolvedIpSet = new Set<string>([
    ...target.resolvedIps,
    ...domainOut.resolvedIps,
    ...websiteOut.fetchResult.resolvedIps,
  ]);
  const resolvedIps = [...resolvedIpSet];
  target.resolvedIps = resolvedIps;

  // Align TLS target host/port with its validated pinned IP (handles HTTPS redirects cleanly)
  let tlsTarget = target;
  let tlsPinnedIp =
    domainOut.resolvedIps[0] ??
    websiteOut.fetchResult.pinnedIp ??
    (target.isIpLiteral ? target.hostname : null);

  if (
    websiteOut.fetchResult.outcome === 'fetched' &&
    websiteOut.fetchResult.pinnedIp &&
    websiteOut.fetchResult.finalUrl.toLowerCase().startsWith('https://')
  ) {
    try {
      const safeFinalUrl = redactSensitiveQueryParams(websiteOut.fetchResult.finalUrl);
      const finalParsed = new URL(safeFinalUrl);
      const finalHost = finalParsed.hostname.toLowerCase().replace(/^\[|\]$/g, '');
      const finalPort = finalParsed.port ? Number(finalParsed.port) : 443;
      const isIpLit =
        /^(\d{1,3}\.){3}\d{1,3}$/.test(finalHost) || finalHost.includes(':');
      tlsTarget = {
        ...target,
        normalizedUrl: safeFinalUrl,
        scheme: 'https',
        hostname: finalHost,
        port: finalPort,
        pathname: finalParsed.pathname || '/',
        query: redactQueryString(finalParsed.search || ''),
        isIpLiteral: isIpLit,
      };
      tlsPinnedIp = websiteOut.fetchResult.pinnedIp;
    } catch {
      // Keep original target if finalUrl could not be parsed
    }
  }

  // Module 3: SSL/TLS Analysis
  const sslModule = await runSslTlsAnalysisModule({
    target: tlsTarget,
    pinnedIp: tlsPinnedIp,
    policy,
    tlsProbe: input.tlsProbe,
  });

  // Shared per-investigation external lookup deduplicator so identical
  // (provider, indicatorType, normalizedValue) queries are never repeated
  // across modules within a single investigation.
  const queryDeduplicator = new InvestigationQueryDeduplicator();
  const primaryIp =
    websiteOut.fetchResult.pinnedIp ??
    domainOut.resolvedIps[0] ??
    (target.isIpLiteral ? target.hostname : null);

  // Module 6: Threat Intelligence Correlation runs BEFORE IP Reputation so
  // primary target URL and domain lookups receive first priority within
  // shared provider cooldown budgets (VirusTotal, URLhaus, AlienVault OTX).
  const tiOut = await runThreatIntelCorrelationModule({
    target,
    resolvedIps,
    internalIndicators: input.internalIndicators,
    internalEvents: input.internalEvents,
    internalDetections: input.internalDetections,
    internalIncidents: input.internalIncidents,
    providerRegistry: input.providerRegistry,
    allowExternalProviders,
    queryDeduplicator,
  });

  // Module 4: IP Reputation (correlates all IPs internally; prioritizes primary public IP externally)
  const ipOut = await runIpReputationModule({
    target,
    candidateIps: resolvedIps,
    primaryIp,
    internalIndicators: input.internalIndicators,
    internalEvents: input.internalEvents,
    providerRegistry: input.providerRegistry,
    allowExternalProviders,
    queryDeduplicator,
  });

  const coreModules: SandboxAnalysisModule[] = [
    urlModule,
    domainOut.module,
    sslModule,
    ipOut.module,
    websiteOut.module,
    tiOut.module,
  ];

  const allFindings: SandboxFinding[] = coreModules.flatMap((m) => m.findings);
  const allEvidence: SandboxEvidence[] = allFindings.flatMap((f) => f.evidence);
  const seenProviderResultKeys = new Set<string>();
  const allProviderResults: SandboxProviderResult[] = [];
  for (const pr of [...tiOut.providerResults, ...ipOut.providerResults]) {
    const scope =
      typeof pr.metadata?.lookupScope === 'string' ? pr.metadata.lookupScope : 'default';
    const normVal = normalizeIndicatorValue(pr.indicatorType, pr.queriedValue);
    const dedupeKey = `${pr.providerId}:${pr.indicatorType}:${normVal}:${scope}`;
    if (seenProviderResultKeys.has(dedupeKey)) {
      continue;
    }
    seenProviderResultKeys.add(dedupeKey);
    allProviderResults.push(pr);
  }

  // Phase 5: Transparent Risk Assessment
  const riskAssessment = calculateSandboxRiskAssessment({
    modules: coreModules,
    findings: allFindings,
    providerResults: allProviderResults,
  });

  // Phase 6: Optional Server-Side Gemini AI-Assisted Explanation
  let aiAnalysis: SandboxAiAnalysis | null = null;
  const aiStartedAt = new Date().toISOString();
  if (allowAiAnalysis) {
    aiAnalysis = await runGeminiSandboxAnalysis(
      {
        target,
        modules: coreModules,
        findings: allFindings,
        providerResults: allProviderResults,
        riskAssessment,
      },
      input.geminiOptions,
    );
  } else {
    aiAnalysis = {
      status: 'not_configured',
      provenance: 'AI_GENERATED',
      model: null,
      generatedAt: null,
      summary: 'AI-assisted explanation was disabled for this analysis run.',
      correlatedPatterns: [],
      verifiedEvidenceRefs: [],
      hypotheses: [],
      uncertaintyNotes: ['Run analysis with allowAiAnalysis=true to request server-side Gemini synthesis.'],
      recommendedSteps: [],
    };
  }

  const aiModule: SandboxAnalysisModule = {
    moduleId: 'ai_explanation',
    name: 'AI-Assisted Evidence Analysis',
    status: aiAnalysis.status,
    provenance: 'AI_GENERATED',
    startedAt: aiStartedAt,
    completedAt: aiAnalysis.generatedAt ?? new Date().toISOString(),
    summary: aiAnalysis.summary,
    limitations: [
      'AI-generated synthesis is strictly derived from collected investigation evidence and must be verified by a SOC analyst.',
      ...aiAnalysis.uncertaintyNotes,
    ],
    findings: [],
    metadata: {
      model: aiAnalysis.model,
      aiStatus: aiAnalysis.status,
    },
  };

  const modules = [...coreModules, aiModule];
  const status = determineInvestigationStatus(modules);
  const overallProvenance = determineOverallProvenance(allFindings, allProviderResults);
  const now = new Date().toISOString();

  const linkedEventIds = [
    ...new Set([
      ...input.investigation.linkedEventIds,
      ...ipOut.matchedEventIds,
      ...tiOut.matchedEventIds,
    ]),
  ];
  const linkedIndicatorIds = [
    ...new Set([
      ...input.investigation.linkedIndicatorIds,
      ...ipOut.matchedIndicatorIds,
      ...tiOut.matchedIndicatorIds,
    ]),
  ];

  const reportLimitations = [
    ...new Set([
      ...riskAssessment.limitations,
      ...riskAssessment.missingEvidence,
    ]),
  ];

  const report: SandboxReport = {
    investigationId: input.investigation.id,
    generatedAt: now,
    targetUrl: target.normalizedUrl,
    status,
    overallProvenance,
    executiveSummary: `Zero-Day Sandbox evaluated ${target.normalizedUrl} (${status.toUpperCase()}). Transparent risk score: ${riskAssessment.score}/100 (${riskAssessment.classification}, ${riskAssessment.confidence}% confidence) across ${allFindings.length} finding(s) from ${coreModules.length} investigation modules.`,
    riskAssessment,
    moduleSummaries: modules.map((m) => ({
      moduleId: m.moduleId,
      name: m.name,
      status: m.status,
      provenance: m.provenance,
      findingsCount: m.findings.length,
      summary: m.summary,
    })),
    findingsCount: allFindings.length,
    limitations: reportLimitations,
    aiAnalysis,
  };

  const inspectionMode: SandboxInvestigation['inspectionMode'] = policy.liveInspectionEnabled
    ? 'controlled_live'
    : allFindings.some((f) => f.provenance === 'SIMULATED')
      ? 'simulated_corpus'
      : 'static_only';

  return {
    ...input.investigation,
    target,
    status,
    verdict: riskAssessment.verdict,
    updatedAt: now,
    completedAt: now,
    origin: overallProvenance,
    isSimulated: overallProvenance === 'SIMULATED',
    inspectionMode,
    modules,
    findings: allFindings,
    evidence: allEvidence,
    providerResults: allProviderResults,
    riskAssessment,
    aiAnalysis,
    report,
    linkedEventIds,
    linkedIndicatorIds,
  };
}
