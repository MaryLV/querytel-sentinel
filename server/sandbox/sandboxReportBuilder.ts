import type {
  Analyst,
  DetectionAlert,
  GeneratedReportPayload,
  Incident,
  ReportKeyMetric,
  ReportSectionTable,
  SandboxInvestigation,
  SandboxReport,
  SecurityEvent,
  ThreatIndicator,
} from '../../src/shared/types/security.ts';
import { redactSensitiveQueryParams, redactUrlsInText } from './urlValidator.ts';

export interface BuildSandboxExportReportInput {
  investigation: SandboxInvestigation;
  analyst: Analyst;
  linkedIncident: Incident | null;
  relatedEvents: SecurityEvent[];
  relatedIndicators: ThreatIndicator[];
  relatedDetections: DetectionAlert[];
}

export function buildSandboxReportSnapshot(
  investigation: SandboxInvestigation,
): SandboxReport {
  if (investigation.report) {
    return investigation.report;
  }

  const now = new Date().toISOString();
  const risk = investigation.riskAssessment ?? {
    score: 0,
    classification: 'Informational' as const,
    verdict: investigation.verdict,
    verdictRationale:
      'Investigation has not completed scoring; missing evidence is never proof of safety.',
    confidence: 15,
    contributingFindings: [],
    corroboratingSourcesCount: 0,
    conflictingEvidenceNotes: [],
    limitations: ['Analysis has not yet completed across all modules.'],
    missingEvidence: ['All six analysis modules pending execution.'],
    calculatedAt: now,
    methodologyNote: 'Pending risk scoring.',
  };

  const safeTargetUrl = redactSensitiveQueryParams(investigation.target.normalizedUrl);
  return {
    investigationId: investigation.id,
    generatedAt: now,
    targetUrl: safeTargetUrl,
    status: investigation.status,
    overallProvenance: investigation.origin,
    executiveSummary: `Zero-Day Sandbox investigation ${investigation.id} for ${safeTargetUrl}. Verdict: ${investigation.verdict.toUpperCase()} · Risk: ${risk.score}/100 (${risk.classification}, ${risk.confidence}% confidence).`,
    riskAssessment: risk,
    moduleSummaries: investigation.modules.map((m) => ({
      moduleId: m.moduleId,
      name: m.name,
      status: m.status,
      provenance: m.provenance,
      findingsCount: m.findings.length,
      summary: m.summary,
    })),
    findingsCount: investigation.findings.length,
    limitations: [
      ...new Set([...risk.limitations, ...risk.missingEvidence]),
    ],
    aiAnalysis: investigation.aiAnalysis,
  };
}

export function buildSandboxGeneratedReportPayload(
  input: BuildSandboxExportReportInput,
): GeneratedReportPayload {
  const {
    investigation,
    analyst,
    linkedIncident,
    relatedEvents,
    relatedIndicators,
    relatedDetections,
  } = input;

  const generatedAt = new Date().toISOString();
  const risk = investigation.riskAssessment;
  const verdict = investigation.verdict;
  const score = risk?.score ?? 0;
  const classification = risk?.classification ?? 'Informational';
  const confidence = risk?.confidence ?? 0;

  const provenanceStatement =
    investigation.origin === 'SIMULATED'
      ? 'Data Provenance Notice: Contains SIMULATED internal demonstration telemetry. Simulated findings are weighted separately and are NOT independently verified external threat intelligence.'
      : investigation.origin === 'EXTERNAL_THREAT_INTEL'
        ? 'Data Provenance Notice: Includes EXTERNAL_THREAT_INTEL provider responses alongside LOCAL_TELEMETRY static inspection. Any AI-assisted synthesis is explicitly tagged AI_GENERATED.'
        : 'Data Provenance Notice: Derived from LOCAL_TELEMETRY static/controlled inspection. Missing, blocked, or unconfigured modules are never treated as proof of safety.';

  const verdictTone: ReportKeyMetric['tone'] =
    verdict === 'malicious'
      ? 'critical'
      : verdict === 'suspicious'
        ? 'high'
        : verdict === 'benign'
          ? 'healthy'
          : verdict === 'inconclusive'
            ? 'medium'
            : 'info';

  const keyMetrics: ReportKeyMetric[] = [
    { label: 'Investigation ID', value: investigation.id, tone: 'neutral' },
    { label: 'Verdict', value: verdict.toUpperCase(), tone: verdictTone },
    { label: 'Risk Score', value: `${score}/100 (${classification})`, tone: verdictTone },
    { label: 'Confidence', value: `${confidence}%`, tone: 'info' },
    { label: 'Status', value: investigation.status.toUpperCase(), tone: 'neutral' },
    { label: 'Data Provenance', value: investigation.origin, tone: 'info' },
    {
      label: 'Findings Collected',
      value: `${investigation.findings.length} finding(s) / ${investigation.evidence.length} evidence item(s)`,
      tone: 'neutral',
    },
    {
      label: 'Linked Incident',
      value: linkedIncident ? `${linkedIncident.id} (${linkedIncident.status})` : 'None',
      tone: linkedIncident ? 'high' : 'neutral',
    },
  ];

  const safeTargetUrl = redactSensitiveQueryParams(investigation.target.normalizedUrl);
  const findingsList: string[] = [
    `Target URL: ${safeTargetUrl} (Host: ${investigation.target.hostname}, Scheme: ${investigation.target.scheme.toUpperCase()}, Port: ${investigation.target.port}, Resolved IPs: ${investigation.target.resolvedIps.length > 0 ? investigation.target.resolvedIps.join(', ') : 'None resolved'}).`,
    `Verdict Rationale: ${risk?.verdictRationale ?? 'Pending analysis.'}`,
  ];

  if (risk?.conflictingEvidenceNotes.length) {
    findingsList.push(`Conflicting Evidence: ${risk.conflictingEvidenceNotes.join(' ')}`);
  }

  for (const f of investigation.findings.slice(0, 12)) {
    findingsList.push(
      `[${f.severity.toUpperCase()} | ${f.provenance} | ${f.confidence}%] ${f.title} (${f.source}): ${redactUrlsInText(f.description)}`,
    );
  }

  if (investigation.aiAnalysis) {
    const ai = investigation.aiAnalysis;
    if (ai.status === 'completed') {
      findingsList.push(
        `[AI_GENERATED | ${ai.model ?? 'Gemini'}] Executive Assessment: ${redactUrlsInText(ai.summary)}`,
      );
      if (ai.recommendedSteps.length > 0) {
        findingsList.push(
          `[AI_GENERATED] Recommended Next Steps: ${ai.recommendedSteps.map((step) => redactUrlsInText(step)).join(' | ')}`,
        );
      }
    } else {
      findingsList.push(
        `[AI_GENERATED | ${ai.status.toUpperCase()}] ${redactUrlsInText(ai.summary)}`,
      );
    }
  }

  const tables: ReportSectionTable[] = [
    {
      title: 'Six-Module Analysis Summary',
      description: 'Execution status, provenance, findings count, and outcome for every Zero-Day Sandbox module.',
      columns: ['Module', 'Status', 'Provenance', 'Findings', 'Summary'],
      rows: investigation.modules.map((m) => [
        m.name,
        m.status,
        m.provenance,
        String(m.findings.length),
        redactUrlsInText(m.summary),
      ]),
    },
    {
      title: 'Findings & Evidence Register',
      description: 'Structured findings collected across URL, DNS, TLS, IP, HTTP, and Threat Intel modules.',
      columns: ['ID', 'Module', 'Severity', 'Confidence', 'Provenance', 'Source', 'Title'],
      rows: investigation.findings.map((f) => [
        f.id,
        f.moduleId,
        f.severity,
        `${f.confidence}%`,
        f.provenance,
        f.source,
        f.title,
      ]),
    },
    {
      title: 'Threat Intelligence & Provider Correlations',
      description: 'Internal Sentinel IOC/event/detection matches and external threat intelligence provider responses.',
      columns: ['Provider / Source', 'Queried Value', 'Status', 'Provenance', 'Reputation', 'Summary'],
      rows: [
        ...investigation.providerResults.map((p) => [
          p.providerName,
          p.indicatorType === 'url' ? redactSensitiveQueryParams(p.queriedValue) : p.queriedValue,
          p.status,
          p.provenance,
          p.reputation,
          redactUrlsInText(p.summary),
        ]),
        ...relatedIndicators.map((ioc) => [
          `Sentinel IOC (${ioc.id})`,
          ioc.type === 'url' ? redactSensitiveQueryParams(ioc.value) : ioc.value,
          ioc.active ? 'active' : 'inactive',
          ioc.origin,
          ioc.reputation,
          redactUrlsInText(ioc.description),
        ]),
        ...relatedDetections.map((det) => [
          `Sentinel Detection (${det.id})`,
          det.ruleName,
          det.status,
          det.origin,
          det.severity,
          redactUrlsInText(det.title),
        ]),
        ...relatedEvents.slice(0, 6).map((evt) => [
          `Sentinel Event (${evt.id})`,
          `${evt.sourceIp} -> ${evt.destinationIp}`,
          evt.status,
          evt.origin,
          evt.severity,
          redactUrlsInText(evt.summary),
        ]),
      ],
    },
  ];

  const limitations = Array.from(
    new Set([
      ...(risk?.limitations ?? []),
      ...(risk?.missingEvidence ?? []),
      'Querytel Sentinel never executes submitted JavaScript, downloads binaries, or bypasses SSRF protections.',
      'AI-generated explanations (AI_GENERATED) never independently increase the numeric risk score.',
    ]),
  );

  return {
    reportType: 'security_audit',
    title: `Zero-Day Sandbox Investigation Report — ${investigation.id}`,
    subtitle: `Target: ${safeTargetUrl} | Inspection Mode: ${investigation.inspectionMode}`,
    generatedAt,
    generatedByAnalystId: analyst.id,
    generatedByAnalystName: analyst.name,
    reportingPeriod: 'all',
    appliedFilters: {
      origin: investigation.origin,
      search: investigation.id,
    },
    origin: investigation.origin,
    isSimulated: investigation.isSimulated,
    provenanceStatement,
    executiveSummary: `Investigation ${investigation.id} evaluated ${safeTargetUrl} under ${investigation.inspectionMode} policy. Verdict: ${verdict.toUpperCase()} (${score}/100 ${classification}, ${confidence}% confidence). ${risk?.verdictRationale ?? ''}`,
    keyMetrics,
    findings: findingsList,
    tables,
    limitations,
    recordCount:
      investigation.findings.length +
      investigation.evidence.length +
      investigation.providerResults.length,
  };
}
