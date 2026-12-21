import type {
  Analyst,
  AnalyticsTimeRange,
  AuditLog,
  DetectionAlert,
  DetectionRule,
  GeneratedReportPayload,
  Incident,
  Investigation,
  ReportGenerationRequest,
  ReportKeyMetric,
  ReportSectionTable,
  ReportType,
  RiskAssessment,
  SecurityEvent,
  ThreatIndicator,
} from '../../src/shared/types/security.ts';
import {
  computeCutoffMs,
  computeSecurityAnalytics,
  resolveDatasetAnchorMs,
} from '../analytics/analyticsService.ts';

export interface ReportBuilderInputs {
  request: ReportGenerationRequest;
  activeAnalyst: Analyst;
  events: SecurityEvent[];
  detections: DetectionAlert[];
  rules: DetectionRule[];
  incidents: Incident[];
  investigations: Investigation[];
  indicators: ThreatIndicator[];
  analysts: Analyst[];
  riskAssessments: RiskAssessment[];
  auditLogs: AuditLog[];
}

const REPORT_TITLES: Record<ReportType, { title: string; subtitle: string }> = {
  executive_security_summary: {
    title: 'Executive Security Summary Report',
    subtitle:
      'Cross-module operational overview across simulated events, rule detections, incidents, threat intelligence, and audit governance.',
  },
  security_events: {
    title: 'Security Events Telemetry Report',
    subtitle:
      'Detailed breakdown of simulated network, authentication, endpoint, exfiltration, and policy events.',
  },
  threat_detection: {
    title: 'Threat Detection & Rule Effectiveness Report',
    subtitle:
      'Rule-based detection trigger telemetry, severity distribution, incident escalation conversion, and rule performance.',
  },
  incident_investigation: {
    title: 'Incident Investigation & Response Report',
    subtitle:
      'Incident queue lifecycle metrics, analyst workload distribution, response workflow completion, and resolution timing.',
  },
  threat_intelligence: {
    title: 'Threat Intelligence & IOC Correlation Report',
    subtitle:
      'Indicator of Compromise corpus, reputation classification breakdown, provenance coverage, and active telemetry correlation.',
  },
  security_audit: {
    title: 'Security Audit & Governance Trail Report',
    subtitle:
      'Accountable analyst activity log, access enforcement outcomes, and system configuration audit records.',
  },
};

function matchesSearchText(fields: Array<string | undefined | null>, query?: string): boolean {
  if (!query || !query.trim()) return true;
  const needle = query.trim().toLowerCase();
  return fields.some((f) => (f ?? '').toLowerCase().includes(needle));
}

function buildProvenanceStatement(origin: GeneratedReportPayload['origin']): string {
  if (origin === 'EXTERNAL_THREAT_INTEL') {
    return 'Data Provenance Notice: Scope filtered to EXTERNAL_THREAT_INTEL records. External reputation feeds remain separate from simulated baseline telemetry.';
  }
  if (origin === 'LOCAL_TELEMETRY') {
    return 'Data Provenance Notice: Scope filtered to LOCAL_TELEMETRY records. Local agent/syslog adapters are not active in simulated mode.';
  }
  return 'Data Provenance Disclosure: This report is generated exclusively from SIMULATED Querytel Sentinel repository records for architectural demonstration. Events and incidents do not represent real-world organizational security attacks.';
}

export function formatReportFilterSummary(request: ReportGenerationRequest): string {
  const parts: string[] = [`Period: ${request.reportingPeriod ?? 'all'}`];
  if (request.origin) parts.push(`Origin: ${request.origin}`);
  if (request.severity) parts.push(`Severity: ${request.severity}`);
  if (request.outcome) parts.push(`Outcome: ${request.outcome}`);
  if (request.incidentStatus) parts.push(`Incident Status: ${request.incidentStatus}`);
  if (request.search) parts.push(`Search: "${request.search}"`);
  return parts.join(' | ');
}

export function buildGeneratedReport(input: ReportBuilderInputs): GeneratedReportPayload {
  const { request, activeAnalyst } = input;
  const reportingPeriod: AnalyticsTimeRange = request.reportingPeriod ?? 'all';
  const effectiveOrigin = request.origin ?? 'SIMULATED';
  const generatedAt = new Date().toISOString();

  const analytics = computeSecurityAnalytics({
    events: input.events,
    detections: input.detections,
    rules: input.rules,
    incidents: input.incidents,
    investigations: input.investigations,
    indicators: input.indicators,
    analysts: input.analysts,
    riskAssessments: input.riskAssessments,
    auditLogs: input.auditLogs,
    filters: {
      timeRange: reportingPeriod,
      severity: request.severity,
      origin: request.origin,
      incidentStatus: request.incidentStatus,
    },
  });

  const anchorMs = resolveDatasetAnchorMs([
    ...input.events.map((e) => e.timestamp),
    ...input.detections.map((d) => d.detectedAt),
    ...input.incidents.map((i) => i.updatedAt),
    ...input.indicators.map((i) => i.lastSeen),
    ...input.auditLogs.map((a) => a.timestamp),
  ]);
  const cutoffMs = computeCutoffMs(reportingPeriod, anchorMs);

  const filteredEvents = input.events.filter((e) => {
    if (cutoffMs !== null && Date.parse(e.timestamp) < cutoffMs) return false;
    if (request.origin && e.origin !== request.origin) return false;
    if (request.severity && e.severity !== request.severity) return false;
    if (
      !matchesSearchText(
        [e.id, e.sourceIp, e.destinationIp, e.host, e.eventType, e.summary, e.mitreTechnique],
        request.search,
      )
    ) {
      return false;
    }
    return true;
  });

  const filteredDetections = input.detections.filter((d) => {
    if (cutoffMs !== null && Date.parse(d.detectedAt) < cutoffMs) return false;
    if (request.origin && d.origin !== request.origin) return false;
    if (request.severity && d.severity !== request.severity) return false;
    if (
      !matchesSearchText(
        [
          d.id,
          d.ruleId,
          d.ruleName,
          d.title,
          ...d.sourceIps,
          ...d.affectedHosts,
          d.linkedIncidentId,
        ],
        request.search,
      )
    ) {
      return false;
    }
    return true;
  });

  const filteredIncidents = input.incidents.filter((i) => {
    if (cutoffMs !== null && Date.parse(i.updatedAt) < cutoffMs) return false;
    if (request.origin && i.origin !== request.origin) return false;
    if (request.severity && i.severity !== request.severity) return false;
    if (request.incidentStatus && i.status !== request.incidentStatus) return false;
    if (
      !matchesSearchText(
        [i.id, i.title, i.category, i.status, ...i.affectedAssets, ...i.affectedAccounts],
        request.search,
      )
    ) {
      return false;
    }
    return true;
  });

  const filteredIndicators = input.indicators.filter((i) => {
    if (cutoffMs !== null && Date.parse(i.lastSeen) < cutoffMs) return false;
    if (request.origin && i.origin !== request.origin) return false;
    if (request.severity && i.severity !== request.severity) return false;
    if (
      !matchesSearchText(
        [i.id, i.value, i.type, i.reputation, i.sourceFeed, i.description, ...i.tags],
        request.search,
      )
    ) {
      return false;
    }
    return true;
  });

  const filteredAudits = input.auditLogs.filter((a) => {
    if (cutoffMs !== null && Date.parse(a.timestamp) < cutoffMs) return false;
    if (request.origin && a.origin !== request.origin) return false;
    if (request.outcome && a.outcome !== request.outcome) return false;
    if (
      !matchesSearchText(
        [a.id, a.actorName, a.action, a.resourceType, a.resourceId, a.details],
        request.search,
      )
    ) {
      return false;
    }
    return true;
  });

  const analystNameMap = new Map(input.analysts.map((a) => [a.id, a.name]));
  const meta = REPORT_TITLES[request.reportType];

  const baseLimitations = [
    'All baseline security telemetry, alerts, incidents, IOC verdicts, and audit logs originate from Querytel Sentinel simulated repositories (SIMULATED).',
    'Local host/SIEM ingestion (LOCAL_TELEMETRY) is architecturally partitioned but inactive (0 records) in the simulated environment.',
    'Simulated incidents represent scenario exercises and must not be interpreted as live organizational compromises.',
  ];

  let executiveSummary = '';
  let keyMetrics: ReportKeyMetric[] = [];
  let findings: string[] = [];
  let tables: ReportSectionTable[] = [];
  let limitations: string[] = [...baseLimitations];
  let recordCount = 0;

  switch (request.reportType) {
    case 'executive_security_summary': {
      const topRule = analytics.detectionAnalytics.mostTriggeredRules[0];
      const topAsset = analytics.eventAnalytics.topTargetedAssets[0];
      executiveSummary =
        `Across the selected "${reportingPeriod}" reporting window, Querytel Sentinel processed ${analytics.eventAnalytics.totalEvents} simulated security events (${analytics.operationalOverview.blockedEventsCount} blocked), ` +
        `evaluated ${analytics.detectionAnalytics.totalDetections} rule-based detections across ${analytics.operationalOverview.enabledRulesCount}/${analytics.operationalOverview.totalRulesCount} active rules, ` +
        `and tracked ${analytics.incidentAnalytics.activeIncidents} active incident(s) (${analytics.incidentAnalytics.criticalAndHighActive} critical/high). ` +
        `${analytics.threatIntelAnalytics.maliciousCount} malicious and ${analytics.threatIntelAnalytics.suspiciousCount} suspicious indicators are tracked in the IOC corpus.`;

      keyMetrics = [
        {
          label: 'Events in Scope',
          value: String(analytics.eventAnalytics.totalEvents),
          tone: 'info',
        },
        {
          label: 'Total Detections',
          value: String(analytics.detectionAnalytics.totalDetections),
          tone: 'high',
        },
        {
          label: 'Active Incidents',
          value: String(analytics.incidentAnalytics.activeIncidents),
          tone: analytics.incidentAnalytics.criticalAndHighActive > 0 ? 'critical' : 'healthy',
        },
        {
          label: 'Malicious IOCs',
          value: String(analytics.threatIntelAnalytics.maliciousCount),
          tone: 'critical',
        },
        {
          label: 'Conversion Rate',
          value:
            analytics.detectionAnalytics.conversionRatePct !== null
              ? `${analytics.detectionAnalytics.conversionRatePct}%`
              : 'N/A',
          tone: 'info',
        },
        {
          label: 'Avg Resolution Time',
          value:
            analytics.incidentAnalytics.avgResolutionMinutes !== null
              ? `${analytics.incidentAnalytics.avgResolutionMinutes}m`
              : 'N/A',
          tone: 'neutral',
        },
      ];

      findings = [
        topRule
          ? `Highest-volume simulated rule: ${topRule.ruleName} (${topRule.ruleId}) triggered ${topRule.triggeredAlertsCount} detection(s) across ${topRule.matchedEventCount} matched event(s).`
          : 'No triggered detection rules matched the current filter selection.',
        topAsset
          ? `Most frequently targeted simulated asset: ${topAsset.asset} (${topAsset.count} events, ${topAsset.criticalAndHigh} critical/high, ${topAsset.blockedCount} blocked).`
          : 'No targeted assets appeared in the current event scope.',
        `Incident-to-dossier tracking records ${analytics.operationalOverview.investigationProgress.completedTasks}/${analytics.operationalOverview.investigationProgress.totalTasks} completed investigation tasks and ${analytics.operationalOverview.investigationProgress.completedWorkflowPhases}/${analytics.operationalOverview.investigationProgress.totalWorkflowPhases} workflow decisions.`,
        analytics.incidentAnalytics.resolutionTimeNote,
      ];

      tables = [
        {
          title: 'Active & Tracked Incidents Summary',
          description: 'Incidents matching reporting filters sorted by risk score and update time.',
          columns: ['Incident ID', 'Title', 'Severity', 'Status', 'Assignee', 'Linked Detections'],
          rows: filteredIncidents.map((inc) => [
            inc.id,
            inc.title,
            inc.severity.toUpperCase(),
            inc.status,
            analystNameMap.get(inc.assignedAnalystId) ?? inc.assignedAnalystId,
            String((inc.linkedDetectionIds ?? []).length),
          ]),
        },
        {
          title: 'Rule Effectiveness Snapshot',
          description: 'Top detection rules ordered by triggered alerts and matched simulated events.',
          columns: ['Rule ID', 'Rule Name', 'Enabled', 'Alerts', 'Matched Events', 'Linked Incidents'],
          rows: analytics.detectionAnalytics.ruleEffectiveness.map((r) => [
            r.ruleId,
            r.ruleName,
            r.enabled ? 'Enabled' : 'Disabled',
            String(r.triggeredAlertsCount),
            String(r.matchedEventCount),
            String(r.linkedIncidentsCount),
          ]),
        },
      ];
      limitations.push(
        'No composite security posture score is invented; operational figures reflect exact repository counts and ratios.',
      );
      recordCount =
        filteredEvents.length +
        filteredDetections.length +
        filteredIncidents.length +
        filteredIndicators.length;
      break;
    }

    case 'security_events': {
      const blockedCount = filteredEvents.filter((e) => e.disposition === 'blocked').length;
      const flaggedCount = filteredEvents.filter((e) => (e.disposition ?? 'flagged') === 'flagged').length;
      const allowedCount = filteredEvents.filter((e) => e.disposition === 'allowed').length;
      const critHigh = filteredEvents.filter(
        (e) => e.severity === 'critical' || e.severity === 'high',
      ).length;

      executiveSummary =
        `Analyzed ${filteredEvents.length} simulated security event(s) within the "${reportingPeriod}" window. ` +
        `Disposition breakdown: ${blockedCount} blocked, ${flaggedCount} flagged, and ${allowedCount} allowed. ` +
        `${critHigh} event(s) carry critical or high severity across simulated bastion, endpoint, directory, and gateway sensors.`;

      keyMetrics = [
        { label: 'Filtered Events', value: String(filteredEvents.length), tone: 'info' },
        { label: 'Critical & High', value: String(critHigh), tone: 'critical' },
        { label: 'Blocked', value: String(blockedCount), tone: 'high' },
        { label: 'Flagged', value: String(flaggedCount), tone: 'medium' },
        { label: 'Allowed', value: String(allowedCount), tone: 'healthy' },
      ];

      findings = [
        ...analytics.eventAnalytics.topSourceIps
          .slice(0, 3)
          .map(
            (s) =>
              `Source IP ${s.ip} generated ${s.count} simulated event(s) (${s.criticalAndHigh} critical/high).`,
          ),
        ...analytics.eventAnalytics.topTargetedAssets
          .slice(0, 2)
          .map(
            (a) =>
              `Simulated host ${a.asset} was targeted ${a.count} time(s) (${a.blockedCount} blocked).`,
          ),
      ];
      if (findings.length === 0) {
        findings = ['No simulated events matched the selected period and filter criteria.'];
      }

      tables = [
        {
          title: 'Simulated Security Event Records',
          description: 'Chronological filtered events from the simulated telemetry repository.',
          columns: [
            'Event ID',
            'Timestamp',
            'Severity',
            'Category',
            'Source -> Destination',
            'Host',
            'Disposition',
            'MITRE Technique',
          ],
          rows: [...filteredEvents]
            .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp))
            .map((evt) => [
              evt.id,
              evt.timestamp,
              evt.severity.toUpperCase(),
              evt.category,
              `${evt.sourceIp} -> ${evt.destinationIp}:${evt.destinationPort}`,
              evt.host,
              evt.disposition ?? 'flagged',
              evt.mitreTechnique,
            ]),
        },
      ];
      recordCount = filteredEvents.length;
      break;
    }

    case 'threat_detection': {
      const linkedCount = filteredDetections.filter((d) => Boolean(d.linkedIncidentId)).length;
      const conversion =
        filteredDetections.length > 0
          ? `${Math.round((linkedCount / filteredDetections.length) * 1000) / 10}%`
          : 'N/A';

      executiveSummary =
        `Rule-based SecurityDetectionEngine produced ${filteredDetections.length} detection alert(s) in scope across ${analytics.detectionAnalytics.ruleEffectiveness.length} evaluation rule(s). ` +
        `${linkedCount} detection(s) (${conversion}) are linked to incident investigations. ` +
        `${analytics.detectionAnalytics.falsePositiveNote}`;

      keyMetrics = [
        { label: 'Detections in Scope', value: String(filteredDetections.length), tone: 'high' },
        {
          label: 'Active Detections',
          value: String(filteredDetections.filter((d) => d.status !== 'resolved').length),
          tone: 'critical',
        },
        {
          label: 'Resolved Detections',
          value: String(filteredDetections.filter((d) => d.status === 'resolved').length),
          tone: 'healthy',
        },
        { label: 'Escalation Rate', value: conversion, tone: 'info' },
        {
          label: 'False Positives',
          value: String(analytics.detectionAnalytics.falsePositiveCount),
          tone: 'neutral',
        },
      ];

      findings = [
        ...analytics.detectionAnalytics.mostTriggeredRules
          .slice(0, 3)
          .map(
            (r) =>
              `Rule ${r.ruleId} (${r.ruleName}) produced ${r.triggeredAlertsCount} detection(s) matching ${r.matchedEventCount} simulated event(s).`,
          ),
        analytics.detectionAnalytics.falsePositiveNote,
      ];

      tables = [
        {
          title: 'Triggered Detection Alerts',
          description: 'Explainable rule-based alerts correlated from simulated event sequences.',
          columns: [
            'Detection ID',
            'Rule ID',
            'Severity',
            'Status',
            'Confidence',
            'Matched Events',
            'Linked Incident',
          ],
          rows: filteredDetections.map((d) => [
            d.id,
            d.ruleId,
            d.severity.toUpperCase(),
            d.status,
            `${d.confidence}%`,
            String(d.matchedEventCount),
            d.linkedIncidentId ?? 'Unlinked',
          ]),
        },
        {
          title: 'Detection Rule Effectiveness',
          description: 'Enabled status, matched events, and incident escalation counts per rule.',
          columns: ['Rule ID', 'Rule Name', 'Category', 'Enabled', 'Alerts', 'Matched Events'],
          rows: analytics.detectionAnalytics.ruleEffectiveness.map((r) => [
            r.ruleId,
            r.ruleName,
            r.detectionCategory,
            r.enabled ? 'Yes' : 'No',
            String(r.triggeredAlertsCount),
            String(r.matchedEventCount),
          ]),
        },
      ];
      limitations.push(analytics.detectionAnalytics.falsePositiveNote);
      recordCount = filteredDetections.length;
      break;
    }

    case 'incident_investigation': {
      const activeCount = filteredIncidents.filter(
        (i) => i.status !== 'resolved' && i.status !== 'closed',
      ).length;
      const resolvedCount = filteredIncidents.filter(
        (i) => i.status === 'resolved' || i.status === 'closed',
      ).length;

      executiveSummary =
        `Tracked ${filteredIncidents.length} simulated security incident(s) in scope: ${activeCount} active and ${resolvedCount} resolved/closed. ` +
        `${analytics.incidentAnalytics.resolutionTimeNote}`;

      keyMetrics = [
        { label: 'Incidents in Scope', value: String(filteredIncidents.length), tone: 'info' },
        { label: 'Active Queue', value: String(activeCount), tone: 'high' },
        { label: 'Resolved / Closed', value: String(resolvedCount), tone: 'healthy' },
        {
          label: 'Avg Resolution Time',
          value:
            analytics.incidentAnalytics.avgResolutionMinutes !== null
              ? `${analytics.incidentAnalytics.avgResolutionMinutes}m`
              : 'N/A',
          tone: 'neutral',
        },
        {
          label: 'Completed Tasks',
          value: `${analytics.operationalOverview.investigationProgress.completedTasks}/${analytics.operationalOverview.investigationProgress.totalTasks}`,
          tone: 'info',
        },
      ];

      findings = [
        analytics.incidentAnalytics.resolutionTimeNote,
        ...analytics.incidentAnalytics.workloadByAnalyst
          .filter((a) => a.totalCount > 0)
          .map(
            (a) =>
              `${a.analystName} holds ${a.activeCount} active and ${a.resolvedCount} resolved simulated incident(s) (${a.criticalAndHighActive} critical/high active).`,
          ),
      ];

      tables = [
        {
          title: 'Incident Lifecycle & Ownership Table',
          description: 'Filtered incident records with SLA remaining, risk score, and investigation progress.',
          columns: [
            'Incident ID',
            'Title',
            'Severity',
            'Priority',
            'Status',
            'Assignee',
            'Risk Score',
            'Created At',
            'Resolved/Closed At',
          ],
          rows: filteredIncidents.map((inc) => [
            inc.id,
            inc.title,
            inc.severity.toUpperCase(),
            inc.priority.toUpperCase(),
            inc.status,
            analystNameMap.get(inc.assignedAnalystId) ?? inc.assignedAnalystId,
            String(inc.riskScore),
            inc.createdAt,
            inc.resolvedAt ?? inc.closedAt ?? 'Open / Active',
          ]),
        },
        {
          title: 'Analyst Incident Workload',
          description: 'Active and resolved incident counts partitioned per SOC analyst.',
          columns: ['Analyst', 'Role', 'Active', 'Critical/High Active', 'Resolved', 'Total'],
          rows: analytics.incidentAnalytics.workloadByAnalyst.map((w) => [
            w.analystName,
            w.role,
            String(w.activeCount),
            String(w.criticalAndHighActive),
            String(w.resolvedCount),
            String(w.totalCount),
          ]),
        },
      ];
      limitations.push(analytics.incidentAnalytics.resolutionTimeNote);
      recordCount = filteredIncidents.length;
      break;
    }

    case 'threat_intelligence': {
      const malicious = filteredIndicators.filter((i) => i.reputation === 'malicious').length;
      const suspicious = filteredIndicators.filter((i) => i.reputation === 'suspicious').length;
      const clean = filteredIndicators.filter((i) => i.reputation === 'clean').length;
      const unknown = filteredIndicators.filter((i) => i.reputation === 'unknown').length;

      executiveSummary =
        `Evaluated ${filteredIndicators.length} threat indicator(s) within scope: ${malicious} malicious, ${suspicious} suspicious, ${clean} clean, and ${unknown} unknown. ` +
        `${analytics.threatIntelAnalytics.linkedToIncidentsCount} indicator(s) correlate directly to incidents and ${analytics.threatIntelAnalytics.linkedToDetectionsCount} to active detections.`;

      keyMetrics = [
        { label: 'Indicators in Scope', value: String(filteredIndicators.length), tone: 'info' },
        { label: 'Malicious', value: String(malicious), tone: 'critical' },
        { label: 'Suspicious', value: String(suspicious), tone: 'high' },
        { label: 'Clean', value: String(clean), tone: 'healthy' },
        { label: 'Unknown', value: String(unknown), tone: 'neutral' },
        {
          label: 'Linked to Incidents',
          value: String(analytics.threatIntelAnalytics.linkedToIncidentsCount),
          tone: 'info',
        },
      ];

      findings = [
        `Simulated vs external intelligence coverage: ${analytics.threatIntelAnalytics.coverageByOrigin.map((c) => `${c.label}: ${c.count}`).join('; ')}.`,
        `Reviewed IOC verification coverage: ${filteredIndicators.filter((i) => i.reviewed).length}/${filteredIndicators.length} indicators marked analyst-reviewed.`,
      ];

      tables = [
        {
          title: 'Threat Indicator (IOC) Register',
          description: 'Filtered IOC inventory with origin provenance, reputation score, and review status.',
          columns: [
            'IOC ID',
            'Type',
            'Value',
            'Reputation',
            'Score',
            'Severity',
            'Origin',
            'Source Feed',
            'Reviewed',
          ],
          rows: filteredIndicators.map((ioc) => [
            ioc.id,
            ioc.type,
            ioc.value,
            ioc.reputation,
            ioc.reputationScore !== null ? String(ioc.reputationScore) : 'Unknown',
            ioc.severity.toUpperCase(),
            ioc.origin,
            ioc.sourceFeed,
            ioc.reviewed ? 'Yes' : 'No',
          ]),
        },
      ];
      limitations.push(
        'External threat intel providers (VirusTotal, AbuseIPDB, URLhaus, AlienVault OTX) only return live enrichment when configured with server-side API keys; no fabricated external verdicts are injected.',
      );
      recordCount = filteredIndicators.length;
      break;
    }

    case 'security_audit': {
      const successCount = filteredAudits.filter((a) => a.outcome === 'success').length;
      const deniedCount = filteredAudits.filter((a) => a.outcome === 'denied').length;
      const errorCount = filteredAudits.filter((a) => a.outcome === 'error').length;

      executiveSummary =
        `Captured ${filteredAudits.length} append-only audit trail entry/entries within scope: ${successCount} succeeded, ${deniedCount} denied by access enforcement, and ${errorCount} error outcomes. ` +
        `Historical audit records are strictly immutable to preserve compliance integrity.`;

      keyMetrics = [
        { label: 'Audit Records', value: String(filteredAudits.length), tone: 'info' },
        { label: 'Success', value: String(successCount), tone: 'healthy' },
        { label: 'Denied', value: String(deniedCount), tone: 'high' },
        { label: 'Errors', value: String(errorCount), tone: 'critical' },
      ];

      findings = [
        deniedCount > 0
          ? `${deniedCount} policy-denied audit event(s) recorded (including enforced authorization or export safeguards).`
          : 'Zero policy-denied audit entries occurred in the current filter slice.',
        `Unique actors observed in filtered audit trail: ${new Set(filteredAudits.map((a) => a.actorName)).size}.`,
      ];

      tables = [
        {
          title: 'Immutable Audit Trail Extract',
          description: 'Timestamped SOC operator and platform control actions.',
          columns: [
            'Audit ID',
            'Timestamp',
            'Actor',
            'Action',
            'Resource Type',
            'Resource ID',
            'Outcome',
            'Origin',
            'Details',
          ],
          rows: filteredAudits.map((a) => [
            a.id,
            a.timestamp,
            a.actorName,
            a.action,
            a.resourceType,
            a.resourceId,
            a.outcome,
            a.origin,
            a.details,
          ]),
        },
      ];
      recordCount = filteredAudits.length;
      break;
    }
  }

  return {
    reportType: request.reportType,
    title: meta.title,
    subtitle: meta.subtitle,
    generatedAt,
    generatedByAnalystId: activeAnalyst.id,
    generatedByAnalystName: activeAnalyst.name,
    reportingPeriod,
    appliedFilters: {
      reportingPeriod,
      severity: request.severity,
      origin: request.origin,
      outcome: request.outcome,
      incidentStatus: request.incidentStatus,
      search: request.search,
    },
    origin: effectiveOrigin,
    isSimulated: effectiveOrigin === 'SIMULATED',
    provenanceStatement: buildProvenanceStatement(effectiveOrigin),
    executiveSummary,
    keyMetrics,
    findings,
    tables,
    limitations,
    recordCount,
  };
}
