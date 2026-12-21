import type {
  Analyst,
  AnalyticsFilterParams,
  AnalyticsTimeRange,
  AuditLog,
  DataOrigin,
  DetectionAlert,
  DetectionCategory,
  DetectionRule,
  Incident,
  IncidentCategory,
  IncidentStatus,
  Investigation,
  OriginBreakdown,
  RiskAssessment,
  SecurityAnalyticsPayload,
  SecurityEvent,
  SeverityLevel,
  ThreatIndicator,
  ThreatIndicatorType,
  ThreatReputation,
} from '../../src/shared/types/security.ts';

const SEVERITY_ORDER: SeverityLevel[] = ['critical', 'high', 'medium', 'low', 'info'];
const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

const ALL_EVENT_CATEGORIES: SecurityEvent['category'][] = [
  'authentication',
  'network_anomaly',
  'endpoint_execution',
  'data_exfiltration',
  'policy_violation',
];

const ALL_DETECTION_CATEGORIES: DetectionCategory[] = [
  'brute_force_auth',
  'repeated_failed_logins',
  'suspicious_login_pattern',
  'unusual_network_traffic',
  'port_scanning',
  'suspicious_outbound',
  'malware_indicators',
  'firewall_denied_activity',
  'repeated_suspicious_destinations',
  'multi_event_attack_sequence',
];

const ALL_INCIDENT_STATUSES: IncidentStatus[] = [
  'new',
  'open',
  'investigating',
  'containment',
  'eradication',
  'recovery',
  'resolved',
  'closed',
];

const ALL_INCIDENT_CATEGORIES: IncidentCategory[] = [
  'intrusion_lateral_movement',
  'data_exfiltration',
  'credential_attack',
  'malware_execution',
  'reconnaissance_scanning',
  'policy_anomaly',
  'multi_stage_attack',
];

const TIME_RANGE_HOURS: Record<Exclude<AnalyticsTimeRange, 'all'>, number> = {
  '6h': 6,
  '24h': 24,
  '7d': 24 * 7,
  '30d': 24 * 30,
};

export interface AnalyticsSourceInputs {
  events: SecurityEvent[];
  detections: DetectionAlert[];
  rules: DetectionRule[];
  incidents: Incident[];
  investigations: Investigation[];
  indicators: ThreatIndicator[];
  analysts: Analyst[];
  riskAssessments: RiskAssessment[];
  auditLogs: AuditLog[];
  filters?: AnalyticsFilterParams;
}

export function resolveDatasetAnchorMs(timestamps: string[]): number {
  let maxMs = 0;
  for (const ts of timestamps) {
    const parsed = Date.parse(ts);
    if (Number.isFinite(parsed) && parsed > maxMs) {
      maxMs = parsed;
    }
  }
  return maxMs > 0 ? maxMs : Date.now();
}

export function computeCutoffMs(
  timeRange: AnalyticsTimeRange | undefined,
  anchorMs: number,
): number | null {
  if (!timeRange || timeRange === 'all') {
    return null;
  }
  return anchorMs - TIME_RANGE_HOURS[timeRange] * 60 * 60 * 1000;
}

function formatTrendWindow(isoTimestamp: string, timeRange: AnalyticsTimeRange): string {
  if (timeRange === '7d' || timeRange === '30d' || timeRange === 'all') {
    return isoTimestamp.slice(5, 10); // MM-DD
  }
  return `${isoTimestamp.slice(5, 10)} ${isoTimestamp.slice(11, 13)}:00`;
}

function formatHourlyLegacyWindow(isoTimestamp: string): string {
  return `${isoTimestamp.slice(11, 13)}:00`;
}

export function computeSecurityAnalytics(
  input: AnalyticsSourceInputs,
): SecurityAnalyticsPayload {
  const filters = input.filters ?? {};
  const timeRange: AnalyticsTimeRange = filters.timeRange ?? 'all';

  const anchorMs = resolveDatasetAnchorMs([
    ...input.events.map((e) => e.timestamp),
    ...input.detections.map((d) => d.detectedAt),
    ...input.incidents.map((i) => i.updatedAt),
    ...input.indicators.map((i) => i.lastSeen),
    ...input.auditLogs.map((a) => a.timestamp),
  ]);
  const anchorTimestamp = new Date(anchorMs).toISOString();
  const cutoffMs = computeCutoffMs(timeRange, anchorMs);

  // Filter Events
  const filteredEvents = input.events.filter((evt) => {
    if (cutoffMs !== null && Date.parse(evt.timestamp) < cutoffMs) return false;
    if (filters.origin && evt.origin !== filters.origin) return false;
    if (filters.severity && evt.severity !== filters.severity) return false;
    if (filters.eventCategory && evt.category !== filters.eventCategory) return false;
    return true;
  });

  // Filter Detections
  const filteredDetections = input.detections.filter((det) => {
    if (cutoffMs !== null && Date.parse(det.detectedAt) < cutoffMs) return false;
    if (filters.origin && det.origin !== filters.origin) return false;
    if (filters.severity && det.severity !== filters.severity) return false;
    if (filters.detectionCategory && det.detectionCategory !== filters.detectionCategory) {
      return false;
    }
    if (filters.eventCategory) {
      const rule = input.rules.find((r) => r.id === det.ruleId);
      if (rule && rule.category !== filters.eventCategory) return false;
    }
    return true;
  });

  // Filter Incidents
  const filteredIncidents = input.incidents.filter((inc) => {
    if (cutoffMs !== null && Date.parse(inc.updatedAt) < cutoffMs) return false;
    if (filters.origin && inc.origin !== filters.origin) return false;
    if (filters.severity && inc.severity !== filters.severity) return false;
    if (filters.incidentStatus && inc.status !== filters.incidentStatus) return false;
    return true;
  });

  // Filter Indicators
  const filteredIndicators = input.indicators.filter((ioc) => {
    if (cutoffMs !== null && Date.parse(ioc.lastSeen) < cutoffMs) return false;
    if (filters.origin && ioc.origin !== filters.origin) return false;
    if (filters.severity && ioc.severity !== filters.severity) return false;
    return true;
  });

  // Filter Rules in scope (only origin/category if specified; enabled/matched counts use filtered events/detections)
  const scopedRules = input.rules.filter((rule) => {
    if (filters.origin && rule.origin !== filters.origin) return false;
    if (filters.eventCategory && rule.category !== filters.eventCategory) return false;
    if (filters.detectionCategory && rule.detectionCategory !== filters.detectionCategory) {
      return false;
    }
    return true;
  });

  // Data provenance partition counts across filtered datasets
  const origins: DataOrigin[] = ['SIMULATED', 'LOCAL_TELEMETRY', 'EXTERNAL_THREAT_INTEL'];
  const originDescriptions: Record<DataOrigin, { label: string; description: string }> = {
    SIMULATED: {
      label: 'Simulated Corpus',
      description: 'Deterministic simulated SOC events, detections, incidents, IOCs, and audits.',
    },
    PUBLIC_DATASET: {
      label: 'Public Security Dataset',
      description: 'Imported historical public security logs with explicit attribution (not live monitoring).',
    },
    LOCAL_TELEMETRY: {
      label: 'Local Telemetry',
      description: 'Reserved repository partition for live endpoint, syslog, or SIEM ingestion.',
    },
    EXTERNAL_THREAT_INTEL: {
      label: 'External Threat Intel',
      description: 'Live external enrichment evidence retrieved from configured IOC providers.',
    },
    AI_GENERATED: {
      label: 'AI-Assisted Synthesis',
      description: 'Server-side Gemini reasoning grounded in collected investigation evidence.',
    },
  };

  const countByOrigin = (origin: DataOrigin): number => {
    const evtCount = filteredEvents.filter((e) => e.origin === origin).length;
    const detCount = filteredDetections.filter((d) => d.origin === origin).length;
    const incCount = filteredIncidents.filter((i) => i.origin === origin).length;
    const iocCount = filteredIndicators.filter((i) => i.origin === origin).length;
    const extEvidenceCount = filteredIndicators.reduce(
      (sum, i) => sum + i.sourceEvidence.filter((src) => src.origin === origin).length,
      0,
    );
    const auditCount = input.auditLogs.filter((a) => a.origin === origin).length;
    return origin === 'EXTERNAL_THREAT_INTEL'
      ? iocCount + extEvidenceCount + auditCount
      : evtCount + detCount + incCount + iocCount + auditCount;
  };

  const dataProvenanceBreakdown: OriginBreakdown[] = origins.map((origin) => {
    const recordCount = countByOrigin(origin);
    return {
      origin,
      label: originDescriptions[origin].label,
      description: originDescriptions[origin].description,
      recordCount,
      active: recordCount > 0,
    };
  });

  // Legacy-compatible hourly buckets + general events over time
  const sortedEvents = [...filteredEvents].sort(
    (a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp),
  );

  const legacyHourBuckets = new Map<
    string,
    { window: string; critical: number; high: number; medium: number; low: number }
  >();
  const eventsOverTimeMap = new Map<
    string,
    {
      window: string;
      critical: number;
      high: number;
      medium: number;
      low: number;
      info: number;
      total: number;
    }
  >();

  for (const event of sortedEvents) {
    const legacyLabel = formatHourlyLegacyWindow(event.timestamp);
    const legacyBucket = legacyHourBuckets.get(legacyLabel) ?? {
      window: legacyLabel,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
    };
    if (event.severity === 'critical') legacyBucket.critical += 1;
    else if (event.severity === 'high') legacyBucket.high += 1;
    else if (event.severity === 'medium') legacyBucket.medium += 1;
    else legacyBucket.low += 1;
    legacyHourBuckets.set(legacyLabel, legacyBucket);

    const trendLabel = formatTrendWindow(event.timestamp, timeRange);
    const trendBucket = eventsOverTimeMap.get(trendLabel) ?? {
      window: trendLabel,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      info: 0,
      total: 0,
    };
    if (event.severity === 'critical') trendBucket.critical += 1;
    else if (event.severity === 'high') trendBucket.high += 1;
    else if (event.severity === 'medium') trendBucket.medium += 1;
    else if (event.severity === 'low') trendBucket.low += 1;
    else trendBucket.info += 1;
    trendBucket.total += 1;
    eventsOverTimeMap.set(trendLabel, trendBucket);
  }

  // Event severity & category breakdown
  const eventsBySeverity = SEVERITY_ORDER.map((severity) => ({
    severity,
    count: filteredEvents.filter((e) => e.severity === severity).length,
  }));

  const eventsByCategory = ALL_EVENT_CATEGORIES.map((category) => ({
    category,
    count: filteredEvents.filter((e) => e.category === category).length,
  }));

  const legacyCategoryDistribution = eventsByCategory
    .filter((entry) => entry.count > 0 || !filters.eventCategory)
    .map((entry) => ({
      category: entry.category.replace('_', ' '),
      count: entry.count,
    }));

  const dispositions: Array<'allowed' | 'blocked' | 'flagged'> = [
    'allowed',
    'blocked',
    'flagged',
  ];
  const dispositionBreakdown = dispositions.map((disposition) => ({
    disposition,
    count: filteredEvents.filter((e) => (e.disposition ?? 'flagged') === disposition).length,
  }));

  // Source IPs, Destination IPs, Pairs, Targeted Assets
  const sourceIpMap = new Map<string, { ip: string; count: number; criticalAndHigh: number }>();
  const destIpMap = new Map<string, { ip: string; count: number; criticalAndHigh: number }>();
  const pairMap = new Map<
    string,
    {
      sourceIp: string;
      destinationIp: string;
      protocol: SecurityEvent['protocol'];
      count: number;
      maxSeverity: SeverityLevel;
    }
  >();
  const assetMap = new Map<
    string,
    { asset: string; count: number; criticalAndHigh: number; blockedCount: number }
  >();

  for (const evt of filteredEvents) {
    const isCritOrHigh = evt.severity === 'critical' || evt.severity === 'high';

    const srcEntry = sourceIpMap.get(evt.sourceIp) ?? {
      ip: evt.sourceIp,
      count: 0,
      criticalAndHigh: 0,
    };
    srcEntry.count += 1;
    if (isCritOrHigh) srcEntry.criticalAndHigh += 1;
    sourceIpMap.set(evt.sourceIp, srcEntry);

    const dstEntry = destIpMap.get(evt.destinationIp) ?? {
      ip: evt.destinationIp,
      count: 0,
      criticalAndHigh: 0,
    };
    dstEntry.count += 1;
    if (isCritOrHigh) dstEntry.criticalAndHigh += 1;
    destIpMap.set(evt.destinationIp, dstEntry);

    const pairKey = `${evt.sourceIp}->${evt.destinationIp}:${evt.protocol}`;
    const pairEntry = pairMap.get(pairKey) ?? {
      sourceIp: evt.sourceIp,
      destinationIp: evt.destinationIp,
      protocol: evt.protocol,
      count: 0,
      maxSeverity: evt.severity,
    };
    pairEntry.count += 1;
    if (SEVERITY_RANK[evt.severity] > SEVERITY_RANK[pairEntry.maxSeverity]) {
      pairEntry.maxSeverity = evt.severity;
    }
    pairMap.set(pairKey, pairEntry);

    const assetName = evt.host || evt.destinationIp;
    const assetEntry = assetMap.get(assetName) ?? {
      asset: assetName,
      count: 0,
      criticalAndHigh: 0,
      blockedCount: 0,
    };
    assetEntry.count += 1;
    if (isCritOrHigh) assetEntry.criticalAndHigh += 1;
    if (evt.disposition === 'blocked') assetEntry.blockedCount += 1;
    assetMap.set(assetName, assetEntry);
  }

  const topSourceIps = Array.from(sourceIpMap.values())
    .sort((a, b) => b.count - a.count || b.criticalAndHigh - a.criticalAndHigh)
    .slice(0, 6);
  const topDestinationIps = Array.from(destIpMap.values())
    .sort((a, b) => b.count - a.count || b.criticalAndHigh - a.criticalAndHigh)
    .slice(0, 6);
  const topSourceDestinationPairs = Array.from(pairMap.values())
    .sort((a, b) => b.count - a.count || SEVERITY_RANK[b.maxSeverity] - SEVERITY_RANK[a.maxSeverity])
    .slice(0, 6);
  const topTargetedAssets = Array.from(assetMap.values())
    .sort((a, b) => b.count - a.count || b.criticalAndHigh - a.criticalAndHigh)
    .slice(0, 6);

  // Detection Analytics
  const detectionsBySeverity = SEVERITY_ORDER.filter((s) => s !== 'info').map((severity) => ({
    severity,
    count: filteredDetections.filter((d) => d.severity === severity).length,
  }));
  const detectionsByCategory = ALL_DETECTION_CATEGORIES.map((category) => ({
    category,
    count: filteredDetections.filter((d) => d.detectionCategory === category).length,
  }));

  const detTrendMap = new Map<
    string,
    { window: string; critical: number; high: number; medium: number; low: number; total: number }
  >();
  const sortedDetections = [...filteredDetections].sort(
    (a, b) => Date.parse(a.detectedAt) - Date.parse(b.detectedAt),
  );
  for (const det of sortedDetections) {
    const label = formatTrendWindow(det.detectedAt, timeRange);
    const bucket = detTrendMap.get(label) ?? {
      window: label,
      critical: 0,
      high: 0,
      medium: 0,
      low: 0,
      total: 0,
    };
    if (det.severity === 'critical') bucket.critical += 1;
    else if (det.severity === 'high') bucket.high += 1;
    else if (det.severity === 'medium') bucket.medium += 1;
    else bucket.low += 1;
    bucket.total += 1;
    detTrendMap.set(label, bucket);
  }

  const activeDetections = filteredDetections.filter((d) => d.status !== 'resolved').length;
  const resolvedDetections = filteredDetections.filter((d) => d.status === 'resolved').length;

  const ruleEffectiveness = scopedRules
    .map((rule) => {
      const ruleAlerts = filteredDetections.filter((d) => d.ruleId === rule.id);
      const uniqueEvents = new Set(ruleAlerts.flatMap((a) => a.associatedEventIds));
      const linkedIncidents = new Set(
        ruleAlerts.map((a) => a.linkedIncidentId).filter((id): id is string => Boolean(id)),
      );
      const iocMatchedCount = ruleAlerts.filter((a) => a.relatedIndicatorIds.length > 0).length;
      return {
        ruleId: rule.id,
        ruleName: rule.name,
        detectionCategory: rule.detectionCategory,
        severity: rule.severity,
        enabled: rule.enabled,
        triggeredAlertsCount: ruleAlerts.length,
        matchedEventCount:
          ruleAlerts.length > 0 ? uniqueEvents.size : rule.matchedEventCount,
        linkedIncidentsCount: linkedIncidents.size,
        iocMatchedCount,
      };
    })
    .sort(
      (a, b) =>
        b.triggeredAlertsCount - a.triggeredAlertsCount ||
        b.matchedEventCount - a.matchedEventCount,
    );

  const mostTriggeredRules = ruleEffectiveness
    .filter((r) => r.triggeredAlertsCount > 0)
    .slice(0, 6)
    .map((r) => ({
      ruleId: r.ruleId,
      ruleName: r.ruleName,
      severity: r.severity,
      triggeredAlertsCount: r.triggeredAlertsCount,
      matchedEventCount: r.matchedEventCount,
    }));

  const linkedDetectionsCount = filteredDetections.filter((d) => Boolean(d.linkedIncidentId)).length;
  const conversionRatePct =
    filteredDetections.length > 0
      ? Math.round((linkedDetectionsCount / filteredDetections.length) * 1000) / 10
      : null;

  const linkedIncidentIdSet = new Set(
    filteredDetections
      .map((d) => d.linkedIncidentId)
      .filter((id): id is string => Boolean(id)),
  );

  // Incident Analytics
  const incidentsBySeverity = SEVERITY_ORDER.filter((s) => s !== 'info').map((severity) => ({
    severity,
    count: filteredIncidents.filter((i) => i.severity === severity).length,
  }));
  const incidentsByStatus = ALL_INCIDENT_STATUSES.map((status) => ({
    status,
    count: filteredIncidents.filter((i) => i.status === status).length,
  }));
  const incidentsByCategory = ALL_INCIDENT_CATEGORIES.map((category) => ({
    category,
    count: filteredIncidents.filter((i) => i.category === category).length,
  }));

  const incTrendMap = new Map<string, { window: string; total: number; criticalAndHigh: number }>();
  const sortedIncidents = [...filteredIncidents].sort(
    (a, b) => Date.parse(a.createdAt) - Date.parse(b.createdAt),
  );
  for (const inc of sortedIncidents) {
    const label = formatTrendWindow(inc.createdAt, timeRange);
    const bucket = incTrendMap.get(label) ?? { window: label, total: 0, criticalAndHigh: 0 };
    bucket.total += 1;
    if (inc.severity === 'critical' || inc.severity === 'high') {
      bucket.criticalAndHigh += 1;
    }
    incTrendMap.set(label, bucket);
  }

  // Strictly calculate average resolution time ONLY from resolved/closed incidents with valid timestamps
  const resolutionDurationsMinutes: number[] = [];
  for (const inc of filteredIncidents) {
    if (inc.status !== 'resolved' && inc.status !== 'closed') continue;
    const endIso = inc.resolvedAt ?? inc.closedAt;
    if (!endIso) continue;
    const startMs = Date.parse(inc.createdAt);
    const endMs = Date.parse(endIso);
    if (Number.isFinite(startMs) && Number.isFinite(endMs) && endMs >= startMs) {
      resolutionDurationsMinutes.push((endMs - startMs) / (1000 * 60));
    }
  }
  const avgResolutionMinutes =
    resolutionDurationsMinutes.length > 0
      ? Math.round(
          (resolutionDurationsMinutes.reduce((acc, m) => acc + m, 0) /
            resolutionDurationsMinutes.length) *
            10,
        ) / 10
      : null;

  const resolutionTimeNote =
    avgResolutionMinutes !== null
      ? `Calculated strictly across ${resolutionDurationsMinutes.length} resolved/closed incident(s) with valid createdAt and resolvedAt/closedAt timestamps.`
      : 'Unavailable (N/A): zero resolved or closed incidents in the current filter scope possess valid resolution timestamps.';

  const workloadByAnalyst = input.analysts
    .map((analyst) => {
      const owned = filteredIncidents.filter((i) => i.assignedAnalystId === analyst.id);
      const activeCount = owned.filter(
        (i) => i.status !== 'resolved' && i.status !== 'closed',
      ).length;
      const resolvedCount = owned.filter(
        (i) => i.status === 'resolved' || i.status === 'closed',
      ).length;
      const criticalAndHighActive = owned.filter(
        (i) =>
          (i.severity === 'critical' || i.severity === 'high') &&
          i.status !== 'resolved' &&
          i.status !== 'closed',
      ).length;
      return {
        analystId: analyst.id,
        analystName: analyst.name,
        role: analyst.role,
        activeCount,
        resolvedCount,
        totalCount: owned.length,
        criticalAndHighActive,
      };
    })
    .sort((a, b) => b.activeCount - a.activeCount || b.totalCount - a.totalCount);

  const activeIncidentsCount = filteredIncidents.filter(
    (i) => i.status !== 'resolved' && i.status !== 'closed',
  ).length;
  const criticalAndHighActiveIncidents = filteredIncidents.filter(
    (i) =>
      (i.severity === 'critical' || i.severity === 'high') &&
      i.status !== 'resolved' &&
      i.status !== 'closed',
  ).length;
  const resolvedAndClosedCount = filteredIncidents.filter(
    (i) => i.status === 'resolved' || i.status === 'closed',
  ).length;

  // Threat Intelligence Analytics
  const reputations: ThreatReputation[] = ['malicious', 'suspicious', 'clean', 'unknown'];
  const iocByReputation = reputations.map((reputation) => ({
    reputation,
    count: filteredIndicators.filter((i) => i.reputation === reputation).length,
  }));

  const iocTypeOrder: ThreatIndicatorType[] = [
    'ipv4',
    'ipv6',
    'domain',
    'url',
    'hash_md5',
    'hash_sha1',
    'hash_sha256',
    'cve',
  ];
  const iocByType = iocTypeOrder
    .map((type) => ({
      type,
      count: filteredIndicators.filter((i) => i.type === type).length,
    }))
    .filter((entry) => entry.count > 0);

  const sourceCountMap = new Map<string, { source: string; count: number; origin: DataOrigin }>();
  for (const ioc of filteredIndicators) {
    const existing = sourceCountMap.get(ioc.sourceFeed) ?? {
      source: ioc.sourceFeed,
      count: 0,
      origin: ioc.origin,
    };
    existing.count += 1;
    sourceCountMap.set(ioc.sourceFeed, existing);
  }
  const iocBySource = Array.from(sourceCountMap.values()).sort((a, b) => b.count - a.count);

  const recent48hCutoffMs = anchorMs - 48 * 60 * 60 * 1000;
  const recentlyDiscoveredCount = filteredIndicators.filter(
    (ioc) => Date.parse(ioc.firstSeen) >= recent48hCutoffMs || Date.parse(ioc.lastSeen) >= recent48hCutoffMs,
  ).length;

  const incidentLinkedIndicatorIds = new Set(
    filteredIncidents.flatMap((inc) => inc.indicatorIds),
  );
  const activeIncidentIndicatorIds = new Set(
    filteredIncidents
      .filter((inc) => inc.status !== 'resolved' && inc.status !== 'closed')
      .flatMap((inc) => inc.indicatorIds),
  );
  const detectionLinkedIndicatorIds = new Set(
    filteredDetections.flatMap((det) => det.relatedIndicatorIds),
  );

  const linkedToIncidentsCount = filteredIndicators.filter((ioc) =>
    incidentLinkedIndicatorIds.has(ioc.id),
  ).length;
  const linkedToActiveIncidentsCount = filteredIndicators.filter((ioc) =>
    activeIncidentIndicatorIds.has(ioc.id),
  ).length;
  const linkedToDetectionsCount = filteredIndicators.filter((ioc) =>
    detectionLinkedIndicatorIds.has(ioc.id),
  ).length;

  const externalIntelIndicatorCount = filteredIndicators.filter(
    (i) =>
      i.origin === 'EXTERNAL_THREAT_INTEL' ||
      i.sourceEvidence.some((e) => e.origin === 'EXTERNAL_THREAT_INTEL'),
  ).length;

  const coverageByOrigin: Array<{ origin: DataOrigin; label: string; count: number }> = [
    {
      origin: 'SIMULATED',
      label: 'Simulated Corpus',
      count: filteredIndicators.filter((i) => i.origin === 'SIMULATED').length,
    },
    {
      origin: 'EXTERNAL_THREAT_INTEL',
      label: 'External Provider Enriched',
      count: externalIntelIndicatorCount,
    },
    {
      origin: 'LOCAL_TELEMETRY',
      label: 'Local Telemetry Derived',
      count: filteredIndicators.filter((i) => i.origin === 'LOCAL_TELEMETRY').length,
    },
  ];

  // Investigation Progress across filtered incidents
  const scopedIncidentIds = new Set(filteredIncidents.map((i) => i.id));
  const scopedInvestigations = input.investigations.filter((inv) =>
    scopedIncidentIds.has(inv.incidentId),
  );
  const totalNotes = scopedInvestigations.reduce((sum, inv) => sum + inv.notes.length, 0);
  const totalTasks = scopedInvestigations.reduce((sum, inv) => sum + inv.tasks.length, 0);
  const completedTasks = scopedInvestigations.reduce(
    (sum, inv) => sum + inv.tasks.filter((t) => t.status === 'completed').length,
    0,
  );
  const totalWorkflowPhases = scopedInvestigations.reduce(
    (sum, inv) => sum + inv.responseWorkflow.length,
    0,
  );
  const completedWorkflowPhases = scopedInvestigations.reduce(
    (sum, inv) =>
      sum +
      inv.responseWorkflow.filter(
        (w) => w.decisionStatus === 'completed' || w.decisionStatus === 'recorded',
      ).length,
    0,
  );

  const blockedEventsCount = filteredEvents.filter((e) => e.disposition === 'blocked').length;

  return {
    origin: filters.origin ?? 'SIMULATED',
    isSimulated: (filters.origin ?? 'SIMULATED') === 'SIMULATED',
    appliedFilters: {
      timeRange,
      severity: filters.severity,
      eventCategory: filters.eventCategory,
      incidentStatus: filters.incidentStatus,
      detectionCategory: filters.detectionCategory,
      origin: filters.origin,
    },
    anchorTimestamp,
    dataProvenanceBreakdown,
    eventTrendByHour: Array.from(legacyHourBuckets.values()),
    categoryDistribution: legacyCategoryDistribution,
    riskAssessments: input.riskAssessments,
    detectionSummary: {
      totalDetections: filteredDetections.length,
      criticalAndHighCount: filteredDetections.filter(
        (d) => d.severity === 'critical' || d.severity === 'high',
      ).length,
      activeRulesCount: scopedRules.filter((r) => r.enabled).length,
      linkedIncidentsCount: linkedIncidentIdSet.size,
      bySeverity: detectionsBySeverity,
      byCategory: detectionsByCategory,
    },
    incidentSummary: {
      totalIncidents: filteredIncidents.length,
      activeIncidentsCount,
      criticalAndHighCount: criticalAndHighActiveIncidents,
      resolvedAndClosedCount,
      bySeverity: incidentsBySeverity,
      byStatus: incidentsByStatus,
      byCategory: incidentsByCategory,
    },
    threatIntelligenceSummary: {
      totalIndicators: filteredIndicators.length,
      maliciousCount: filteredIndicators.filter((i) => i.reputation === 'malicious').length,
      suspiciousCount: filteredIndicators.filter((i) => i.reputation === 'suspicious').length,
      cleanCount: filteredIndicators.filter((i) => i.reputation === 'clean').length,
      unknownCount: filteredIndicators.filter((i) => i.reputation === 'unknown').length,
      linkedToActiveIncidentsCount,
      byType: iocByType,
      byReputation: iocByReputation,
    },
    operationalOverview: {
      activeIncidents: activeIncidentsCount,
      criticalAndHighActiveIncidents,
      totalEventsInScope: filteredEvents.length,
      blockedEventsCount,
      activeDetectionsCount: activeDetections,
      enabledRulesCount: scopedRules.filter((r) => r.enabled).length,
      totalRulesCount: scopedRules.length,
      maliciousIndicatorsCount: filteredIndicators.filter((i) => i.reputation === 'malicious')
        .length,
      indicatorsLinkedToIncidentsCount: linkedToIncidentsCount,
      investigationProgress: {
        totalInvestigations: scopedInvestigations.length,
        activeInvestigations: scopedInvestigations.filter((i) => i.status !== 'completed').length,
        totalNotes,
        totalTasks,
        completedTasks,
        totalWorkflowPhases,
        completedWorkflowPhases,
      },
      dataSourceHealth: dataProvenanceBreakdown,
      methodologyNote:
        'All counts are computed directly from shared Querytel Sentinel repositories. No synthetic posture score is fabricated; metrics report raw counts, conversion ratios, and timestamped lifecycle deltas.',
    },
    eventAnalytics: {
      totalEvents: filteredEvents.length,
      eventsOverTime: Array.from(eventsOverTimeMap.values()),
      bySeverity: eventsBySeverity,
      byCategory: eventsByCategory,
      dispositionBreakdown,
      topSourceIps,
      topDestinationIps,
      topSourceDestinationPairs,
      topTargetedAssets,
    },
    detectionAnalytics: {
      totalDetections: filteredDetections.length,
      activeDetections,
      resolvedDetections,
      activeVsResolved: [
        { state: 'Active', count: activeDetections },
        { state: 'Resolved', count: resolvedDetections },
      ],
      bySeverity: detectionsBySeverity,
      byCategory: detectionsByCategory,
      trendOverTime: Array.from(detTrendMap.values()),
      ruleEffectiveness,
      mostTriggeredRules,
      linkedDetectionsCount,
      conversionRatePct,
      falsePositiveCount: 0,
      falsePositiveNote:
        '0 false-positive records: the current DetectionAlertStatus model tracks open, acknowledged, investigating, and resolved states without a dedicated false_positive disposition.',
    },
    incidentAnalytics: {
      totalIncidents: filteredIncidents.length,
      activeIncidents: activeIncidentsCount,
      criticalAndHighActive: criticalAndHighActiveIncidents,
      resolvedAndClosedCount,
      bySeverity: incidentsBySeverity,
      byStatus: incidentsByStatus,
      byCategory: incidentsByCategory,
      creationTrend: Array.from(incTrendMap.values()),
      avgResolutionMinutes,
      resolvedWithValidTimestampsCount: resolutionDurationsMinutes.length,
      resolutionTimeNote,
      workloadByAnalyst,
    },
    threatIntelAnalytics: {
      totalIndicators: filteredIndicators.length,
      maliciousCount: filteredIndicators.filter((i) => i.reputation === 'malicious').length,
      suspiciousCount: filteredIndicators.filter((i) => i.reputation === 'suspicious').length,
      cleanCount: filteredIndicators.filter((i) => i.reputation === 'clean').length,
      unknownCount: filteredIndicators.filter((i) => i.reputation === 'unknown').length,
      recentlyDiscoveredCount,
      linkedToIncidentsCount,
      linkedToDetectionsCount,
      byReputation: iocByReputation,
      byType: iocByType,
      bySource: iocBySource,
      coverageByOrigin,
    },
  };
}
