/**
 * Shared TypeScript security data models and platform contracts
 * used across both the Express backend and React frontend.
 *
 * Notice on DataOrigin:
 * All records carry an explicit `origin` and `isSimulated` flag so that
 * simulated seed records, future local sensor telemetry, and future external
 * threat intelligence feeds remain strictly partitioned.
 */

export type DataOrigin =
  | 'SIMULATED'
  | 'PUBLIC_DATASET'
  | 'LOCAL_TELEMETRY'
  | 'EXTERNAL_THREAT_INTEL'
  | 'AI_GENERATED';

/**
 * Zero-Day Sandbox provenance matches DataOrigin for seamless cross-module
 * typing while PUBLIC_DATASET is isolated at 0.0 weight in Sandbox riskEngine.
 */
export type SandboxProvenance = DataOrigin;

export type SeverityLevel = 'critical' | 'high' | 'medium' | 'low' | 'info';

export type ModuleId =
  | 'dashboard'
  | 'threat-detection'
  | 'incident-investigation'
  | 'threat-intelligence'
  | 'security-analytics'
  | 'audit-reporting'
  | 'zero-day-sandbox'
  | 'dataset-imports';

export type NetworkDirection = 'inbound' | 'outbound' | 'internal' | 'unknown';

export type AuthEventOutcome =
  | 'failed'
  | 'succeeded'
  | 'invalid_user'
  | 'preauth_disconnect'
  | 'warning'
  | 'unknown';

export type DeduplicationStrategyMode = 'source_line_ref' | 'content_occurrence';

export interface EventDatasetMetadata {
  datasetId: string;
  datasetName: string;
  sourceAdapterId: string;
  sourceIdentifier: string;
  importId: string;
  importedAt: string;
  sourceLineNumber?: number;
  originalTimestampRaw?: string;
  timestampYearInferred: boolean;
  timestampNote?: string;
  isHistorical: boolean;
  rawLogExcerpt: string;
  contentFingerprint: string;
  contentOccurrenceFingerprint: string;
  deduplicationMode: DeduplicationStrategyMode;
  attribution?: string;
}

export interface SecurityEvent {
  id: string;
  timestamp: string;
  origin: DataOrigin;
  isSimulated: boolean;
  sourceIp: string;
  destinationIp: string;
  sourcePort: number;
  destinationPort: number;
  protocol: 'TCP' | 'UDP' | 'HTTPS' | 'DNS' | 'SSH' | 'SMB' | 'HTTP';
  eventType: string;
  category:
    | 'authentication'
    | 'network_anomaly'
    | 'endpoint_execution'
    | 'data_exfiltration'
    | 'policy_violation';
  severity: SeverityLevel;
  summary: string;
  rawPayloadSummary: string;
  host: string;
  sensorId: string;
  mitreTactic: string;
  mitreTechnique: string;
  status: 'new' | 'triaged' | 'correlated' | 'archived';
  disposition?: 'allowed' | 'blocked' | 'flagged';
  detectionResult?: string;
  direction?: NetworkDirection;
  actorUsername?: string;
  authOutcome?: AuthEventOutcome;
  datasetMeta?: EventDatasetMetadata;
}

export interface PlatformHealth {
  status: 'operational' | 'degraded';
  platform: string;
  stage: string;
  monitoringLiveInfrastructure: boolean;
}

export type IncidentStatus =
  | 'new'
  | 'open'
  | 'investigating'
  | 'containment'
  | 'eradication'
  | 'recovery'
  | 'resolved'
  | 'closed';

export type IncidentPriority = 'p1' | 'p2' | 'p3' | 'p4';

export type IncidentCategory =
  | 'intrusion_lateral_movement'
  | 'data_exfiltration'
  | 'credential_attack'
  | 'malware_execution'
  | 'reconnaissance_scanning'
  | 'policy_anomaly'
  | 'multi_stage_attack';

export interface Incident {
  id: string;
  title: string;
  description: string;
  origin: DataOrigin;
  isSimulated: boolean;
  severity: SeverityLevel;
  priority: IncidentPriority;
  category: IncidentCategory;
  status: IncidentStatus;
  assignedAnalystId: string;
  createdAt: string;
  updatedAt: string;
  resolvedAt?: string | null;
  closedAt?: string | null;
  resolutionSummary?: string | null;
  affectedAssets: string[];
  affectedAccounts: string[];
  relatedEventIds: string[];
  indicatorIds: string[];
  linkedDetectionIds?: string[];
  datasetMeta?: IncidentDatasetMetadata;
  riskScore: number;
  slaMinutesRemaining: number;
}

export interface IncidentDatasetMetadata {
  datasetIds: string[];
  datasetNames: string[];
  importIds: string[];
  isHistorical: boolean;
  timestampYearInferred: boolean;
  historicalDisclosure: string;
}

export type ThreatIndicatorType =
  | 'ipv4'
  | 'ipv6'
  | 'domain'
  | 'url'
  | 'hash_md5'
  | 'hash_sha1'
  | 'hash_sha256'
  | 'ip'
  | 'cve';

export type ThreatReputation = 'malicious' | 'suspicious' | 'clean' | 'unknown';

export type ExternalIntelligenceProviderId =
  | 'virustotal'
  | 'abuseipdb'
  | 'urlhaus'
  | 'alienvault_otx';

export interface IndicatorSourceEvidence {
  id: string;
  sourceName: string;
  providerId?: ExternalIntelligenceProviderId;
  origin: DataOrigin;
  isSimulated: boolean;
  reputation: ThreatReputation;
  reputationScore: number | null;
  confidence: number;
  retrievedAt: string;
  summary: string;
  metadata?: Record<string, string | number | boolean>;
}

export interface IndicatorAnalystComment {
  id: string;
  indicatorId: string;
  authorId: string;
  authorName: string;
  createdAt: string;
  comment: string;
}

export interface IndicatorHistoryEntry {
  id: string;
  timestamp: string;
  actorId: string;
  actorName: string;
  actionType:
    | 'created'
    | 'classification_updated'
    | 'tags_updated'
    | 'comment_added'
    | 'reviewed'
    | 'provider_checked'
    | 'incident_linked';
  summary: string;
}

export interface ThreatIndicator {
  id: string;
  type: ThreatIndicatorType;
  value: string;
  origin: DataOrigin;
  isSimulated: boolean;
  reputation: ThreatReputation;
  reputationScore: number | null;
  reputationRationale: string;
  confidence: number;
  severity: SeverityLevel;
  description: string;
  threatActor: string | null;
  campaign: string | null;
  malwareFamily: string | null;
  firstSeen: string;
  lastSeen: string;
  tags: string[];
  sourceFeed: string;
  active: boolean;
  reviewed: boolean;
  reviewedByAnalystId?: string | null;
  reviewedByAnalystName?: string | null;
  reviewedAt?: string | null;
  sourceEvidence: IndicatorSourceEvidence[];
  comments: IndicatorAnalystComment[];
  history: IndicatorHistoryEntry[];
}

export interface InvestigationTimelineEntry {
  id: string;
  timestamp: string;
  authorId: string;
  authorName: string;
  eventType?:
    | 'incident_created'
    | 'detection_linked'
    | 'analyst_assigned'
    | 'status_changed'
    | 'severity_changed'
    | 'evidence_added'
    | 'note_added'
    | 'task_updated'
    | 'response_decision'
    | 'resolved';
  summary: string;
}

export interface InvestigationNote {
  id: string;
  incidentId: string;
  authorId: string;
  authorName: string;
  createdAt: string;
  noteType: 'observation' | 'finding' | 'hypothesis' | 'response_decision';
  content: string;
}

export type InvestigationTaskStatus = 'pending' | 'in_progress' | 'completed' | 'blocked';

export interface InvestigationTask {
  id: string;
  incidentId: string;
  title: string;
  description: string;
  assignedAnalystId: string;
  priority: Exclude<SeverityLevel, 'info'>;
  status: InvestigationTaskStatus;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
  createdByAnalystId: string;
}

export type ResponseWorkflowPhase =
  | 'initial_triage'
  | 'evidence_collection'
  | 'scope_assessment'
  | 'containment_planning'
  | 'eradication_planning'
  | 'recovery'
  | 'final_review';

export interface ResponseWorkflowItem {
  phase: ResponseWorkflowPhase;
  title: string;
  recommendation: string;
  decisionStatus: 'pending' | 'recorded' | 'completed';
  decisionNote: string | null;
  decidedByAnalystId: string | null;
  decidedByAnalystName: string | null;
  decidedAt: string | null;
  isSimulatedDecision: boolean;
}

export interface Investigation {
  id: string;
  incidentId: string;
  title: string;
  leadAnalystId: string;
  status: 'active' | 'pending_review' | 'completed';
  origin: DataOrigin;
  isSimulated: boolean;
  startedAt: string;
  updatedAt: string;
  hypothesis: string;
  findings: string[];
  timelineEntries: InvestigationTimelineEntry[];
  evidenceArtifacts: string[];
  notes: InvestigationNote[];
  tasks: InvestigationTask[];
  responseWorkflow: ResponseWorkflowItem[];
}

export interface SandboxScan {
  id: string;
  targetType: 'file_hash' | 'url' | 'binary_sample' | 'script_payload';
  targetLabel: string;
  submittedByAnalystId: string;
  origin: DataOrigin;
  isSimulated: boolean;
  status: 'queued' | 'analyzing' | 'completed' | 'failed';
  verdict: 'malicious' | 'suspicious' | 'benign' | 'pending';
  riskScore: number;
  submittedAt: string;
  completedAt: string | null;
  environmentProfile: string;
  behavioralObservations: string[];
  networkArtifacts: string[];
  staticNotes: string;
}

export interface AuditLog {
  id: string;
  timestamp: string;
  actorAnalystId: string;
  actorName: string;
  action: string;
  resourceType:
    | 'incident'
    | 'event'
    | 'indicator'
    | 'investigation'
    | 'sandbox_scan'
    | 'sandbox_investigation'
    | 'detection'
    | 'detection_rule'
    | 'system_config'
    | 'report'
    | 'dataset_import';
  resourceId: string;
  origin: DataOrigin;
  isSimulated: boolean;
  outcome: 'success' | 'denied' | 'error';
  sourceContext: string;
  details: string;
}

export interface Analyst {
  id: string;
  name: string;
  email: string;
  title: string;
  role: 'tier1_analyst' | 'tier2_responder' | 'threat_hunter' | 'soc_lead';
  shift: string;
  status: 'on_duty' | 'available' | 'away';
  avatarUrl: string;
  activeIncidentsCount: number;
  isDemoProfile: boolean;
}

export interface RiskAssessment {
  id: string;
  scopeName: string;
  assetGroup: string;
  origin: DataOrigin;
  isSimulated: boolean;
  assessedAt: string;
  overallScore: number;
  riskTier: 'critical' | 'elevated' | 'moderate' | 'guarded';
  openFindingsCount: number;
  topVectors: string[];
  recommendations: string[];
  trendDirection: 'increasing' | 'stable' | 'decreasing';
}

export interface NotificationItem {
  id: string;
  title: string;
  message: string;
  severity: SeverityLevel;
  timestamp: string;
  read: boolean;
  moduleId: ModuleId;
  origin: DataOrigin;
  isSimulated: boolean;
}

export type DetectionCategory =
  | 'brute_force_auth'
  | 'repeated_failed_logins'
  | 'suspicious_login_pattern'
  | 'unusual_network_traffic'
  | 'port_scanning'
  | 'suspicious_outbound'
  | 'malware_indicators'
  | 'firewall_denied_activity'
  | 'repeated_suspicious_destinations'
  | 'multi_event_attack_sequence';

export type DetectionAlertStatus = 'open' | 'acknowledged' | 'investigating' | 'resolved';

export type DetectionTimeRange = 'all' | '6h' | '24h' | '7d';

export interface DetectionRuleThresholdConfig {
  minCount: number;
  windowMinutes: number;
}

export interface DetectionDatasetMetadata {
  datasetIds: string[];
  datasetNames: string[];
  importIds: string[];
  isHistorical: boolean;
  timestampYearInferred: boolean;
  originalTimestampsSample: string[];
  actorUsernames: string[];
  failedAttemptCount?: number;
  distinctInvalidUsernameCount?: number;
  relatedSuccessfulEventIds?: string[];
  windowMinutes?: number;
  uncertaintyNote?: string;
}

export interface DetectionRule {
  id: string;
  name: string;
  description: string;
  category: SecurityEvent['category'];
  detectionCategory: DetectionCategory;
  severity: SeverityLevel;
  mitreTechnique: string;
  enabled: boolean;
  origin: DataOrigin;
  isSimulated: boolean;
  matchedEventCount: number;
  conditions: string[];
  recommendedAction: string;
  defaultConfidence: number;
  associatedEventIds: string[];
  lastTriggeredAt: string | null;
  explanation: string;
  thresholdConfig?: DetectionRuleThresholdConfig;
}

export interface DetectionAlert {
  id: string;
  ruleId: string;
  ruleName: string;
  ruleDescription: string;
  detectionCategory: DetectionCategory;
  severity: SeverityLevel;
  confidence: number;
  status: DetectionAlertStatus;
  origin: DataOrigin;
  isSimulated: boolean;
  detectedAt: string;
  firstEventAt: string;
  lastEventAt: string;
  title: string;
  explanation: string;
  conditions: string[];
  recommendedAction: string;
  mitreTechnique: string;
  sourceIps: string[];
  destinationIps: string[];
  affectedHosts: string[];
  associatedEventIds: string[];
  matchedEventCount: number;
  relatedIndicatorIds: string[];
  linkedIncidentId: string | null;
  datasetMeta?: DetectionDatasetMetadata;
}

export interface DetectionWorkspaceSummary {
  totalDetections: number;
  criticalAndHighCount: number;
  activeRulesCount: number;
  totalRulesCount: number;
  linkedIncidentsCount: number;
  iocMatchedDetectionsCount: number;
  openCount: number;
  bySeverity: Array<{ severity: SeverityLevel; count: number }>;
  byCategory: Array<{ category: DetectionCategory; count: number }>;
  trendByWindow: Array<{
    window: string;
    critical: number;
    high: number;
    medium: number;
    low: number;
    total: number;
  }>;
}

export interface DetectionWorkspacePayload {
  detections: DetectionAlert[];
  rules: DetectionRule[];
  summary: DetectionWorkspaceSummary;
  availableSourceIps: string[];
  availableRuleNames: string[];
}

export interface DetectionDetailPayload {
  detection: DetectionAlert;
  rule: DetectionRule;
  relatedEvents: SecurityEvent[];
  relatedIndicators: ThreatIndicator[];
  linkedIncident: Incident | null;
  availableIncidents: Incident[];
  analysts: Analyst[];
}

export interface CreateIncidentFromDetectionRequest {
  title?: string;
  description?: string;
  severity?: SeverityLevel;
  priority?: IncidentPriority;
  category?: IncidentCategory;
  assignedAnalystId?: string;
}

export interface CreateIncidentRequest {
  title: string;
  description: string;
  severity: SeverityLevel;
  priority?: IncidentPriority;
  category: IncidentCategory;
  assignedAnalystId?: string;
  sourceDetectionId?: string;
  relatedEventIds?: string[];
  indicatorIds?: string[];
  affectedAssets?: string[];
  affectedAccounts?: string[];
}

export interface UpdateIncidentRequest {
  status?: IncidentStatus;
  severity?: SeverityLevel;
  priority?: IncidentPriority;
  category?: IncidentCategory;
  assignedAnalystId?: string;
  title?: string;
  description?: string;
  resolutionSummary?: string;
}

export interface IncidentWorkspaceSummary {
  totalIncidents: number;
  activeCount: number;
  criticalAndHighCount: number;
  resolvedAndClosedCount: number;
  unassignedCount: number;
  totalLinkedDetections: number;
  bySeverity: Array<{ severity: SeverityLevel; count: number }>;
  byStatus: Array<{ status: IncidentStatus; count: number }>;
  byCategory: Array<{ category: IncidentCategory; count: number }>;
}

export interface IncidentWorkspacePayload {
  incidents: Incident[];
  investigations: Investigation[];
  analysts: Analyst[];
  summary: IncidentWorkspaceSummary;
  availableDetections: DetectionAlert[];
}

export interface IncidentDetailPayload {
  incident: Incident;
  investigation: Investigation;
  analysts: Analyst[];
  linkedDetections: DetectionAlert[];
  relatedEvents: SecurityEvent[];
  relatedIndicators: ThreatIndicator[];
  relatedAuditLogs: AuditLog[];
  allowedTransitions: IncidentStatus[];
  sourceIps: string[];
  destinationIps: string[];
  availableDetectionsToLink: DetectionAlert[];
  availableEventsToLink: SecurityEvent[];
  availableIndicatorsToLink: ThreatIndicator[];
  linkedSandboxInvestigations?: SandboxInvestigation[];
}

export interface OriginBreakdown {
  origin: DataOrigin;
  label: string;
  description: string;
  recordCount: number;
  active: boolean;
}

export interface PlatformOverview {
  environmentMode: 'SIMULATED_ONLY';
  disclaimer: string;
  activeAnalyst: Analyst;
  metrics: {
    openIncidents: number;
    totalEvents: number;
    activeIndicators: number;
    sandboxScansTotal: number;
    activeInvestigations: number;
    auditRecordsCount: number;
  };
  severityDistribution: Array<{
    severity: SeverityLevel;
    count: number;
  }>;
  originBreakdown: OriginBreakdown[];
  moduleReadiness: Array<{
    moduleId: ModuleId;
    name: string;
    stage: 'Foundation Active' | 'Architecture Ready';
    recordCount: number;
    summary: string;
  }>;
}

export type AnalyticsTimeRange = '6h' | '24h' | '7d' | '30d' | 'all';

export interface AnalyticsFilterParams {
  timeRange?: AnalyticsTimeRange;
  severity?: SeverityLevel;
  eventCategory?: SecurityEvent['category'];
  incidentStatus?: IncidentStatus;
  detectionCategory?: DetectionCategory;
  origin?: DataOrigin;
}

export interface EventAnalyticsDetail {
  totalEvents: number;
  eventsOverTime: Array<{
    window: string;
    critical: number;
    high: number;
    medium: number;
    low: number;
    info: number;
    total: number;
  }>;
  bySeverity: Array<{ severity: SeverityLevel; count: number }>;
  byCategory: Array<{ category: SecurityEvent['category']; count: number }>;
  dispositionBreakdown: Array<{
    disposition: 'allowed' | 'blocked' | 'flagged';
    count: number;
  }>;
  topSourceIps: Array<{ ip: string; count: number; criticalAndHigh: number }>;
  topDestinationIps: Array<{ ip: string; count: number; criticalAndHigh: number }>;
  topSourceDestinationPairs: Array<{
    sourceIp: string;
    destinationIp: string;
    protocol: SecurityEvent['protocol'];
    count: number;
    maxSeverity: SeverityLevel;
  }>;
  topTargetedAssets: Array<{
    asset: string;
    count: number;
    criticalAndHigh: number;
    blockedCount: number;
  }>;
}

export interface DetectionAnalyticsDetail {
  totalDetections: number;
  activeDetections: number;
  resolvedDetections: number;
  activeVsResolved: Array<{ state: 'Active' | 'Resolved'; count: number }>;
  bySeverity: Array<{ severity: SeverityLevel; count: number }>;
  byCategory: Array<{ category: DetectionCategory; count: number }>;
  trendOverTime: Array<{
    window: string;
    critical: number;
    high: number;
    medium: number;
    low: number;
    total: number;
  }>;
  ruleEffectiveness: Array<{
    ruleId: string;
    ruleName: string;
    detectionCategory: DetectionCategory;
    severity: SeverityLevel;
    enabled: boolean;
    triggeredAlertsCount: number;
    matchedEventCount: number;
    linkedIncidentsCount: number;
    iocMatchedCount: number;
  }>;
  mostTriggeredRules: Array<{
    ruleId: string;
    ruleName: string;
    severity: SeverityLevel;
    triggeredAlertsCount: number;
    matchedEventCount: number;
  }>;
  linkedDetectionsCount: number;
  conversionRatePct: number | null;
  falsePositiveCount: number;
  falsePositiveNote: string;
}

export interface IncidentAnalyticsDetail {
  totalIncidents: number;
  activeIncidents: number;
  criticalAndHighActive: number;
  resolvedAndClosedCount: number;
  bySeverity: Array<{ severity: SeverityLevel; count: number }>;
  byStatus: Array<{ status: IncidentStatus; count: number }>;
  byCategory: Array<{ category: IncidentCategory; count: number }>;
  creationTrend: Array<{
    window: string;
    total: number;
    criticalAndHigh: number;
  }>;
  avgResolutionMinutes: number | null;
  resolvedWithValidTimestampsCount: number;
  resolutionTimeNote: string;
  workloadByAnalyst: Array<{
    analystId: string;
    analystName: string;
    role: Analyst['role'];
    activeCount: number;
    resolvedCount: number;
    totalCount: number;
    criticalAndHighActive: number;
  }>;
}

export interface ThreatIntelAnalyticsDetail {
  totalIndicators: number;
  maliciousCount: number;
  suspiciousCount: number;
  cleanCount: number;
  unknownCount: number;
  recentlyDiscoveredCount: number;
  linkedToIncidentsCount: number;
  linkedToDetectionsCount: number;
  byReputation: Array<{ reputation: ThreatReputation; count: number }>;
  byType: Array<{ type: ThreatIndicatorType; count: number }>;
  bySource: Array<{ source: string; count: number; origin: DataOrigin }>;
  coverageByOrigin: Array<{ origin: DataOrigin; label: string; count: number }>;
}

export interface OperationalOverview {
  activeIncidents: number;
  criticalAndHighActiveIncidents: number;
  totalEventsInScope: number;
  blockedEventsCount: number;
  activeDetectionsCount: number;
  enabledRulesCount: number;
  totalRulesCount: number;
  maliciousIndicatorsCount: number;
  indicatorsLinkedToIncidentsCount: number;
  investigationProgress: {
    totalInvestigations: number;
    activeInvestigations: number;
    totalNotes: number;
    totalTasks: number;
    completedTasks: number;
    totalWorkflowPhases: number;
    completedWorkflowPhases: number;
  };
  dataSourceHealth: OriginBreakdown[];
  methodologyNote: string;
}

export interface SecurityAnalyticsPayload {
  origin: DataOrigin;
  isSimulated: boolean;
  appliedFilters: Required<Pick<AnalyticsFilterParams, 'timeRange'>> &
    Omit<AnalyticsFilterParams, 'timeRange'>;
  anchorTimestamp: string;
  dataProvenanceBreakdown: OriginBreakdown[];
  eventTrendByHour: Array<{
    window: string;
    critical: number;
    high: number;
    medium: number;
    low: number;
  }>;
  categoryDistribution: Array<{
    category: string;
    count: number;
  }>;
  riskAssessments: RiskAssessment[];
  detectionSummary: {
    totalDetections: number;
    criticalAndHighCount: number;
    activeRulesCount: number;
    linkedIncidentsCount: number;
    bySeverity: Array<{ severity: SeverityLevel; count: number }>;
    byCategory: Array<{ category: DetectionCategory; count: number }>;
  };
  incidentSummary: {
    totalIncidents: number;
    activeIncidentsCount: number;
    criticalAndHighCount: number;
    resolvedAndClosedCount: number;
    bySeverity: Array<{ severity: SeverityLevel; count: number }>;
    byStatus: Array<{ status: IncidentStatus; count: number }>;
    byCategory: Array<{ category: IncidentCategory; count: number }>;
  };
  threatIntelligenceSummary: {
    totalIndicators: number;
    maliciousCount: number;
    suspiciousCount: number;
    cleanCount: number;
    unknownCount: number;
    linkedToActiveIncidentsCount: number;
    byType: Array<{ type: ThreatIndicatorType; count: number }>;
    byReputation: Array<{ reputation: ThreatReputation; count: number }>;
  };
  operationalOverview: OperationalOverview;
  eventAnalytics: EventAnalyticsDetail;
  detectionAnalytics: DetectionAnalyticsDetail;
  incidentAnalytics: IncidentAnalyticsDetail;
  threatIntelAnalytics: ThreatIntelAnalyticsDetail;
}

export type AuditSortField =
  | 'timestamp'
  | 'action'
  | 'actorName'
  | 'resourceType'
  | 'outcome';

export interface AuditExplorerQueryParams {
  action?: string;
  resourceType?: AuditLog['resourceType'];
  actor?: string;
  outcome?: AuditLog['outcome'];
  origin?: DataOrigin;
  timeRange?: AnalyticsTimeRange;
  from?: string;
  to?: string;
  search?: string;
  sortBy?: AuditSortField;
  sortOrder?: 'asc' | 'desc';
}

export interface AuditExplorerPayload {
  logs: AuditLog[];
  totalMatching: number;
  availableActions: string[];
  availableActors: Array<{ id: string; name: string }>;
  availableResourceTypes: AuditLog['resourceType'][];
  summary: {
    total: number;
    successCount: number;
    deniedCount: number;
    errorCount: number;
    simulatedCount: number;
    externalIntelCount: number;
  };
  immutabilityNotice: string;
}

export type ReportType =
  | 'executive_security_summary'
  | 'security_events'
  | 'threat_detection'
  | 'incident_investigation'
  | 'threat_intelligence'
  | 'security_audit';

export type ReportExportFormat = 'pdf' | 'csv';

export interface ReportGenerationRequest {
  reportType: ReportType;
  reportingPeriod?: AnalyticsTimeRange;
  severity?: SeverityLevel;
  origin?: DataOrigin;
  outcome?: AuditLog['outcome'];
  incidentStatus?: IncidentStatus;
  search?: string;
}

export interface ReportKeyMetric {
  label: string;
  value: string;
  tone?: 'critical' | 'high' | 'medium' | 'low' | 'healthy' | 'info' | 'neutral';
}

export interface ReportSectionTable {
  title: string;
  description: string;
  columns: string[];
  rows: string[][];
}

export interface GeneratedReportPayload {
  reportType: ReportType;
  title: string;
  subtitle: string;
  generatedAt: string;
  generatedByAnalystId: string;
  generatedByAnalystName: string;
  reportingPeriod: AnalyticsTimeRange;
  appliedFilters: Omit<ReportGenerationRequest, 'reportType'>;
  origin: DataOrigin;
  isSimulated: boolean;
  provenanceStatement: string;
  executiveSummary: string;
  keyMetrics: ReportKeyMetric[];
  findings: string[];
  tables: ReportSectionTable[];
  limitations: string[];
  recordCount: number;
}

export interface ReportHistoryEntry {
  id: string;
  reportType: ReportType;
  title: string;
  reportingPeriod: AnalyticsTimeRange;
  appliedFiltersSummary: string;
  origin: DataOrigin;
  isSimulated: boolean;
  generatedAt: string;
  generatedByAnalystId: string;
  generatedByAnalystName: string;
  exportFormat: ReportExportFormat;
  filename: string;
  recordCount: number;
}

export interface ExternalProviderStatus {
  providerId: ExternalIntelligenceProviderId;
  name: string;
  supportedTypes: ThreatIndicatorType[];
  configured: boolean;
  envVarName: string;
  mode: 'unavailable_no_key' | 'configured_optional';
  rateLimitPolicy: string;
  termsNote: string;
  statusMessage: string;
}

export interface ExternalProviderLookupResult {
  providerId: ExternalIntelligenceProviderId;
  providerName: string;
  indicatorValue: string;
  indicatorType: ThreatIndicatorType;
  origin: 'EXTERNAL_THREAT_INTEL';
  isSimulated: false;
  available: boolean;
  retrievedAt: string;
  reputation?: ThreatReputation;
  reputationScore?: number | null;
  confidence?: number;
  summary: string;
  errorCode?: 'NOT_CONFIGURED' | 'UNSUPPORTED_TYPE' | 'RATE_LIMITED' | 'UPSTREAM_ERROR';
  metadata?: Record<string, string | number | boolean>;
}

export interface ThreatIntelligenceWorkspaceSummary {
  totalIndicators: number;
  maliciousCount: number;
  suspiciousCount: number;
  cleanCount: number;
  unknownCount: number;
  recentlyDiscoveredCount: number;
  linkedToActiveIncidentsCount: number;
  reviewedCount: number;
  bySource: Array<{ source: string; count: number }>;
  byType: Array<{ type: ThreatIndicatorType; count: number }>;
  byReputation: Array<{ reputation: ThreatReputation; count: number }>;
  activityOverTime: Array<{
    date: string;
    malicious: number;
    suspicious: number;
    clean: number;
    unknown: number;
    total: number;
  }>;
}

export interface IndicatorCorrelationCounts {
  eventCount: number;
  detectionCount: number;
  incidentCount: number;
}

export interface ThreatIntelligenceWorkspacePayload {
  indicators: ThreatIndicator[];
  correlationCounts: Record<string, IndicatorCorrelationCounts>;
  summary: ThreatIntelligenceWorkspaceSummary;
  availableSources: string[];
  providers: ExternalProviderStatus[];
}

export interface ThreatIndicatorDetailPayload {
  indicator: ThreatIndicator;
  relatedEvents: SecurityEvent[];
  relatedDetections: DetectionAlert[];
  linkedIncidents: Incident[];
  availableIncidentsToAttach: Incident[];
  relatedAuditLogs: AuditLog[];
  affectedHosts: string[];
  sourceIps: string[];
  destinationIps: string[];
  providers: ExternalProviderStatus[];
}

export interface CreateIndicatorRequest {
  type: ThreatIndicatorType;
  value: string;
  reputation?: ThreatReputation;
  reputationScore?: number | null;
  confidence?: number;
  severity?: SeverityLevel;
  description: string;
  reputationRationale?: string;
  sourceFeed?: string;
  tags?: string[];
  threatActor?: string;
  campaign?: string;
  malwareFamily?: string;
}

export interface UpdateIndicatorRequest {
  reputation?: ThreatReputation;
  reputationScore?: number | null;
  severity?: SeverityLevel;
  confidence?: number;
  rationale: string;
  tags?: string[];
  description?: string;
  active?: boolean;
}

export type SandboxInvestigationStatus =
  | 'queued'
  | 'running'
  | 'completed'
  | 'partial'
  | 'blocked'
  | 'failed';

export type SandboxModuleId =
  | 'url_scanner'
  | 'domain_intelligence'
  | 'ssl_tls_analysis'
  | 'ip_reputation'
  | 'website_inspection'
  | 'threat_intel_correlation'
  | 'ai_explanation';

export type SandboxModuleStatus =
  | 'pending'
  | 'completed'
  | 'partial'
  | 'unavailable'
  | 'not_configured'
  | 'blocked'
  | 'simulated'
  | 'error';

export type SandboxRiskClassification =
  | 'Critical'
  | 'High'
  | 'Medium'
  | 'Low'
  | 'Informational';

export type SandboxVerdict =
  | 'malicious'
  | 'suspicious'
  | 'benign'
  | 'inconclusive'
  | 'pending';

export interface SandboxTarget {
  rawInput: string;
  normalizedUrl: string;
  scheme: 'http' | 'https';
  hostname: string;
  port: number;
  pathname: string;
  query: string;
  isIpLiteral: boolean;
  ipVersion: 4 | 6 | null;
  resolvedIps: string[];
  validationStatus: 'valid' | 'rejected' | 'blocked_policy';
  validationNotes: string[];
}

export interface SandboxEvidence {
  id: string;
  type:
    | 'url_structure'
    | 'dns_record'
    | 'tls_certificate'
    | 'http_header'
    | 'redirect_hop'
    | 'html_artifact'
    | 'ip_correlation'
    | 'threat_intel_match'
    | 'policy_guard'
    | 'ai_synthesis';
  label: string;
  value: string;
  detail: string;
  provenance: SandboxProvenance;
  reliability: 'high' | 'medium' | 'low';
  collectedAt: string;
}

export interface SandboxFinding {
  id: string;
  moduleId: SandboxModuleId;
  title: string;
  description: string;
  severity: SeverityLevel;
  confidence: number;
  evidence: SandboxEvidence[];
  source: string;
  provenance: SandboxProvenance;
  timestamp: string;
  analysisStatus: Exclude<SandboxModuleStatus, 'pending'>;
  correlationKey?: string;
}

export interface SandboxProviderResult {
  providerId: ExternalIntelligenceProviderId | 'internal_sentinel_corpus';
  providerName: string;
  queriedValue: string;
  indicatorType: ThreatIndicatorType;
  status:
    | 'available'
    | 'not_configured'
    | 'rate_limited'
    | 'unsupported'
    | 'error'
    | 'simulated';
  provenance: SandboxProvenance;
  reputation: ThreatReputation;
  reputationScore: number | null;
  confidence: number;
  summary: string;
  retrievedAt: string;
  metadata?: Record<string, string | number | boolean>;
}

export interface SandboxAnalysisModule {
  moduleId: SandboxModuleId;
  name: string;
  status: SandboxModuleStatus;
  provenance: SandboxProvenance;
  startedAt: string;
  completedAt: string;
  summary: string;
  limitations: string[];
  findings: SandboxFinding[];
  metadata?: Record<string, string | number | boolean | string[] | null>;
}

export interface SandboxRiskContribution {
  findingId: string;
  moduleId: SandboxModuleId;
  title: string;
  severity: SeverityLevel;
  provenance: SandboxProvenance;
  confidence: number;
  weightApplied: number;
  rationale: string;
}

export interface SandboxRiskAssessment {
  score: number;
  classification: SandboxRiskClassification;
  verdict: SandboxVerdict;
  verdictRationale: string;
  confidence: number;
  contributingFindings: SandboxRiskContribution[];
  corroboratingSourcesCount: number;
  conflictingEvidenceNotes: string[];
  limitations: string[];
  missingEvidence: string[];
  calculatedAt: string;
  methodologyNote: string;
}

export interface SandboxAiAnalysis {
  status: 'completed' | 'not_configured' | 'error';
  provenance: 'AI_GENERATED';
  model: string | null;
  generatedAt: string | null;
  summary: string;
  correlatedPatterns: string[];
  verifiedEvidenceRefs: string[];
  hypotheses: string[];
  uncertaintyNotes: string[];
  recommendedSteps: string[];
  errorMessage?: string;
}

export interface SandboxReport {
  investigationId: string;
  generatedAt: string;
  targetUrl: string;
  status: SandboxInvestigationStatus;
  overallProvenance: SandboxProvenance;
  executiveSummary: string;
  riskAssessment: SandboxRiskAssessment;
  moduleSummaries: Array<{
    moduleId: SandboxModuleId;
    name: string;
    status: SandboxModuleStatus;
    provenance: SandboxProvenance;
    findingsCount: number;
    summary: string;
  }>;
  findingsCount: number;
  limitations: string[];
  aiAnalysis: SandboxAiAnalysis | null;
}

export interface SandboxInvestigation {
  id: string;
  target: SandboxTarget;
  status: SandboxInvestigationStatus;
  verdict: SandboxVerdict;
  createdAt: string;
  updatedAt: string;
  completedAt: string | null;
  createdByAnalystId: string;
  createdByAnalystName: string;
  origin: SandboxProvenance;
  isSimulated: boolean;
  inspectionMode: 'controlled_live' | 'simulated_corpus' | 'static_only';
  modules: SandboxAnalysisModule[];
  findings: SandboxFinding[];
  evidence: SandboxEvidence[];
  providerResults: SandboxProviderResult[];
  riskAssessment: SandboxRiskAssessment | null;
  aiAnalysis: SandboxAiAnalysis | null;
  report: SandboxReport | null;
  linkedIncidentId: string | null;
  linkedEventIds: string[];
  linkedIndicatorIds: string[];
  notes: string[];
}

export interface CreateSandboxInvestigationRequest {
  url: string;
  runImmediately?: boolean;
  notes?: string;
  allowExternalProviders?: boolean;
  allowAiAnalysis?: boolean;
}

export interface AnalyzeSandboxInvestigationRequest {
  allowExternalProviders?: boolean;
  allowAiAnalysis?: boolean;
}

export interface LinkSandboxIncidentRequest {
  incidentId: string;
  note?: string;
}

export interface SandboxPolicySummary {
  liveInspectionEnabled: boolean;
  allowedDomainsConfigured: boolean;
  allowedDomainsCount: number;
  allowedPorts: number[];
  maxRedirects: number;
  maxResponseBytes: number;
  connectTimeoutMs: number;
  totalTimeoutMs: number;
  aiConfigured: boolean;
  configuredThreatIntelProviders: ExternalIntelligenceProviderId[];
}

export interface SandboxInvestigationListPayload {
  investigations: SandboxInvestigation[];
  policy: SandboxPolicySummary;
  summary: {
    total: number;
    completed: number;
    partial: number;
    blocked: number;
    queued: number;
    pending: number;
    malicious: number;
    suspicious: number;
    benign: number;
    inconclusive: number;
    linkedToIncidents: number;
    criticalAndHighRisk: number;
  };
}

export interface SandboxInvestigationDetailPayload {
  investigation: SandboxInvestigation;
  linkedIncident: Incident | null;
  relatedEvents: SecurityEvent[];
  relatedIndicators: ThreatIndicator[];
  relatedDetections: DetectionAlert[];
  relatedAuditLogs: AuditLog[];
  availableIncidents: Incident[];
  policy: SandboxPolicySummary;
}

export interface SandboxReportPreviewPayload {
  investigationId: string;
  verdict: SandboxVerdict;
  sandboxReport: SandboxReport;
  exportReport: GeneratedReportPayload;
}

export type DatasetImportStatus =
  | 'completed'
  | 'completed_with_warnings'
  | 'duplicate_skipped'
  | 'failed';

export interface DatasetCatalogEntry {
  datasetId: string;
  datasetName: string;
  adapterId: string;
  origin: 'PUBLIC_DATASET';
  sourceUrl: string;
  licenseSummary: string;
  redistributionNote: string;
  attribution: string;
  requiresUserSuppliedFile: boolean;
  supportedExtensions: string[];
  isHistorical: true;
}

export interface DatasetImportRecord {
  importId: string;
  datasetId: string;
  datasetName: string;
  adapterId: string;
  origin: 'PUBLIC_DATASET' | 'LOCAL_TELEMETRY';
  isSimulated: false;
  isHistorical: boolean;
  sourceIdentifier: string;
  sourceFileName: string;
  attribution: string;
  licenseNotice: string;
  fileSha256: string;
  importedAt: string;
  importedByAnalystId: string;
  importedByAnalystName: string;
  hasStableSourceLineNumbers: boolean;
  sourceLineOffset: number;
  referenceYearUsed: number | null;
  timestampYearInferredCount: number;
  totalLinesRead: number;
  parsedEventsCount: number;
  importedEventsCount: number;
  duplicateEventsSkipped: number;
  malformedLinesSkipped: number;
  ignoredNoiseLines: number;
  warnings: string[];
  timeSpanStart: string | null;
  timeSpanEnd: string | null;
  status: DatasetImportStatus;
}

export interface DatasetCatalogItem extends DatasetCatalogEntry {
  adapterEnabled: boolean;
  adapterDisplayName: string;
}

export interface DatasetIngestionLimitsInfo {
  maxFileBytes: number;
  maxRecordsPerImport: number;
  maxLineLength: number;
  maxRawExcerptLength: number;
  maxTotalStoredEvents: number;
  allowedExtensions: string[];
}

export interface DatasetCatalogPayload {
  datasets: DatasetCatalogItem[];
  limits: DatasetIngestionLimitsInfo;
}

export interface DatasetImportApiPayload {
  importRecord: DatasetImportRecord;
  idempotentDuplicate: boolean;
  summary: {
    importId: string;
    datasetId: string;
    adapterId: string;
    status: DatasetImportStatus;
    totalLinesRead: number;
    parsedEventsCount: number;
    importedEventsCount: number;
    duplicateEventsSkipped: number;
    malformedLinesSkipped: number;
    ignoredNoiseLines: number;
    warningsCount: number;
    timeSpanStart: string | null;
    timeSpanEnd: string | null;
  };
}

export interface DatasetImportHistoryPayload {
  imports: DatasetImportRecord[];
  pagination: {
    total: number;
    limit: number;
    offset: number;
    returned: number;
    hasMore: boolean;
  };
}

export type DatasetIngestionErrorCode =
  | 'INVALID_INPUT'
  | 'UNSUPPORTED_ADAPTER'
  | 'UNSUPPORTED_EXTENSION'
  | 'PATH_TRAVERSAL_REJECTED'
  | 'FILE_TOO_LARGE'
  | 'BINARY_CONTENT_REJECTED'
  | 'INVALID_UTF8'
  | 'RECORD_LIMIT_EXCEEDED'
  | 'STORAGE_LIMIT_EXCEEDED'
  | 'INVALID_REFERENCE_YEAR'
  | 'INVALID_LINE_OFFSET'
  | 'UPLOAD_TIMEOUT';

export interface DatasetImportsQueryParams {
  datasetId?: string;
  status?: DatasetImportStatus | 'all';
  search?: string;
  limit?: number;
  offset?: number;
}

export interface DatasetImportFormInput {
  file: File | Blob;
  fileName?: string;
  datasetId?: string;
  adapterId?: string;
  sourceIdentifier?: string;
  hasStableSourceLineNumbers?: boolean;
  sourceLineOffset?: number;
  referenceYear?: number;
}

export interface EventsQueryParams {
  origin?: DataOrigin | 'all' | string;
  datasetId?: string;
  importId?: string;
  severity?: string;
  status?: string;
  search?: string;
  limit?: number;
  offset?: number;
}

export interface UpdateDetectionRuleThresholdRequest {
  minCount?: number;
  windowMinutes?: number;
}

export interface ApiResponse<T> {
  ok: boolean;
  data: T;
  meta: {
    originMode: DataOrigin;
    isSimulated: boolean;
    generatedAt: string;
  };
}
