import type {
  Analyst,
  AnalyticsFilterParams,
  AnalyzeSandboxInvestigationRequest,
  AuditExplorerPayload,
  AuditExplorerQueryParams,
  AuditLog,
  CreateIncidentFromDetectionRequest,
  CreateIncidentRequest,
  CreateIndicatorRequest,
  CreateSandboxInvestigationRequest,
  DataOrigin,
  DatasetCatalogPayload,
  DatasetImportApiPayload,
  DatasetImportHistoryPayload,
  DatasetImportRecord,
  DetectionAlert,
  DetectionAlertStatus,
  DetectionCategory,
  DetectionDetailPayload,
  DetectionRule,
  DetectionTimeRange,
  DetectionWorkspacePayload,
  DetectionWorkspaceSummary,
  ExternalIntelligenceProviderId,
  ExternalProviderLookupResult,
  ExternalProviderStatus,
  GeneratedReportPayload,
  Incident,
  IncidentCategory,
  IncidentDatasetMetadata,
  IncidentDetailPayload,
  IncidentPriority,
  IncidentStatus,
  IncidentWorkspacePayload,
  IncidentWorkspaceSummary,
  IndicatorAnalystComment,
  IndicatorCorrelationCounts,
  Investigation,
  InvestigationNote,
  InvestigationTask,
  InvestigationTaskStatus,
  InvestigationTimelineEntry,
  LinkSandboxIncidentRequest,
  NotificationItem,
  PlatformOverview,
  ReportExportFormat,
  ReportGenerationRequest,
  ReportHistoryEntry,
  ResponseWorkflowItem,
  ResponseWorkflowPhase,
  SandboxInvestigation,
  SandboxInvestigationDetailPayload,
  SandboxInvestigationListPayload,
  SandboxPolicySummary,
  SandboxReportPreviewPayload,
  SandboxScan,
  SecurityAnalyticsPayload,
  SecurityEvent,
  SeverityLevel,
  ThreatIndicator,
  ThreatIndicatorDetailPayload,
  ThreatIndicatorType,
  ThreatIntelligenceWorkspacePayload,
  ThreatIntelligenceWorkspaceSummary,
  ThreatReputation,
  UpdateDetectionRuleThresholdRequest,
  UpdateIncidentRequest,
  UpdateIndicatorRequest,
} from '../../src/shared/types/security.ts';
import type {
  AuditQueryFilter,
  DatasetImportQueryFilter,
  EventQueryFilter,
  ISentinelDataStore,
  IncidentQueryFilter,
  IndicatorQueryFilter,
  PaginatedResult,
  SandboxInvestigationQueryFilter,
  SandboxQueryFilter,
} from '../repositories/interfaces.ts';
import { computeSecurityAnalytics } from '../analytics/analyticsService.ts';
import { SecurityDetectionEngine } from '../detection/detectionEngine.ts';
import { DatasetIngestionService } from '../ingestion/datasetIngestionService.ts';
import { INGESTION_LIMITS, PUBLIC_DATASET_CATALOG } from '../ingestion/types.ts';
import {
  extractUrlHostname,
  isPrivateOrReservedIp,
  validateAndNormalizeIndicator,
} from '../intel/indicatorValidator.ts';
import { ExternalThreatIntelRegistry } from '../intel/providers.ts';
import {
  buildGeneratedReport,
  formatReportFilterSummary,
} from '../reporting/reportBuilder.ts';
import {
  serializeReportToCsv,
  serializeReportToPdf,
} from '../reporting/reportExporter.ts';
import {
  buildPolicySummary,
  getSandboxInspectionPolicy,
  redactSensitiveQueryParams,
  redactUrlsInText,
  validateAndNormalizeSandboxUrl,
} from '../sandbox/urlValidator.ts';
import { executeSandboxInvestigation } from '../sandbox/sandboxOrchestrator.ts';
import {
  buildSandboxGeneratedReportPayload,
  buildSandboxReportSnapshot,
} from '../sandbox/sandboxReportBuilder.ts';

export class SentinelServiceError extends Error {
  public readonly statusCode: number;

  constructor(message: string, statusCode: number) {
    super(message);
    this.name = 'SentinelServiceError';
    this.statusCode = statusCode;
  }
}

function isUniqueConstraintViolation(err: unknown, exactConstraint: string): boolean {
  if (typeof err !== 'object' || err === null) {
    return false;
  }
  const pgErr = err as { code?: unknown; constraint?: unknown };
  return pgErr.code === '23505' && pgErr.constraint === exactConstraint;
}

export interface DetectionQueryFilter {
  origin?: DataOrigin;
  datasetId?: string;
  importId?: string;
  severity?: SeverityLevel;
  category?: DetectionCategory;
  status?: DetectionAlertStatus;
  timeRange?: DetectionTimeRange;
  sourceIp?: string;
  ruleName?: string;
  search?: string;
  sortBy?: 'detectedAt' | 'severity' | 'confidence' | 'matchedEventCount';
  sortOrder?: 'asc' | 'desc';
}

export const PUBLIC_DATASET_CONFIGURABLE_RULES = new Set<string>([
  'PUB-RULE-SSH-001',
  'PUB-RULE-SSH-002',
  'PUB-RULE-SSH-003',
]);

export const RULE_THRESHOLD_BOUNDS = {
  minCountMin: 2,
  minCountMax: 100,
  windowMinutesMin: 1,
  windowMinutesMax: 60,
} as const;

export const VALID_INCIDENT_TRANSITIONS: Record<IncidentStatus, IncidentStatus[]> = {
  new: ['open', 'investigating', 'resolved'],
  open: ['investigating', 'containment', 'resolved'],
  investigating: ['open', 'containment', 'eradication', 'resolved'],
  containment: ['investigating', 'eradication', 'recovery', 'resolved'],
  eradication: ['containment', 'recovery', 'resolved'],
  recovery: ['eradication', 'resolved', 'investigating'],
  resolved: ['closed', 'investigating', 'open'],
  closed: ['open', 'investigating'],
};

const SEVERITY_RANK: Record<SeverityLevel, number> = {
  critical: 5,
  high: 4,
  medium: 3,
  low: 2,
  info: 1,
};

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

function uniqueMerged(existing: string[], additions: string[]): string[] {
  return Array.from(new Set([...existing, ...additions].filter(Boolean)));
}

function mapSeverityToPriority(severity: SeverityLevel): IncidentPriority {
  if (severity === 'critical') return 'p1';
  if (severity === 'high') return 'p2';
  if (severity === 'medium') return 'p3';
  return 'p4';
}

function mapDetectionCategoryToIncidentCategory(
  detectionCategory: DetectionCategory,
): IncidentCategory {
  switch (detectionCategory) {
    case 'brute_force_auth':
    case 'repeated_failed_logins':
    case 'suspicious_login_pattern':
      return 'credential_attack';
    case 'suspicious_outbound':
      return 'data_exfiltration';
    case 'malware_indicators':
      return 'malware_execution';
    case 'port_scanning':
    case 'firewall_denied_activity':
      return 'reconnaissance_scanning';
    case 'multi_event_attack_sequence':
      return 'multi_stage_attack';
    case 'unusual_network_traffic':
    case 'repeated_suspicious_destinations':
    default:
      return 'intrusion_lateral_movement';
  }
}

function extractAccountsFromEvents(events: SecurityEvent[]): string[] {
  const accounts = new Set<string>();
  for (const evt of events) {
    if (evt.actorUsername && evt.actorUsername.trim().length > 0) {
      accounts.add(evt.actorUsername.trim());
    }
    const userMatch = evt.rawPayloadSummary.match(/user=([a-zA-Z0-9._-]+)/i);
    if (userMatch?.[1]) accounts.add(userMatch[1]);
    const sshUserMatch = evt.rawPayloadSummary.match(
      /Failed password for (?:invalid user )?([a-zA-Z0-9._-]+)/i,
    );
    if (sshUserMatch?.[1]) accounts.add(sshUserMatch[1]);
  }
  return Array.from(accounts).sort();
}

function buildDefaultResponseWorkflow(
  category: IncidentCategory,
  assets: string[],
  accounts: string[],
  sourceIps: string[],
  isHistoricalDataset = false,
): ResponseWorkflowItem[] {
  const assetScope = assets.length > 0 ? assets.join(', ') : 'affected internal asset(s)';
  const accountScope = accounts.length > 0 ? accounts.join(', ') : 'targeted account(s)';
  const ipScope = sourceIps.length > 0 ? sourceIps.join(', ') : 'observed external/internal source IPs';

  if (isHistoricalDataset) {
    return [
      {
        phase: 'initial_triage',
        title: 'Initial Triage (Historical Dataset)',
        recommendation: `Validate historical dataset detection triggers (${category.replace(/_/g, ' ')}) and verify timestamp provenance and scope boundaries.`,
        decisionStatus: 'pending',
        decisionNote: null,
        decidedByAnalystId: null,
        decidedByAnalystName: null,
        decidedAt: null,
        isSimulatedDecision: false,
      },
      {
        phase: 'evidence_collection',
        title: 'Evidence Collection',
        recommendation: `Review imported historical log excerpts, original timestamps, and authentication traces involving ${ipScope} and ${assetScope}.`,
        decisionStatus: 'pending',
        decisionNote: null,
        decidedByAnalystId: null,
        decidedByAnalystName: null,
        decidedAt: null,
        isSimulatedDecision: false,
      },
      {
        phase: 'scope_assessment',
        title: 'Scope Assessment',
        recommendation: `Inspect adjacent historical records for ${accountScope} and ${assetScope} while accounting for potential gaps outside the imported dataset file.`,
        decisionStatus: 'pending',
        decisionNote: null,
        decidedByAnalystId: null,
        decidedByAnalystName: null,
        decidedAt: null,
        isSimulatedDecision: false,
      },
      {
        phase: 'containment_planning',
        title: 'Containment Planning (Advisory Only)',
        recommendation: `Document recommended SSH hardening and access-control lessons for ${assetScope} and ${ipScope}. No automated containment or live infrastructure action is executed on historical public dataset records.`,
        decisionStatus: 'pending',
        decisionNote: null,
        decidedByAnalystId: null,
        decidedByAnalystName: null,
        decidedAt: null,
        isSimulatedDecision: false,
      },
      {
        phase: 'eradication_planning',
        title: 'Eradication Planning (Advisory Only)',
        recommendation: `Outline credential hygiene and key-only SSH enforcement recommendations for ${accountScope} (analyst review only; no live changes performed).`,
        decisionStatus: 'pending',
        decisionNote: null,
        decidedByAnalystId: null,
        decidedByAnalystName: null,
        decidedAt: null,
        isSimulatedDecision: false,
      },
      {
        phase: 'recovery',
        title: 'Recovery',
        recommendation: `Confirm baseline verification steps that would apply to hosts comparable to ${assetScope} during live operations.`,
        decisionStatus: 'pending',
        decisionNote: null,
        decidedByAnalystId: null,
        decidedByAnalystName: null,
        decidedAt: null,
        isSimulatedDecision: false,
      },
      {
        phase: 'final_review',
        title: 'Final Incident Review',
        recommendation: 'Record final analytical conclusions distinguishing observed historical dataset evidence from hypotheses, then close the review.',
        decisionStatus: 'pending',
        decisionNote: null,
        decidedByAnalystId: null,
        decidedByAnalystName: null,
        decidedAt: null,
        isSimulatedDecision: false,
      },
    ];
  }

  return [
    {
      phase: 'initial_triage',
      title: 'Initial Triage',
      recommendation: `Validate detection triggers (${category.replace(/_/g, ' ')}) and verify severity/priority assignment against SLA.`,
      decisionStatus: 'pending',
      decisionNote: null,
      decidedByAnalystId: null,
      decidedByAnalystName: null,
      decidedAt: null,
      isSimulatedDecision: true,
    },
    {
      phase: 'evidence_collection',
      title: 'Evidence Collection',
      recommendation: `Collect simulated telemetry, authentication traces, and payload metadata involving ${ipScope} and ${assetScope}.`,
      decisionStatus: 'pending',
      decisionNote: null,
      decidedByAnalystId: null,
      decidedByAnalystName: null,
      decidedAt: null,
      isSimulatedDecision: true,
    },
    {
      phase: 'scope_assessment',
      title: 'Scope Assessment',
      recommendation: `Audit lateral spread, adjacent subnets, and session activity across ${accountScope} and ${assetScope}.`,
      decisionStatus: 'pending',
      decisionNote: null,
      decidedByAnalystId: null,
      decidedByAnalystName: null,
      decidedAt: null,
      isSimulatedDecision: true,
    },
    {
      phase: 'containment_planning',
      title: 'Containment Planning',
      recommendation: `Prepare containment actions for ${assetScope} and edge controls for ${ipScope} (recorded as analyst decision; live firewall/EDR execution is outside simulated mode).`,
      decisionStatus: 'pending',
      decisionNote: null,
      decidedByAnalystId: null,
      decidedByAnalystName: null,
      decidedAt: null,
      isSimulatedDecision: true,
    },
    {
      phase: 'eradication_planning',
      title: 'Eradication Planning',
      recommendation: `Plan credential rotation for ${accountScope}, persistence removal, and IOC blocklist updates.`,
      decisionStatus: 'pending',
      decisionNote: null,
      decidedByAnalystId: null,
      decidedByAnalystName: null,
      decidedAt: null,
      isSimulatedDecision: true,
    },
    {
      phase: 'recovery',
      title: 'Recovery',
      recommendation: `Validate clean telemetry baselines on ${assetScope} prior to restoring normal service workflows.`,
      decisionStatus: 'pending',
      decisionNote: null,
      decidedByAnalystId: null,
      decidedByAnalystName: null,
      decidedAt: null,
      isSimulatedDecision: true,
    },
    {
      phase: 'final_review',
      title: 'Final Incident Review',
      recommendation: 'Record final root-cause summary, verify all investigation tasks, and close incident.',
      decisionStatus: 'pending',
      decisionNote: null,
      decidedByAnalystId: null,
      decidedByAnalystName: null,
      decidedAt: null,
      isSimulatedDecision: true,
    },
  ];
}

export interface ThreatIntelligenceQueryFilter extends IndicatorQueryFilter {
  sortBy?: 'lastSeen' | 'reputationScore' | 'confidence' | 'severity';
  sortOrder?: 'asc' | 'desc';
}

export const DEFAULT_SANDBOX_ANALYSIS_LEASE_MS = 120_000;

export interface SentinelServiceOptions {
  sandboxRunningLeaseMs?: number;
  sandboxLeaseRenewIntervalMs?: number;
  requireExplicitActor?: boolean;
}

function sameTimestampInstant(a: string, b: string): boolean {
  const aMs = Date.parse(a);
  const bMs = Date.parse(b);
  if (Number.isFinite(aMs) && Number.isFinite(bMs)) {
    return aMs === bMs;
  }
  return a === b;
}

function resolveSandboxAnalysisLeaseMs(override?: number): number {
  if (typeof override === 'number' && Number.isFinite(override) && override > 0) {
    return Math.floor(override);
  }
  const raw = process.env.SANDBOX_ANALYSIS_LEASE_MS;
  if (!raw) return DEFAULT_SANDBOX_ANALYSIS_LEASE_MS;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : DEFAULT_SANDBOX_ANALYSIS_LEASE_MS;
}

function resolveSandboxAnalysisLeaseRenewIntervalMs(
  leaseMs: number,
  override?: number,
): number {
  const maxSafeInterval = Math.max(10, Math.floor(leaseMs / 2));
  if (typeof override === 'number' && Number.isFinite(override) && override > 0) {
    return Math.min(Math.floor(override), maxSafeInterval);
  }
  return Math.max(25, Math.floor(leaseMs / 3));
}

export class SentinelService {
  private readonly store: ISentinelDataStore;
  private readonly detectionEngine: SecurityDetectionEngine;
  private readonly datasetIngestion: DatasetIngestionService;
  private readonly providerRegistry = new ExternalThreatIntelRegistry();
  private readonly sandboxRunningLeaseMs: number;
  private readonly sandboxLeaseRenewIntervalMs: number;
  private readonly requireExplicitActor: boolean;

  constructor(
    store: ISentinelDataStore,
    detectionEngine: SecurityDetectionEngine,
    datasetIngestion?: DatasetIngestionService,
    options?: SentinelServiceOptions,
  ) {
    this.store = store;
    this.detectionEngine = detectionEngine;
    this.requireExplicitActor = Boolean(options?.requireExplicitActor);
    this.datasetIngestion =
      datasetIngestion ??
      new DatasetIngestionService(store, [], {
        requireExplicitActor: this.requireExplicitActor,
      });
    this.sandboxRunningLeaseMs = resolveSandboxAnalysisLeaseMs(options?.sandboxRunningLeaseMs);
    this.sandboxLeaseRenewIntervalMs = resolveSandboxAnalysisLeaseRenewIntervalMs(
      this.sandboxRunningLeaseMs,
      options?.sandboxLeaseRenewIntervalMs,
    );
  }

  public getDataStore(): ISentinelDataStore {
    return this.store;
  }

  private async resolveActingAnalyst(actor?: Analyst): Promise<Analyst> {
    if (actor) {
      return actor;
    }
    if (this.requireExplicitActor) {
      throw new SentinelServiceError('Authenticated analyst context is required.', 401);
    }
    return this.store.analysts.getActiveDemoAnalyst();
  }

  public getDatasetCatalog(): DatasetCatalogPayload {
    const datasets = this.datasetIngestion.listCatalog().map((entry) => {
      const adapter = this.datasetIngestion.getAdapter(entry.adapterId);
      return {
        ...entry,
        adapterEnabled: Boolean(adapter),
        adapterDisplayName: adapter?.displayName ?? entry.adapterId,
      };
    });

    return {
      datasets,
      limits: {
        maxFileBytes: INGESTION_LIMITS.maxFileBytes,
        maxRecordsPerImport: INGESTION_LIMITS.maxRecordsPerImport,
        maxLineLength: INGESTION_LIMITS.maxLineLength,
        maxRawExcerptLength: INGESTION_LIMITS.maxRawExcerptLength,
        maxTotalStoredEvents: INGESTION_LIMITS.maxTotalStoredEvents,
        allowedExtensions: [...INGESTION_LIMITS.allowedExtensions],
      },
    };
  }

  public async importPublicDataset(input: {
    datasetId?: string;
    adapterId?: string;
    sourceIdentifier?: string;
    sourceFileName: string;
    content: Buffer | Uint8Array | string;
    hasStableSourceLineNumbers?: boolean;
    sourceLineOffset?: number;
    referenceYear?: number;
    actor?: Analyst;
  }): Promise<DatasetImportApiPayload> {
    const requestedDatasetId = input.datasetId?.trim() || undefined;
    const requestedAdapterId = input.adapterId?.trim() || undefined;

    if (!requestedDatasetId && !requestedAdapterId) {
      throw new SentinelServiceError(
        'Either "datasetId" or "adapterId" must be provided to identify the target public dataset.',
        400,
      );
    }

    let catalogEntry = requestedDatasetId
      ? PUBLIC_DATASET_CATALOG.find((entry) => entry.datasetId === requestedDatasetId)
      : undefined;

    if (requestedDatasetId && !catalogEntry) {
      throw new SentinelServiceError(
        `Public dataset "${requestedDatasetId}" was not found in the dataset catalog.`,
        404,
      );
    }

    if (requestedAdapterId) {
      const registeredAdapter = this.datasetIngestion.getAdapter(requestedAdapterId);
      if (!registeredAdapter) {
        throw new SentinelServiceError(
          `Dataset adapter "${requestedAdapterId}" was not found.`,
          404,
        );
      }
      if (catalogEntry && catalogEntry.adapterId !== requestedAdapterId) {
        throw new SentinelServiceError(
          `Adapter "${requestedAdapterId}" does not match dataset "${catalogEntry.datasetId}" (expected "${catalogEntry.adapterId}").`,
          400,
        );
      }
      if (!catalogEntry) {
        catalogEntry = PUBLIC_DATASET_CATALOG.find(
          (entry) => entry.adapterId === requestedAdapterId,
        );
      }
    }

    const resolvedAdapterId = requestedAdapterId ?? catalogEntry?.adapterId;
    if (!resolvedAdapterId || !this.datasetIngestion.getAdapter(resolvedAdapterId)) {
      throw new SentinelServiceError('Target dataset adapter is not available.', 404);
    }

    const result = await this.datasetIngestion.importDataset({
      adapterId: resolvedAdapterId,
      datasetId: catalogEntry?.datasetId ?? requestedDatasetId,
      datasetName: catalogEntry?.datasetName,
      sourceIdentifier: input.sourceIdentifier,
      sourceFileName: input.sourceFileName,
      content: input.content,
      hasStableSourceLineNumbers: input.hasStableSourceLineNumbers,
      sourceLineOffset: input.sourceLineOffset,
      referenceYear: input.referenceYear,
      actorAnalyst: input.actor,
    });

    const rec = result.importRecord;
    return {
      importRecord: rec,
      idempotentDuplicate: result.idempotentDuplicate,
      summary: {
        importId: rec.importId,
        datasetId: rec.datasetId,
        adapterId: rec.adapterId,
        status: rec.status,
        totalLinesRead: rec.totalLinesRead,
        parsedEventsCount: rec.parsedEventsCount,
        importedEventsCount: rec.importedEventsCount,
        duplicateEventsSkipped: rec.duplicateEventsSkipped,
        malformedLinesSkipped: rec.malformedLinesSkipped,
        ignoredNoiseLines: rec.ignoredNoiseLines,
        warningsCount: rec.warnings.length,
        timeSpanStart: rec.timeSpanStart,
        timeSpanEnd: rec.timeSpanEnd,
      },
    };
  }

  public async listDatasetImports(
    filter: DatasetImportQueryFilter = {},
  ): Promise<DatasetImportHistoryPayload> {
    const limit = filter.limit ?? 25;
    const offset = filter.offset ?? 0;

    const page = await this.datasetIngestion.listImportsPage({
      datasetId: filter.datasetId,
      adapterId: filter.adapterId,
      status: filter.status,
      origin: filter.origin,
      search: filter.search,
      limit,
      offset,
    });

    return {
      imports: page.items,
      pagination: {
        total: page.total,
        limit: page.limit,
        offset: page.offset,
        returned: page.items.length,
        hasMore: page.hasMore,
      },
    };
  }

  public async getDatasetImportById(importId: string): Promise<DatasetImportRecord> {
    const found = await this.datasetIngestion.getImportById(importId);
    if (!found) {
      throw new SentinelServiceError(`Dataset import "${importId}" not found.`, 404);
    }
    return found;
  }

  public async getActiveAnalystProfile(): Promise<Analyst> {
    return this.store.analysts.getActiveDemoAnalyst();
  }

  public async listAnalysts(): Promise<Analyst[]> {
    return this.store.analysts.findAll();
  }

  public async listNotifications(): Promise<NotificationItem[]> {
    return this.store.notifications.findAll();
  }

  public async markNotificationRead(id: string): Promise<NotificationItem | null> {
    return this.store.notifications.markAsRead(id);
  }

  public async markAllNotificationsRead(): Promise<NotificationItem[]> {
    return this.store.notifications.markAllAsRead();
  }

  public async listSecurityEvents(filter?: EventQueryFilter): Promise<SecurityEvent[]> {
    if (filter?.limit !== undefined || filter?.offset !== undefined) {
      const page = await this.store.events.findPage(filter);
      return page.items;
    }
    return this.store.events.findAll(filter);
  }

  public async listSecurityEventsPage(
    filter?: EventQueryFilter,
  ): Promise<PaginatedResult<SecurityEvent>> {
    return this.store.events.findPage(filter);
  }

  private async evaluateAllDetections(): Promise<{
    events: SecurityEvent[];
    indicators: ThreatIndicator[];
    incidents: Incident[];
    rules: DetectionRule[];
    detections: DetectionAlert[];
  }> {
    const [events, indicators, incidents, configSnapshot] = await Promise.all([
      this.store.events.findAll(),
      this.store.indicators.findAll(),
      this.store.incidents.findAll(),
      this.store.detectionConfig.getSnapshot(),
    ]);

    const statusOverrides = new Map<string, DetectionAlertStatus>();
    const incidentLinkOverrides = new Map<string, string>();
    for (const override of configSnapshot.alertOverrides) {
      if (override.status !== undefined) {
        statusOverrides.set(override.detectionId, override.status);
      }
      if (override.linkedIncidentId !== undefined) {
        incidentLinkOverrides.set(override.detectionId, override.linkedIncidentId);
      }
    }

    const { rules, detections } = this.detectionEngine.evaluateDetections(
      events,
      indicators,
      incidents,
      statusOverrides,
      incidentLinkOverrides,
      configSnapshot.ruleConfigs,
    );
    return { events, indicators, incidents, rules, detections };
  }

  public async getDetectionRules(): Promise<DetectionRule[]> {
    const { rules } = await this.evaluateAllDetections();
    return rules;
  }

  public async toggleDetectionRule(
    ruleId: string,
    enabled: boolean,
    actor?: Analyst,
  ): Promise<DetectionRule> {
    if (!this.detectionEngine.hasRule(ruleId)) {
      throw new SentinelServiceError(`Detection rule "${ruleId}" not found.`, 404);
    }

    const ruleOrigin = this.detectionEngine.getRuleOrigin(ruleId) ?? 'SIMULATED';
    const isSimulated = ruleOrigin === 'SIMULATED';
    const activeAnalyst = await this.resolveActingAnalyst(actor);
    const nowIso = new Date().toISOString();

    await this.store.runInTransaction(async (tx) => {
      await tx.detectionConfig.upsertRuleEnabled(ruleId, enabled);
      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', `${isSimulated ? 'SIM' : 'PUB'}-AUD-`),
        timestamp: nowIso,
        actorAnalystId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        action: enabled ? 'detection_rule.enabled' : 'detection_rule.disabled',
        resourceType: 'detection_rule',
        resourceId: ruleId,
        origin: ruleOrigin,
        isSimulated,
        outcome: 'success',
        sourceContext: 'Threat Detection Module',
        details: `${enabled ? 'Enabled' : 'Disabled'} ${isSimulated ? 'simulated' : 'public dataset'} detection rule ${ruleId}.`,
      });
    });

    const rules = await this.getDetectionRules();
    const updated = rules.find((r) => r.id === ruleId);
    if (!updated) {
      throw new SentinelServiceError(`Detection rule "${ruleId}" not found after update.`, 404);
    }
    return updated;
  }

  public async updateDetectionRuleThreshold(
    ruleId: string,
    patch: UpdateDetectionRuleThresholdRequest,
    actor?: Analyst,
  ): Promise<DetectionRule> {
    if (!this.detectionEngine.hasRule(ruleId)) {
      throw new SentinelServiceError(`Detection rule "${ruleId}" not found.`, 404);
    }

    if (!PUBLIC_DATASET_CONFIGURABLE_RULES.has(ruleId)) {
      throw new SentinelServiceError(
        `Detection rule "${ruleId}" cannot have its threshold modified. Only public dataset rules (${Array.from(PUBLIC_DATASET_CONFIGURABLE_RULES).join(', ')}) support threshold configuration.`,
        400,
      );
    }

    if (patch.minCount === undefined && patch.windowMinutes === undefined) {
      throw new SentinelServiceError(
        'At least one threshold field ("minCount" or "windowMinutes") must be provided.',
        400,
      );
    }

    if (patch.minCount !== undefined) {
      if (
        typeof patch.minCount !== 'number' ||
        !Number.isInteger(patch.minCount) ||
        patch.minCount < RULE_THRESHOLD_BOUNDS.minCountMin ||
        patch.minCount > RULE_THRESHOLD_BOUNDS.minCountMax
      ) {
        throw new SentinelServiceError(
          `Field "minCount" must be an integer between ${RULE_THRESHOLD_BOUNDS.minCountMin} and ${RULE_THRESHOLD_BOUNDS.minCountMax}.`,
          400,
        );
      }
    }

    if (patch.windowMinutes !== undefined) {
      if (
        typeof patch.windowMinutes !== 'number' ||
        !Number.isInteger(patch.windowMinutes) ||
        patch.windowMinutes < RULE_THRESHOLD_BOUNDS.windowMinutesMin ||
        patch.windowMinutes > RULE_THRESHOLD_BOUNDS.windowMinutesMax
      ) {
        throw new SentinelServiceError(
          `Field "windowMinutes" must be an integer between ${RULE_THRESHOLD_BOUNDS.windowMinutesMin} and ${RULE_THRESHOLD_BOUNDS.windowMinutesMax}.`,
          400,
        );
      }
    }

    const persistedCfg = await this.store.detectionConfig.getRuleConfig(ruleId);
    const previousThreshold =
      persistedCfg?.thresholdConfig ?? this.detectionEngine.getRuleThreshold(ruleId);
    const updatedThreshold = this.detectionEngine.resolveRuleThreshold(
      ruleId,
      {
        minCount: patch.minCount,
        windowMinutes: patch.windowMinutes,
      },
      previousThreshold ?? undefined,
    );

    if (!previousThreshold || !updatedThreshold) {
      throw new SentinelServiceError(
        `Threshold configuration is unavailable for rule "${ruleId}".`,
        400,
      );
    }

    const activeAnalyst = await this.resolveActingAnalyst(actor);
    const nowIso = new Date().toISOString();

    await this.store.runInTransaction(async (tx) => {
      await tx.detectionConfig.upsertRuleThreshold(ruleId, updatedThreshold);
      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', 'PUB-AUD-'),
        timestamp: nowIso,
        actorAnalystId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        action: 'detection_rule.threshold.updated',
        resourceType: 'detection_rule',
        resourceId: ruleId,
        origin: 'PUBLIC_DATASET',
        isSimulated: false,
        outcome: 'success',
        sourceContext: 'Threat Detection Module',
        details: `Updated public dataset rule ${ruleId} threshold from {minCount: ${previousThreshold.minCount}, windowMinutes: ${previousThreshold.windowMinutes}} to {minCount: ${updatedThreshold.minCount}, windowMinutes: ${updatedThreshold.windowMinutes}}.`,
      });
    });

    const rules = await this.getDetectionRules();
    const updated = rules.find((r) => r.id === ruleId);
    if (!updated) {
      throw new SentinelServiceError(`Detection rule "${ruleId}" not found after update.`, 404);
    }
    return updated;
  }

  private buildDetectionSummary(
    detections: DetectionAlert[],
    rules: DetectionRule[],
  ): DetectionWorkspaceSummary {
    const severities: SeverityLevel[] = ['critical', 'high', 'medium', 'low', 'info'];
    const bySeverity = severities
      .map((severity) => ({
        severity,
        count: detections.filter((d) => d.severity === severity).length,
      }))
      .filter((entry) => entry.severity !== 'info' || entry.count > 0);

    const byCategory = ALL_DETECTION_CATEGORIES.map((category) => ({
      category,
      count: detections.filter((d) => d.detectionCategory === category).length,
    }));

    const windowMap = new Map<
      string,
      { window: string; critical: number; high: number; medium: number; low: number; total: number }
    >();
    const chronological = [...detections].sort(
      (a, b) => new Date(a.detectedAt).getTime() - new Date(b.detectedAt).getTime(),
    );

    for (const det of chronological) {
      const datePart = det.detectedAt.slice(5, 10);
      const hourPart = det.detectedAt.slice(11, 13);
      const windowLabel = `${datePart} ${hourPart}:00`;
      const bucket = windowMap.get(windowLabel) ?? {
        window: windowLabel,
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
      windowMap.set(windowLabel, bucket);
    }

    const linkedIncidentSet = new Set(
      detections.map((d) => d.linkedIncidentId).filter((id): id is string => Boolean(id)),
    );

    return {
      totalDetections: detections.length,
      criticalAndHighCount: detections.filter(
        (d) => d.severity === 'critical' || d.severity === 'high',
      ).length,
      activeRulesCount: rules.filter((r) => r.enabled).length,
      totalRulesCount: rules.length,
      linkedIncidentsCount: linkedIncidentSet.size,
      iocMatchedDetectionsCount: detections.filter((d) => d.relatedIndicatorIds.length > 0).length,
      openCount: detections.filter((d) => d.status === 'open').length,
      bySeverity,
      byCategory,
      trendByWindow: Array.from(windowMap.values()),
    };
  }

  public async getDetectionsWorkspace(
    filter: DetectionQueryFilter = {},
  ): Promise<DetectionWorkspacePayload> {
    const { events, rules, detections } = await this.evaluateAllDetections();

    const availableSourceIps = Array.from(
      new Set(detections.flatMap((det) => det.sourceIps)),
    ).sort();
    const availableRuleNames = Array.from(new Set(rules.map((r) => r.name))).sort();

    let filtered = [...detections];

    if (filter.timeRange && filter.timeRange !== 'all') {
      const latestEventTs = events.reduce((maxTs, evt) => {
        const ts = Date.parse(evt.timestamp);
        return Number.isFinite(ts) && ts > maxTs ? ts : maxTs;
      }, 0);
      const anchorMs = latestEventTs > 0 ? latestEventTs : Date.now();
      const hoursMap: Record<Exclude<DetectionTimeRange, 'all'>, number> = {
        '6h': 6,
        '24h': 24,
        '7d': 24 * 7,
      };
      const cutoffMs = anchorMs - hoursMap[filter.timeRange] * 60 * 60 * 1000;
      filtered = filtered.filter((det) => Date.parse(det.detectedAt) >= cutoffMs);
    }

    if (filter.origin) {
      filtered = filtered.filter((det) => det.origin === filter.origin);
    }
    if (filter.datasetId) {
      filtered = filtered.filter((det) =>
        Boolean(det.datasetMeta?.datasetIds.includes(filter.datasetId!)),
      );
    }
    if (filter.importId) {
      filtered = filtered.filter((det) =>
        Boolean(det.datasetMeta?.importIds.includes(filter.importId!)),
      );
    }
    if (filter.severity) {
      filtered = filtered.filter((det) => det.severity === filter.severity);
    }
    if (filter.category) {
      filtered = filtered.filter((det) => det.detectionCategory === filter.category);
    }
    if (filter.status) {
      filtered = filtered.filter((det) => det.status === filter.status);
    }
    if (filter.sourceIp) {
      filtered = filtered.filter((det) => det.sourceIps.includes(filter.sourceIp!));
    }
    if (filter.ruleName) {
      filtered = filtered.filter((det) => det.ruleName === filter.ruleName);
    }
    if (filter.search && filter.search.trim().length > 0) {
      const q = filter.search.trim().toLowerCase();
      filtered = filtered.filter((det) =>
        [
          det.id,
          det.title,
          det.ruleId,
          det.ruleName,
          det.explanation,
          det.mitreTechnique,
          ...det.sourceIps,
          ...det.destinationIps,
          ...det.affectedHosts,
          ...det.associatedEventIds,
          ...(det.datasetMeta?.datasetNames ?? []),
          ...(det.datasetMeta?.datasetIds ?? []),
          ...(det.datasetMeta?.importIds ?? []),
          ...(det.datasetMeta?.actorUsernames ?? []),
          det.linkedIncidentId ?? '',
        ].some((field) => field.toLowerCase().includes(q)),
      );
    }

    const sortBy = filter.sortBy ?? 'detectedAt';
    const sortOrder = filter.sortOrder ?? 'desc';
    const dir = sortOrder === 'asc' ? 1 : -1;

    filtered.sort((a, b) => {
      if (sortBy === 'severity') {
        const diff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
        if (diff !== 0) return diff * dir;
      } else if (sortBy === 'confidence') {
        const diff = a.confidence - b.confidence;
        if (diff !== 0) return diff * dir;
      } else if (sortBy === 'matchedEventCount') {
        const diff = a.matchedEventCount - b.matchedEventCount;
        if (diff !== 0) return diff * dir;
      }
      return (Date.parse(a.detectedAt) - Date.parse(b.detectedAt)) * dir;
    });

    return {
      detections: filtered,
      rules,
      summary: this.buildDetectionSummary(filtered, rules),
      availableSourceIps,
      availableRuleNames,
    };
  }

  public async getDetectionDetail(detectionId: string): Promise<DetectionDetailPayload> {
    const [{ events, indicators, incidents, rules, detections }, analysts] = await Promise.all([
      this.evaluateAllDetections(),
      this.store.analysts.findAll(),
    ]);

    const detection = detections.find((d) => d.id === detectionId);
    if (!detection) {
      throw new SentinelServiceError(`Detection "${detectionId}" not found.`, 404);
    }

    const rule = rules.find((r) => r.id === detection.ruleId);
    if (!rule) {
      throw new SentinelServiceError(`Rule "${detection.ruleId}" not found.`, 404);
    }

    const relatedEvents = events
      .filter((evt) => detection.associatedEventIds.includes(evt.id))
      .sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));

    const relatedIndicators = indicators.filter((ioc) =>
      detection.relatedIndicatorIds.includes(ioc.id),
    );

    const linkedIncident = detection.linkedIncidentId
      ? incidents.find((inc) => inc.id === detection.linkedIncidentId) ?? null
      : null;

    return {
      detection,
      rule,
      relatedEvents,
      relatedIndicators,
      linkedIncident,
      availableIncidents: incidents,
      analysts,
    };
  }

  public async updateDetectionStatus(
    detectionId: string,
    status: DetectionAlertStatus,
    actor?: Analyst,
  ): Promise<DetectionAlert> {
    const { detections } = await this.evaluateAllDetections();
    const target = detections.find((d) => d.id === detectionId);
    if (!target) {
      throw new SentinelServiceError(`Detection "${detectionId}" not found.`, 404);
    }

    const activeAnalyst = await this.resolveActingAnalyst(actor);
    const nowIso = new Date().toISOString();

    await this.store.runInTransaction(async (tx) => {
      await tx.detectionConfig.upsertAlertStatus(detectionId, status);
      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', `${target.isSimulated ? 'SIM' : 'PUB'}-AUD-`),
        timestamp: nowIso,
        actorAnalystId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        action: 'detection.status.updated',
        resourceType: 'detection',
        resourceId: detectionId,
        origin: target.origin,
        isSimulated: target.isSimulated,
        outcome: 'success',
        sourceContext: 'Threat Detection Module',
        details: `Updated detection ${detectionId} (${target.ruleId}) triage status from "${target.status}" to "${status}".`,
      });
    });

    const refreshed = await this.evaluateAllDetections();
    const updated = refreshed.detections.find((d) => d.id === detectionId);
    if (!updated) {
      throw new SentinelServiceError(`Detection "${detectionId}" not found after update.`, 404);
    }
    return updated;
  }

  public async createIncidentFromDetection(
    detectionId: string,
    input: CreateIncidentFromDetectionRequest = {},
    actor?: Analyst,
  ): Promise<{ incident: Incident; detail: DetectionDetailPayload }> {
    const [{ detections, incidents, events }, analysts, activeAnalyst] = await Promise.all([
      this.evaluateAllDetections(),
      this.store.analysts.findAll(),
      this.resolveActingAnalyst(actor),
    ]);

    const detection = detections.find((d) => d.id === detectionId);
    if (!detection) {
      throw new SentinelServiceError(`Detection "${detectionId}" not found.`, 404);
    }

    const existingLinkedIncident =
      detection.linkedIncidentId ??
      incidents.find((inc) => inc.linkedDetectionIds?.includes(detectionId))?.id ??
      null;

    if (existingLinkedIncident) {
      throw new SentinelServiceError(
        `Detection ${detectionId} is already linked to incident ${existingLinkedIncident}. Open that incident or link to another existing incident instead.`,
        409,
      );
    }

    const assignedAnalystId =
      input.assignedAnalystId && analysts.some((a) => a.id === input.assignedAnalystId)
        ? input.assignedAnalystId
        : activeAnalyst.id;
    const assignedAnalyst = analysts.find((a) => a.id === assignedAnalystId) ?? activeAnalyst;

    const severity = input.severity ?? detection.severity;
    const priority = input.priority ?? mapSeverityToPriority(severity);
    const category =
      input.category ?? mapDetectionCategoryToIncidentCategory(detection.detectionCategory);
    const title = (input.title?.trim() || detection.title).slice(0, 140);
    const description = (input.description?.trim() || detection.explanation).slice(0, 600);

    const isPublicDataset = detection.origin === 'PUBLIC_DATASET';
    const incidentOrigin = detection.origin;
    const isSimulated = detection.isSimulated;
    const idPrefix = isPublicDataset ? 'PUB' : 'SIM';

    const matchedEvents = events.filter((e) => detection.associatedEventIds.includes(e.id));
    const affectedAccounts = extractAccountsFromEvents(matchedEvents);
    const nowIso = new Date().toISOString();
    const slaBySeverity: Record<SeverityLevel, number> = {
      critical: 45,
      high: 90,
      medium: 180,
      low: 360,
      info: 720,
    };

    let incidentDatasetMeta: IncidentDatasetMetadata | undefined;
    if (isPublicDataset) {
      const datasetIds = Array.from(
        new Set([
          ...(detection.datasetMeta?.datasetIds ?? []),
          ...matchedEvents.map((e) => e.datasetMeta?.datasetId ?? '').filter(Boolean),
        ]),
      ).sort();
      const datasetNames = Array.from(
        new Set([
          ...(detection.datasetMeta?.datasetNames ?? []),
          ...matchedEvents.map((e) => e.datasetMeta?.datasetName ?? '').filter(Boolean),
        ]),
      ).sort();
      const importIds = Array.from(
        new Set([
          ...(detection.datasetMeta?.importIds ?? []),
          ...matchedEvents.map((e) => e.datasetMeta?.importId ?? '').filter(Boolean),
        ]),
      ).sort();
      const timestampYearInferred =
        Boolean(detection.datasetMeta?.timestampYearInferred) ||
        matchedEvents.some((e) => Boolean(e.datasetMeta?.timestampYearInferred));
      const datasetDisplay =
        datasetNames.length > 0 ? datasetNames.join(', ') : 'Public Security Dataset';
      const importDisplay = importIds.length > 0 ? importIds.join(', ') : 'unspecified-import';

      incidentDatasetMeta = {
        datasetIds,
        datasetNames,
        importIds,
        isHistorical: true,
        timestampYearInferred,
        historicalDisclosure: `Historical public dataset incident derived from ${datasetDisplay} (import: ${importDisplay}). This record reflects imported historical logs rather than live infrastructure telemetry; no automated containment or live response actions have been executed.`,
      };
    }

    const investigationFindings = [
      `Escalated from rule ${detection.ruleId} (${detection.mitreTechnique}) with ${detection.confidence}% confidence.`,
      `Correlated ${detection.matchedEventCount} ${isPublicDataset ? 'historical public dataset' : 'simulated'} event(s): ${detection.associatedEventIds.join(', ')}.`,
      ...(incidentDatasetMeta
        ? [
            `Dataset provenance: ${incidentDatasetMeta.datasetNames.join(', ') || 'Public Security Dataset'} (import: ${incidentDatasetMeta.importIds.join(', ') || 'unspecified'}).`,
            `Historical disclosure: ${incidentDatasetMeta.historicalDisclosure}`,
          ]
        : []),
      ...detection.conditions.map((c) => `Triggered condition: ${c}`),
    ];

    const evidenceArtifacts = [
      ...detection.associatedEventIds,
      ...detection.relatedIndicatorIds,
      ...(incidentDatasetMeta
        ? [
            ...incidentDatasetMeta.datasetNames.map((name) => `dataset:${name}`),
            ...incidentDatasetMeta.importIds.map((imp) => `import:${imp}`),
          ]
        : []),
    ];

    const incident = await this.store.runInTransaction(async (tx) => {
      const candidateId = await tx.ids.nextId('incident', `${idPrefix}-INC-2026-`);
      const nextIncident: Incident = {
        id: candidateId,
        title,
        description,
        origin: incidentOrigin,
        isSimulated,
        severity,
        priority,
        category,
        status: 'open',
        assignedAnalystId,
        createdAt: nowIso,
        updatedAt: nowIso,
        resolvedAt: null,
        closedAt: null,
        resolutionSummary: null,
        affectedAssets: [...detection.affectedHosts],
        affectedAccounts,
        relatedEventIds: [...detection.associatedEventIds],
        indicatorIds: [...detection.relatedIndicatorIds],
        linkedDetectionIds: [detection.id],
        ...(incidentDatasetMeta ? { datasetMeta: incidentDatasetMeta } : {}),
        riskScore: Math.min(98, Math.max(45, Math.round(detection.confidence * 0.96))),
        slaMinutesRemaining: slaBySeverity[severity],
      };

      await tx.incidents.create(nextIncident);

      const investigation: Investigation = {
        id: await tx.ids.nextId('investigation', `${idPrefix}-INV-`),
        incidentId: nextIncident.id,
        title: `Escalated Detection Dossier: ${detection.ruleName}`,
        leadAnalystId: assignedAnalystId,
        status: 'active',
        origin: incidentOrigin,
        isSimulated,
        startedAt: nowIso,
        updatedAt: nowIso,
        hypothesis: detection.explanation,
        findings: investigationFindings,
        timelineEntries: [
          {
            id: await tx.ids.nextId('timeline', 'TL-'),
            timestamp: detection.detectedAt,
            authorId: activeAnalyst.id,
            authorName: activeAnalyst.name,
            eventType: 'detection_linked',
            summary: `Detection ${detection.id} triggered by ${detection.ruleId} (${detection.ruleName}).`,
          },
          {
            id: await tx.ids.nextId('timeline', 'TL-'),
            timestamp: nowIso,
            authorId: activeAnalyst.id,
            authorName: activeAnalyst.name,
            eventType: 'incident_created',
            summary: `Created ${isPublicDataset ? 'historical public dataset ' : ''}incident ${nextIncident.id} (${nextIncident.priority.toUpperCase()} / ${nextIncident.severity}) and assigned to ${assignedAnalyst.name}.`,
          },
        ],
        evidenceArtifacts,
        notes: [
          {
            id: await tx.ids.nextId('note', 'NOTE-'),
            incidentId: nextIncident.id,
            authorId: activeAnalyst.id,
            authorName: activeAnalyst.name,
            createdAt: nowIso,
            noteType: 'observation',
            content: incidentDatasetMeta
              ? `Escalated from historical public dataset detection ${detection.id}. ${incidentDatasetMeta.historicalDisclosure} Recommended review: ${detection.recommendedAction}`
              : `Escalated from detection ${detection.id}. Recommended action: ${detection.recommendedAction}`,
          },
        ],
        tasks: [
          {
            id: await tx.ids.nextId('task', 'TASK-'),
            incidentId: nextIncident.id,
            title: `Review triggered detection ${detection.id} (${detection.ruleId})`,
            description: detection.recommendedAction,
            assignedAnalystId,
            priority: severity === 'info' ? 'low' : severity,
            status: 'pending',
            createdAt: nowIso,
            updatedAt: nowIso,
            completedAt: null,
            createdByAnalystId: activeAnalyst.id,
          },
        ],
        responseWorkflow: buildDefaultResponseWorkflow(
          category,
          nextIncident.affectedAssets,
          affectedAccounts,
          detection.sourceIps,
          isPublicDataset,
        ),
      };
      await tx.investigations.create(investigation);

      await tx.detectionConfig.upsertAlertIncidentLink(detection.id, nextIncident.id);
      if (detection.status === 'open') {
        await tx.detectionConfig.upsertAlertStatus(detection.id, 'investigating');
      }

      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', `${idPrefix}-AUD-`),
        timestamp: nowIso,
        actorAnalystId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        action: 'incident.created_from_detection',
        resourceType: 'incident',
        resourceId: nextIncident.id,
        origin: incidentOrigin,
        isSimulated,
        outcome: 'success',
        sourceContext: 'Threat Detection Module',
        details: `Created ${isPublicDataset ? 'historical public dataset' : 'simulated'} incident ${nextIncident.id} and dossier ${investigation.id} from detection ${detection.id} (${detection.ruleId}).`,
      });

      await tx.notifications.create({
        id: await tx.ids.nextId('notification', `${idPrefix}-NTF-`),
        title: `Incident Created: ${nextIncident.id}`,
        message: `Escalated detection ${detection.id} (${detection.ruleName}) into Incident Investigation.`,
        severity: nextIncident.severity,
        timestamp: nowIso,
        read: false,
        moduleId: 'incident-investigation',
        origin: incidentOrigin,
        isSimulated,
      });

      return nextIncident;
    });

    const detail = await this.getDetectionDetail(detection.id);
    return { incident, detail };
  }

  public async linkDetectionToIncident(
    detectionId: string,
    incidentId: string,
    actor?: Analyst,
  ): Promise<DetectionDetailPayload> {
    const [{ detections, events }, activeAnalyst] = await Promise.all([
      this.evaluateAllDetections(),
      this.resolveActingAnalyst(actor),
    ]);

    const detection = detections.find((d) => d.id === detectionId);
    if (!detection) {
      throw new SentinelServiceError(`Detection "${detectionId}" not found.`, 404);
    }

    const matchedEvents = events.filter((e) => detection.associatedEventIds.includes(e.id));
    const newlyExtractedAccounts = extractAccountsFromEvents(matchedEvents);
    const nowIso = new Date().toISOString();

    await this.store.runInTransaction(async (tx) => {
      const targetIncident = await tx.incidents.findByIdForUpdate(incidentId);
      if (!targetIncident) {
        throw new SentinelServiceError(`Incident "${incidentId}" not found.`, 404);
      }

      const inv = await this.ensureInvestigationForIncident(targetIncident, tx, true);
      await tx.incidents.update(targetIncident.id, {
        updatedAt: nowIso,
        affectedAssets: uniqueMerged(targetIncident.affectedAssets, detection.affectedHosts),
        affectedAccounts: uniqueMerged(targetIncident.affectedAccounts, newlyExtractedAccounts),
        relatedEventIds: uniqueMerged(
          targetIncident.relatedEventIds,
          detection.associatedEventIds,
        ),
        indicatorIds: uniqueMerged(
          targetIncident.indicatorIds,
          detection.relatedIndicatorIds,
        ),
        linkedDetectionIds: uniqueMerged(
          targetIncident.linkedDetectionIds ?? [],
          [detection.id],
        ),
      });

      await tx.investigations.update(inv.id, {
        updatedAt: nowIso,
        evidenceArtifacts: uniqueMerged(inv.evidenceArtifacts, [
          ...detection.associatedEventIds,
          ...detection.relatedIndicatorIds,
        ]),
        timelineEntries: [
          ...inv.timelineEntries,
          {
            id: await tx.ids.nextId('timeline', 'TL-'),
            timestamp: nowIso,
            authorId: activeAnalyst.id,
            authorName: activeAnalyst.name,
            eventType: 'detection_linked',
            summary: `Linked detection ${detection.id} (${detection.ruleId}) and correlated ${detection.associatedEventIds.length} event(s).`,
          },
        ],
      });

      const currentOverride = await tx.detectionConfig.getAlertOverride(detection.id);
      const effectiveStatus = currentOverride?.status ?? detection.status;
      await tx.detectionConfig.upsertAlertIncidentLink(detection.id, targetIncident.id);
      if (effectiveStatus === 'open') {
        await tx.detectionConfig.upsertAlertStatus(detection.id, 'investigating');
      }

      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', `${detection.isSimulated ? 'SIM' : 'PUB'}-AUD-`),
        timestamp: nowIso,
        actorAnalystId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        action: 'detection.incident.linked',
        resourceType: 'detection',
        resourceId: detection.id,
        origin: detection.origin,
        isSimulated: detection.isSimulated,
        outcome: 'success',
        sourceContext: 'Threat Detection Module',
        details: `Linked detection ${detection.id} (${detection.ruleId}) to existing incident ${targetIncident.id}.`,
      });
    });

    return this.getDetectionDetail(detection.id);
  }

  private async ensureInvestigationForIncident(
    incident: Incident,
    store?: ISentinelDataStore,
    lockForUpdate = false,
  ): Promise<Investigation> {
    const createInStore = async (targetStore: ISentinelDataStore): Promise<Investigation> => {
      const existing = lockForUpdate
        ? await targetStore.investigations.findByIncidentIdForUpdate(incident.id)
        : await targetStore.investigations.findByIncidentId(incident.id);
      if (existing) {
        return existing;
      }
      const created: Investigation = {
        id: await targetStore.ids.nextId(
          'investigation',
          `${incident.isSimulated ? 'SIM' : 'PUB'}-INV-`,
        ),
        incidentId: incident.id,
        title: `Investigation Dossier: ${incident.title}`,
        leadAnalystId: incident.assignedAnalystId,
        status:
          incident.status === 'resolved' || incident.status === 'closed'
            ? 'completed'
            : 'active',
        origin: incident.origin,
        isSimulated: incident.isSimulated,
        startedAt: incident.createdAt,
        updatedAt: incident.updatedAt,
        hypothesis: incident.description,
        findings: [],
        timelineEntries: [
          {
            id: await targetStore.ids.nextId('timeline', 'TL-'),
            timestamp: incident.createdAt,
            authorId: incident.assignedAnalystId,
            authorName: incident.assignedAnalystId,
            eventType: 'incident_created',
            summary: `Initialized investigation dossier for incident ${incident.id}.`,
          },
        ],
        evidenceArtifacts: [...incident.relatedEventIds, ...incident.indicatorIds],
        notes: [],
        tasks: [],
        responseWorkflow: buildDefaultResponseWorkflow(
          incident.category,
          incident.affectedAssets,
          incident.affectedAccounts,
          [],
        ),
      };
      return targetStore.investigations.create(created);
    };

    if (store) {
      return createInStore(store);
    }

    const existing = await this.store.investigations.findByIncidentId(incident.id);
    if (existing) {
      return existing;
    }

    try {
      return await this.store.runInTransaction((tx) => createInStore(tx));
    } catch (err) {
      if (isUniqueConstraintViolation(err, 'uq_investigations_incident_id')) {
        const winner = await this.store.investigations.findByIncidentId(incident.id);
        if (winner) {
          return winner;
        }
      }
      throw err;
    }
  }

  private buildIncidentSummary(
    incidents: Incident[],
    detections: DetectionAlert[],
  ): IncidentWorkspaceSummary {
    const severities: SeverityLevel[] = ['critical', 'high', 'medium', 'low'];
    const bySeverity = severities.map((severity) => ({
      severity,
      count: incidents.filter((inc) => inc.severity === severity).length,
    }));

    const byStatus = ALL_INCIDENT_STATUSES.map((status) => ({
      status,
      count: incidents.filter((inc) => inc.status === status).length,
    }));

    const byCategory = ALL_INCIDENT_CATEGORIES.map((category) => ({
      category,
      count: incidents.filter((inc) => inc.category === category).length,
    }));

    const activeCount = incidents.filter(
      (inc) => inc.status !== 'resolved' && inc.status !== 'closed',
    ).length;
    const resolvedAndClosedCount = incidents.filter(
      (inc) => inc.status === 'resolved' || inc.status === 'closed',
    ).length;

    const linkedDetectionIds = new Set<string>();
    for (const inc of incidents) {
      for (const detId of inc.linkedDetectionIds ?? []) {
        linkedDetectionIds.add(detId);
      }
    }
    for (const det of detections) {
      if (det.linkedIncidentId && incidents.some((i) => i.id === det.linkedIncidentId)) {
        linkedDetectionIds.add(det.id);
      }
    }

    return {
      totalIncidents: incidents.length,
      activeCount,
      criticalAndHighCount: incidents.filter(
        (inc) =>
          (inc.severity === 'critical' || inc.severity === 'high') &&
          inc.status !== 'resolved' &&
          inc.status !== 'closed',
      ).length,
      resolvedAndClosedCount,
      unassignedCount: incidents.filter((inc) => !inc.assignedAnalystId).length,
      totalLinkedDetections: linkedDetectionIds.size,
      bySeverity,
      byStatus,
      byCategory,
    };
  }

  public async getIncidentsWorkspace(
    filter: IncidentQueryFilter & {
      sortBy?: 'updatedAt' | 'createdAt' | 'severity' | 'riskScore';
      sortOrder?: 'asc' | 'desc';
    } = {},
  ): Promise<IncidentWorkspacePayload> {
    const [{ detections, events }, allIncidents, investigations, analysts] = await Promise.all([
      this.evaluateAllDetections(),
      this.store.incidents.findAll(filter),
      this.store.investigations.findAll(),
      this.store.analysts.findAll(),
    ]);

    let filtered = [...allIncidents];

    if (filter.timeRange && filter.timeRange !== 'all') {
      const latestTs = [...allIncidents.map((i) => i.updatedAt), ...events.map((e) => e.timestamp)]
        .map((ts) => Date.parse(ts))
        .filter((ms) => Number.isFinite(ms))
        .reduce((max, ms) => (ms > max ? ms : max), 0);
      const anchorMs = latestTs > 0 ? latestTs : Date.now();
      const hoursMap: Record<Exclude<DetectionTimeRange, 'all'>, number> = {
        '6h': 6,
        '24h': 24,
        '7d': 24 * 7,
      };
      const cutoffMs = anchorMs - hoursMap[filter.timeRange] * 60 * 60 * 1000;
      filtered = filtered.filter((inc) => Date.parse(inc.updatedAt) >= cutoffMs);
    }

    const sortBy = filter.sortBy ?? 'updatedAt';
    const sortOrder = filter.sortOrder ?? 'desc';
    const dir = sortOrder === 'asc' ? 1 : -1;

    filtered.sort((a, b) => {
      if (sortBy === 'severity') {
        const diff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
        if (diff !== 0) return diff * dir;
      } else if (sortBy === 'riskScore') {
        const diff = a.riskScore - b.riskScore;
        if (diff !== 0) return diff * dir;
      } else if (sortBy === 'createdAt') {
        const diff = Date.parse(a.createdAt) - Date.parse(b.createdAt);
        if (diff !== 0) return diff * dir;
      }
      return (Date.parse(a.updatedAt) - Date.parse(b.updatedAt)) * dir;
    });

    return {
      incidents: filtered,
      investigations,
      analysts,
      summary: this.buildIncidentSummary(filtered, detections),
      availableDetections: detections,
    };
  }

  public async getIncidentDetail(incidentId: string): Promise<IncidentDetailPayload> {
    const [{ events, indicators, detections }, incident, analysts, auditLogs] = await Promise.all([
      this.evaluateAllDetections(),
      this.store.incidents.findById(incidentId),
      this.store.analysts.findAll(),
      this.store.auditLogs.findAll(),
    ]);

    if (!incident) {
      throw new SentinelServiceError(`Incident "${incidentId}" not found.`, 404);
    }

    const investigation = await this.ensureInvestigationForIncident(incident);

    const linkedDetections = detections.filter(
      (det) =>
        det.linkedIncidentId === incident.id ||
        (incident.linkedDetectionIds ?? []).includes(det.id),
    );

    const correlatedEventIds = new Set([
      ...incident.relatedEventIds,
      ...linkedDetections.flatMap((d) => d.associatedEventIds),
    ]);
    const relatedEvents = events
      .filter((evt) => correlatedEventIds.has(evt.id))
      .sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp));

    const correlatedIndicatorIds = new Set([
      ...incident.indicatorIds,
      ...linkedDetections.flatMap((d) => d.relatedIndicatorIds),
    ]);
    const relatedIndicators = indicators.filter((ioc) => correlatedIndicatorIds.has(ioc.id));

    const sourceIps = Array.from(new Set(relatedEvents.map((e) => e.sourceIp))).sort();
    const destinationIps = Array.from(new Set(relatedEvents.map((e) => e.destinationIp))).sort();

    const relatedAuditLogs = auditLogs.filter(
      (log) => log.resourceId === incident.id || log.resourceId === investigation.id,
    );

    const availableDetectionsToLink = detections.filter(
      (d) => d.linkedIncidentId !== incident.id,
    );
    const availableEventsToLink = events.filter((e) => !correlatedEventIds.has(e.id));
    const availableIndicatorsToLink = indicators.filter(
      (i) => !correlatedIndicatorIds.has(i.id),
    );

    const linkedSandboxInvestigations = await this.store.sandboxInvestigations.findAll({
      linkedIncidentId: incident.id,
    });

    return {
      incident,
      investigation,
      analysts,
      linkedDetections,
      relatedEvents,
      relatedIndicators,
      relatedAuditLogs,
      allowedTransitions: VALID_INCIDENT_TRANSITIONS[incident.status],
      sourceIps,
      destinationIps,
      availableDetectionsToLink,
      availableEventsToLink,
      availableIndicatorsToLink,
      linkedSandboxInvestigations,
    };
  }

  public async createIncident(
    input: CreateIncidentRequest,
    actor?: Analyst,
  ): Promise<IncidentDetailPayload> {
    if (input.sourceDetectionId) {
      const { incident } = await this.createIncidentFromDetection(
        input.sourceDetectionId,
        {
          title: input.title,
          description: input.description,
          severity: input.severity,
          priority: input.priority,
          category: input.category,
          assignedAnalystId: input.assignedAnalystId,
        },
        actor,
      );
      return this.getIncidentDetail(incident.id);
    }

    const [{ events, indicators }, incidents, analysts, activeAnalyst] = await Promise.all([
      this.evaluateAllDetections(),
      this.store.incidents.findAll(),
      this.store.analysts.findAll(),
      this.resolveActingAnalyst(actor),
    ]);

    const assignedAnalystId =
      input.assignedAnalystId && analysts.some((a) => a.id === input.assignedAnalystId)
        ? input.assignedAnalystId
        : activeAnalyst.id;
    const assignedAnalyst = analysts.find((a) => a.id === assignedAnalystId) ?? activeAnalyst;

    const validEventIds = (input.relatedEventIds ?? []).filter((id) =>
      events.some((e) => e.id === id),
    );
    const matchedEvents = events.filter((e) => validEventIds.includes(e.id));
    const validIndicatorIds = (input.indicatorIds ?? []).filter((id) =>
      indicators.some((i) => i.id === id),
    );

    const affectedAssets = uniqueMerged(
      input.affectedAssets ?? [],
      matchedEvents.map((e) => e.host),
    );
    const affectedAccounts = uniqueMerged(
      input.affectedAccounts ?? [],
      extractAccountsFromEvents(matchedEvents),
    );

    const nowIso = new Date().toISOString();
    const priority = input.priority ?? mapSeverityToPriority(input.severity);
    const slaBySeverity: Record<SeverityLevel, number> = {
      critical: 45,
      high: 90,
      medium: 180,
      low: 360,
      info: 720,
    };
    const riskBySeverity: Record<SeverityLevel, number> = {
      critical: 90,
      high: 78,
      medium: 58,
      low: 35,
      info: 20,
    };

    const incident = await this.store.runInTransaction(async (tx) => {
      const candidateId = await tx.ids.nextId('incident', 'SIM-INC-2026-');
      const nextIncident: Incident = {
        id: candidateId,
        title: input.title.trim().slice(0, 140),
        description: input.description.trim().slice(0, 600),
        origin: 'SIMULATED',
        isSimulated: true,
        severity: input.severity,
        priority,
        category: input.category,
        status: 'new',
        assignedAnalystId,
        createdAt: nowIso,
        updatedAt: nowIso,
        resolvedAt: null,
        closedAt: null,
        resolutionSummary: null,
        affectedAssets,
        affectedAccounts,
        relatedEventIds: validEventIds,
        indicatorIds: validIndicatorIds,
        linkedDetectionIds: [],
        riskScore: riskBySeverity[input.severity],
        slaMinutesRemaining: slaBySeverity[input.severity],
      };

      await tx.incidents.create(nextIncident);

      const investigation: Investigation = {
        id: await tx.ids.nextId('investigation', 'SIM-INV-'),
        incidentId: nextIncident.id,
        title: `Investigation Dossier: ${nextIncident.title}`,
        leadAnalystId: assignedAnalystId,
        status: 'active',
        origin: 'SIMULATED',
        isSimulated: true,
        startedAt: nowIso,
        updatedAt: nowIso,
        hypothesis: nextIncident.description,
        findings: [],
        timelineEntries: [
          {
            id: await tx.ids.nextId('timeline', 'TL-'),
            timestamp: nowIso,
            authorId: activeAnalyst.id,
            authorName: activeAnalyst.name,
            eventType: 'incident_created',
            summary: `Created simulated incident ${nextIncident.id} (${priority.toUpperCase()} / ${nextIncident.severity}) assigned to ${assignedAnalyst.name}.`,
          },
        ],
        evidenceArtifacts: [...validEventIds, ...validIndicatorIds],
        notes: [],
        tasks: [],
        responseWorkflow: buildDefaultResponseWorkflow(
          nextIncident.category,
          affectedAssets,
          affectedAccounts,
          matchedEvents.map((e) => e.sourceIp),
        ),
      };
      await tx.investigations.create(investigation);

      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', 'SIM-AUD-'),
        timestamp: nowIso,
        actorAnalystId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        action: 'incident.created',
        resourceType: 'incident',
        resourceId: nextIncident.id,
        origin: 'SIMULATED',
        isSimulated: true,
        outcome: 'success',
        sourceContext: 'Incident Investigation Module',
        details: `Created simulated incident ${nextIncident.id} (${nextIncident.severity}, ${nextIncident.category}) assigned to ${assignedAnalyst.name}.`,
      });

      await tx.notifications.create({
        id: await tx.ids.nextId('notification', 'SIM-NTF-'),
        title: `New Incident: ${nextIncident.id}`,
        message: `${nextIncident.title} assigned to ${assignedAnalyst.name}.`,
        severity: nextIncident.severity,
        timestamp: nowIso,
        read: false,
        moduleId: 'incident-investigation',
        origin: 'SIMULATED',
        isSimulated: true,
      });

      return nextIncident;
    });

    return this.getIncidentDetail(incident.id);
  }

  public async updateIncident(
    incidentId: string,
    patch: UpdateIncidentRequest,
    actor?: Analyst,
  ): Promise<IncidentDetailPayload> {
    const [analysts, activeAnalyst] = await Promise.all([
      this.store.analysts.findAll(),
      this.resolveActingAnalyst(actor),
    ]);

    if (patch.assignedAnalystId && !analysts.some((a) => a.id === patch.assignedAnalystId)) {
      throw new SentinelServiceError(
        `Analyst "${patch.assignedAnalystId}" not found.`,
        400,
      );
    }

    const nowIso = new Date().toISOString();

    await this.store.runInTransaction(async (tx) => {
      const existing = await tx.incidents.findByIdForUpdate(incidentId);
      if (!existing) {
        throw new SentinelServiceError(`Incident "${incidentId}" not found.`, 404);
      }

      if (patch.status && patch.status !== existing.status) {
        const allowed = VALID_INCIDENT_TRANSITIONS[existing.status];
        if (!allowed.includes(patch.status)) {
          throw new SentinelServiceError(
            `Invalid status transition from "${existing.status}" to "${patch.status}". Allowed transitions: ${allowed.join(', ')}.`,
            400,
          );
        }
      }

      const nextStatus = patch.status ?? existing.status;
      const nextSeverity = patch.severity ?? existing.severity;
      const nextPriority = patch.priority ?? existing.priority;
      const nextCategory = patch.category ?? existing.category;
      const nextAnalystId = patch.assignedAnalystId ?? existing.assignedAnalystId;

      const updatedFields: Partial<Incident> = {
        status: nextStatus,
        severity: nextSeverity,
        priority: nextPriority,
        category: nextCategory,
        assignedAnalystId: nextAnalystId,
        title: patch.title?.trim() ? patch.title.trim().slice(0, 140) : existing.title,
        description: patch.description?.trim()
          ? patch.description.trim().slice(0, 600)
          : existing.description,
        resolutionSummary:
          patch.resolutionSummary !== undefined
            ? patch.resolutionSummary.trim().slice(0, 500) || null
            : existing.resolutionSummary,
        resolvedAt:
          nextStatus === 'resolved'
            ? nowIso
            : nextStatus === 'open' || nextStatus === 'investigating'
              ? null
              : existing.resolvedAt ?? null,
        closedAt:
          nextStatus === 'closed'
            ? nowIso
            : nextStatus === 'open' || nextStatus === 'investigating'
              ? null
              : existing.closedAt ?? null,
        updatedAt: nowIso,
      };

      const investigation = await this.ensureInvestigationForIncident(existing, tx, true);
      const newTimelineEntries: InvestigationTimelineEntry[] = [...investigation.timelineEntries];
      const auditEntries: AuditLog[] = [];

      if (patch.status && patch.status !== existing.status) {
        const summary =
          patch.status === 'resolved' || patch.status === 'closed'
            ? `Transitioned incident status from "${existing.status}" to "${patch.status}"${patch.resolutionSummary ? `: ${patch.resolutionSummary}` : '.'}`
            : `Transitioned incident status from "${existing.status}" to "${patch.status}".`;
        newTimelineEntries.push({
          id: await tx.ids.nextId('timeline', 'TL-'),
          timestamp: nowIso,
          authorId: activeAnalyst.id,
          authorName: activeAnalyst.name,
          eventType:
            patch.status === 'resolved' || patch.status === 'closed'
              ? 'resolved'
              : 'status_changed',
          summary,
        });
        auditEntries.push({
          id: await tx.ids.nextId('audit', 'SIM-AUD-'),
          timestamp: nowIso,
          actorAnalystId: activeAnalyst.id,
          actorName: activeAnalyst.name,
          action:
            patch.status === 'resolved'
              ? 'incident.resolved'
              : patch.status === 'closed'
                ? 'incident.closed'
                : 'incident.status.transitioned',
          resourceType: 'incident',
          resourceId: existing.id,
          origin: 'SIMULATED',
          isSimulated: true,
          outcome: 'success',
          sourceContext: 'Incident Investigation Module',
          details: summary,
        });
      }

      if (patch.severity && patch.severity !== existing.severity) {
        const summary = `Updated incident severity from "${existing.severity}" to "${patch.severity}".`;
        newTimelineEntries.push({
          id: await tx.ids.nextId('timeline', 'TL-'),
          timestamp: nowIso,
          authorId: activeAnalyst.id,
          authorName: activeAnalyst.name,
          eventType: 'severity_changed',
          summary,
        });
        auditEntries.push({
          id: await tx.ids.nextId('audit', 'SIM-AUD-'),
          timestamp: nowIso,
          actorAnalystId: activeAnalyst.id,
          actorName: activeAnalyst.name,
          action: 'incident.severity.updated',
          resourceType: 'incident',
          resourceId: existing.id,
          origin: 'SIMULATED',
          isSimulated: true,
          outcome: 'success',
          sourceContext: 'Incident Investigation Module',
          details: summary,
        });
      }

      if (patch.assignedAnalystId && patch.assignedAnalystId !== existing.assignedAnalystId) {
        const newAnalyst = analysts.find((a) => a.id === patch.assignedAnalystId);
        const summary = `Assigned incident responder to ${newAnalyst?.name ?? patch.assignedAnalystId}.`;
        newTimelineEntries.push({
          id: await tx.ids.nextId('timeline', 'TL-'),
          timestamp: nowIso,
          authorId: activeAnalyst.id,
          authorName: activeAnalyst.name,
          eventType: 'analyst_assigned',
          summary,
        });
        auditEntries.push({
          id: await tx.ids.nextId('audit', 'SIM-AUD-'),
          timestamp: nowIso,
          actorAnalystId: activeAnalyst.id,
          actorName: activeAnalyst.name,
          action: 'incident.analyst.assigned',
          resourceType: 'incident',
          resourceId: existing.id,
          origin: 'SIMULATED',
          isSimulated: true,
          outcome: 'success',
          sourceContext: 'Incident Investigation Module',
          details: summary,
        });
      }

      if (
        (patch.priority && patch.priority !== existing.priority) ||
        (patch.category && patch.category !== existing.category) ||
        (patch.title && patch.title.trim() !== existing.title) ||
        (patch.description && patch.description.trim() !== existing.description)
      ) {
        auditEntries.push({
          id: await tx.ids.nextId('audit', 'SIM-AUD-'),
          timestamp: nowIso,
          actorAnalystId: activeAnalyst.id,
          actorName: activeAnalyst.name,
          action: 'incident.updated',
          resourceType: 'incident',
          resourceId: existing.id,
          origin: 'SIMULATED',
          isSimulated: true,
          outcome: 'success',
          sourceContext: 'Incident Investigation Module',
          details: `Updated incident metadata (${nextPriority.toUpperCase()}, ${nextCategory}).`,
        });
      }

      await tx.incidents.update(existing.id, updatedFields);
      await tx.investigations.update(investigation.id, {
        leadAnalystId: nextAnalystId,
        status:
          nextStatus === 'resolved' || nextStatus === 'closed'
            ? 'completed'
            : investigation.status === 'completed'
              ? 'active'
              : investigation.status,
        updatedAt: nowIso,
        timelineEntries: newTimelineEntries,
      });

      for (const entry of auditEntries) {
        await tx.auditLogs.create(entry);
      }
    });

    return this.getIncidentDetail(incidentId);
  }

  public async addInvestigationNote(
    incidentId: string,
    input: {
      noteType: InvestigationNote['noteType'];
      content: string;
    },
    actor?: Analyst,
  ): Promise<IncidentDetailPayload> {
    const trimmed = input.content.trim().slice(0, 1200);
    if (!trimmed) {
      throw new SentinelServiceError('Note content cannot be empty.', 400);
    }

    const activeAnalyst = await this.resolveActingAnalyst(actor);
    const nowIso = new Date().toISOString();

    await this.store.runInTransaction(async (tx) => {
      const incident = await tx.incidents.findByIdForUpdate(incidentId);
      if (!incident) {
        throw new SentinelServiceError(`Incident "${incidentId}" not found.`, 404);
      }
      const investigation = await this.ensureInvestigationForIncident(incident, tx, true);
      const note: InvestigationNote = {
        id: await tx.ids.nextId('note', 'NOTE-'),
        incidentId: incident.id,
        authorId: activeAnalyst.id,
        authorName: activeAnalyst.name,
        createdAt: nowIso,
        noteType: input.noteType,
        content: trimmed,
      };

      const updatedFindings =
        input.noteType === 'finding'
          ? [...investigation.findings, trimmed]
          : investigation.findings;

      await tx.investigations.update(investigation.id, {
        updatedAt: nowIso,
        findings: updatedFindings,
        notes: [...investigation.notes, note],
        timelineEntries: [
          ...investigation.timelineEntries,
          {
            id: await tx.ids.nextId('timeline', 'TL-'),
            timestamp: nowIso,
            authorId: activeAnalyst.id,
            authorName: activeAnalyst.name,
            eventType: 'note_added',
            summary: `Added ${input.noteType.replace('_', ' ')} note (${note.id}): ${trimmed.slice(0, 90)}${trimmed.length > 90 ? '...' : ''}`,
          },
        ],
      });
      await tx.incidents.update(incident.id, { updatedAt: nowIso });
      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', 'SIM-AUD-'),
        timestamp: nowIso,
        actorAnalystId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        action: 'investigation.note.added',
        resourceType: 'investigation',
        resourceId: investigation.id,
        origin: 'SIMULATED',
        isSimulated: true,
        outcome: 'success',
        sourceContext: 'Incident Investigation Module',
        details: `Added ${input.noteType} note ${note.id} to incident ${incident.id}.`,
      });
    });

    return this.getIncidentDetail(incidentId);
  }

  public async createInvestigationTask(
    incidentId: string,
    input: {
      title: string;
      description?: string;
      assignedAnalystId?: string;
      priority: Exclude<SeverityLevel, 'info'>;
    },
    actor?: Analyst,
  ): Promise<IncidentDetailPayload> {
    const title = input.title.trim().slice(0, 140);
    if (!title) {
      throw new SentinelServiceError('Task title is required.', 400);
    }

    const [analysts, activeAnalyst] = await Promise.all([
      this.store.analysts.findAll(),
      this.resolveActingAnalyst(actor),
    ]);
    const nowIso = new Date().toISOString();

    await this.store.runInTransaction(async (tx) => {
      const incident = await tx.incidents.findByIdForUpdate(incidentId);
      if (!incident) {
        throw new SentinelServiceError(`Incident "${incidentId}" not found.`, 404);
      }

      const assignedAnalystId =
        input.assignedAnalystId && analysts.some((a) => a.id === input.assignedAnalystId)
          ? input.assignedAnalystId
          : incident.assignedAnalystId;
      const assignedAnalyst = analysts.find((a) => a.id === assignedAnalystId);

      const investigation = await this.ensureInvestigationForIncident(incident, tx, true);
      const task: InvestigationTask = {
        id: await tx.ids.nextId('task', 'TASK-'),
        incidentId: incident.id,
        title,
        description: (input.description ?? '').trim().slice(0, 400),
        assignedAnalystId,
        priority: input.priority,
        status: 'pending',
        createdAt: nowIso,
        updatedAt: nowIso,
        completedAt: null,
        createdByAnalystId: activeAnalyst.id,
      };

      await tx.investigations.update(investigation.id, {
        updatedAt: nowIso,
        tasks: [...investigation.tasks, task],
        timelineEntries: [
          ...investigation.timelineEntries,
          {
            id: await tx.ids.nextId('timeline', 'TL-'),
            timestamp: nowIso,
            authorId: activeAnalyst.id,
            authorName: activeAnalyst.name,
            eventType: 'task_updated',
            summary: `Created task ${task.id} ("${task.title}") assigned to ${assignedAnalyst?.name ?? assignedAnalystId}.`,
          },
        ],
      });
      await tx.incidents.update(incident.id, { updatedAt: nowIso });
      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', 'SIM-AUD-'),
        timestamp: nowIso,
        actorAnalystId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        action: 'investigation.task.created',
        resourceType: 'investigation',
        resourceId: investigation.id,
        origin: 'SIMULATED',
        isSimulated: true,
        outcome: 'success',
        sourceContext: 'Incident Investigation Module',
        details: `Created investigation task ${task.id} ("${task.title}") for incident ${incident.id}.`,
      });
    });

    return this.getIncidentDetail(incidentId);
  }

  public async updateInvestigationTask(
    incidentId: string,
    taskId: string,
    patch: {
      status?: InvestigationTaskStatus;
      assignedAnalystId?: string;
      priority?: Exclude<SeverityLevel, 'info'>;
    },
    actor?: Analyst,
  ): Promise<IncidentDetailPayload> {
    const [analysts, activeAnalyst] = await Promise.all([
      this.store.analysts.findAll(),
      this.resolveActingAnalyst(actor),
    ]);

    if (patch.assignedAnalystId && !analysts.some((a) => a.id === patch.assignedAnalystId)) {
      throw new SentinelServiceError(
        `Analyst "${patch.assignedAnalystId}" not found.`,
        400,
      );
    }

    const nowIso = new Date().toISOString();

    await this.store.runInTransaction(async (tx) => {
      const incident = await tx.incidents.findByIdForUpdate(incidentId);
      if (!incident) {
        throw new SentinelServiceError(`Incident "${incidentId}" not found.`, 404);
      }
      const investigation = await this.ensureInvestigationForIncident(incident, tx, true);
      const taskIdx = investigation.tasks.findIndex((t) => t.id === taskId);
      if (taskIdx === -1) {
        throw new SentinelServiceError(`Task "${taskId}" not found on incident ${incidentId}.`, 404);
      }

      const existingTask = investigation.tasks[taskIdx];
      const nextStatus = patch.status ?? existingTask.status;

      const updatedTask: InvestigationTask = {
        ...existingTask,
        status: nextStatus,
        assignedAnalystId: patch.assignedAnalystId ?? existingTask.assignedAnalystId,
        priority: patch.priority ?? existingTask.priority,
        updatedAt: nowIso,
        completedAt:
          nextStatus === 'completed'
            ? existingTask.completedAt ?? nowIso
            : null,
      };

      const updatedTasks = [...investigation.tasks];
      updatedTasks[taskIdx] = updatedTask;

      await tx.investigations.update(investigation.id, {
        updatedAt: nowIso,
        tasks: updatedTasks,
        timelineEntries: [
          ...investigation.timelineEntries,
          {
            id: await tx.ids.nextId('timeline', 'TL-'),
            timestamp: nowIso,
            authorId: activeAnalyst.id,
            authorName: activeAnalyst.name,
            eventType: 'task_updated',
            summary: `Updated task ${taskId} ("${updatedTask.title}") status to "${updatedTask.status}".`,
          },
        ],
      });
      await tx.incidents.update(incident.id, { updatedAt: nowIso });
      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', 'SIM-AUD-'),
        timestamp: nowIso,
        actorAnalystId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        action:
          nextStatus === 'completed'
            ? 'investigation.task.completed'
            : 'investigation.task.updated',
        resourceType: 'investigation',
        resourceId: investigation.id,
        origin: 'SIMULATED',
        isSimulated: true,
        outcome: 'success',
        sourceContext: 'Incident Investigation Module',
        details: `Updated task ${taskId} on incident ${incident.id} (status: ${nextStatus}).`,
      });
    });

    return this.getIncidentDetail(incidentId);
  }

  public async recordResponseWorkflowDecision(
    incidentId: string,
    phase: ResponseWorkflowPhase,
    input: {
      decisionStatus: ResponseWorkflowItem['decisionStatus'];
      decisionNote?: string;
    },
    actor?: Analyst,
  ): Promise<IncidentDetailPayload> {
    const activeAnalyst = await this.resolveActingAnalyst(actor);
    const nowIso = new Date().toISOString();
    const cleanNote = input.decisionNote?.trim().slice(0, 500) || null;

    await this.store.runInTransaction(async (tx) => {
      const incident = await tx.incidents.findByIdForUpdate(incidentId);
      if (!incident) {
        throw new SentinelServiceError(`Incident "${incidentId}" not found.`, 404);
      }
      const investigation = await this.ensureInvestigationForIncident(incident, tx, true);
      const stepIdx = investigation.responseWorkflow.findIndex((s) => s.phase === phase);
      if (stepIdx === -1) {
        throw new SentinelServiceError(`Workflow phase "${phase}" not found.`, 404);
      }

      const existingStep = investigation.responseWorkflow[stepIdx];
      const updatedStep: ResponseWorkflowItem = {
        ...existingStep,
        decisionStatus: input.decisionStatus,
        decisionNote: cleanNote ?? existingStep.decisionNote,
        decidedByAnalystId: activeAnalyst.id,
        decidedByAnalystName: activeAnalyst.name,
        decidedAt: nowIso,
        isSimulatedDecision: true,
      };

      const updatedWorkflow = [...investigation.responseWorkflow];
      updatedWorkflow[stepIdx] = updatedStep;

      const summary = `Recorded analyst response decision (${input.decisionStatus}) for "${existingStep.title}"${cleanNote ? `: ${cleanNote}` : '.'}`;

      await tx.investigations.update(investigation.id, {
        updatedAt: nowIso,
        responseWorkflow: updatedWorkflow,
        timelineEntries: [
          ...investigation.timelineEntries,
          {
            id: await tx.ids.nextId('timeline', 'TL-'),
            timestamp: nowIso,
            authorId: activeAnalyst.id,
            authorName: activeAnalyst.name,
            eventType: 'response_decision',
            summary,
          },
        ],
      });
      await tx.incidents.update(incident.id, { updatedAt: nowIso });
      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', 'SIM-AUD-'),
        timestamp: nowIso,
        actorAnalystId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        action: 'incident.response_decision.recorded',
        resourceType: 'incident',
        resourceId: incident.id,
        origin: 'SIMULATED',
        isSimulated: true,
        outcome: 'success',
        sourceContext: 'Incident Investigation Module',
        details: summary,
      });
    });

    return this.getIncidentDetail(incidentId);
  }

  public async addIncidentEvidence(
    incidentId: string,
    input: {
      detectionId?: string;
      eventId?: string;
      indicatorId?: string;
      artifactLabel?: string;
      affectedAccount?: string;
    },
    actor?: Analyst,
  ): Promise<IncidentDetailPayload> {
    if (input.detectionId) {
      await this.linkDetectionToIncident(input.detectionId, incidentId, actor);
      return this.getIncidentDetail(incidentId);
    }

    const cleanLabel = input.artifactLabel?.trim().slice(0, 120) || '';
    const cleanAccount = input.affectedAccount?.trim().slice(0, 80) || '';

    if (!input.eventId && !input.indicatorId && !cleanLabel && !cleanAccount) {
      throw new SentinelServiceError(
        'Provide at least one detectionId, eventId, indicatorId, artifactLabel, or affectedAccount.',
        400,
      );
    }

    const activeAnalyst = await this.resolveActingAnalyst(actor);
    const nowIso = new Date().toISOString();

    await this.store.runInTransaction(async (tx) => {
      const incident = await tx.incidents.findByIdForUpdate(incidentId);
      if (!incident) {
        throw new SentinelServiceError(`Incident "${incidentId}" not found.`, 404);
      }

      const evt = input.eventId ? await tx.events.findById(input.eventId) : null;
      if (input.eventId && !evt) {
        throw new SentinelServiceError(`Security event "${input.eventId}" not found.`, 404);
      }

      const investigation = await this.ensureInvestigationForIncident(incident, tx, true);
      const ioc = input.indicatorId
        ? await tx.indicators.findByIdForUpdate(input.indicatorId)
        : null;
      if (input.indicatorId && !ioc) {
        throw new SentinelServiceError(`Threat indicator "${input.indicatorId}" not found.`, 404);
      }

      const addedDescriptions: string[] = [];
      const nextEventIds = [...incident.relatedEventIds];
      const nextIndicatorIds = [...incident.indicatorIds];
      const nextAssets = [...incident.affectedAssets];
      const nextAccounts = [...incident.affectedAccounts];
      const nextArtifacts = [...investigation.evidenceArtifacts];

      if (evt) {
        if (!nextEventIds.includes(evt.id)) nextEventIds.push(evt.id);
        if (!nextAssets.includes(evt.host)) nextAssets.push(evt.host);
        for (const acc of extractAccountsFromEvents([evt])) {
          if (!nextAccounts.includes(acc)) nextAccounts.push(acc);
        }
        if (!nextArtifacts.includes(evt.id)) nextArtifacts.push(evt.id);
        addedDescriptions.push(`event ${evt.id}`);
      }

      if (ioc) {
        if (!nextIndicatorIds.includes(ioc.id)) nextIndicatorIds.push(ioc.id);
        if (!nextArtifacts.includes(ioc.id)) nextArtifacts.push(ioc.id);
        addedDescriptions.push(`indicator ${ioc.id}`);

        await tx.indicators.update(ioc.id, {
          history: [
            ...ioc.history,
            {
              id: await tx.ids.nextId('indicator_history', 'IOC-H-'),
              timestamp: nowIso,
              actorId: activeAnalyst.id,
              actorName: activeAnalyst.name,
              actionType: 'incident_linked',
              summary: `Attached indicator to incident ${incident.id} (${incident.title}).`,
            },
          ],
        });
      }

      if (cleanLabel) {
        if (!nextArtifacts.includes(cleanLabel)) nextArtifacts.push(cleanLabel);
        addedDescriptions.push(`artifact "${cleanLabel}"`);
      }

      if (cleanAccount) {
        if (!nextAccounts.includes(cleanAccount)) nextAccounts.push(cleanAccount);
        addedDescriptions.push(`account "${cleanAccount}"`);
      }

      const summary = `Attached evidence to ${incident.id}: ${addedDescriptions.join(', ')}.`;

      await tx.incidents.update(incident.id, {
        updatedAt: nowIso,
        relatedEventIds: nextEventIds,
        indicatorIds: nextIndicatorIds,
        affectedAssets: nextAssets,
        affectedAccounts: nextAccounts,
      });
      await tx.investigations.update(investigation.id, {
        updatedAt: nowIso,
        evidenceArtifacts: nextArtifacts,
        timelineEntries: [
          ...investigation.timelineEntries,
          {
            id: await tx.ids.nextId('timeline', 'TL-'),
            timestamp: nowIso,
            authorId: activeAnalyst.id,
            authorName: activeAnalyst.name,
            eventType: 'evidence_added',
            summary,
          },
        ],
      });
      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', 'SIM-AUD-'),
        timestamp: nowIso,
        actorAnalystId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        action: 'incident.evidence.added',
        resourceType: 'incident',
        resourceId: incident.id,
        origin: 'SIMULATED',
        isSimulated: true,
        outcome: 'success',
        sourceContext: 'Incident Investigation Module',
        details: summary,
      });
    });

    return this.getIncidentDetail(incidentId);
  }

  public async listIncidents(filter?: IncidentQueryFilter): Promise<Incident[]> {
    return this.store.incidents.findAll(filter);
  }

  public async listThreatIndicators(filter?: IndicatorQueryFilter): Promise<ThreatIndicator[]> {
    return this.store.indicators.findAll(filter);
  }

  private correlateIndicatorRecords(
    ioc: ThreatIndicator,
    events: SecurityEvent[],
    detections: DetectionAlert[],
    incidents: Incident[],
  ): {
    relatedEvents: SecurityEvent[];
    relatedDetections: DetectionAlert[];
    linkedIncidents: Incident[];
  } {
    const valueLower = ioc.value.toLowerCase();
    const urlHost = ioc.type === 'url' ? extractUrlHostname(ioc.value) : null;

    const directlyLinkedIncidents = incidents.filter((inc) =>
      inc.indicatorIds.includes(ioc.id),
    );
    const incidentLinkedEventIds = new Set(
      directlyLinkedIncidents.flatMap((inc) => inc.relatedEventIds),
    );

    const relatedEvents = events
      .filter((evt) => {
        if (incidentLinkedEventIds.has(evt.id)) return true;
        if (
          evt.sourceIp.toLowerCase() === valueLower ||
          evt.destinationIp.toLowerCase() === valueLower ||
          evt.rawPayloadSummary.toLowerCase().includes(valueLower) ||
          evt.summary.toLowerCase().includes(valueLower)
        ) {
          return true;
        }
        if (
          urlHost &&
          (evt.rawPayloadSummary.toLowerCase().includes(urlHost) ||
            evt.summary.toLowerCase().includes(urlHost))
        ) {
          return true;
        }
        return false;
      })
      .sort((a, b) => Date.parse(b.timestamp) - Date.parse(a.timestamp));

    const matchedEventIdSet = new Set(relatedEvents.map((e) => e.id));

    const relatedDetections = detections
      .filter(
        (det) =>
          det.relatedIndicatorIds.includes(ioc.id) ||
          det.sourceIps.some((ip) => ip.toLowerCase() === valueLower) ||
          det.destinationIps.some((ip) => ip.toLowerCase() === valueLower) ||
          det.associatedEventIds.some((evtId) => matchedEventIdSet.has(evtId)),
      )
      .sort((a, b) => Date.parse(b.detectedAt) - Date.parse(a.detectedAt));

    const matchedDetectionIdSet = new Set(relatedDetections.map((d) => d.id));

    const linkedIncidents = incidents.filter(
      (inc) =>
        inc.indicatorIds.includes(ioc.id) ||
        inc.relatedEventIds.some((evtId) => matchedEventIdSet.has(evtId)) ||
        (inc.linkedDetectionIds ?? []).some((detId) => matchedDetectionIdSet.has(detId)),
    );

    return { relatedEvents, relatedDetections, linkedIncidents };
  }

  private buildThreatIntelligenceSummary(
    indicators: ThreatIndicator[],
    events: SecurityEvent[],
    detections: DetectionAlert[],
    incidents: Incident[],
  ): {
    summary: ThreatIntelligenceWorkspaceSummary;
    correlationCounts: Record<string, IndicatorCorrelationCounts>;
  } {
    const correlationCounts: Record<string, IndicatorCorrelationCounts> = {};
    let linkedToActiveIncidentsCount = 0;

    const latestTimestampMs = indicators.reduce((maxTs, ioc) => {
      const ts = Date.parse(ioc.lastSeen);
      return Number.isFinite(ts) && ts > maxTs ? ts : maxTs;
    }, 0);
    const recentCutoffMs =
      (latestTimestampMs > 0 ? latestTimestampMs : Date.now()) - 7 * 24 * 60 * 60 * 1000;

    let recentlyDiscoveredCount = 0;

    for (const ioc of indicators) {
      const corr = this.correlateIndicatorRecords(ioc, events, detections, incidents);
      correlationCounts[ioc.id] = {
        eventCount: corr.relatedEvents.length,
        detectionCount: corr.relatedDetections.length,
        incidentCount: corr.linkedIncidents.length,
      };
      const hasActiveIncident = corr.linkedIncidents.some(
        (inc) => inc.status !== 'resolved' && inc.status !== 'closed',
      );
      if (hasActiveIncident) {
        linkedToActiveIncidentsCount += 1;
      }
      if (Date.parse(ioc.firstSeen) >= recentCutoffMs) {
        recentlyDiscoveredCount += 1;
      }
    }

    const typeOrder: ThreatIndicatorType[] = [
      'ipv4',
      'ipv6',
      'domain',
      'url',
      'hash_md5',
      'hash_sha1',
      'hash_sha256',
      'cve',
    ];
    const byType = typeOrder
      .map((type) => ({
        type,
        count: indicators.filter((i) =>
          type === 'ipv4' ? i.type === 'ipv4' || i.type === 'ip' : i.type === type,
        ).length,
      }))
      .filter((entry) => entry.count > 0 || entry.type !== 'cve');

    const reputations: ThreatReputation[] = ['malicious', 'suspicious', 'clean', 'unknown'];
    const byReputation = reputations.map((reputation) => ({
      reputation,
      count: indicators.filter((i) => i.reputation === reputation).length,
    }));

    const sourceMap = new Map<string, number>();
    for (const ioc of indicators) {
      sourceMap.set(ioc.sourceFeed, (sourceMap.get(ioc.sourceFeed) ?? 0) + 1);
    }
    const bySource = Array.from(sourceMap.entries())
      .map(([source, count]) => ({ source, count }))
      .sort((a, b) => b.count - a.count);

    const dateBuckets = new Map<
      string,
      {
        date: string;
        malicious: number;
        suspicious: number;
        clean: number;
        unknown: number;
        total: number;
      }
    >();
    const sortedByLastSeen = [...indicators].sort(
      (a, b) => Date.parse(a.lastSeen) - Date.parse(b.lastSeen),
    );
    for (const ioc of sortedByLastSeen) {
      const dateKey = ioc.lastSeen.slice(0, 10);
      const bucket = dateBuckets.get(dateKey) ?? {
        date: dateKey,
        malicious: 0,
        suspicious: 0,
        clean: 0,
        unknown: 0,
        total: 0,
      };
      bucket[ioc.reputation] += 1;
      bucket.total += 1;
      dateBuckets.set(dateKey, bucket);
    }

    return {
      summary: {
        totalIndicators: indicators.length,
        maliciousCount: indicators.filter((i) => i.reputation === 'malicious').length,
        suspiciousCount: indicators.filter((i) => i.reputation === 'suspicious').length,
        cleanCount: indicators.filter((i) => i.reputation === 'clean').length,
        unknownCount: indicators.filter((i) => i.reputation === 'unknown').length,
        recentlyDiscoveredCount,
        linkedToActiveIncidentsCount,
        reviewedCount: indicators.filter((i) => i.reviewed).length,
        bySource,
        byType,
        byReputation,
        activityOverTime: Array.from(dateBuckets.values()),
      },
      correlationCounts,
    };
  }

  public async getThreatIntelligenceWorkspace(
    filter: ThreatIntelligenceQueryFilter = {},
  ): Promise<ThreatIntelligenceWorkspacePayload> {
    const [allIndicators, filteredIndicators, evaluated] = await Promise.all([
      this.store.indicators.findAll(),
      this.store.indicators.findAll(filter),
      this.evaluateAllDetections(),
    ]);

    const sortBy = filter.sortBy ?? 'lastSeen';
    const sortOrder = filter.sortOrder ?? 'desc';
    const dir = sortOrder === 'asc' ? 1 : -1;

    const sorted = [...filteredIndicators].sort((a, b) => {
      if (sortBy === 'reputationScore') {
        const diff = (a.reputationScore ?? -1) - (b.reputationScore ?? -1);
        if (diff !== 0) return diff * dir;
      } else if (sortBy === 'confidence') {
        const diff = a.confidence - b.confidence;
        if (diff !== 0) return diff * dir;
      } else if (sortBy === 'severity') {
        const diff = SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity];
        if (diff !== 0) return diff * dir;
      }
      return (Date.parse(a.lastSeen) - Date.parse(b.lastSeen)) * dir;
    });

    const { summary, correlationCounts } = this.buildThreatIntelligenceSummary(
      allIndicators,
      evaluated.events,
      evaluated.detections,
      evaluated.incidents,
    );

    const availableSources = Array.from(
      new Set(allIndicators.map((i) => i.sourceFeed)),
    ).sort();

    return {
      indicators: sorted,
      correlationCounts,
      summary,
      availableSources,
      providers: this.providerRegistry.getAllStatuses(),
    };
  }

  public async getThreatIndicatorDetail(
    indicatorId: string,
  ): Promise<ThreatIndicatorDetailPayload> {
    const [indicator, evaluated, auditLogs] = await Promise.all([
      this.store.indicators.findById(indicatorId),
      this.evaluateAllDetections(),
      this.store.auditLogs.findAll(),
    ]);

    if (!indicator) {
      throw new SentinelServiceError(`Threat indicator "${indicatorId}" not found.`, 404);
    }

    const { relatedEvents, relatedDetections, linkedIncidents } =
      this.correlateIndicatorRecords(
        indicator,
        evaluated.events,
        evaluated.detections,
        evaluated.incidents,
      );

    const linkedIncidentIds = new Set(linkedIncidents.map((inc) => inc.id));
    const availableIncidentsToAttach = evaluated.incidents.filter(
      (inc) => !inc.indicatorIds.includes(indicator.id),
    );

    const relatedAuditLogs = auditLogs.filter(
      (log) =>
        log.resourceId === indicator.id ||
        log.details.includes(indicator.id) ||
        log.details.includes(indicator.value),
    );

    const affectedHosts = Array.from(
      new Set([
        ...relatedEvents.map((e) => e.host),
        ...linkedIncidents.flatMap((inc) => inc.affectedAssets),
      ]),
    ).sort();

    const sourceIps = Array.from(new Set(relatedEvents.map((e) => e.sourceIp))).sort();
    const destinationIps = Array.from(
      new Set(relatedEvents.map((e) => e.destinationIp)),
    ).sort();

    // Ensure directly linked incidents appear cleanly without unused variable warning
    void linkedIncidentIds;

    return {
      indicator,
      relatedEvents,
      relatedDetections,
      linkedIncidents,
      availableIncidentsToAttach,
      relatedAuditLogs,
      affectedHosts,
      sourceIps,
      destinationIps,
      providers: this.providerRegistry.getAllStatuses(),
    };
  }

  public async createThreatIndicator(
    input: CreateIndicatorRequest,
    actor?: Analyst,
  ): Promise<ThreatIndicatorDetailPayload> {
    const validation = validateAndNormalizeIndicator(input.type, input.value);
    if (!validation.valid) {
      throw new SentinelServiceError(
        validation.error ?? 'Invalid indicator value.',
        400,
      );
    }

    const duplicate = await this.store.indicators.findByNormalizedValue(
      validation.normalizedType,
      validation.normalizedValue,
    );
    if (duplicate) {
      throw new SentinelServiceError(
        `Indicator "${validation.normalizedValue}" already exists as ${duplicate.id}. Duplicate IOCs are prevented.`,
        409,
      );
    }

    const activeAnalyst = await this.resolveActingAnalyst(actor);
    const nowIso = new Date().toISOString();
    const reputation: ThreatReputation = input.reputation ?? 'unknown';

    let defaultScore: number | null = null;
    if (typeof input.reputationScore === 'number') {
      defaultScore = Math.max(0, Math.min(100, Math.round(input.reputationScore)));
    } else if (reputation === 'malicious') {
      defaultScore = 85;
    } else if (reputation === 'suspicious') {
      defaultScore = 55;
    } else if (reputation === 'clean') {
      defaultScore = 10;
    } else {
      defaultScore = null;
    }

    const defaultSeverity: SeverityLevel =
      input.severity ??
      (reputation === 'malicious'
        ? 'high'
        : reputation === 'suspicious'
          ? 'medium'
          : 'info');

    const confidence =
      typeof input.confidence === 'number'
        ? Math.max(5, Math.min(100, Math.round(input.confidence)))
        : reputation === 'unknown'
          ? 35
          : 70;

    const privateIpNote =
      (validation.normalizedType === 'ipv4' || validation.normalizedType === 'ipv6') &&
      isPrivateOrReservedIp(validation.normalizedValue)
        ? ' Note: RFC1918/reserved internal address; monitor strictly within local telemetry context.'
        : '';

    const sourceFeed =
      input.sourceFeed?.trim() || 'Analyst Manual Submission (Simulated)';
    const rationale =
      input.reputationRationale?.trim() ||
      (reputation === 'unknown'
        ? 'Submitted manually by SOC analyst without external verdict; classified as unknown pending corroboration.'
        : `Analyst manual submission classified as ${reputation} in simulated workspace.${privateIpNote}`);

    const tags = Array.from(
      new Set(
        [...(input.tags ?? []), 'analyst-submitted', 'simulated-feed']
          .map((t) => t.trim().toLowerCase())
          .filter(Boolean),
      ),
    );

    let indicator: ThreatIndicator;
    try {
      indicator = await this.store.runInTransaction(async (tx) => {
        const newIndicatorId = await tx.ids.nextId('indicator', 'SIM-IOC-');
        const nextIndicator: ThreatIndicator = {
          id: newIndicatorId,
          type: validation.normalizedType,
          value: validation.normalizedValue,
          origin: 'SIMULATED',
          isSimulated: true,
          reputation,
          reputationScore: defaultScore,
          reputationRationale: rationale,
          confidence,
          severity: defaultSeverity,
          description: `${input.description.trim()}${privateIpNote}`,
          threatActor: input.threatActor?.trim() || null,
          campaign: input.campaign?.trim() || null,
          malwareFamily: input.malwareFamily?.trim() || null,
          firstSeen: nowIso,
          lastSeen: nowIso,
          tags,
          sourceFeed,
          active: true,
          reviewed: false,
          reviewedByAnalystId: null,
          reviewedByAnalystName: null,
          reviewedAt: null,
          sourceEvidence: [
            {
              id: await tx.ids.nextId('indicator_source', 'SIM-SRC-'),
              sourceName: sourceFeed,
              origin: 'SIMULATED',
              isSimulated: true,
              reputation,
              reputationScore: defaultScore,
              confidence,
              retrievedAt: nowIso,
              summary: rationale,
            },
          ],
          comments: [],
          history: [
            {
              id: await tx.ids.nextId('indicator_history', 'IOC-H-'),
              timestamp: nowIso,
              actorId: activeAnalyst.id,
              actorName: activeAnalyst.name,
              actionType: 'created',
              summary: `Created simulated ${validation.normalizedType} indicator "${validation.normalizedValue}" with reputation "${reputation}".`,
            },
          ],
        };

        await tx.indicators.create(nextIndicator);
        await tx.auditLogs.create({
          id: await tx.ids.nextId('audit', 'SIM-AUD-'),
          timestamp: nowIso,
          actorAnalystId: activeAnalyst.id,
          actorName: activeAnalyst.name,
          action: 'indicator.created',
          resourceType: 'indicator',
          resourceId: nextIndicator.id,
          origin: 'SIMULATED',
          isSimulated: true,
          outcome: 'success',
          sourceContext: 'Threat Intelligence Module',
          details: `Created simulated ${nextIndicator.type} IOC ${nextIndicator.id} (${nextIndicator.value}) classified as ${nextIndicator.reputation}.`,
        });
        return nextIndicator;
      });
    } catch (err) {
      if (isUniqueConstraintViolation(err, 'uq_threat_indicators_normalized')) {
        throw new SentinelServiceError(
          `A threat indicator already exists for ${validation.normalizedType} "${validation.normalizedValue}".`,
          409,
        );
      }
      throw err;
    }

    return this.getThreatIndicatorDetail(indicator.id);
  }

  public async updateThreatIndicator(
    indicatorId: string,
    input: UpdateIndicatorRequest,
    actor?: Analyst,
  ): Promise<ThreatIndicatorDetailPayload> {
    const rationale = input.rationale?.trim();
    if (!rationale || rationale.length < 4) {
      throw new SentinelServiceError(
        'An analyst rationale (at least 4 characters) is required when updating an indicator.',
        400,
      );
    }

    const activeAnalyst = await this.resolveActingAnalyst(actor);
    const nowIso = new Date().toISOString();

    await this.store.runInTransaction(async (tx) => {
      const existing = await tx.indicators.findByIdForUpdate(indicatorId);
      if (!existing) {
        throw new SentinelServiceError(`Threat indicator "${indicatorId}" not found.`, 404);
      }

      const nextReputation = input.reputation ?? existing.reputation;
      const nextSeverity = input.severity ?? existing.severity;
      const nextConfidence =
        typeof input.confidence === 'number'
          ? Math.max(5, Math.min(100, Math.round(input.confidence)))
          : existing.confidence;

      let nextScore = existing.reputationScore;
      if (input.reputationScore === null) {
        nextScore = null;
      } else if (typeof input.reputationScore === 'number') {
        nextScore = Math.max(0, Math.min(100, Math.round(input.reputationScore)));
      } else if (input.reputation && input.reputation !== existing.reputation) {
        if (nextReputation === 'malicious') nextScore = 85;
        else if (nextReputation === 'suspicious') nextScore = 55;
        else if (nextReputation === 'clean') nextScore = 10;
        else nextScore = null;
      }

      const nextTags =
        input.tags !== undefined
          ? Array.from(new Set(input.tags.map((t) => t.trim().toLowerCase()).filter(Boolean)))
          : existing.tags;

      const changes: string[] = [];
      if (nextReputation !== existing.reputation) {
        changes.push(`reputation ${existing.reputation} -> ${nextReputation}`);
      }
      if (nextSeverity !== existing.severity) {
        changes.push(`severity ${existing.severity} -> ${nextSeverity}`);
      }
      if (nextScore !== existing.reputationScore) {
        changes.push(`score ${existing.reputationScore ?? 'none'} -> ${nextScore ?? 'none'}`);
      }
      if (input.tags !== undefined) {
        changes.push(`tags updated (${nextTags.join(', ')})`);
      }
      if (typeof input.active === 'boolean' && input.active !== existing.active) {
        changes.push(`active -> ${input.active}`);
      }

      const historyEntry = {
        id: await tx.ids.nextId('indicator_history', 'IOC-H-'),
        timestamp: nowIso,
        actorId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        actionType:
          input.tags !== undefined && nextReputation === existing.reputation
            ? ('tags_updated' as const)
            : ('classification_updated' as const),
        summary: `${changes.length > 0 ? changes.join('; ') : 'Updated indicator rationale'}. Rationale: ${rationale}`,
      };

      // Preserve original sourceEvidence and append an analyst assessment record if classification changed
      const nextEvidence =
        nextReputation !== existing.reputation
          ? [
              ...existing.sourceEvidence,
              {
                id: await tx.ids.nextId('indicator_source', 'SIM-SRC-'),
                sourceName: `SOC Analyst Assessment (${activeAnalyst.name})`,
                origin: 'SIMULATED' as const,
                isSimulated: true,
                reputation: nextReputation,
                reputationScore: nextScore,
                confidence: nextConfidence,
                retrievedAt: nowIso,
                summary: rationale,
              },
            ]
          : existing.sourceEvidence;

      await tx.indicators.update(indicatorId, {
        reputation: nextReputation,
        reputationScore: nextScore,
        reputationRationale: rationale,
        severity: nextSeverity,
        confidence: nextConfidence,
        tags: nextTags,
        description: input.description?.trim() || existing.description,
        active: typeof input.active === 'boolean' ? input.active : existing.active,
        lastSeen: nowIso,
        sourceEvidence: nextEvidence,
        history: [...existing.history, historyEntry],
      });
      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', 'SIM-AUD-'),
        timestamp: nowIso,
        actorAnalystId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        action: 'indicator.updated',
        resourceType: 'indicator',
        resourceId: indicatorId,
        origin: 'SIMULATED',
        isSimulated: true,
        outcome: 'success',
        sourceContext: 'Threat Intelligence Module',
        details: `Updated ${indicatorId} (${existing.value}): ${historyEntry.summary}`,
      });
    });

    return this.getThreatIndicatorDetail(indicatorId);
  }

  public async addIndicatorComment(
    indicatorId: string,
    rawComment: string,
    actor?: Analyst,
  ): Promise<ThreatIndicatorDetailPayload> {
    const cleanComment = rawComment.trim();
    if (cleanComment.length < 3) {
      throw new SentinelServiceError('Analyst comment must be at least 3 characters.', 400);
    }

    const activeAnalyst = await this.resolveActingAnalyst(actor);
    const nowIso = new Date().toISOString();

    await this.store.runInTransaction(async (tx) => {
      const existing = await tx.indicators.findByIdForUpdate(indicatorId);
      if (!existing) {
        throw new SentinelServiceError(`Threat indicator "${indicatorId}" not found.`, 404);
      }

      const newComment: IndicatorAnalystComment = {
        id: await tx.ids.nextId('indicator_comment', 'SIM-CMT-'),
        indicatorId,
        authorId: activeAnalyst.id,
        authorName: activeAnalyst.name,
        createdAt: nowIso,
        comment: cleanComment,
      };

      await tx.indicators.update(indicatorId, {
        comments: [newComment, ...existing.comments],
        history: [
          ...existing.history,
          {
            id: await tx.ids.nextId('indicator_history', 'IOC-H-'),
            timestamp: nowIso,
            actorId: activeAnalyst.id,
            actorName: activeAnalyst.name,
            actionType: 'comment_added',
            summary: `Added analyst comment: "${cleanComment.slice(0, 120)}"`,
          },
        ],
      });
      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', 'SIM-AUD-'),
        timestamp: nowIso,
        actorAnalystId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        action: 'indicator.comment.added',
        resourceType: 'indicator',
        resourceId: indicatorId,
        origin: 'SIMULATED',
        isSimulated: true,
        outcome: 'success',
        sourceContext: 'Threat Intelligence Module',
        details: `Recorded analyst comment on ${indicatorId} (${existing.value}).`,
      });
    });

    return this.getThreatIndicatorDetail(indicatorId);
  }

  public async markIndicatorReviewed(
    indicatorId: string,
    reviewed = true,
    actor?: Analyst,
  ): Promise<ThreatIndicatorDetailPayload> {
    const activeAnalyst = await this.resolveActingAnalyst(actor);
    const nowIso = new Date().toISOString();

    await this.store.runInTransaction(async (tx) => {
      const existing = await tx.indicators.findByIdForUpdate(indicatorId);
      if (!existing) {
        throw new SentinelServiceError(`Threat indicator "${indicatorId}" not found.`, 404);
      }

      await tx.indicators.update(indicatorId, {
        reviewed,
        reviewedByAnalystId: reviewed ? activeAnalyst.id : null,
        reviewedByAnalystName: reviewed ? activeAnalyst.name : null,
        reviewedAt: reviewed ? nowIso : null,
        history: [
          ...existing.history,
          {
            id: await tx.ids.nextId('indicator_history', 'IOC-H-'),
            timestamp: nowIso,
            actorId: activeAnalyst.id,
            actorName: activeAnalyst.name,
            actionType: 'reviewed',
            summary: reviewed
              ? `Marked indicator reviewed by ${activeAnalyst.name}.`
              : `Reopened indicator review status.`,
          },
        ],
      });
      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', 'SIM-AUD-'),
        timestamp: nowIso,
        actorAnalystId: activeAnalyst.id,
        actorName: activeAnalyst.name,
        action: reviewed ? 'indicator.reviewed' : 'indicator.review_reopened',
        resourceType: 'indicator',
        resourceId: indicatorId,
        origin: 'SIMULATED',
        isSimulated: true,
        outcome: 'success',
        sourceContext: 'Threat Intelligence Module',
        details: `${reviewed ? 'Marked' : 'Cleared'} review verification on ${indicatorId} (${existing.value}).`,
      });
    });

    return this.getThreatIndicatorDetail(indicatorId);
  }

  public getExternalProviderStatuses(): ExternalProviderStatus[] {
    return this.providerRegistry.getAllStatuses();
  }

  public async lookupExternalProvider(
    providerId: ExternalIntelligenceProviderId,
    input: { indicatorId?: string; type?: ThreatIndicatorType; value?: string },
    actor?: Analyst,
  ): Promise<ExternalProviderLookupResult> {
    const provider = this.providerRegistry.getProvider(providerId);
    if (!provider) {
      throw new SentinelServiceError(`Unknown threat intel provider "${providerId}".`, 400);
    }

    let targetIndicator: ThreatIndicator | null = null;
    let targetType = input.type;
    let targetValue = input.value;

    if (input.indicatorId) {
      targetIndicator = await this.store.indicators.findById(input.indicatorId);
      if (!targetIndicator) {
        throw new SentinelServiceError(
          `Threat indicator "${input.indicatorId}" not found.`,
          404,
        );
      }
      targetType = targetIndicator.type;
      targetValue = targetIndicator.value;
      if (targetType === 'url') {
        const validation = validateAndNormalizeIndicator('url', targetValue);
        if (!validation.valid) {
          throw new SentinelServiceError(
            validation.error ?? 'Stored URL indicator is unsafe for external lookup.',
            400,
          );
        }
        targetValue = validation.normalizedValue;
      }
    } else if (targetType && targetValue) {
      const validation = validateAndNormalizeIndicator(targetType, targetValue);
      if (!validation.valid) {
        throw new SentinelServiceError(
          validation.error ?? 'Invalid indicator value.',
          400,
        );
      }
      targetType = validation.normalizedType;
      targetValue = validation.normalizedValue;
    } else {
      throw new SentinelServiceError(
        'Provide either indicatorId or both type and value for provider lookup.',
        400,
      );
    }

    const safeTargetValue =
      targetType === 'url' ? redactSensitiveQueryParams(targetValue) : targetValue;

    // External provider network I/O MUST execute outside any storage transaction.
    const result = await provider.lookupIndicator(safeTargetValue, targetType);
    const safeSummary = redactUrlsInText(result.summary);
    const activeAnalyst = await this.resolveActingAnalyst(actor);
    const isCacheHit = result.metadata?.cacheHit === true;
    const confidence = Math.max(0, Math.min(100, Math.round(result.confidence ?? 60)));

    const runPersistTransaction = async (allowCreate: boolean): Promise<void> => {
      await this.store.runInTransaction(async (tx) => {
        if (targetIndicator && result.available && result.reputation) {
          const freshIndicator = await tx.indicators.findByIdForUpdate(targetIndicator.id);
          if (freshIndicator) {
            await tx.indicators.update(freshIndicator.id, {
              sourceEvidence: [
                ...freshIndicator.sourceEvidence,
                {
                  id: await tx.ids.nextId('indicator_source', 'EXT-SRC-'),
                  sourceName: provider.name,
                  providerId: provider.providerId,
                  origin: 'EXTERNAL_THREAT_INTEL',
                  isSimulated: false,
                  reputation: result.reputation,
                  reputationScore: result.reputationScore ?? null,
                  confidence: result.confidence ?? 60,
                  retrievedAt: result.retrievedAt,
                  summary: safeSummary,
                  metadata: result.metadata,
                },
              ],
              history: [
                ...freshIndicator.history,
                {
                  id: await tx.ids.nextId('indicator_history', 'IOC-H-'),
                  timestamp: result.retrievedAt,
                  actorId: activeAnalyst.id,
                  actorName: activeAnalyst.name,
                  actionType: 'provider_checked',
                  summary: `Retrieved live ${provider.name} assessment: ${safeSummary}`,
                },
              ],
            });
          }
        } else if (!targetIndicator && result.available && result.reputation && !isCacheHit) {
          const matchedIndicator = await tx.indicators.findByNormalizedValue(
            targetType,
            safeTargetValue,
          );
          if (matchedIndicator) {
            const freshIndicator = await tx.indicators.findByIdForUpdate(matchedIndicator.id);
            if (freshIndicator) {
              await tx.indicators.update(freshIndicator.id, {
                sourceEvidence: [
                  ...freshIndicator.sourceEvidence,
                  {
                    id: await tx.ids.nextId('indicator_source', 'EXT-SRC-'),
                    sourceName: provider.name,
                    providerId: provider.providerId,
                    origin: 'EXTERNAL_THREAT_INTEL',
                    isSimulated: false,
                    reputation: result.reputation,
                    reputationScore: result.reputationScore ?? null,
                    confidence,
                    retrievedAt: result.retrievedAt,
                    summary: safeSummary,
                    metadata: result.metadata,
                  },
                ],
                history: [
                  ...freshIndicator.history,
                  {
                    id: await tx.ids.nextId('indicator_history', 'IOC-H-'),
                    timestamp: result.retrievedAt,
                    actorId: activeAnalyst.id,
                    actorName: activeAnalyst.name,
                    actionType: 'provider_checked',
                    summary: `Retrieved live ${provider.name} assessment: ${safeSummary}`,
                  },
                ],
              });
            }
          } else if (allowCreate) {
            const derivedSeverity: SeverityLevel =
              result.reputation === 'malicious'
                ? 'high'
                : result.reputation === 'suspicious'
                  ? 'medium'
                  : 'info';
            const nextIndicator: ThreatIndicator = {
              id: await tx.ids.nextId('indicator', 'EXT-IOC-'),
              type: targetType,
              value: safeTargetValue,
              origin: 'EXTERNAL_THREAT_INTEL',
              isSimulated: false,
              reputation: result.reputation,
              reputationScore: result.reputationScore ?? null,
              reputationRationale: safeSummary,
              confidence,
              severity: derivedSeverity,
              description: safeSummary,
              threatActor: null,
              campaign: null,
              malwareFamily: null,
              firstSeen: result.retrievedAt,
              lastSeen: result.retrievedAt,
              tags: ['external-threat-intel', provider.providerId],
              sourceFeed: provider.name,
              active: true,
              reviewed: false,
              reviewedByAnalystId: null,
              reviewedByAnalystName: null,
              reviewedAt: null,
              sourceEvidence: [
                {
                  id: await tx.ids.nextId('indicator_source', 'EXT-SRC-'),
                  sourceName: provider.name,
                  providerId: provider.providerId,
                  origin: 'EXTERNAL_THREAT_INTEL',
                  isSimulated: false,
                  reputation: result.reputation,
                  reputationScore: result.reputationScore ?? null,
                  confidence,
                  retrievedAt: result.retrievedAt,
                  summary: safeSummary,
                  metadata: result.metadata,
                },
              ],
              comments: [],
              history: [
                {
                  id: await tx.ids.nextId('indicator_history', 'IOC-H-'),
                  timestamp: result.retrievedAt,
                  actorId: activeAnalyst.id,
                  actorName: activeAnalyst.name,
                  actionType: 'provider_checked',
                  summary: `Created from live ${provider.name} assessment: ${safeSummary}`,
                },
              ],
            };
            await tx.indicators.create(nextIndicator);
          }
        }

        await tx.auditLogs.create({
          id: await tx.ids.nextId('audit', 'SIM-AUD-'),
          timestamp: result.retrievedAt,
          actorAnalystId: activeAnalyst.id,
          actorName: activeAnalyst.name,
          action: 'indicator.external_provider.checked',
          resourceType: 'indicator',
          resourceId: targetIndicator?.id ?? safeTargetValue,
          origin: result.available ? 'EXTERNAL_THREAT_INTEL' : 'SIMULATED',
          isSimulated: !result.available,
          outcome: result.available ? 'success' : 'error',
          sourceContext: 'Threat Intelligence Module',
          details: safeSummary,
        });
      });
    };

    try {
      await runPersistTransaction(true);
    } catch (err) {
      if (!targetIndicator && isUniqueConstraintViolation(err, 'uq_threat_indicators_normalized')) {
        // Concurrent standalone lookup created the normalized indicator first; re-run to attach evidence.
        await runPersistTransaction(false);
      } else {
        throw err;
      }
    }

    return {
      ...result,
      indicatorValue:
        result.indicatorType === 'url'
          ? redactSensitiveQueryParams(result.indicatorValue)
          : result.indicatorValue,
      summary: safeSummary,
    };
  }

  public async listInvestigations(): Promise<Investigation[]> {
    return this.store.investigations.findAll();
  }

  public async listSandboxScans(filter?: SandboxQueryFilter): Promise<SandboxScan[]> {
    return this.store.sandboxScans.findAll(filter);
  }

  public async listAuditLogs(filter?: AuditQueryFilter): Promise<AuditLog[]> {
    return this.store.auditLogs.findAll(filter);
  }

  public async getAuditExplorer(
    filter: AuditExplorerQueryParams = {},
  ): Promise<AuditExplorerPayload> {
    const [logs, allLogs] = await Promise.all([
      this.store.auditLogs.findAll(filter),
      this.store.auditLogs.findAll(),
    ]);

    const availableActions = Array.from(new Set(allLogs.map((a) => a.action))).sort();
    const actorMap = new Map<string, string>();
    for (const entry of allLogs) {
      if (!actorMap.has(entry.actorAnalystId)) {
        actorMap.set(entry.actorAnalystId, entry.actorName);
      }
    }
    const availableActors = Array.from(actorMap.entries())
      .map(([id, name]) => ({ id, name }))
      .sort((a, b) => a.name.localeCompare(b.name));
    const availableResourceTypes = Array.from(
      new Set(allLogs.map((a) => a.resourceType)),
    ).sort();

    return {
      logs,
      totalMatching: logs.length,
      availableActions,
      availableActors,
      availableResourceTypes,
      summary: {
        total: logs.length,
        successCount: logs.filter((l) => l.outcome === 'success').length,
        deniedCount: logs.filter((l) => l.outcome === 'denied').length,
        errorCount: logs.filter((l) => l.outcome === 'error').length,
        simulatedCount: logs.filter((l) => l.origin === 'SIMULATED').length,
        externalIntelCount: logs.filter((l) => l.origin === 'EXTERNAL_THREAT_INTEL').length,
      },
      immutabilityNotice:
        'Audit records are strictly append-only. Historical audit entries cannot be edited or deleted from the SOC workspace.',
    };
  }

  public async listReportHistory(): Promise<ReportHistoryEntry[]> {
    return this.store.reports.findAll();
  }

  public async getReportPreviewById(reportId: string): Promise<GeneratedReportPayload> {
    const record = await this.store.reports.findById(reportId);
    if (!record) {
      throw new SentinelServiceError(`Report "${reportId}" not found.`, 404);
    }
    return record.snapshot;
  }

  public async previewReport(
    request: ReportGenerationRequest,
    actor?: Analyst,
  ): Promise<GeneratedReportPayload> {
    const [
      { events, detections, rules, incidents, indicators },
      investigations,
      analysts,
      activeAnalyst,
      riskAssessments,
      auditLogs,
    ] = await Promise.all([
      this.evaluateAllDetections(),
      this.store.investigations.findAll(),
      this.store.analysts.findAll(),
      this.resolveActingAnalyst(actor),
      this.store.riskAssessments.findAll(),
      this.store.auditLogs.findAll(),
    ]);

    return buildGeneratedReport({
      request,
      activeAnalyst,
      events,
      detections,
      rules,
      incidents,
      investigations,
      indicators,
      analysts,
      riskAssessments,
      auditLogs,
    });
  }

  public async exportReport(
    request: ReportGenerationRequest,
    format: ReportExportFormat,
    actor?: Analyst,
  ): Promise<{
    historyEntry: ReportHistoryEntry;
    snapshot: GeneratedReportPayload;
    filename: string;
    contentType: string;
    payload: Buffer;
  }> {
    const snapshot = await this.previewReport(request, actor);
    const safeDate = snapshot.generatedAt.slice(0, 10);

    const { entry, filename } = await this.store.runInTransaction(async (tx) => {
      const reportId = await tx.ids.nextId('report', 'SIM-RPT-');
      const nextFilename = `querytel-sentinel-${request.reportType}-${safeDate}-${reportId.toLowerCase()}.${format}`;

      const nextEntry: ReportHistoryEntry = {
        id: reportId,
        reportType: snapshot.reportType,
        title: snapshot.title,
        reportingPeriod: snapshot.reportingPeriod,
        appliedFiltersSummary: formatReportFilterSummary(request),
        origin: snapshot.origin,
        isSimulated: snapshot.isSimulated,
        generatedAt: snapshot.generatedAt,
        generatedByAnalystId: snapshot.generatedByAnalystId,
        generatedByAnalystName: snapshot.generatedByAnalystName,
        exportFormat: format,
        filename: nextFilename,
        recordCount: snapshot.recordCount,
      };

      await tx.reports.create({ entry: nextEntry, snapshot });

      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', 'SIM-AUD-'),
        timestamp: snapshot.generatedAt,
        actorAnalystId: snapshot.generatedByAnalystId,
        actorName: snapshot.generatedByAnalystName,
        action: `report.exported.${format}`,
        resourceType: 'report',
        resourceId: reportId,
        origin: snapshot.origin,
        isSimulated: snapshot.isSimulated,
        outcome: 'success',
        sourceContext: 'Audit & Reporting Module',
        details: `Generated and exported ${snapshot.title} (${format.toUpperCase()}, ${snapshot.recordCount} record(s), ${nextEntry.appliedFiltersSummary}).`,
      });

      return { entry: nextEntry, filename: nextFilename };
    });

    const payload =
      format === 'csv'
        ? Buffer.from(serializeReportToCsv(snapshot), 'utf8')
        : serializeReportToPdf(snapshot);

    return {
      historyEntry: entry,
      snapshot,
      filename,
      contentType: format === 'csv' ? 'text/csv; charset=utf-8' : 'application/pdf',
      payload,
    };
  }

  public async reexportStoredReport(
    reportId: string,
    formatOverride?: ReportExportFormat,
  ): Promise<{
    filename: string;
    contentType: string;
    payload: Buffer;
  }> {
    const stored = await this.store.reports.findById(reportId);
    if (!stored) {
      throw new SentinelServiceError(`Report "${reportId}" not found.`, 404);
    }

    const format = formatOverride ?? stored.entry.exportFormat;
    const safeDate = stored.entry.generatedAt.slice(0, 10);
    const filename = `querytel-sentinel-${stored.entry.reportType}-${safeDate}-${stored.entry.id.toLowerCase()}.${format}`;

    const payload =
      format === 'csv'
        ? Buffer.from(serializeReportToCsv(stored.snapshot), 'utf8')
        : serializeReportToPdf(stored.snapshot);

    return {
      filename,
      contentType: format === 'csv' ? 'text/csv; charset=utf-8' : 'application/pdf',
      payload,
    };
  }

  public async getPlatformOverview(): Promise<PlatformOverview> {
    const [
      activeAnalyst,
      events,
      incidents,
      indicators,
      investigations,
      sandboxScans,
      auditLogs,
    ] = await Promise.all([
      this.store.analysts.getActiveDemoAnalyst(),
      this.store.events.findAll(),
      this.store.incidents.findAll(),
      this.store.indicators.findAll(),
      this.store.investigations.findAll(),
      this.store.sandboxScans.findAll(),
      this.store.auditLogs.findAll(),
    ]);

    const severities: SeverityLevel[] = ['critical', 'high', 'medium', 'low', 'info'];
    const severityDistribution = severities.map((severity) => ({
      severity,
      count: events.filter((event) => event.severity === severity).length,
    }));

    const totalSimulatedRecords =
      events.length +
      incidents.length +
      indicators.length +
      investigations.length +
      sandboxScans.length +
      auditLogs.length;

    return {
      environmentMode: 'SIMULATED_ONLY',
      disclaimer:
        'Simulated SOC Environment: All security telemetry, detections, incidents, indicators, and sandbox verdicts shown are clearly labeled SIMULATED records. No live infrastructure monitoring or external threat feeds are connected.',
      activeAnalyst,
      metrics: {
        openIncidents: incidents.filter((inc) => inc.status !== 'closed' && inc.status !== 'resolved')
          .length,
        totalEvents: events.length,
        activeIndicators: indicators.filter((ioc) => ioc.active).length,
        sandboxScansTotal: sandboxScans.length,
        activeInvestigations: investigations.filter((inv) => inv.status !== 'completed').length,
        auditRecordsCount: auditLogs.length,
      },
      severityDistribution,
      originBreakdown: [
        {
          origin: 'SIMULATED',
          label: 'Simulated Seed Corpus',
          description: 'Deterministic demonstration records generated for architectural validation.',
          recordCount: totalSimulatedRecords,
          active: true,
        },
        {
          origin: 'LOCAL_TELEMETRY',
          label: 'Local Endpoint & Network Telemetry',
          description: 'Reserved repository partition for future agent/syslog ingestion adapters.',
          recordCount: 0,
          active: false,
        },
        {
          origin: 'EXTERNAL_THREAT_INTEL',
          label: 'External Threat Intelligence Feeds',
          description: 'Reserved partition for future external IOC enrichment integrations.',
          recordCount: 0,
          active: false,
        },
      ],
      moduleReadiness: [
        {
          moduleId: 'threat-detection',
          name: 'Threat Detection',
          stage: 'Foundation Active',
          recordCount: events.length,
          summary: 'Event stream repository and rule evaluation engine connected.',
        },
        {
          moduleId: 'incident-investigation',
          name: 'Incident Investigation',
          stage: 'Foundation Active',
          recordCount: incidents.length,
          summary: 'Incident triage queue and dossier timeline model operational.',
        },
        {
          moduleId: 'threat-intelligence',
          name: 'Threat Intelligence',
          stage: 'Foundation Active',
          recordCount: indicators.length,
          summary: 'IOC repository schema active; external feeds deferred to a later stage.',
        },
        {
          moduleId: 'security-analytics',
          name: 'Security Analytics',
          stage: 'Foundation Active',
          recordCount: severityDistribution.reduce((acc, item) => acc + item.count, 0),
          summary: 'Recharts analytics baseline and risk assessment repository wired.',
        },
        {
          moduleId: 'audit-reporting',
          name: 'Audit & Reporting',
          stage: 'Foundation Active',
          recordCount: auditLogs.length,
          summary: 'Immutable-style audit log schema and query endpoint ready.',
        },
        {
          moduleId: 'zero-day-sandbox',
          name: 'Zero-Day Sandbox',
          stage: 'Foundation Active',
          recordCount: sandboxScans.length,
          summary: 'Integrated static/simulated inspection module with isolated verdict tracking.',
        },
      ],
    };
  }

  public async getSecurityAnalytics(
    filters: AnalyticsFilterParams = {},
  ): Promise<SecurityAnalyticsPayload> {
    const [
      { events, indicators, rules, detections, incidents },
      investigations,
      analysts,
      riskAssessments,
      auditLogs,
    ] = await Promise.all([
      this.evaluateAllDetections(),
      this.store.investigations.findAll(),
      this.store.analysts.findAll(),
      this.store.riskAssessments.findAll(),
      this.store.auditLogs.findAll(),
    ]);

    return computeSecurityAnalytics({
      events,
      detections,
      rules,
      incidents,
      investigations,
      indicators,
      analysts,
      riskAssessments,
      auditLogs,
      filters,
    });
  }

  // ===========================================================================
  // STAGE 5A: ZERO-DAY SANDBOX FOUNDATION
  // ===========================================================================

  public getSandboxPolicySummary(): SandboxPolicySummary {
    const policy = getSandboxInspectionPolicy();
    const configuredProviders = this.providerRegistry
      .getAllStatuses()
      .filter((p) => p.configured)
      .map((p) => p.providerId);
    return buildPolicySummary(policy, configuredProviders);
  }

  public async listSandboxInvestigations(
    filter?: SandboxInvestigationQueryFilter,
  ): Promise<SandboxInvestigationListPayload> {
    const investigations = await this.store.sandboxInvestigations.findAll(filter);
    const policy = this.getSandboxPolicySummary();

    return {
      investigations,
      policy,
      summary: {
        total: investigations.length,
        completed: investigations.filter(
          (i) => i.status === 'completed' || i.status === 'partial',
        ).length,
        partial: investigations.filter((i) => i.status === 'partial').length,
        blocked: investigations.filter((i) => i.status === 'blocked').length,
        queued: investigations.filter((i) => i.status === 'queued').length,
        pending: investigations.filter(
          (i) =>
            i.status === 'queued' ||
            i.status === 'running' ||
            i.verdict === 'pending',
        ).length,
        malicious: investigations.filter((i) => i.verdict === 'malicious').length,
        suspicious: investigations.filter((i) => i.verdict === 'suspicious').length,
        benign: investigations.filter((i) => i.verdict === 'benign').length,
        inconclusive: investigations.filter((i) => i.verdict === 'inconclusive').length,
        linkedToIncidents: investigations.filter((i) => Boolean(i.linkedIncidentId)).length,
        criticalAndHighRisk: investigations.filter(
          (i) =>
            i.riskAssessment?.classification === 'Critical' ||
            i.riskAssessment?.classification === 'High',
        ).length,
      },
    };
  }

  public async createSandboxInvestigation(
    req: CreateSandboxInvestigationRequest,
    actor?: Analyst,
  ): Promise<SandboxInvestigationDetailPayload> {
    if (!req || typeof req.url !== 'string' || !req.url.trim()) {
      throw new SentinelServiceError('Target URL is required.', 400);
    }

    const policy = getSandboxInspectionPolicy();
    const validation = validateAndNormalizeSandboxUrl(req.url, policy);
    if (!validation.valid || !validation.target) {
      throw new SentinelServiceError(
        validation.errorMessage ?? 'Target URL failed Zero-Day Sandbox validation.',
        400,
      );
    }

    const duplicate = await this.store.sandboxInvestigations.findByNormalizedUrl(
      validation.target.normalizedUrl,
    );
    if (duplicate && duplicate.status !== 'failed') {
      throw new SentinelServiceError(
        `An active sandbox investigation (${duplicate.id}) already exists for normalized URL '${validation.target.normalizedUrl}'. Re-run analysis on ${duplicate.id} instead of duplicating.`,
        409,
      );
    }

    const analyst = await this.resolveActingAnalyst(actor);
    const now = new Date().toISOString();
    const trimmedNote = typeof req.notes === 'string' ? req.notes.trim().slice(0, 500) : '';

    const safeTargetUrl = redactSensitiveQueryParams(validation.target!.normalizedUrl);
    let id: string;
    try {
      id = await this.store.runInTransaction(async (tx) => {
        const nextId = await tx.ids.nextId('sandbox_investigation', 'SBX-INV-');
        const initial: SandboxInvestigation = {
          id: nextId,
          target: validation.target!,
          status: 'queued',
          verdict: 'pending',
          createdAt: now,
          updatedAt: now,
          completedAt: null,
          createdByAnalystId: analyst.id,
          createdByAnalystName: analyst.name,
          origin: 'LOCAL_TELEMETRY',
          isSimulated: false,
          inspectionMode: policy.liveInspectionEnabled ? 'controlled_live' : 'static_only',
          modules: [],
          findings: [],
          evidence: [],
          providerResults: [],
          riskAssessment: null,
          aiAnalysis: null,
          report: null,
          linkedIncidentId: null,
          linkedEventIds: [],
          linkedIndicatorIds: [],
          notes: trimmedNote ? [trimmedNote] : [],
        };

        await tx.sandboxInvestigations.create(initial);

        await tx.auditLogs.create({
          id: await tx.ids.nextId('audit', 'AUD-'),
          timestamp: now,
          actorAnalystId: analyst.id,
          actorName: analyst.name,
          action: 'sandbox.investigation.created',
          resourceType: 'sandbox_investigation',
          resourceId: nextId,
          origin: 'LOCAL_TELEMETRY',
          isSimulated: false,
          outcome: 'success',
          sourceContext: 'zero-day-sandbox-api',
          details: `Created Zero-Day Sandbox investigation ${nextId} for validated target ${safeTargetUrl}.`,
        });

        return nextId;
      });
    } catch (err) {
      if (isUniqueConstraintViolation(err, 'uq_sandbox_investigations_active_url')) {
        throw new SentinelServiceError(
          `An active sandbox investigation already exists for normalized URL '${safeTargetUrl}'.`,
          409,
        );
      }
      throw err;
    }

    if (req.runImmediately !== false) {
      return this.runSandboxInvestigationAnalysis(
        id,
        {
          allowExternalProviders: req.allowExternalProviders,
          allowAiAnalysis: req.allowAiAnalysis,
        },
        validation.outboundUrl,
        analyst,
      );
    }

    return this.getSandboxInvestigationDetail(id);
  }

  public async getSandboxInvestigationDetail(
    id: string,
  ): Promise<SandboxInvestigationDetailPayload> {
    const investigation = await this.store.sandboxInvestigations.findById(id);
    if (!investigation) {
      throw new SentinelServiceError(`Sandbox investigation '${id}' was not found.`, 404);
    }

    const [{ events, indicators, detections, incidents }, auditLogs] = await Promise.all([
      this.evaluateAllDetections(),
      this.store.auditLogs.findAll({ resourceType: 'sandbox_investigation' }),
    ]);

    const linkedIncident = investigation.linkedIncidentId
      ? incidents.find((inc) => inc.id === investigation.linkedIncidentId) ?? null
      : null;

    const eventIdSet = new Set(investigation.linkedEventIds);
    const indicatorIdSet = new Set(investigation.linkedIndicatorIds);

    const relatedDetections = detections.filter(
      (det) =>
        (investigation.linkedIncidentId &&
          det.linkedIncidentId === investigation.linkedIncidentId) ||
        det.relatedIndicatorIds.some((iocId) => indicatorIdSet.has(iocId)) ||
        det.associatedEventIds.some((evtId) => eventIdSet.has(evtId)),
    );

    return {
      investigation,
      linkedIncident,
      relatedEvents: events.filter((e) => eventIdSet.has(e.id)),
      relatedIndicators: indicators.filter((ioc) => indicatorIdSet.has(ioc.id)),
      relatedDetections,
      relatedAuditLogs: auditLogs.filter((log) => log.resourceId === investigation.id),
      availableIncidents: incidents,
      policy: this.getSandboxPolicySummary(),
    };
  }

  public async analyzeSandboxInvestigation(
    id: string,
    req?: AnalyzeSandboxInvestigationRequest,
    actor?: Analyst,
  ): Promise<SandboxInvestigationDetailPayload> {
    return this.runSandboxInvestigationAnalysis(id, req, undefined, actor);
  }

  private async runSandboxInvestigationAnalysis(
    id: string,
    req?: AnalyzeSandboxInvestigationRequest,
    transientOutboundUrl?: string,
    actor?: Analyst,
  ): Promise<SandboxInvestigationDetailPayload> {
    const analyst = await this.resolveActingAnalyst(actor);
    const claimNowMs = Date.now();
    const staleBeforeIso = new Date(claimNowMs - this.sandboxRunningLeaseMs).toISOString();
    const claimed = await this.store.runInTransaction(async (tx) => {
      const current = await tx.sandboxInvestigations.findByIdForUpdate(id);
      if (!current) {
        throw new SentinelServiceError(`Sandbox investigation '${id}' was not found.`, 404);
      }
      const prevUpdatedMs = Date.parse(current.updatedAt);
      const wasRunning = current.status === 'running';
      if (wasRunning) {
        const leaseExpired =
          Number.isFinite(prevUpdatedMs) &&
          prevUpdatedMs <= claimNowMs - this.sandboxRunningLeaseMs;
        if (!leaseExpired) {
          throw new SentinelServiceError(
            `Sandbox investigation '${id}' is already running analysis.`,
            409,
          );
        }
      }
      // Guarantee claim ownership timestamp strictly advances even if consecutive
      // claims occur within the same millisecond.
      const claimTokenMs = Number.isFinite(prevUpdatedMs)
        ? Math.max(claimNowMs, prevUpdatedMs + 1)
        : claimNowMs;
      const claimTokenIsoCandidate = new Date(claimTokenMs).toISOString();
      const updated = await tx.sandboxInvestigations.claimForAnalysis(
        id,
        claimTokenIsoCandidate,
        staleBeforeIso,
      );
      if (!updated) {
        throw new SentinelServiceError(
          `Sandbox investigation '${id}' is already running analysis.`,
          409,
        );
      }
      if (wasRunning) {
        await tx.auditLogs.create({
          id: await tx.ids.nextId('audit', 'AUD-'),
          timestamp: claimTokenIsoCandidate,
          actorAnalystId: analyst.id,
          actorName: analyst.name,
          action: 'sandbox.investigation.lease_reclaimed',
          resourceType: 'sandbox_investigation',
          resourceId: id,
          origin: current.origin,
          isSimulated: current.isSimulated,
          outcome: 'success',
          sourceContext: 'zero-day-sandbox-api',
          details: `Reclaimed stale running sandbox investigation ${id} after lease expired (previous updatedAt=${current.updatedAt}, leaseMs=${this.sandboxRunningLeaseMs}).`,
        });
      }
      return updated;
    });

    // Ownership token tracks the exact `updated_at` timestamp held by this running claim.
    let claimTokenIso = claimed.updatedAt;
    let claimLost = false;
    let renewalStopped = false;
    let renewalTimer: ReturnType<typeof setTimeout> | null = null;
    let activeRenewal: Promise<void> | null = null;

    const stopRenewal = () => {
      renewalStopped = true;
      if (renewalTimer) {
        clearTimeout(renewalTimer);
        renewalTimer = null;
      }
    };

    const scheduleNextRenewal = () => {
      if (renewalStopped || claimLost) {
        return;
      }
      renewalTimer = setTimeout(() => {
        renewalTimer = null;
        if (renewalStopped || claimLost) {
          return;
        }
        const expectedToken = claimTokenIso;
        const expectedMs = Date.parse(expectedToken);
        const nextMs = Number.isFinite(expectedMs)
          ? Math.max(Date.now(), expectedMs + 1)
          : Date.now();
        const nextToken = new Date(nextMs).toISOString();

        const renewalWork = (async () => {
          try {
            const renewed = await this.store.sandboxInvestigations.renewAnalysisLease(
              id,
              expectedToken,
              nextToken,
            );
            if (!renewed) {
              // Claim is no longer owned by this analysis; stop renewing immediately.
              claimLost = true;
              stopRenewal();
              return;
            }
            // Always persist the committed DB token even if stopRenewal() ran while in flight.
            claimTokenIso = renewed.updatedAt;
          } catch (renewErr) {
            const safeRenewMsg = redactUrlsInText(
              renewErr instanceof Error ? renewErr.message : String(renewErr),
            ).slice(0, 240);
            console.warn(
              `[Querytel Sentinel] Failed to renew analysis lease for ${id}: ${safeRenewMsg}`,
            );
          } finally {
            activeRenewal = null;
            if (!renewalStopped && !claimLost) {
              scheduleNextRenewal();
            }
          }
        })();
        activeRenewal = renewalWork;
      }, this.sandboxLeaseRenewIntervalMs);
    };

    const stopAndDrainRenewal = async () => {
      stopRenewal();
      if (activeRenewal) {
        try {
          await activeRenewal;
        } catch {
          // Renewal errors are already caught and logged inside renewalWork.
        }
      }
    };

    scheduleNextRenewal();

    try {
      let analyzed: SandboxInvestigation;
      try {
        const { events, indicators, detections, incidents } = await this.evaluateAllDetections();

        // External DNS/TLS/HTTP, threat-intel provider, and AI analysis calls MUST execute
        // strictly outside any storage transaction. Transient outboundUrl stays strictly in memory.
        analyzed = await executeSandboxInvestigation({
          investigation: claimed,
          outboundUrl: transientOutboundUrl,
          internalIndicators: indicators,
          internalEvents: events,
          internalDetections: detections,
          internalIncidents: incidents,
          providerRegistry: this.providerRegistry,
          allowExternalProviders: req?.allowExternalProviders ?? true,
          allowAiAnalysis: req?.allowAiAnalysis ?? true,
        });
      } finally {
        await stopAndDrainRenewal();
      }

      if (claimLost) {
        throw new SentinelServiceError(
          `Sandbox investigation '${id}' analysis claim was lost before completion.`,
          409,
        );
      }

      const safeAnalyzedUrl = redactSensitiveQueryParams(analyzed.target.normalizedUrl);
      await this.store.runInTransaction(async (tx) => {
        const latest = await tx.sandboxInvestigations.findByIdForUpdate(id);
        if (!latest) {
          claimLost = true;
          throw new SentinelServiceError(`Sandbox investigation '${id}' was not found.`, 404);
        }
        if (
          claimLost ||
          latest.status !== 'running' ||
          !sameTimestampInstant(latest.updatedAt, claimTokenIso)
        ) {
          claimLost = true;
          throw new SentinelServiceError(
            `Sandbox investigation '${id}' analysis claim was lost to a newer analysis.`,
            409,
          );
        }

        // Write strictly analysis-owned fields; never overwrite concurrent linkedIncidentId or notes.
        await tx.sandboxInvestigations.update(id, {
          target: analyzed.target,
          status: analyzed.status,
          verdict: analyzed.verdict,
          updatedAt: analyzed.updatedAt,
          completedAt: analyzed.completedAt,
          origin: analyzed.origin,
          isSimulated: analyzed.isSimulated,
          inspectionMode: analyzed.inspectionMode,
          modules: analyzed.modules,
          findings: analyzed.findings,
          evidence: analyzed.evidence,
          providerResults: analyzed.providerResults,
          riskAssessment: analyzed.riskAssessment,
          aiAnalysis: analyzed.aiAnalysis,
          report: analyzed.report,
          linkedEventIds: uniqueMerged(latest.linkedEventIds, analyzed.linkedEventIds),
          linkedIndicatorIds: uniqueMerged(latest.linkedIndicatorIds, analyzed.linkedIndicatorIds),
        });

        await tx.auditLogs.create({
          id: await tx.ids.nextId('audit', 'AUD-'),
          timestamp: new Date().toISOString(),
          actorAnalystId: analyst.id,
          actorName: analyst.name,
          action: 'sandbox.investigation.analyzed',
          resourceType: 'sandbox_investigation',
          resourceId: id,
          origin: analyzed.origin,
          isSimulated: analyzed.isSimulated,
          outcome: 'success',
          sourceContext: 'zero-day-sandbox-api',
          details: `Analyzed ${safeAnalyzedUrl}: status=${analyzed.status}, risk=${analyzed.riskAssessment?.score ?? 0}/100 (${analyzed.riskAssessment?.classification ?? 'Informational'}), findings=${analyzed.findings.length}.`,
        });
      });
    } catch (originalErr) {
      await stopAndDrainRenewal();

      if (!claimLost) {
        const rawMessage =
          originalErr instanceof Error ? originalErr.message : String(originalErr);
        const safeErrorMessage = redactUrlsInText(rawMessage).slice(0, 400);
        const failedAt = new Date().toISOString();

        try {
          await this.store.runInTransaction(async (tx) => {
            const latest = await tx.sandboxInvestigations.findByIdForUpdate(id);
            if (!latest) {
              return;
            }
            if (
              latest.status !== 'running' ||
              !sameTimestampInstant(latest.updatedAt, claimTokenIso)
            ) {
              // Another analysis reclaimed this lease (or status changed); never overwrite it.
              claimLost = true;
              return;
            }
            const safeTargetUrl = redactSensitiveQueryParams(latest.target.normalizedUrl);
            // Clear stale analysis-completion artifacts from any prior run while
            // preserving notes, linkedIncidentId, creator metadata, and links/evidence.
            await tx.sandboxInvestigations.update(id, {
              status: 'failed',
              verdict: 'pending',
              updatedAt: failedAt,
              completedAt: null,
              riskAssessment: null,
              aiAnalysis: null,
              report: null,
              notes: [
                ...latest.notes,
                `Analysis failed at ${failedAt}: ${safeErrorMessage}`,
              ],
            });

            await tx.auditLogs.create({
              id: await tx.ids.nextId('audit', 'AUD-'),
              timestamp: failedAt,
              actorAnalystId: analyst.id,
              actorName: analyst.name,
              action: 'sandbox.investigation.analysis_failed',
              resourceType: 'sandbox_investigation',
              resourceId: id,
              origin: latest.origin,
              isSimulated: latest.isSimulated,
              outcome: 'error',
              sourceContext: 'zero-day-sandbox-api',
              details: `Analysis failed for ${safeTargetUrl}: ${safeErrorMessage}`,
            });
          });
        } catch (compensationErr) {
          const safeCompMsg = redactUrlsInText(
            compensationErr instanceof Error ? compensationErr.message : String(compensationErr),
          ).slice(0, 240);
          console.error(
            `[Querytel Sentinel] Failed to record failed analysis status for ${id}: ${safeCompMsg}`,
          );
        }
      }

      throw originalErr;
    }

    // Read committed detail outside failure compensation so a transient post-commit
    // read error can never revert a succeeded investigation to status = 'failed'.
    return this.getSandboxInvestigationDetail(id);
  }

  public async linkSandboxInvestigationToIncident(
    id: string,
    req: LinkSandboxIncidentRequest,
    actor?: Analyst,
  ): Promise<SandboxInvestigationDetailPayload> {
    const incidentId = typeof req?.incidentId === 'string' ? req.incidentId.trim() : '';
    if (!incidentId) {
      throw new SentinelServiceError('incidentId is required.', 400);
    }

    const analyst = await this.resolveActingAnalyst(actor);
    const now = new Date().toISOString();
    const noteText = typeof req.note === 'string' ? redactUrlsInText(req.note.trim().slice(0, 500)) : '';

    await this.store.runInTransaction(async (tx) => {
      // Consistent lock ordering: sandbox_investigations -> incidents -> investigations
      const investigation = await tx.sandboxInvestigations.findByIdForUpdate(id);
      if (!investigation) {
        throw new SentinelServiceError(`Sandbox investigation '${id}' was not found.`, 404);
      }

      const incident = await tx.incidents.findByIdForUpdate(incidentId);
      if (!incident) {
        throw new SentinelServiceError(`Incident '${incidentId}' was not found.`, 404);
      }

      const dossier = await tx.investigations.findByIncidentIdForUpdate(incident.id);

      const updatedNotes = noteText
        ? [...investigation.notes, `Linked to ${incident.id}: ${noteText}`]
        : [...investigation.notes, `Linked to incident ${incident.id} (${incident.title}).`];

      // Preserve `updatedAt` while `status === 'running'` so linking an incident never
      // invalidates an active analysis claim token or artificially extends an expired lease.
      await tx.sandboxInvestigations.update(id, {
        linkedIncidentId: incident.id,
        updatedAt: investigation.status === 'running' ? investigation.updatedAt : now,
        notes: updatedNotes,
      });

      // Propagate correlated events/indicators onto the incident record from fresh locked rows
      await tx.incidents.update(incident.id, {
        relatedEventIds: uniqueMerged(incident.relatedEventIds, investigation.linkedEventIds),
        indicatorIds: uniqueMerged(incident.indicatorIds, investigation.linkedIndicatorIds),
        updatedAt: now,
      });

      // Append timeline & evidence reference onto the linked incident's investigation dossier if present
      const safeLinkedUrl = redactSensitiveQueryParams(investigation.target.normalizedUrl);
      if (dossier) {
        const riskLabel = investigation.riskAssessment
          ? `${investigation.riskAssessment.score}/100 ${investigation.riskAssessment.classification}`
          : 'unscored';
        const artifactRef = `Zero-Day Sandbox ${investigation.id}: ${safeLinkedUrl} (${riskLabel}, origin=${investigation.origin})`;
        const newTimelineEntry: InvestigationTimelineEntry = {
          id: await tx.ids.nextId('timeline', 'TL-'),
          timestamp: now,
          authorId: analyst.id,
          authorName: analyst.name,
          eventType: 'evidence_added',
          summary: `Linked Zero-Day Sandbox investigation ${investigation.id} (${safeLinkedUrl}, risk ${riskLabel}).${noteText ? ` Note: ${noteText}` : ''}`,
        };
        await tx.investigations.update(dossier.id, {
          updatedAt: now,
          evidenceArtifacts: uniqueMerged(dossier.evidenceArtifacts, [artifactRef]),
          timelineEntries: [newTimelineEntry, ...dossier.timelineEntries],
        });
      }

      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', 'AUD-'),
        timestamp: now,
        actorAnalystId: analyst.id,
        actorName: analyst.name,
        action: 'sandbox.investigation.incident_linked',
        resourceType: 'sandbox_investigation',
        resourceId: id,
        origin: investigation.origin,
        isSimulated: investigation.isSimulated,
        outcome: 'success',
        sourceContext: 'zero-day-sandbox-api',
        details: `Linked Zero-Day Sandbox investigation ${id} (${safeLinkedUrl}) to incident ${incident.id}.`,
      });
    });

    return this.getSandboxInvestigationDetail(id);
  }

  public async getSandboxInvestigationReport(
    id: string,
  ): Promise<SandboxReportPreviewPayload> {
    const detail = await this.getSandboxInvestigationDetail(id);
    const analyst = await this.store.analysts.getActiveDemoAnalyst();
    const sandboxReport = buildSandboxReportSnapshot(detail.investigation);
    const exportReport = buildSandboxGeneratedReportPayload({
      investigation: detail.investigation,
      analyst,
      linkedIncident: detail.linkedIncident,
      relatedEvents: detail.relatedEvents,
      relatedIndicators: detail.relatedIndicators,
      relatedDetections: detail.relatedDetections,
    });

    return {
      investigationId: id,
      verdict: detail.investigation.verdict,
      sandboxReport,
      exportReport,
    };
  }

  public async exportSandboxInvestigationReport(
    id: string,
    format: ReportExportFormat,
    actor?: Analyst,
  ): Promise<{ filename: string; mimeType: string; buffer: Buffer }> {
    const detail = await this.getSandboxInvestigationDetail(id);
    const analyst = await this.resolveActingAnalyst(actor);
    const exportReport = buildSandboxGeneratedReportPayload({
      investigation: detail.investigation,
      analyst,
      linkedIncident: detail.linkedIncident,
      relatedEvents: detail.relatedEvents,
      relatedIndicators: detail.relatedIndicators,
      relatedDetections: detail.relatedDetections,
    });

    const safeId = id.replace(/[^a-zA-Z0-9_-]/g, '');
    const filename = `querytel-sandbox-${safeId}.${format}`;
    const mimeType = format === 'pdf' ? 'application/pdf' : 'text/csv; charset=utf-8';
    const buffer =
      format === 'pdf'
        ? serializeReportToPdf(exportReport)
        : Buffer.from(serializeReportToCsv(exportReport), 'utf8');

    const now = new Date().toISOString();

    await this.store.runInTransaction(async (tx) => {
      const reportId = await tx.ids.nextId('report', 'RPT-');
      await tx.reports.create({
        entry: {
          id: reportId,
          reportType: 'security_audit',
          title: exportReport.title,
          reportingPeriod: 'all',
          appliedFiltersSummary: `sandbox=${id} · verdict=${detail.investigation.verdict}`,
          origin: detail.investigation.origin,
          isSimulated: detail.investigation.isSimulated,
          generatedAt: now,
          generatedByAnalystId: analyst.id,
          generatedByAnalystName: analyst.name,
          exportFormat: format,
          filename,
          recordCount: exportReport.recordCount,
        },
        snapshot: exportReport,
      });

      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', 'AUD-'),
        timestamp: now,
        actorAnalystId: analyst.id,
        actorName: analyst.name,
        action: 'sandbox.report.exported',
        resourceType: 'sandbox_investigation',
        resourceId: id,
        origin: detail.investigation.origin,
        isSimulated: detail.investigation.isSimulated,
        outcome: 'success',
        sourceContext: 'zero-day-sandbox-api',
        details: `Exported Zero-Day Sandbox report for ${id} as ${format.toUpperCase()} (${filename}, ${buffer.length} bytes).`,
      });
    });

    return { filename, mimeType, buffer };
  }
}
