import type {
  Analyst,
  AnalyticsTimeRange,
  AuditLog,
  AuditSortField,
  DataOrigin,
  DatasetImportRecord,
  DatasetImportStatus,
  DetectionAlertStatus,
  DetectionRuleThresholdConfig,
  DetectionTimeRange,
  GeneratedReportPayload,
  Incident,
  IncidentCategory,
  IncidentPriority,
  IncidentStatus,
  Investigation,
  NotificationItem,
  ReportHistoryEntry,
  RiskAssessment,
  SandboxInvestigation,
  SandboxInvestigationStatus,
  SandboxScan,
  SandboxVerdict,
  SecurityEvent,
  SeverityLevel,
  ThreatIndicator,
  ThreatIndicatorType,
  ThreatReputation,
} from '../../src/shared/types/security.ts';

export interface EventQueryFilter {
  origin?: DataOrigin;
  severity?: SeverityLevel;
  status?: SecurityEvent['status'];
  datasetId?: string;
  importId?: string;
  search?: string;
  limit?: number;
  offset?: number;
}

export interface DatasetImportQueryFilter {
  datasetId?: string;
  adapterId?: string;
  status?: DatasetImportStatus;
  origin?: 'PUBLIC_DATASET' | 'LOCAL_TELEMETRY';
  search?: string;
  limit?: number;
  offset?: number;
}

export interface IncidentQueryFilter {
  origin?: DataOrigin;
  severity?: SeverityLevel;
  priority?: IncidentPriority;
  category?: IncidentCategory;
  status?: IncidentStatus;
  assignedAnalystId?: string;
  datasetId?: string;
  importId?: string;
  timeRange?: DetectionTimeRange;
  search?: string;
}

export interface IndicatorQueryFilter {
  origin?: DataOrigin;
  type?: ThreatIndicatorType;
  reputation?: ThreatReputation;
  severity?: SeverityLevel;
  sourceFeed?: string;
  reviewed?: boolean;
  active?: boolean;
  search?: string;
}

export interface AuditQueryFilter {
  origin?: DataOrigin;
  outcome?: AuditLog['outcome'];
  resourceType?: AuditLog['resourceType'];
  action?: string;
  actor?: string;
  timeRange?: AnalyticsTimeRange;
  from?: string;
  to?: string;
  search?: string;
  sortBy?: AuditSortField;
  sortOrder?: 'asc' | 'desc';
}

export interface SandboxQueryFilter {
  origin?: DataOrigin;
  verdict?: SandboxScan['verdict'];
  status?: SandboxScan['status'];
  search?: string;
}

export interface SandboxInvestigationQueryFilter {
  status?: SandboxInvestigationStatus;
  verdict?: SandboxVerdict;
  origin?: DataOrigin;
  linkedIncidentId?: string;
  search?: string;
}

export interface StoredReportRecord {
  entry: ReportHistoryEntry;
  snapshot: GeneratedReportPayload;
}

export interface EventBatchInsertResult {
  inserted: SecurityEvent[];
  duplicateCount: number;
}

/**
 * Repository-level pagination envelope so future SQL repositories can push
 * LIMIT/OFFSET and filtered COUNT(*) down to the database instead of fetching
 * full tables into Node.js memory.
 */
export interface PaginatedResult<T> {
  items: T[];
  total: number;
  limit: number;
  offset: number;
  hasMore: boolean;
}

/**
 * Persisted override for a single detection rule's enabled state and/or
 * threshold configuration. Absent fields fall back to rule defaults in
 * SecurityDetectionEngine.
 */
export interface DetectionRuleConfigRecord {
  ruleId: string;
  enabled?: boolean;
  thresholdConfig?: DetectionRuleThresholdConfig;
  updatedAt: string;
}

/**
 * Persisted operator overrides for a deterministic detection alert (triage
 * status and/or manual incident linkage).
 */
export interface DetectionAlertOverrideRecord {
  detectionId: string;
  status?: DetectionAlertStatus;
  linkedIncidentId?: string;
  updatedAt: string;
}

export interface DetectionConfigSnapshot {
  ruleConfigs: DetectionRuleConfigRecord[];
  alertOverrides: DetectionAlertOverrideRecord[];
}

export interface IDetectionConfigRepository {
  getSnapshot(): Promise<DetectionConfigSnapshot>;
  getRuleConfig(ruleId: string): Promise<DetectionRuleConfigRecord | null>;
  upsertRuleEnabled(ruleId: string, enabled: boolean): Promise<DetectionRuleConfigRecord>;
  upsertRuleThreshold(
    ruleId: string,
    thresholdConfig: DetectionRuleThresholdConfig,
  ): Promise<DetectionRuleConfigRecord>;
  getAlertOverride(detectionId: string): Promise<DetectionAlertOverrideRecord | null>;
  upsertAlertStatus(
    detectionId: string,
    status: DetectionAlertStatus,
  ): Promise<DetectionAlertOverrideRecord>;
  upsertAlertIncidentLink(
    detectionId: string,
    linkedIncidentId: string,
  ): Promise<DetectionAlertOverrideRecord>;
}

export type IdSequenceScope =
  | 'incident'
  | 'investigation'
  | 'audit'
  | 'notification'
  | 'note'
  | 'task'
  | 'timeline'
  | 'indicator'
  | 'indicator_comment'
  | 'indicator_history'
  | 'indicator_source'
  | 'report'
  | 'dataset_import'
  | 'sandbox_investigation';

/**
 * Collision-safe, prefix-preserving identifier generator owned by the storage
 * layer so runtime IDs survive server restarts and multi-instance deployments
 * without relying on process-local counters in services.
 */
export interface IIdGenerator {
  nextId(scope: IdSequenceScope, prefix: string): Promise<string>;
}

/**
 * Explicit metadata declaring the transactional semantics actually provided by
 * a data-store implementation. SimulatedSentinelRepository honestly advertises
 * supportsRollback: false; future PostgreSQL implementations will advertise
 * supportsRollback: true and isolationMode: 'database_transaction'.
 */
export interface TransactionExecutionMetadata {
  readonly supportsRollback: boolean;
  readonly isolationMode: 'in_memory_no_rollback' | 'database_transaction';
}

export interface ISecurityEventRepository {
  findAll(filter?: EventQueryFilter): Promise<SecurityEvent[]>;
  findPage(filter?: EventQueryFilter): Promise<PaginatedResult<SecurityEvent>>;
  findById(id: string): Promise<SecurityEvent | null>;
  createBatch(events: SecurityEvent[]): Promise<EventBatchInsertResult>;
  hasFingerprint(fingerprint: string): Promise<boolean>;
  count(filter?: Omit<EventQueryFilter, 'limit' | 'offset'>): Promise<number>;
}

export interface IDatasetImportRepository {
  findAll(filter?: DatasetImportQueryFilter): Promise<DatasetImportRecord[]>;
  findPage(filter?: DatasetImportQueryFilter): Promise<PaginatedResult<DatasetImportRecord>>;
  findById(importId: string): Promise<DatasetImportRecord | null>;
  findByFileHash(
    adapterId: string,
    datasetId: string,
    fileSha256: string,
  ): Promise<DatasetImportRecord | null>;
  create(record: DatasetImportRecord): Promise<DatasetImportRecord>;
  count(filter?: Omit<DatasetImportQueryFilter, 'limit' | 'offset'>): Promise<number>;
}

export interface IIncidentRepository {
  findAll(filter?: IncidentQueryFilter): Promise<Incident[]>;
  findById(id: string): Promise<Incident | null>;
  findByIdForUpdate(id: string): Promise<Incident | null>;
  create(incident: Incident): Promise<Incident>;
  update(id: string, patch: Partial<Incident>): Promise<Incident | null>;
}

export interface IThreatIndicatorRepository {
  findAll(filter?: IndicatorQueryFilter): Promise<ThreatIndicator[]>;
  findById(id: string): Promise<ThreatIndicator | null>;
  findByIdForUpdate(id: string): Promise<ThreatIndicator | null>;
  findByNormalizedValue(type: ThreatIndicatorType, value: string): Promise<ThreatIndicator | null>;
  create(indicator: ThreatIndicator): Promise<ThreatIndicator>;
  update(id: string, patch: Partial<ThreatIndicator>): Promise<ThreatIndicator | null>;
}

export interface IInvestigationRepository {
  findAll(): Promise<Investigation[]>;
  findById(id: string): Promise<Investigation | null>;
  findByIncidentId(incidentId: string): Promise<Investigation | null>;
  findByIncidentIdForUpdate(incidentId: string): Promise<Investigation | null>;
  create(investigation: Investigation): Promise<Investigation>;
  update(id: string, patch: Partial<Investigation>): Promise<Investigation | null>;
}

export interface ISandboxScanRepository {
  findAll(filter?: SandboxQueryFilter): Promise<SandboxScan[]>;
  findById(id: string): Promise<SandboxScan | null>;
}

export interface ISandboxInvestigationRepository {
  findAll(filter?: SandboxInvestigationQueryFilter): Promise<SandboxInvestigation[]>;
  findById(id: string): Promise<SandboxInvestigation | null>;
  findByIdForUpdate(id: string): Promise<SandboxInvestigation | null>;
  findByNormalizedUrl(normalizedUrl: string): Promise<SandboxInvestigation | null>;
  claimForAnalysis(
    id: string,
    updatedAt: string,
    staleBeforeIso?: string,
  ): Promise<SandboxInvestigation | null>;
  renewAnalysisLease(
    id: string,
    expectedUpdatedAt: string,
    nextUpdatedAt: string,
  ): Promise<SandboxInvestigation | null>;
  create(investigation: SandboxInvestigation): Promise<SandboxInvestigation>;
  update(
    id: string,
    patch: Partial<SandboxInvestigation>,
  ): Promise<SandboxInvestigation | null>;
}

export interface IAuditLogRepository {
  findAll(filter?: AuditQueryFilter): Promise<AuditLog[]>;
  create(entry: AuditLog): Promise<AuditLog>;
}

export interface IAnalystRepository {
  findAll(): Promise<Analyst[]>;
  getActiveDemoAnalyst(): Promise<Analyst>;
}

export interface IRiskAssessmentRepository {
  findAll(): Promise<RiskAssessment[]>;
}

export interface INotificationRepository {
  findAll(): Promise<NotificationItem[]>;
  create(item: NotificationItem): Promise<NotificationItem>;
  markAsRead(id: string): Promise<NotificationItem | null>;
  markAllAsRead(): Promise<NotificationItem[]>;
}

export interface IReportHistoryRepository {
  findAll(): Promise<ReportHistoryEntry[]>;
  findById(id: string): Promise<StoredReportRecord | null>;
  create(record: StoredReportRecord): Promise<ReportHistoryEntry>;
}

export interface AuthCredentialRecord {
  analystId: string;
  emailNormalized: string;
  passwordHash: string;
  isActive: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface AuthCredentialSummary {
  analystId: string;
  emailNormalized: string;
  isActive: boolean;
  createdAt: string;
  updatedAt: string;
}

export interface CreateAuthCredentialInput {
  analystId: string;
  emailNormalized: string;
  passwordHash: string;
  isActive?: boolean;
}

export interface AuthSessionRecord {
  tokenHash: string;
  analystId: string;
  createdAt: string;
  expiresAt: string;
  lastSeenAt: string;
  revokedAt: string | null;
  userAgentSummary: string | null;
}

export interface CreateAuthSessionInput {
  tokenHash: string;
  analystId: string;
  createdAt: string;
  expiresAt: string;
  lastSeenAt?: string;
  userAgentSummary?: string | null;
}

export interface AuthSessionWithAnalyst {
  session: AuthSessionRecord;
  analyst: Analyst;
  accountActive: boolean;
}

export interface IAuthRepository {
  findCredentialByEmail(emailNormalized: string): Promise<AuthCredentialRecord | null>;
  findCredentialByAnalystId(analystId: string): Promise<AuthCredentialRecord | null>;
  createCredential(input: CreateAuthCredentialInput): Promise<AuthCredentialSummary>;
  createSession(input: CreateAuthSessionInput): Promise<AuthSessionRecord>;
  findSessionByTokenHash(tokenHash: string): Promise<AuthSessionRecord | null>;
  findActiveSessionByTokenHash(
    tokenHash: string,
    nowIso?: string,
  ): Promise<AuthSessionWithAnalyst | null>;
  touchSessionActivity(tokenHash: string, lastSeenAt: string): Promise<boolean>;
  revokeSession(tokenHash: string, revokedAt: string): Promise<boolean>;
}

/**
 * Replaceable data-store boundary.
 * Stage 1 uses SimulatedSentinelRepository.
 * Subsequent stages can inject PostgreSQL adapters implementing this contract.
 */
export interface ISentinelDataStore {
  readonly events: ISecurityEventRepository;
  readonly incidents: IIncidentRepository;
  readonly indicators: IThreatIndicatorRepository;
  readonly investigations: IInvestigationRepository;
  readonly sandboxScans: ISandboxScanRepository;
  readonly sandboxInvestigations: ISandboxInvestigationRepository;
  readonly auditLogs: IAuditLogRepository;
  readonly analysts: IAnalystRepository;
  readonly riskAssessments: IRiskAssessmentRepository;
  readonly notifications: INotificationRepository;
  readonly reports: IReportHistoryRepository;
  readonly datasetImports: IDatasetImportRepository;
  readonly detectionConfig: IDetectionConfigRepository;
  readonly auth: IAuthRepository;
  readonly ids: IIdGenerator;
  readonly transactionCapabilities: TransactionExecutionMetadata;

  /**
   * Executes a multi-repository Unit-of-Work boundary.
   *
   * IMPORTANT CALLER CONTRACT:
   * - Never perform external network requests (e.g., threat-intel provider
   *   lookups, DNS/TLS/HTTP sandbox fetches, or LLM calls) inside `work`.
   * - Always use the `tx` store passed into `work` for reads and writes inside
   *   the transactional unit.
   * - Implementations expose actual rollback semantics via
   *   `transactionCapabilities` (SimulatedSentinelRepository is an in-memory
   *   pass-through without ACID rollback; future PostgreSQL adapters will wrap
   *   `work` in a real database transaction).
   */
  runInTransaction<T>(work: (tx: ISentinelDataStore) => Promise<T>): Promise<T>;
}
