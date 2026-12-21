import crypto from 'crypto';
import type {
  Analyst,
  AnalyticsTimeRange,
  AuditLog,
  DatasetImportRecord,
  DetectionAlertStatus,
  DetectionRuleThresholdConfig,
  Incident,
  Investigation,
  NotificationItem,
  ReportHistoryEntry,
  RiskAssessment,
  SandboxInvestigation,
  SandboxScan,
  SecurityEvent,
  ThreatIndicator,
} from '../../../src/shared/types/security.ts';
import type {
  AuditQueryFilter,
  AuthCredentialRecord,
  AuthCredentialSummary,
  AuthSessionRecord,
  AuthSessionWithAnalyst,
  CreateAuthCredentialInput,
  CreateAuthSessionInput,
  DatasetImportQueryFilter,
  DetectionAlertOverrideRecord,
  DetectionRuleConfigRecord,
  EventQueryFilter,
  IAnalystRepository,
  IAuditLogRepository,
  IAuthRepository,
  IDatasetImportRepository,
  IDetectionConfigRepository,
  IIdGenerator,
  IIncidentRepository,
  IInvestigationRepository,
  INotificationRepository,
  IReportHistoryRepository,
  IRiskAssessmentRepository,
  ISandboxInvestigationRepository,
  ISandboxScanRepository,
  ISecurityEventRepository,
  ISentinelDataStore,
  IThreatIndicatorRepository,
  IdSequenceScope,
  IncidentQueryFilter,
  IndicatorQueryFilter,
  PaginatedResult,
  SandboxInvestigationQueryFilter,
  SandboxQueryFilter,
  StoredReportRecord,
  TransactionExecutionMetadata,
} from '../interfaces.ts';
import {
  SIMULATED_ANALYSTS,
  SIMULATED_AUDIT_LOGS,
  SIMULATED_EVENTS,
  SIMULATED_INCIDENTS,
  SIMULATED_INDICATORS,
  SIMULATED_INVESTIGATIONS,
  SIMULATED_NOTIFICATIONS,
  SIMULATED_RISK_ASSESSMENTS,
  SIMULATED_SANDBOX_INVESTIGATIONS,
  SIMULATED_SANDBOX_SCANS,
} from './seedData.ts';

function matchesSearch(fields: Array<string | undefined>, query?: string): boolean {
  if (!query || !query.trim()) {
    return true;
  }
  const normalized = query.trim().toLowerCase();
  return fields.some((value) => (value ?? '').toLowerCase().includes(normalized));
}

export class SimulatedSentinelRepository implements ISentinelDataStore {
  private readonly eventStore: SecurityEvent[] = [...SIMULATED_EVENTS];
  private readonly incidentStore: Incident[] = [...SIMULATED_INCIDENTS];
  private readonly indicatorStore: ThreatIndicator[] = [...SIMULATED_INDICATORS];
  private readonly investigationStore: Investigation[] = [...SIMULATED_INVESTIGATIONS];
  private readonly sandboxStore: SandboxScan[] = [...SIMULATED_SANDBOX_SCANS];
  private readonly sandboxInvestigationStore: SandboxInvestigation[] =
    SIMULATED_SANDBOX_INVESTIGATIONS.map((item) => structuredClone(item));
  private readonly auditStore: AuditLog[] = [...SIMULATED_AUDIT_LOGS];
  private readonly analystStore: Analyst[] = [...SIMULATED_ANALYSTS];
  private readonly riskStore: RiskAssessment[] = [...SIMULATED_RISK_ASSESSMENTS];
  private readonly notificationStore: NotificationItem[] = SIMULATED_NOTIFICATIONS.map((item) => ({
    ...item,
  }));
  private readonly reportStore: StoredReportRecord[] = [];
  private readonly datasetImportStore: DatasetImportRecord[] = [];
  private readonly eventFingerprints = new Set<string>();
  private readonly eventIds = new Set<string>(SIMULATED_EVENTS.map((evt) => evt.id));
  private readonly ruleConfigStore = new Map<string, DetectionRuleConfigRecord>();
  private readonly alertOverrideStore = new Map<string, DetectionAlertOverrideRecord>();
  private readonly authCredentialStore = new Map<string, AuthCredentialRecord>();
  private readonly authSessionStore = new Map<string, AuthSessionRecord>();
  private readonly issuedIds = new Set<string>();
  private readonly scopeCounters: Record<IdSequenceScope, number> = {
    incident: 15,
    investigation: 309,
    audit: 713,
    notification: 4,
    note: 5,
    task: 5,
    timeline: 6,
    indicator: 413,
    indicator_comment: 2,
    indicator_history: 20,
    indicator_source: 20,
    report: 1,
    dataset_import: 1,
    sandbox_investigation: 1002,
  };
  private readonly scopePadWidths: Record<IdSequenceScope, number> = {
    incident: 3,
    investigation: 3,
    audit: 4,
    notification: 2,
    note: 2,
    task: 2,
    timeline: 4,
    indicator: 3,
    indicator_comment: 2,
    indicator_history: 2,
    indicator_source: 2,
    report: 4,
    dataset_import: 4,
    sandbox_investigation: 4,
  };

  constructor() {
    this.registerSeededIds();
  }

  private registerSeededIds(): void {
    for (const evt of this.eventStore) this.issuedIds.add(evt.id);
    for (const inc of this.incidentStore) this.issuedIds.add(inc.id);
    for (const inv of this.investigationStore) {
      this.issuedIds.add(inv.id);
      for (const note of inv.notes) this.issuedIds.add(note.id);
      for (const task of inv.tasks) this.issuedIds.add(task.id);
      for (const entry of inv.timelineEntries) this.issuedIds.add(entry.id);
    }
    for (const ioc of this.indicatorStore) {
      this.issuedIds.add(ioc.id);
      for (const src of ioc.sourceEvidence) this.issuedIds.add(src.id);
      for (const cmt of ioc.comments) this.issuedIds.add(cmt.id);
      for (const hist of ioc.history) this.issuedIds.add(hist.id);
    }
    for (const scan of this.sandboxStore) this.issuedIds.add(scan.id);
    for (const sbx of this.sandboxInvestigationStore) this.issuedIds.add(sbx.id);
    for (const log of this.auditStore) this.issuedIds.add(log.id);
    for (const ntf of this.notificationStore) this.issuedIds.add(ntf.id);
  }

  private cloneRuleConfig(record: DetectionRuleConfigRecord): DetectionRuleConfigRecord {
    return {
      ruleId: record.ruleId,
      ...(record.enabled !== undefined ? { enabled: record.enabled } : {}),
      ...(record.thresholdConfig ? { thresholdConfig: { ...record.thresholdConfig } } : {}),
      updatedAt: record.updatedAt,
    };
  }

  private cloneAlertOverride(record: DetectionAlertOverrideRecord): DetectionAlertOverrideRecord {
    return {
      detectionId: record.detectionId,
      ...(record.status !== undefined ? { status: record.status } : {}),
      ...(record.linkedIncidentId !== undefined
        ? { linkedIncidentId: record.linkedIncidentId }
        : {}),
      updatedAt: record.updatedAt,
    };
  }

  private filterEvents(filter?: Omit<EventQueryFilter, 'limit' | 'offset'>): SecurityEvent[] {
    let rows = [...this.eventStore];
    if (filter?.origin) {
      rows = rows.filter((item) => item.origin === filter.origin);
    }
    if (filter?.severity) {
      rows = rows.filter((item) => item.severity === filter.severity);
    }
    if (filter?.status) {
      rows = rows.filter((item) => item.status === filter.status);
    }
    if (filter?.datasetId) {
      rows = rows.filter((item) => item.datasetMeta?.datasetId === filter.datasetId);
    }
    if (filter?.importId) {
      rows = rows.filter((item) => item.datasetMeta?.importId === filter.importId);
    }
    if (filter?.search) {
      rows = rows.filter((item) =>
        matchesSearch(
          [
            item.id,
            item.eventType,
            item.summary,
            item.sourceIp,
            item.destinationIp,
            item.host,
            item.mitreTechnique,
            item.actorUsername,
            item.datasetMeta?.datasetName,
            item.datasetMeta?.sourceIdentifier,
          ],
          filter.search,
        ),
      );
    }
    return rows;
  }

  private filterAndSortDatasetImports(
    filter?: Omit<DatasetImportQueryFilter, 'limit' | 'offset'>,
  ): DatasetImportRecord[] {
    let rows = this.datasetImportStore.map((record) => ({
      ...record,
      warnings: [...record.warnings],
    }));
    if (filter?.datasetId) {
      rows = rows.filter((r) => r.datasetId === filter.datasetId);
    }
    if (filter?.adapterId) {
      rows = rows.filter((r) => r.adapterId === filter.adapterId);
    }
    if (filter?.status) {
      rows = rows.filter((r) => r.status === filter.status);
    }
    if (filter?.origin) {
      rows = rows.filter((r) => r.origin === filter.origin);
    }
    if (filter?.search) {
      rows = rows.filter((r) =>
        matchesSearch(
          [
            r.importId,
            r.datasetId,
            r.datasetName,
            r.adapterId,
            r.sourceIdentifier,
            r.sourceFileName,
            r.status,
            r.importedByAnalystName,
            r.fileSha256,
          ],
          filter.search,
        ),
      );
    }
    // Deterministic newest-first ordering by importedAt (tie-break by importId descending)
    rows.sort((a, b) => {
      const diff = Date.parse(b.importedAt) - Date.parse(a.importedAt);
      if (diff !== 0) return diff;
      return b.importId.localeCompare(a.importId);
    });
    return rows;
  }

  /**
   * Honest transactional capability declaration: SimulatedSentinelRepository
   * executes runInTransaction as an in-memory pass-through and does NOT
   * provide ACID rollback on mid-operation errors.
   */
  public readonly transactionCapabilities: TransactionExecutionMetadata = Object.freeze({
    supportsRollback: false,
    isolationMode: 'in_memory_no_rollback',
  });

  public async runInTransaction<T>(work: (tx: ISentinelDataStore) => Promise<T>): Promise<T> {
    // In-memory pass-through Unit-of-Work boundary (no rollback guarantees).
    // Future PostgreSQL repositories will execute `work` inside BEGIN/COMMIT/ROLLBACK.
    return work(this);
  }

  public readonly ids: IIdGenerator = {
    nextId: async (scope: IdSequenceScope, prefix: string) => {
      const padWidth = this.scopePadWidths[scope] ?? 4;
      for (let attempt = 0; attempt < 32; attempt += 1) {
        const seq = this.scopeCounters[scope]++;
        const paddedSeq = String(seq).padStart(padWidth, '0');
        const entropy = crypto.randomBytes(4).toString('hex').toUpperCase();
        const candidate = `${prefix}${paddedSeq}-${entropy}`;
        if (!this.issuedIds.has(candidate)) {
          this.issuedIds.add(candidate);
          return candidate;
        }
      }
      throw new Error(`Unable to allocate unique identifier for scope "${scope}" and prefix "${prefix}".`);
    },
  };

  public readonly detectionConfig: IDetectionConfigRepository = {
    getSnapshot: async () => ({
      ruleConfigs: Array.from(this.ruleConfigStore.values()).map((r) => this.cloneRuleConfig(r)),
      alertOverrides: Array.from(this.alertOverrideStore.values()).map((r) =>
        this.cloneAlertOverride(r),
      ),
    }),
    getRuleConfig: async (ruleId: string) => {
      const found = this.ruleConfigStore.get(ruleId);
      return found ? this.cloneRuleConfig(found) : null;
    },
    upsertRuleEnabled: async (ruleId: string, enabled: boolean) => {
      const existing = this.ruleConfigStore.get(ruleId);
      const next: DetectionRuleConfigRecord = {
        ruleId,
        ...(existing?.thresholdConfig ? { thresholdConfig: { ...existing.thresholdConfig } } : {}),
        enabled,
        updatedAt: new Date().toISOString(),
      };
      this.ruleConfigStore.set(ruleId, next);
      return this.cloneRuleConfig(next);
    },
    upsertRuleThreshold: async (ruleId: string, thresholdConfig: DetectionRuleThresholdConfig) => {
      const existing = this.ruleConfigStore.get(ruleId);
      const next: DetectionRuleConfigRecord = {
        ruleId,
        ...(existing?.enabled !== undefined ? { enabled: existing.enabled } : {}),
        thresholdConfig: { ...thresholdConfig },
        updatedAt: new Date().toISOString(),
      };
      this.ruleConfigStore.set(ruleId, next);
      return this.cloneRuleConfig(next);
    },
    getAlertOverride: async (detectionId: string) => {
      const found = this.alertOverrideStore.get(detectionId);
      return found ? this.cloneAlertOverride(found) : null;
    },
    upsertAlertStatus: async (detectionId: string, status: DetectionAlertStatus) => {
      const existing = this.alertOverrideStore.get(detectionId);
      const next: DetectionAlertOverrideRecord = {
        detectionId,
        ...(existing?.linkedIncidentId !== undefined
          ? { linkedIncidentId: existing.linkedIncidentId }
          : {}),
        status,
        updatedAt: new Date().toISOString(),
      };
      this.alertOverrideStore.set(detectionId, next);
      return this.cloneAlertOverride(next);
    },
    upsertAlertIncidentLink: async (detectionId: string, linkedIncidentId: string) => {
      const existing = this.alertOverrideStore.get(detectionId);
      const next: DetectionAlertOverrideRecord = {
        detectionId,
        ...(existing?.status !== undefined ? { status: existing.status } : {}),
        linkedIncidentId,
        updatedAt: new Date().toISOString(),
      };
      this.alertOverrideStore.set(detectionId, next);
      return this.cloneAlertOverride(next);
    },
  };

  public readonly events: ISecurityEventRepository = {
    findAll: async (filter?: EventQueryFilter) => {
      let rows = this.filterEvents(filter);
      const start = filter?.offset && filter.offset > 0 ? filter.offset : 0;
      if (filter?.limit && filter.limit > 0) {
        rows = rows.slice(start, start + filter.limit);
      } else if (start > 0) {
        rows = rows.slice(start);
      }
      return rows;
    },
    findPage: async (filter?: EventQueryFilter): Promise<PaginatedResult<SecurityEvent>> => {
      const matching = this.filterEvents(filter);
      const total = matching.length;
      const offset = filter?.offset && filter.offset > 0 ? Math.floor(filter.offset) : 0;
      const limit = filter?.limit && filter.limit > 0 ? Math.floor(filter.limit) : 100;
      const items = matching.slice(offset, offset + limit);
      return {
        items,
        total,
        limit,
        offset,
        hasMore: offset + items.length < total,
      };
    },
    findById: async (id: string) => {
      return this.eventStore.find((item) => item.id === id) ?? null;
    },
    createBatch: async (events: SecurityEvent[]) => {
      const inserted: SecurityEvent[] = [];
      let duplicateCount = 0;

      for (const evt of events) {
        const primaryFp = evt.datasetMeta?.contentFingerprint;
        const occurrenceFp = evt.datasetMeta?.contentOccurrenceFingerprint;

        const isDuplicateId = this.eventIds.has(evt.id);
        const isDuplicatePrimary = primaryFp ? this.eventFingerprints.has(primaryFp) : false;

        if (isDuplicateId || isDuplicatePrimary) {
          duplicateCount += 1;
          continue;
        }

        this.eventStore.push(evt);
        this.eventIds.add(evt.id);
        this.issuedIds.add(evt.id);
        if (primaryFp) {
          this.eventFingerprints.add(primaryFp);
        }
        if (occurrenceFp) {
          this.eventFingerprints.add(occurrenceFp);
        }
        inserted.push(evt);
      }

      return { inserted, duplicateCount };
    },
    hasFingerprint: async (fingerprint: string) => {
      return this.eventFingerprints.has(fingerprint);
    },
    count: async (filter?: Omit<EventQueryFilter, 'limit' | 'offset'>) => {
      if (!filter) {
        return this.eventStore.length;
      }
      return this.filterEvents(filter).length;
    },
  };

  public readonly incidents: IIncidentRepository = {
    findAll: async (filter?: IncidentQueryFilter) => {
      let rows = [...this.incidentStore];
      if (filter?.origin) {
        rows = rows.filter((item) => item.origin === filter.origin);
      }
      if (filter?.severity) {
        rows = rows.filter((item) => item.severity === filter.severity);
      }
      if (filter?.priority) {
        rows = rows.filter((item) => item.priority === filter.priority);
      }
      if (filter?.category) {
        rows = rows.filter((item) => item.category === filter.category);
      }
      if (filter?.status) {
        rows = rows.filter((item) => item.status === filter.status);
      }
      if (filter?.assignedAnalystId) {
        rows = rows.filter((item) => item.assignedAnalystId === filter.assignedAnalystId);
      }
      if (filter?.datasetId) {
        rows = rows.filter((item) => item.datasetMeta?.datasetIds.includes(filter.datasetId!));
      }
      if (filter?.importId) {
        rows = rows.filter((item) => item.datasetMeta?.importIds.includes(filter.importId!));
      }
      if (filter?.search) {
        rows = rows.filter((item) =>
          matchesSearch(
            [
              item.id,
              item.title,
              item.description,
              item.category,
              ...item.affectedAssets,
              ...item.affectedAccounts,
              ...(item.linkedDetectionIds ?? []),
            ],
            filter.search,
          ),
        );
      }
      return rows;
    },
    findById: async (id: string) => {
      return this.incidentStore.find((item) => item.id === id) ?? null;
    },
    findByIdForUpdate: async (id: string) => {
      return this.incidentStore.find((item) => item.id === id) ?? null;
    },
    create: async (incident: Incident) => {
      this.incidentStore.unshift(incident);
      return incident;
    },
    update: async (id: string, patch: Partial<Incident>) => {
      const idx = this.incidentStore.findIndex((item) => item.id === id);
      if (idx === -1) {
        return null;
      }
      const updated: Incident = {
        ...this.incidentStore[idx],
        ...patch,
        id: this.incidentStore[idx].id,
      };
      this.incidentStore[idx] = updated;
      return updated;
    },
  };

  public readonly indicators: IThreatIndicatorRepository = {
    findAll: async (filter?: IndicatorQueryFilter) => {
      let rows = [...this.indicatorStore];
      if (filter?.origin) {
        rows = rows.filter((item) => item.origin === filter.origin);
      }
      if (filter?.type) {
        if (filter.type === 'ip') {
          rows = rows.filter(
            (item) => item.type === 'ipv4' || item.type === 'ipv6' || item.type === 'ip',
          );
        } else {
          rows = rows.filter((item) => item.type === filter.type);
        }
      }
      if (filter?.reputation) {
        rows = rows.filter((item) => item.reputation === filter.reputation);
      }
      if (filter?.severity) {
        rows = rows.filter((item) => item.severity === filter.severity);
      }
      if (filter?.sourceFeed) {
        rows = rows.filter((item) => item.sourceFeed === filter.sourceFeed);
      }
      if (typeof filter?.reviewed === 'boolean') {
        rows = rows.filter((item) => item.reviewed === filter.reviewed);
      }
      if (typeof filter?.active === 'boolean') {
        rows = rows.filter((item) => item.active === filter.active);
      }
      if (filter?.search) {
        rows = rows.filter((item) =>
          matchesSearch(
            [
              item.id,
              item.value,
              item.description,
              item.threatActor ?? '',
              item.campaign ?? '',
              item.malwareFamily ?? '',
              item.sourceFeed,
              ...item.tags,
            ],
            filter.search,
          ),
        );
      }
      return rows;
    },
    findById: async (id: string) => {
      return this.indicatorStore.find((item) => item.id === id) ?? null;
    },
    findByIdForUpdate: async (id: string) => {
      return this.indicatorStore.find((item) => item.id === id) ?? null;
    },
    findByNormalizedValue: async (type, value: string) => {
      const target = value.trim().toLowerCase();
      return (
        this.indicatorStore.find((item) => {
          const sameIpFamily =
            (type === 'ipv4' || type === 'ipv6' || type === 'ip') &&
            (item.type === 'ipv4' || item.type === 'ipv6' || item.type === 'ip');
          return (
            (item.type === type || sameIpFamily) &&
            item.value.trim().toLowerCase() === target
          );
        }) ?? null
      );
    },
    create: async (indicator: ThreatIndicator) => {
      this.indicatorStore.unshift(indicator);
      return indicator;
    },
    update: async (id: string, patch: Partial<ThreatIndicator>) => {
      const idx = this.indicatorStore.findIndex((item) => item.id === id);
      if (idx === -1) {
        return null;
      }
      const updated: ThreatIndicator = {
        ...this.indicatorStore[idx],
        ...patch,
        id: this.indicatorStore[idx].id,
      };
      this.indicatorStore[idx] = updated;
      return updated;
    },
  };

  public readonly investigations: IInvestigationRepository = {
    findAll: async () => [...this.investigationStore],
    findById: async (id: string) => {
      return this.investigationStore.find((item) => item.id === id) ?? null;
    },
    findByIncidentId: async (incidentId: string) => {
      return this.investigationStore.find((item) => item.incidentId === incidentId) ?? null;
    },
    findByIncidentIdForUpdate: async (incidentId: string) => {
      return this.investigationStore.find((item) => item.incidentId === incidentId) ?? null;
    },
    create: async (investigation: Investigation) => {
      this.investigationStore.unshift(investigation);
      return investigation;
    },
    update: async (id: string, patch: Partial<Investigation>) => {
      const idx = this.investigationStore.findIndex((item) => item.id === id);
      if (idx === -1) {
        return null;
      }
      const updated: Investigation = {
        ...this.investigationStore[idx],
        ...patch,
        id: this.investigationStore[idx].id,
      };
      this.investigationStore[idx] = updated;
      return updated;
    },
  };

  public readonly sandboxScans: ISandboxScanRepository = {
    findAll: async (filter?: SandboxQueryFilter) => {
      let rows = [...this.sandboxStore];
      if (filter?.origin) {
        rows = rows.filter((item) => item.origin === filter.origin);
      }
      if (filter?.verdict) {
        rows = rows.filter((item) => item.verdict === filter.verdict);
      }
      if (filter?.status) {
        rows = rows.filter((item) => item.status === filter.status);
      }
      if (filter?.search) {
        rows = rows.filter((item) =>
          matchesSearch([item.id, item.targetLabel, item.environmentProfile, item.staticNotes], filter.search),
        );
      }
      return rows;
    },
    findById: async (id: string) => {
      return this.sandboxStore.find((item) => item.id === id) ?? null;
    },
  };

  public readonly sandboxInvestigations: ISandboxInvestigationRepository = {
    findAll: async (filter?: SandboxInvestigationQueryFilter) => {
      let rows = [...this.sandboxInvestigationStore];
      if (filter?.status) {
        rows = rows.filter((item) => item.status === filter.status);
      }
      if (filter?.verdict) {
        rows = rows.filter((item) => item.verdict === filter.verdict);
      }
      if (filter?.origin) {
        rows = rows.filter((item) => item.origin === filter.origin);
      }
      if (filter?.linkedIncidentId) {
        rows = rows.filter((item) => item.linkedIncidentId === filter.linkedIncidentId);
      }
      if (filter?.search) {
        rows = rows.filter((item) =>
          matchesSearch(
            [
              item.id,
              item.target.normalizedUrl,
              item.target.hostname,
              item.createdByAnalystName,
              item.linkedIncidentId ?? undefined,
            ],
            filter.search,
          ),
        );
      }
      return rows.sort((a, b) => Date.parse(b.updatedAt) - Date.parse(a.updatedAt));
    },
    findById: async (id: string) => {
      return this.sandboxInvestigationStore.find((item) => item.id === id) ?? null;
    },
    findByIdForUpdate: async (id: string) => {
      return this.sandboxInvestigationStore.find((item) => item.id === id) ?? null;
    },
    findByNormalizedUrl: async (normalizedUrl: string) => {
      const needle = normalizedUrl.trim().toLowerCase();
      return (
        this.sandboxInvestigationStore.find(
          (item) => item.target.normalizedUrl.toLowerCase() === needle,
        ) ?? null
      );
    },
    claimForAnalysis: async (id: string, updatedAt: string, staleBeforeIso?: string) => {
      const idx = this.sandboxInvestigationStore.findIndex((item) => item.id === id);
      if (idx === -1) {
        return null;
      }
      const existing = this.sandboxInvestigationStore[idx];
      if (existing.status === 'running') {
        const existingUpdatedMs = Date.parse(existing.updatedAt);
        const staleCutoffMs = staleBeforeIso ? Date.parse(staleBeforeIso) : NaN;
        const isExpiredLease =
          Number.isFinite(staleCutoffMs) &&
          Number.isFinite(existingUpdatedMs) &&
          existingUpdatedMs <= staleCutoffMs;
        if (!isExpiredLease) {
          return null;
        }
      }
      const updated: SandboxInvestigation = {
        ...existing,
        status: 'running',
        updatedAt,
      };
      this.sandboxInvestigationStore[idx] = updated;
      return updated;
    },
    renewAnalysisLease: async (
      id: string,
      expectedUpdatedAt: string,
      nextUpdatedAt: string,
    ) => {
      const idx = this.sandboxInvestigationStore.findIndex((item) => item.id === id);
      if (idx === -1) {
        return null;
      }
      const existing = this.sandboxInvestigationStore[idx];
      if (existing.status !== 'running') {
        return null;
      }
      const existingMs = Date.parse(existing.updatedAt);
      const expectedMs = Date.parse(expectedUpdatedAt);
      const matches =
        Number.isFinite(existingMs) && Number.isFinite(expectedMs)
          ? existingMs === expectedMs
          : existing.updatedAt === expectedUpdatedAt;
      if (!matches) {
        return null;
      }
      const updated: SandboxInvestigation = {
        ...existing,
        updatedAt: nextUpdatedAt,
      };
      this.sandboxInvestigationStore[idx] = updated;
      return updated;
    },
    create: async (investigation: SandboxInvestigation) => {
      this.sandboxInvestigationStore.unshift(investigation);
      return investigation;
    },
    update: async (id: string, patch: Partial<SandboxInvestigation>) => {
      const idx = this.sandboxInvestigationStore.findIndex((item) => item.id === id);
      if (idx === -1) return null;
      const updated: SandboxInvestigation = {
        ...this.sandboxInvestigationStore[idx],
        ...patch,
        id: this.sandboxInvestigationStore[idx].id,
      };
      this.sandboxInvestigationStore[idx] = updated;
      return updated;
    },
  };

  public readonly auditLogs: IAuditLogRepository = {
    findAll: async (filter?: AuditQueryFilter) => {
      let rows = [...this.auditStore];
      if (filter?.origin) {
        rows = rows.filter((item) => item.origin === filter.origin);
      }
      if (filter?.outcome) {
        rows = rows.filter((item) => item.outcome === filter.outcome);
      }
      if (filter?.resourceType) {
        rows = rows.filter((item) => item.resourceType === filter.resourceType);
      }
      if (filter?.action) {
        rows = rows.filter((item) => item.action === filter.action);
      }
      if (filter?.actor) {
        const actorNeedle = filter.actor.trim().toLowerCase();
        rows = rows.filter(
          (item) =>
            item.actorAnalystId.toLowerCase() === actorNeedle ||
            item.actorName.toLowerCase().includes(actorNeedle),
        );
      }
      if (filter?.timeRange && filter.timeRange !== 'all') {
        const anchorMs = rows.reduce((maxMs, item) => {
          const ts = Date.parse(item.timestamp);
          return Number.isFinite(ts) && ts > maxMs ? ts : maxMs;
        }, 0);
        const resolvedAnchor = anchorMs > 0 ? anchorMs : Date.now();
        const hoursByRange: Record<Exclude<AnalyticsTimeRange, 'all'>, number> = {
          '6h': 6,
          '24h': 24,
          '7d': 24 * 7,
          '30d': 24 * 30,
        };
        const cutoffMs = resolvedAnchor - hoursByRange[filter.timeRange] * 60 * 60 * 1000;
        rows = rows.filter((item) => Date.parse(item.timestamp) >= cutoffMs);
      }
      if (filter?.from) {
        const fromMs = Date.parse(filter.from);
        if (Number.isFinite(fromMs)) {
          rows = rows.filter((item) => Date.parse(item.timestamp) >= fromMs);
        }
      }
      if (filter?.to) {
        const toMs = Date.parse(filter.to);
        if (Number.isFinite(toMs)) {
          rows = rows.filter((item) => Date.parse(item.timestamp) <= toMs);
        }
      }
      if (filter?.search) {
        rows = rows.filter((item) =>
          matchesSearch(
            [
              item.id,
              item.actorAnalystId,
              item.actorName,
              item.action,
              item.resourceType,
              item.resourceId,
              item.sourceContext,
              item.details,
            ],
            filter.search,
          ),
        );
      }

      const sortBy = filter?.sortBy ?? 'timestamp';
      const sortOrder = filter?.sortOrder ?? 'desc';
      const dir = sortOrder === 'asc' ? 1 : -1;

      rows.sort((a, b) => {
        if (sortBy === 'action') {
          const cmp = a.action.localeCompare(b.action);
          if (cmp !== 0) return cmp * dir;
        } else if (sortBy === 'actorName') {
          const cmp = a.actorName.localeCompare(b.actorName);
          if (cmp !== 0) return cmp * dir;
        } else if (sortBy === 'resourceType') {
          const cmp = a.resourceType.localeCompare(b.resourceType);
          if (cmp !== 0) return cmp * dir;
        } else if (sortBy === 'outcome') {
          const cmp = a.outcome.localeCompare(b.outcome);
          if (cmp !== 0) return cmp * dir;
        }
        return (Date.parse(a.timestamp) - Date.parse(b.timestamp)) * dir;
      });

      return rows;
    },
    create: async (entry: AuditLog) => {
      this.auditStore.unshift(entry);
      return entry;
    },
  };

  public readonly analysts: IAnalystRepository = {
    findAll: async () => [...this.analystStore],
    getActiveDemoAnalyst: async () => this.analystStore[0],
  };

  public readonly auth: IAuthRepository = {
    findCredentialByEmail: async (emailNormalized: string) => {
      const needle = emailNormalized.trim().toLowerCase();
      for (const cred of this.authCredentialStore.values()) {
        if (cred.emailNormalized === needle) {
          return { ...cred };
        }
      }
      return null;
    },
    findCredentialByAnalystId: async (analystId: string) => {
      const cred = this.authCredentialStore.get(analystId);
      return cred ? { ...cred } : null;
    },
    createCredential: async (
      input: CreateAuthCredentialInput,
    ): Promise<AuthCredentialSummary> => {
      const normalizedEmail = input.emailNormalized.trim().toLowerCase();
      const analystExists = this.analystStore.some((a) => a.id === input.analystId);
      if (!analystExists) {
        throw new Error(`Analyst '${input.analystId}' does not exist.`);
      }
      if (this.authCredentialStore.has(input.analystId)) {
        throw new Error(`Credentials already exist for analyst '${input.analystId}'.`);
      }
      for (const existing of this.authCredentialStore.values()) {
        if (existing.emailNormalized === normalizedEmail) {
          throw new Error(`Email '${normalizedEmail}' is already registered.`);
        }
      }
      const now = new Date().toISOString();
      const record: AuthCredentialRecord = {
        analystId: input.analystId,
        emailNormalized: normalizedEmail,
        passwordHash: input.passwordHash,
        isActive: input.isActive ?? true,
        createdAt: now,
        updatedAt: now,
      };
      this.authCredentialStore.set(record.analystId, record);
      return {
        analystId: record.analystId,
        emailNormalized: record.emailNormalized,
        isActive: record.isActive,
        createdAt: record.createdAt,
        updatedAt: record.updatedAt,
      };
    },
    createSession: async (input: CreateAuthSessionInput): Promise<AuthSessionRecord> => {
      const analystExists = this.analystStore.some((a) => a.id === input.analystId);
      if (!analystExists) {
        throw new Error(`Analyst '${input.analystId}' does not exist.`);
      }
      if (this.authSessionStore.has(input.tokenHash)) {
        throw new Error('Duplicate session token hash.');
      }
      const record: AuthSessionRecord = {
        tokenHash: input.tokenHash,
        analystId: input.analystId,
        createdAt: input.createdAt,
        expiresAt: input.expiresAt,
        lastSeenAt: input.lastSeenAt ?? input.createdAt,
        revokedAt: null,
        userAgentSummary: input.userAgentSummary ?? null,
      };
      this.authSessionStore.set(record.tokenHash, record);
      return { ...record };
    },
    findSessionByTokenHash: async (tokenHash: string) => {
      const session = this.authSessionStore.get(tokenHash);
      return session ? { ...session } : null;
    },
    findActiveSessionByTokenHash: async (
      tokenHash: string,
      nowIso: string = new Date().toISOString(),
    ): Promise<AuthSessionWithAnalyst | null> => {
      const session = this.authSessionStore.get(tokenHash);
      if (!session || session.revokedAt !== null) {
        return null;
      }
      if (Date.parse(session.expiresAt) <= Date.parse(nowIso)) {
        return null;
      }
      const cred = this.authCredentialStore.get(session.analystId);
      if (!cred || !cred.isActive) {
        return null;
      }
      const analyst = this.analystStore.find((a) => a.id === session.analystId);
      if (!analyst) {
        return null;
      }
      return {
        session: { ...session },
        analyst: { ...analyst },
        accountActive: cred.isActive,
      };
    },
    touchSessionActivity: async (tokenHash: string, lastSeenAt: string) => {
      const session = this.authSessionStore.get(tokenHash);
      if (!session || session.revokedAt !== null) {
        return false;
      }
      if (Date.parse(session.expiresAt) <= Date.parse(lastSeenAt)) {
        return false;
      }
      session.lastSeenAt = lastSeenAt;
      return true;
    },
    revokeSession: async (tokenHash: string, revokedAt: string) => {
      const session = this.authSessionStore.get(tokenHash);
      if (!session) {
        return false;
      }
      if (session.revokedAt === null) {
        session.revokedAt = revokedAt;
      }
      return true;
    },
  };

  public readonly riskAssessments: IRiskAssessmentRepository = {
    findAll: async () => [...this.riskStore],
  };

  public readonly notifications: INotificationRepository = {
    findAll: async () => [...this.notificationStore],
    create: async (item: NotificationItem) => {
      this.notificationStore.unshift(item);
      return item;
    },
    markAsRead: async (id: string) => {
      const target = this.notificationStore.find((item) => item.id === id);
      if (!target) {
        return null;
      }
      target.read = true;
      return { ...target };
    },
    markAllAsRead: async () => {
      for (const item of this.notificationStore) {
        item.read = true;
      }
      return [...this.notificationStore];
    },
  };

  public readonly reports: IReportHistoryRepository = {
    findAll: async () => this.reportStore.map((record) => ({ ...record.entry })),
    findById: async (id: string) => {
      const found = this.reportStore.find((record) => record.entry.id === id);
      return found ?? null;
    },
    create: async (record: StoredReportRecord) => {
      this.reportStore.unshift(record);
      return { ...record.entry };
    },
  };

  public readonly datasetImports: IDatasetImportRepository = {
    findAll: async (filter?: DatasetImportQueryFilter) => {
      let rows = this.filterAndSortDatasetImports(filter);
      const start = filter?.offset && filter.offset > 0 ? filter.offset : 0;
      if (filter?.limit && filter.limit > 0) {
        rows = rows.slice(start, start + filter.limit);
      } else if (start > 0) {
        rows = rows.slice(start);
      }
      return rows;
    },
    findPage: async (
      filter?: DatasetImportQueryFilter,
    ): Promise<PaginatedResult<DatasetImportRecord>> => {
      const matching = this.filterAndSortDatasetImports(filter);
      const total = matching.length;
      const offset = filter?.offset && filter.offset > 0 ? Math.floor(filter.offset) : 0;
      const limit = filter?.limit && filter.limit > 0 ? Math.floor(filter.limit) : 25;
      const items = matching.slice(offset, offset + limit);
      return {
        items,
        total,
        limit,
        offset,
        hasMore: offset + items.length < total,
      };
    },
    findById: async (importId: string) => {
      const found = this.datasetImportStore.find((r) => r.importId === importId);
      return found ? { ...found, warnings: [...found.warnings] } : null;
    },
    findByFileHash: async (adapterId: string, datasetId: string, fileSha256: string) => {
      const found = this.datasetImportStore.find(
        (r) =>
          r.adapterId === adapterId &&
          r.datasetId === datasetId &&
          r.fileSha256 === fileSha256 &&
          r.status !== 'failed',
      );
      return found ? { ...found, warnings: [...found.warnings] } : null;
    },
    create: async (record: DatasetImportRecord) => {
      const copy: DatasetImportRecord = {
        ...record,
        warnings: [...record.warnings],
      };
      this.datasetImportStore.unshift(copy);
      this.issuedIds.add(copy.importId);
      return { ...copy, warnings: [...copy.warnings] };
    },
    count: async (filter?: Omit<DatasetImportQueryFilter, 'limit' | 'offset'>) => {
      if (!filter) {
        return this.datasetImportStore.length;
      }
      return this.filterAndSortDatasetImports(filter).length;
    },
  };
}
