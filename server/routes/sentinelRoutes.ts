import { Router, type NextFunction, type Request, type Response } from 'express';
import {
  attachOptionalSession,
  recordAuthorizationDenied,
  requireCsrfAndPermission,
  requirePermission,
} from '../auth/middleware.ts';
import {
  ELEVATED_INCIDENT_STATUSES,
  hasPermission,
} from '../auth/roles.ts';
import {
  createSlidingWindowGuard,
  type RouteRateLimiterOptions,
} from '../http/securityMiddleware.ts';
import type {
  AnalyticsTimeRange,
  ApiResponse,
  AuditLog,
  AuditSortField,
  CreateIncidentFromDetectionRequest,
  CreateIncidentRequest,
  CreateIndicatorRequest,
  DataOrigin,
  DatasetImportStatus,
  DetectionAlertStatus,
  DetectionCategory,
  DetectionTimeRange,
  ExternalIntelligenceProviderId,
  IncidentCategory,
  IncidentPriority,
  IncidentStatus,
  InvestigationNote,
  InvestigationTaskStatus,
  ReportExportFormat,
  ReportGenerationRequest,
  ReportType,
  ResponseWorkflowItem,
  ResponseWorkflowPhase,
  SandboxInvestigation,
  SandboxScan,
  SecurityEvent,
  SeverityLevel,
  ThreatIndicator,
  ThreatReputation,
  UpdateIndicatorRequest,
} from '../../src/shared/types/security.ts';
import {
  parseMultipartDatasetUpload,
  type MultipartUploadLimits,
} from '../ingestion/multipartUpload.ts';
import { DatasetIngestionError } from '../ingestion/types.ts';
import {
  SentinelServiceError,
  type SentinelService,
} from '../services/sentinelService.ts';

const VALID_ORIGINS = new Set<DataOrigin>([
  'SIMULATED',
  'PUBLIC_DATASET',
  'LOCAL_TELEMETRY',
  'EXTERNAL_THREAT_INTEL',
  'AI_GENERATED',
]);
const VALID_SEVERITIES = new Set<SeverityLevel>(['critical', 'high', 'medium', 'low', 'info']);
const VALID_TASK_PRIORITIES = new Set<Exclude<SeverityLevel, 'info'>>([
  'critical',
  'high',
  'medium',
  'low',
]);
const VALID_EVENT_STATUSES = new Set<SecurityEvent['status']>([
  'new',
  'triaged',
  'correlated',
  'archived',
]);
const VALID_INCIDENT_STATUSES = new Set<IncidentStatus>([
  'new',
  'open',
  'investigating',
  'containment',
  'eradication',
  'recovery',
  'resolved',
  'closed',
]);
const VALID_INCIDENT_PRIORITIES = new Set<IncidentPriority>(['p1', 'p2', 'p3', 'p4']);
const VALID_INCIDENT_CATEGORIES = new Set<IncidentCategory>([
  'intrusion_lateral_movement',
  'data_exfiltration',
  'credential_attack',
  'malware_execution',
  'reconnaissance_scanning',
  'policy_anomaly',
  'multi_stage_attack',
]);
const VALID_INCIDENT_SORT_BY = new Set<'updatedAt' | 'createdAt' | 'severity' | 'riskScore'>([
  'updatedAt',
  'createdAt',
  'severity',
  'riskScore',
]);
const VALID_NOTE_TYPES = new Set<InvestigationNote['noteType']>([
  'observation',
  'finding',
  'hypothesis',
  'response_decision',
]);
const VALID_TASK_STATUSES = new Set<InvestigationTaskStatus>([
  'pending',
  'in_progress',
  'completed',
  'blocked',
]);
const VALID_WORKFLOW_PHASES = new Set<ResponseWorkflowPhase>([
  'initial_triage',
  'evidence_collection',
  'scope_assessment',
  'containment_planning',
  'eradication_planning',
  'recovery',
  'final_review',
]);
const VALID_WORKFLOW_STATUSES = new Set<ResponseWorkflowItem['decisionStatus']>([
  'pending',
  'recorded',
  'completed',
]);
const VALID_IOC_TYPES = new Set<ThreatIndicator['type']>([
  'ipv4',
  'ipv6',
  'ip',
  'domain',
  'url',
  'hash_md5',
  'hash_sha1',
  'hash_sha256',
  'cve',
]);
const VALID_REPUTATIONS = new Set<ThreatReputation>([
  'malicious',
  'suspicious',
  'clean',
  'unknown',
]);
const VALID_IOC_SORT_BY = new Set<
  'lastSeen' | 'reputationScore' | 'confidence' | 'severity'
>(['lastSeen', 'reputationScore', 'confidence', 'severity']);
const VALID_PROVIDER_IDS = new Set<ExternalIntelligenceProviderId>([
  'virustotal',
  'abuseipdb',
  'urlhaus',
  'alienvault_otx',
]);
const VALID_SANDBOX_VERDICTS = new Set<SandboxScan['verdict']>([
  'malicious',
  'suspicious',
  'benign',
  'pending',
]);
const VALID_AUDIT_OUTCOMES = new Set<AuditLog['outcome']>(['success', 'denied', 'error']);
const VALID_DETECTION_CATEGORIES = new Set<DetectionCategory>([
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
]);
const VALID_DETECTION_STATUSES = new Set<DetectionAlertStatus>([
  'open',
  'acknowledged',
  'investigating',
  'resolved',
]);
const VALID_DETECTION_TIME_RANGES = new Set<DetectionTimeRange>(['all', '6h', '24h', '7d']);
const VALID_ANALYTICS_TIME_RANGES = new Set<AnalyticsTimeRange>([
  '6h',
  '24h',
  '7d',
  '30d',
  'all',
]);
const VALID_EVENT_CATEGORIES = new Set<SecurityEvent['category']>([
  'authentication',
  'network_anomaly',
  'endpoint_execution',
  'data_exfiltration',
  'policy_violation',
]);
const VALID_AUDIT_RESOURCE_TYPES = new Set<AuditLog['resourceType']>([
  'incident',
  'event',
  'indicator',
  'investigation',
  'sandbox_scan',
  'sandbox_investigation',
  'detection',
  'detection_rule',
  'system_config',
  'report',
  'dataset_import',
]);
const VALID_AUDIT_SORT_FIELDS = new Set<AuditSortField>([
  'timestamp',
  'action',
  'actorName',
  'resourceType',
  'outcome',
]);
const VALID_REPORT_TYPES = new Set<ReportType>([
  'executive_security_summary',
  'security_events',
  'threat_detection',
  'incident_investigation',
  'threat_intelligence',
  'security_audit',
]);
const VALID_REPORT_FORMATS = new Set<ReportExportFormat>(['pdf', 'csv']);
const VALID_DETECTION_SORT_BY = new Set<
  'detectedAt' | 'severity' | 'confidence' | 'matchedEventCount'
>(['detectedAt', 'severity', 'confidence', 'matchedEventCount']);
const VALID_SORT_ORDER = new Set<'asc' | 'desc'>(['asc', 'desc']);
const VALID_DATASET_IMPORT_STATUSES = new Set<DatasetImportStatus>([
  'completed',
  'completed_with_warnings',
  'duplicate_skipped',
  'failed',
]);
const ALLOWED_DATASET_IMPORT_FORM_FIELDS = new Set<string>([
  'datasetId',
  'adapterId',
  'sourceIdentifier',
  'hasStableSourceLineNumbers',
  'sourceLineOffset',
  'referenceYear',
]);
const ALLOWED_THRESHOLD_PATCH_FIELDS = new Set<string>(['minCount', 'windowMinutes']);
const SAFE_IDENTIFIER_PATTERN = /^[A-Za-z0-9._-]+$/;
const ASCII_CONTROL_PATTERN = /[\x00-\x1f\x7f]/;

export interface DatasetImportLimiterOptions {
  windowMs?: number;
  maxRequestsPerWindow?: number;
  maxConcurrent?: number;
}

export interface SentinelRouterOptions {
  datasetImportLimiter?: DatasetImportLimiterOptions;
  providerLookupLimiter?: RouteRateLimiterOptions;
  reportExportLimiter?: RouteRateLimiterOptions;
  multipartLimits?: Partial<MultipartUploadLimits>;
}

function parsePositiveIntEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function resolveClientRateKey(req: Request): string {
  const addr = req.ip || req.socket?.remoteAddress || 'local';
  return addr.trim() || 'local';
}

function createDatasetImportGuard(options?: DatasetImportLimiterOptions) {
  const windowMs =
    options?.windowMs ?? parsePositiveIntEnv('DATASET_IMPORT_RATE_LIMIT_WINDOW_MS', 60_000);
  const maxRequestsPerWindow =
    options?.maxRequestsPerWindow ??
    parsePositiveIntEnv('DATASET_IMPORT_RATE_LIMIT_MAX_REQUESTS', 20);
  const maxConcurrent =
    options?.maxConcurrent ?? parsePositiveIntEnv('DATASET_IMPORT_MAX_CONCURRENT', 2);

  const clientBuckets = new Map<string, number[]>();
  let activeCount = 0;

  const pruneStaleBuckets = (now: number) => {
    if (clientBuckets.size <= 500) return;
    const cutoff = now - windowMs;
    for (const [key, timestamps] of clientBuckets.entries()) {
      const fresh = timestamps.filter((t) => t > cutoff);
      if (fresh.length === 0) {
        clientBuckets.delete(key);
      } else {
        clientBuckets.set(key, fresh);
      }
    }
  };

  return (req: Request, res: Response, next: NextFunction) => {
    const now = Date.now();
    pruneStaleBuckets(now);

    const key = resolveClientRateKey(req);
    const cutoff = now - windowMs;
    const recent = (clientBuckets.get(key) ?? []).filter((t) => t > cutoff);

    if (recent.length >= maxRequestsPerWindow) {
      const oldest = recent[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      res.setHeader('X-RateLimit-Limit', String(maxRequestsPerWindow));
      res.setHeader('X-RateLimit-Remaining', '0');
      res.setHeader('X-RateLimit-Reset', String(Math.ceil((oldest + windowMs) / 1000)));
      res.status(429).json({
        ok: false,
        error: `Dataset import rate limit exceeded (${maxRequestsPerWindow} requests per ${Math.round(windowMs / 1000)}s). Retry after ${retryAfterSec}s.`,
      });
      return;
    }

    if (activeCount >= maxConcurrent) {
      res.setHeader('Retry-After', '2');
      res.setHeader('X-RateLimit-Limit', String(maxRequestsPerWindow));
      res.setHeader(
        'X-RateLimit-Remaining',
        String(Math.max(0, maxRequestsPerWindow - recent.length)),
      );
      res.status(429).json({
        ok: false,
        error: `Dataset import concurrency limit reached (${maxConcurrent} active import(s)). Please retry shortly.`,
      });
      return;
    }

    recent.push(now);
    clientBuckets.set(key, recent);
    activeCount += 1;

    res.setHeader('X-RateLimit-Limit', String(maxRequestsPerWindow));
    res.setHeader(
      'X-RateLimit-Remaining',
      String(Math.max(0, maxRequestsPerWindow - recent.length)),
    );

    let released = false;
    const release = () => {
      if (released) return;
      released = true;
      activeCount = Math.max(0, activeCount - 1);
    };
    res.once('finish', release);
    res.once('close', release);
    req.once('aborted', release);

    next();
  };
}

function readStringParam(value: unknown, maxLength = 140): string | undefined {
  if (typeof value === 'string' && value.trim().length > 0) {
    return value.trim().slice(0, maxLength);
  }
  return undefined;
}

function readStringArrayParam(value: unknown, maxItems = 25): string[] | undefined {
  if (!Array.isArray(value)) {
    return undefined;
  }
  const cleaned = value
    .filter((item): item is string => typeof item === 'string' && item.trim().length > 0)
    .map((item) => item.trim().slice(0, 120))
    .slice(0, maxItems);
  return cleaned;
}

function validateEnumParam<T extends string>(
  raw: string | undefined,
  allowed: Set<T>,
  paramName: string,
): { value: T | undefined; error?: string } {
  if (raw === undefined) {
    return { value: undefined };
  }
  if (!allowed.has(raw as T)) {
    return { value: undefined, error: `Invalid ${paramName} parameter.` };
  }
  return { value: raw as T };
}

function parseBoundedIntQueryParam(
  raw: unknown,
  paramName: string,
  min: number,
  max: number,
): { value: number | undefined; error?: string } {
  if (raw === undefined || raw === '') {
    return { value: undefined };
  }
  if (typeof raw !== 'string') {
    return { value: undefined, error: `Invalid ${paramName} parameter: must be an integer.` };
  }
  const trimmed = raw.trim();
  if (trimmed.length === 0) {
    return { value: undefined };
  }
  if (!/^-?\d+$/.test(trimmed)) {
    return {
      value: undefined,
      error: `Invalid ${paramName} parameter: must be an integer between ${min} and ${max}.`,
    };
  }
  const parsed = Number.parseInt(trimmed, 10);
  if (!Number.isSafeInteger(parsed) || parsed < min || parsed > max) {
    return {
      value: undefined,
      error: `Invalid ${paramName} parameter: must be an integer between ${min} and ${max}.`,
    };
  }
  return { value: parsed };
}

function parseOptionalBooleanFormField(
  raw: string | undefined,
  fieldName: string,
): { value: boolean | undefined; error?: string } {
  if (raw === undefined || raw === '') {
    return { value: undefined };
  }
  const lower = raw.trim().toLowerCase();
  if (lower === 'true') return { value: true };
  if (lower === 'false') return { value: false };
  return {
    value: undefined,
    error: `Invalid "${fieldName}" field: expected boolean ("true" or "false").`,
  };
}

type AsyncRouteHandler = (
  req: Request,
  res: Response,
  next: (err?: unknown) => void,
) => Promise<void>;

function asyncHandler(handler: AsyncRouteHandler) {
  return (req: Request, res: Response, next: (err?: unknown) => void) => {
    Promise.resolve(handler(req, res, next)).catch((err: unknown) => {
      if (res.headersSent || res.writableEnded || res.destroyed) {
        return;
      }
      if (err instanceof DatasetIngestionError) {
        const shouldTerminateConnection = err.statusCode === 413 || err.statusCode === 408;
        if (shouldTerminateConnection) {
          res.setHeader('Connection', 'close');
          res.once('finish', () => {
            const socket = req.socket;
            if (socket && !socket.destroyed) {
              socket.end();
              setTimeout(() => {
                if (!socket.destroyed) {
                  socket.destroy();
                }
              }, 25).unref();
            }
          });
        }
        res.status(err.statusCode).json({
          ok: false,
          error: err.message,
          errorCode: err.errorCode,
        });
        return;
      }
      if (err instanceof SentinelServiceError) {
        res.status(err.statusCode).json({ ok: false, error: err.message });
        return;
      }
      next(err);
    });
  };
}

function sendSuccess<T>(
  res: Response,
  data: T,
  statusCode = 200,
  originMode: DataOrigin = 'SIMULATED',
): void {
  const payload: ApiResponse<T> = {
    ok: true,
    data,
    meta: {
      originMode,
      isSimulated: originMode === 'SIMULATED',
      generatedAt: new Date().toISOString(),
    },
  };
  res.status(statusCode).json(payload);
}

function sanitizeSandboxInvestigationForVisitor(
  inv: SandboxInvestigation,
): SandboxInvestigation {
  return {
    ...inv,
    modules: [],
    findings: [],
    evidence: [],
    providerResults: [],
    aiAnalysis: null,
    report: null,
    linkedEventIds: [],
    linkedIndicatorIds: [],
    notes: [],
  };
}

export function createSentinelRouter(
  service: SentinelService,
  options?: SentinelRouterOptions,
): Router {
  /**
   * Route access policy (Stage 7.5B):
   *   Public read-only allowlist (safe demo/seeded dashboard viewing):
   *     - GET /api/v1/health
   *     - GET /api/v1/profile
   *     - GET /api/v1/notifications
   *     - GET /api/v1/overview
   *     - GET /api/v1/datasets
   *     - GET /api/v1/datasets/imports
   *     - GET /api/v1/datasets/imports/:importId
   *     - GET /api/v1/events
   *     - GET /api/v1/detection/rules
   *     - GET /api/v1/detections
   *     - GET /api/v1/detections/rules
   *     - GET /api/v1/detections/:id
   *     - GET /api/v1/incidents
   *     - GET /api/v1/incidents/:id
   *     - GET /api/v1/intelligence
   *     - GET /api/v1/intelligence/workspace
   *     - GET /api/v1/intelligence/providers
   *     - GET /api/v1/intelligence/:id
   *     - GET /api/v1/analytics
   *     - GET /api/v1/reports
   *     - GET /api/v1/sandbox
   *
   *   All other routes require authenticated human analyst session + least-privilege RBAC.
   *   All state-changing routes also enforce same-origin CSRF checks before rate limiters.
   */
  const router = Router();
  const dataStore = service.getDataStore();
  const datasetImportGuard = createDatasetImportGuard(options?.datasetImportLimiter);
  const providerLookupGuard = createSlidingWindowGuard({
    label: 'Threat intelligence provider lookup',
    windowEnv: 'PROVIDER_LOOKUP_RATE_LIMIT_WINDOW_MS',
    maxRequestsEnv: 'PROVIDER_LOOKUP_RATE_LIMIT_MAX_REQUESTS',
    maxConcurrentEnv: 'PROVIDER_LOOKUP_MAX_CONCURRENT',
    defaultWindowMs: 60_000,
    defaultMaxRequests: 20,
    defaultMaxConcurrent: 4,
    options: options?.providerLookupLimiter,
  });
  const reportExportGuard = createSlidingWindowGuard({
    label: 'Report export',
    windowEnv: 'REPORT_EXPORT_RATE_LIMIT_WINDOW_MS',
    maxRequestsEnv: 'REPORT_EXPORT_RATE_LIMIT_MAX_REQUESTS',
    maxConcurrentEnv: 'REPORT_EXPORT_MAX_CONCURRENT',
    defaultWindowMs: 60_000,
    defaultMaxRequests: 20,
    defaultMaxConcurrent: 4,
    options: options?.reportExportLimiter,
  });

  router.get('/health', (_req: Request, res: Response) => {
    sendSuccess(res, {
      status: 'operational',
      platform: 'Querytel Sentinel',
      stage: 'Stage 4 Security Analytics & Audit Reporting',
      monitoringLiveInfrastructure: false,
    });
  });

  router.get(
    '/profile',
    asyncHandler(async (_req: Request, res: Response) => {
      const [activeAnalyst, team] = await Promise.all([
        service.getActiveAnalystProfile(),
        service.listAnalysts(),
      ]);
      sendSuccess(res, { activeAnalyst, team });
    }),
  );

  router.get(
    '/notifications',
    asyncHandler(async (_req: Request, res: Response) => {
      const notifications = await service.listNotifications();
      sendSuccess(res, notifications);
    }),
  );

  router.patch(
    '/notifications/:id/read',
    requireCsrfAndPermission(dataStore, 'notifications:write'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid notification identifier.' });
        return;
      }
      const updated = await service.markNotificationRead(id);
      if (!updated) {
        res.status(404).json({ ok: false, error: 'Notification not found.' });
        return;
      }
      sendSuccess(res, updated);
    }),
  );

  router.post(
    '/notifications/read-all',
    requireCsrfAndPermission(dataStore, 'notifications:write'),
    asyncHandler(async (_req: Request, res: Response) => {
      const notifications = await service.markAllNotificationsRead();
      sendSuccess(res, notifications);
    }),
  );

  router.get(
    '/overview',
    asyncHandler(async (_req: Request, res: Response) => {
      const overview = await service.getPlatformOverview();
      sendSuccess(res, overview);
    }),
  );

  // =========================================================================
  // STAGE 6D: PUBLIC SECURITY DATASET CATALOG, IMPORT & HISTORY ENDPOINTS
  // =========================================================================

  router.get(
    '/datasets',
    asyncHandler(async (_req: Request, res: Response) => {
      const catalog = service.getDatasetCatalog();
      sendSuccess(res, catalog, 200, 'PUBLIC_DATASET');
    }),
  );

  router.post(
    '/datasets/import',
    requireCsrfAndPermission(dataStore, 'datasets:import'),
    datasetImportGuard,
    asyncHandler(async (req: Request, res: Response) => {
      const form = await parseMultipartDatasetUpload(req, options?.multipartLimits);

      for (const fieldKey of Object.keys(form.fields)) {
        if (!ALLOWED_DATASET_IMPORT_FORM_FIELDS.has(fieldKey)) {
          res.status(400).json({
            ok: false,
            error: `Unsupported dataset import form field "${fieldKey}".`,
          });
          return;
        }
      }

      const rawDatasetId = form.fields.datasetId;
      const rawAdapterId = form.fields.adapterId;
      const rawSourceIdentifier = form.fields.sourceIdentifier;

      if (
        (rawDatasetId && (rawDatasetId.length > 80 || ASCII_CONTROL_PATTERN.test(rawDatasetId))) ||
        (rawAdapterId && (rawAdapterId.length > 80 || ASCII_CONTROL_PATTERN.test(rawAdapterId))) ||
        (rawSourceIdentifier &&
          (rawSourceIdentifier.length > 180 || ASCII_CONTROL_PATTERN.test(rawSourceIdentifier)))
      ) {
        res.status(400).json({
          ok: false,
          error: 'Dataset import metadata fields exceed length limits or contain invalid control characters.',
        });
        return;
      }

      const stableLinesCheck = parseOptionalBooleanFormField(
        form.fields.hasStableSourceLineNumbers,
        'hasStableSourceLineNumbers',
      );
      if (stableLinesCheck.error) {
        res.status(400).json({ ok: false, error: stableLinesCheck.error });
        return;
      }

      const lineOffsetCheck = parseBoundedIntQueryParam(
        form.fields.sourceLineOffset,
        'sourceLineOffset',
        0,
        10_000_000,
      );
      if (lineOffsetCheck.error) {
        res.status(400).json({ ok: false, error: lineOffsetCheck.error });
        return;
      }

      const referenceYearCheck = parseBoundedIntQueryParam(
        form.fields.referenceYear,
        'referenceYear',
        1970,
        2100,
      );
      if (referenceYearCheck.error) {
        res.status(400).json({ ok: false, error: referenceYearCheck.error });
        return;
      }

      const result = await service.importPublicDataset({
        datasetId: rawDatasetId || undefined,
        adapterId: rawAdapterId || undefined,
        sourceIdentifier: rawSourceIdentifier || undefined,
        sourceFileName: form.file.fileName,
        content: form.file.buffer,
        hasStableSourceLineNumbers: stableLinesCheck.value,
        sourceLineOffset: lineOffsetCheck.value,
        referenceYear: referenceYearCheck.value,
        actor: req.authAnalyst,
      });

      const statusCode = result.idempotentDuplicate ? 200 : 201;
      sendSuccess(res, result, statusCode, 'PUBLIC_DATASET');
    }),
  );

  router.get(
    '/datasets/imports',
    asyncHandler(async (req: Request, res: Response) => {
      const statusCheck = validateEnumParam(
        readStringParam(req.query.status, 40),
        VALID_DATASET_IMPORT_STATUSES,
        'status',
      );
      const limitCheck = parseBoundedIntQueryParam(req.query.limit, 'limit', 1, 100);
      const offsetCheck = parseBoundedIntQueryParam(req.query.offset, 'offset', 0, 100_000);

      const validationError = statusCheck.error ?? limitCheck.error ?? offsetCheck.error;
      if (validationError) {
        res.status(400).json({ ok: false, error: validationError });
        return;
      }

      const datasetId = readStringParam(req.query.datasetId, 80);
      const search = readStringParam(req.query.search, 160);

      const payload = await service.listDatasetImports({
        datasetId,
        status: statusCheck.value,
        search,
        limit: limitCheck.value ?? 25,
        offset: offsetCheck.value ?? 0,
      });
      sendSuccess(res, payload, 200, 'PUBLIC_DATASET');
    }),
  );

  router.get(
    '/datasets/imports/:importId',
    asyncHandler(async (req: Request, res: Response) => {
      const importId = readStringParam(req.params.importId, 80);
      if (!importId || !SAFE_IDENTIFIER_PATTERN.test(importId)) {
        res.status(400).json({ ok: false, error: 'Invalid dataset import identifier.' });
        return;
      }
      const record = await service.getDatasetImportById(importId);
      sendSuccess(res, record, 200, 'PUBLIC_DATASET');
    }),
  );

  router.get(
    '/events',
    asyncHandler(async (req: Request, res: Response) => {
      const originCheck = validateEnumParam(
        readStringParam(req.query.origin),
        VALID_ORIGINS,
        'origin',
      );
      const severityCheck = validateEnumParam(
        readStringParam(req.query.severity),
        VALID_SEVERITIES,
        'severity',
      );
      const statusCheck = validateEnumParam(
        readStringParam(req.query.status),
        VALID_EVENT_STATUSES,
        'status',
      );
      const limitCheck = parseBoundedIntQueryParam(req.query.limit, 'limit', 1, 500);
      const offsetCheck = parseBoundedIntQueryParam(req.query.offset, 'offset', 0, 100_000);

      const validationError =
        originCheck.error ??
        severityCheck.error ??
        statusCheck.error ??
        limitCheck.error ??
        offsetCheck.error;
      if (validationError) {
        res.status(400).json({ ok: false, error: validationError });
        return;
      }

      const datasetId = readStringParam(req.query.datasetId, 80);
      const importId = readStringParam(req.query.importId, 80);
      const search = readStringParam(req.query.search);
      const events = await service.listSecurityEvents({
        origin: originCheck.value,
        severity: severityCheck.value,
        status: statusCheck.value,
        datasetId,
        importId,
        search,
        limit: limitCheck.value,
        offset: offsetCheck.value,
      });
      const responseOrigin: DataOrigin =
        originCheck.value ?? (datasetId || importId ? 'PUBLIC_DATASET' : 'SIMULATED');
      sendSuccess(res, events, 200, responseOrigin);
    }),
  );

  router.get(
    '/detection/rules',
    asyncHandler(async (_req: Request, res: Response) => {
      const rules = await service.getDetectionRules();
      sendSuccess(res, rules);
    }),
  );

  router.patch(
    '/detection/rules/:id',
    requireCsrfAndPermission(dataStore, 'detection_rules:admin'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid detection rule identifier.' });
        return;
      }
      if (!req.body || typeof req.body.enabled !== 'boolean') {
        res.status(400).json({
          ok: false,
          error: 'Request body must include boolean "enabled" property.',
        });
        return;
      }

      const updated = await service.toggleDetectionRule(id, req.body.enabled, req.authAnalyst);
      sendSuccess(res, updated);
    }),
  );

  router.get(
    '/detections',
    asyncHandler(async (req: Request, res: Response) => {
      const originCheck = validateEnumParam(
        readStringParam(req.query.origin),
        VALID_ORIGINS,
        'origin',
      );
      const severityCheck = validateEnumParam(
        readStringParam(req.query.severity),
        VALID_SEVERITIES,
        'severity',
      );
      const categoryCheck = validateEnumParam(
        readStringParam(req.query.category),
        VALID_DETECTION_CATEGORIES,
        'category',
      );
      const statusCheck = validateEnumParam(
        readStringParam(req.query.status),
        VALID_DETECTION_STATUSES,
        'status',
      );
      const timeRangeCheck = validateEnumParam(
        readStringParam(req.query.timeRange),
        VALID_DETECTION_TIME_RANGES,
        'timeRange',
      );
      const sortByCheck = validateEnumParam(
        readStringParam(req.query.sortBy),
        VALID_DETECTION_SORT_BY,
        'sortBy',
      );
      const sortOrderCheck = validateEnumParam(
        readStringParam(req.query.sortOrder),
        VALID_SORT_ORDER,
        'sortOrder',
      );

      const validationError =
        originCheck.error ??
        severityCheck.error ??
        categoryCheck.error ??
        statusCheck.error ??
        timeRangeCheck.error ??
        sortByCheck.error ??
        sortOrderCheck.error;
      if (validationError) {
        res.status(400).json({ ok: false, error: validationError });
        return;
      }

      const datasetId = readStringParam(req.query.datasetId, 80);
      const importId = readStringParam(req.query.importId, 80);
      const sourceIp = readStringParam(req.query.sourceIp);
      const ruleName = readStringParam(req.query.ruleName);
      const search = readStringParam(req.query.search);

      const workspace = await service.getDetectionsWorkspace({
        origin: originCheck.value,
        datasetId,
        importId,
        severity: severityCheck.value,
        category: categoryCheck.value,
        status: statusCheck.value,
        timeRange: timeRangeCheck.value,
        sourceIp,
        ruleName,
        search,
        sortBy: sortByCheck.value,
        sortOrder: sortOrderCheck.value,
      });

      const responseOrigin: DataOrigin =
        originCheck.value ?? (datasetId || importId ? 'PUBLIC_DATASET' : 'SIMULATED');
      sendSuccess(res, workspace, 200, responseOrigin);
    }),
  );

  // Registered before /detections/:id so "rules" is never matched as a detection ID
  router.get(
    '/detections/rules',
    asyncHandler(async (_req: Request, res: Response) => {
      const rules = await service.getDetectionRules();
      sendSuccess(res, rules);
    }),
  );

  router.patch(
    '/detections/rules/:ruleId/threshold',
    requireCsrfAndPermission(dataStore, 'detection_rules:admin'),
    asyncHandler(async (req: Request, res: Response) => {
      const ruleId = readStringParam(req.params.ruleId, 80);
      if (!ruleId || !SAFE_IDENTIFIER_PATTERN.test(ruleId)) {
        res.status(400).json({ ok: false, error: 'Invalid detection rule identifier.' });
        return;
      }

      const rawBody = req.body;
      if (!rawBody || typeof rawBody !== 'object' || Array.isArray(rawBody)) {
        res.status(400).json({
          ok: false,
          error: 'Request body must be a JSON object containing "minCount" and/or "windowMinutes".',
        });
        return;
      }

      const body = rawBody as Record<string, unknown>;
      for (const key of Object.keys(body)) {
        if (!ALLOWED_THRESHOLD_PATCH_FIELDS.has(key)) {
          res.status(400).json({
            ok: false,
            error: `Field "${key}" cannot be modified via threshold configuration. Only "minCount" and "windowMinutes" are permitted.`,
          });
          return;
        }
      }

      const updated = await service.updateDetectionRuleThreshold(
        ruleId,
        {
          minCount: body.minCount as number | undefined,
          windowMinutes: body.windowMinutes as number | undefined,
        },
        req.authAnalyst,
      );
      sendSuccess(res, updated, 200, 'PUBLIC_DATASET');
    }),
  );

  router.get(
    '/detections/:id',
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid detection identifier.' });
        return;
      }
      const detail = await service.getDetectionDetail(id);
      sendSuccess(res, detail, 200, detail.detection.origin);
    }),
  );

  router.patch(
    '/detections/:id/status',
    requireCsrfAndPermission(dataStore, 'detections:triage'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid detection identifier.' });
        return;
      }
      const statusCheck = validateEnumParam(
        readStringParam(req.body?.status),
        VALID_DETECTION_STATUSES,
        'status',
      );
      if (statusCheck.error || !statusCheck.value) {
        res.status(400).json({
          ok: false,
          error: statusCheck.error ?? 'Valid detection status is required.',
        });
        return;
      }

      const updated = await service.updateDetectionStatus(id, statusCheck.value, req.authAnalyst);
      sendSuccess(res, updated);
    }),
  );

  router.post(
    '/detections/:id/incidents',
    requireCsrfAndPermission(dataStore, 'incidents:write'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid detection identifier.' });
        return;
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const severityCheck = validateEnumParam(
        readStringParam(body.severity),
        VALID_SEVERITIES,
        'severity',
      );
      const priorityCheck = validateEnumParam(
        readStringParam(body.priority),
        VALID_INCIDENT_PRIORITIES,
        'priority',
      );
      const categoryCheck = validateEnumParam(
        readStringParam(body.category),
        VALID_INCIDENT_CATEGORIES,
        'category',
      );
      const validationError =
        severityCheck.error ?? priorityCheck.error ?? categoryCheck.error;
      if (validationError) {
        res.status(400).json({ ok: false, error: validationError });
        return;
      }

      const assignedAnalystId = readStringParam(body.assignedAnalystId, 80);
      if (
        assignedAnalystId &&
        assignedAnalystId !== req.authAnalyst?.id &&
        !hasPermission(req.authAnalyst?.role, 'incidents:assign')
      ) {
        await recordAuthorizationDenied(
          dataStore,
          req,
          "Missing permission 'incidents:assign': assigning an incident from a detection to another analyst requires incidents:assign.",
        );
        res.status(403).json({
          ok: false,
          error: 'Forbidden: insufficient permissions to assign incidents to another analyst.',
        });
        return;
      }

      const payload: CreateIncidentFromDetectionRequest = {
        title: readStringParam(body.title, 140),
        description: readStringParam(body.description, 600),
        severity: severityCheck.value,
        priority: priorityCheck.value,
        category: categoryCheck.value,
        assignedAnalystId,
      };

      const result = await service.createIncidentFromDetection(id, payload, req.authAnalyst);
      sendSuccess(res, result, 201);
    }),
  );

  router.post(
    '/detections/:id/link-incident',
    requireCsrfAndPermission(dataStore, 'incidents:write'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id);
      const incidentId = readStringParam(req.body?.incidentId, 80);
      if (!id || !incidentId) {
        res.status(400).json({
          ok: false,
          error: 'Both detection identifier and target incidentId are required.',
        });
        return;
      }

      const detail = await service.linkDetectionToIncident(id, incidentId, req.authAnalyst);
      sendSuccess(res, detail);
    }),
  );

  router.get(
    '/incidents',
    asyncHandler(async (req: Request, res: Response) => {
      const originCheck = validateEnumParam(
        readStringParam(req.query.origin),
        VALID_ORIGINS,
        'origin',
      );
      const severityCheck = validateEnumParam(
        readStringParam(req.query.severity),
        VALID_SEVERITIES,
        'severity',
      );
      const statusCheck = validateEnumParam(
        readStringParam(req.query.status),
        VALID_INCIDENT_STATUSES,
        'status',
      );
      const priorityCheck = validateEnumParam(
        readStringParam(req.query.priority),
        VALID_INCIDENT_PRIORITIES,
        'priority',
      );
      const categoryCheck = validateEnumParam(
        readStringParam(req.query.category),
        VALID_INCIDENT_CATEGORIES,
        'category',
      );
      const timeRangeCheck = validateEnumParam(
        readStringParam(req.query.timeRange),
        VALID_DETECTION_TIME_RANGES,
        'timeRange',
      );
      const sortByCheck = validateEnumParam(
        readStringParam(req.query.sortBy),
        VALID_INCIDENT_SORT_BY,
        'sortBy',
      );
      const sortOrderCheck = validateEnumParam(
        readStringParam(req.query.sortOrder),
        VALID_SORT_ORDER,
        'sortOrder',
      );

      const validationError =
        originCheck.error ??
        severityCheck.error ??
        statusCheck.error ??
        priorityCheck.error ??
        categoryCheck.error ??
        timeRangeCheck.error ??
        sortByCheck.error ??
        sortOrderCheck.error;
      if (validationError) {
        res.status(400).json({ ok: false, error: validationError });
        return;
      }

      const datasetId = readStringParam(req.query.datasetId, 80);
      const importId = readStringParam(req.query.importId, 80);
      const search = readStringParam(req.query.search);
      const assignedAnalystId = readStringParam(req.query.assignedAnalystId, 80);

      const workspace = await service.getIncidentsWorkspace({
        origin: originCheck.value,
        datasetId,
        importId,
        severity: severityCheck.value,
        status: statusCheck.value,
        priority: priorityCheck.value,
        category: categoryCheck.value,
        assignedAnalystId,
        timeRange: timeRangeCheck.value,
        search,
        sortBy: sortByCheck.value,
        sortOrder: sortOrderCheck.value,
      });

      const responseOrigin: DataOrigin =
        originCheck.value ?? (datasetId || importId ? 'PUBLIC_DATASET' : 'SIMULATED');
      sendSuccess(res, workspace, 200, responseOrigin);
    }),
  );

  router.post(
    '/incidents',
    requireCsrfAndPermission(dataStore, 'incidents:write'),
    asyncHandler(async (req: Request, res: Response) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const title = readStringParam(body.title, 140);
      const description = readStringParam(body.description, 600);
      const severityCheck = validateEnumParam(
        readStringParam(body.severity),
        VALID_SEVERITIES,
        'severity',
      );
      const categoryCheck = validateEnumParam(
        readStringParam(body.category),
        VALID_INCIDENT_CATEGORIES,
        'category',
      );
      const priorityCheck = validateEnumParam(
        readStringParam(body.priority),
        VALID_INCIDENT_PRIORITIES,
        'priority',
      );

      if (!title || !description) {
        res.status(400).json({
          ok: false,
          error: 'Incident title and description are required.',
        });
        return;
      }
      if (severityCheck.error || !severityCheck.value) {
        res.status(400).json({
          ok: false,
          error: severityCheck.error ?? 'Valid incident severity is required.',
        });
        return;
      }
      if (categoryCheck.error || !categoryCheck.value) {
        res.status(400).json({
          ok: false,
          error: categoryCheck.error ?? 'Valid incident category is required.',
        });
        return;
      }
      if (priorityCheck.error) {
        res.status(400).json({ ok: false, error: priorityCheck.error });
        return;
      }

      const assignedAnalystId = readStringParam(body.assignedAnalystId, 80);
      if (
        assignedAnalystId &&
        assignedAnalystId !== req.authAnalyst?.id &&
        !hasPermission(req.authAnalyst?.role, 'incidents:assign')
      ) {
        await recordAuthorizationDenied(
          dataStore,
          req,
          "Missing permission 'incidents:assign': assigning a new incident to another analyst requires incidents:assign.",
        );
        res.status(403).json({
          ok: false,
          error: 'Forbidden: insufficient permissions to assign incidents to another analyst.',
        });
        return;
      }

      const payload: CreateIncidentRequest = {
        title,
        description,
        severity: severityCheck.value,
        priority: priorityCheck.value,
        category: categoryCheck.value,
        assignedAnalystId,
        sourceDetectionId: readStringParam(body.sourceDetectionId, 120),
        relatedEventIds: readStringArrayParam(body.relatedEventIds),
        indicatorIds: readStringArrayParam(body.indicatorIds),
        affectedAssets: readStringArrayParam(body.affectedAssets),
        affectedAccounts: readStringArrayParam(body.affectedAccounts),
      };

      const created = await service.createIncident(payload, req.authAnalyst);
      sendSuccess(res, created, 201);
    }),
  );

  router.get(
    '/incidents/:id',
    attachOptionalSession(dataStore),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id, 80);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid incident identifier.' });
        return;
      }
      const detail = await service.getIncidentDetail(id);
      const isAuthenticated = Boolean(req.authAnalyst);
      const canReadAudit = hasPermission(req.authAnalyst?.role, 'audit:read');
      const canReadWorkspace = hasPermission(req.authAnalyst?.role, 'workspace:read');
      const canReadReports = hasPermission(req.authAnalyst?.role, 'reports:export');

      const relatedAuditLogs = isAuthenticated
        ? canReadAudit
          ? detail.relatedAuditLogs
          : []
        : detail.relatedAuditLogs.filter((log) => log.isSimulated === true);

      const linkedSandboxInvestigations = detail.linkedSandboxInvestigations
        ? isAuthenticated
          ? canReadWorkspace
            ? detail.linkedSandboxInvestigations.map((inv) =>
                canReadReports ? inv : { ...inv, report: null },
              )
            : []
          : detail.linkedSandboxInvestigations
              .filter((inv) => inv.isSimulated === true)
              .map(sanitizeSandboxInvestigationForVisitor)
        : undefined;

      sendSuccess(
        res,
        {
          ...detail,
          relatedAuditLogs,
          linkedSandboxInvestigations,
        },
        200,
        detail.incident.origin,
      );
    }),
  );

  router.patch(
    '/incidents/:id',
    requireCsrfAndPermission(dataStore, 'incidents:write'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id, 80);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid incident identifier.' });
        return;
      }
      const body = (req.body ?? {}) as Record<string, unknown>;
      const statusCheck = validateEnumParam(
        readStringParam(body.status),
        VALID_INCIDENT_STATUSES,
        'status',
      );
      const severityCheck = validateEnumParam(
        readStringParam(body.severity),
        VALID_SEVERITIES,
        'severity',
      );
      const priorityCheck = validateEnumParam(
        readStringParam(body.priority),
        VALID_INCIDENT_PRIORITIES,
        'priority',
      );
      const categoryCheck = validateEnumParam(
        readStringParam(body.category),
        VALID_INCIDENT_CATEGORIES,
        'category',
      );

      const validationError =
        statusCheck.error ??
        severityCheck.error ??
        priorityCheck.error ??
        categoryCheck.error;
      if (validationError) {
        res.status(400).json({ ok: false, error: validationError });
        return;
      }

      const assignedAnalystId = readStringParam(body.assignedAnalystId, 80);
      const hasResolutionSummary = typeof body.resolutionSummary === 'string';

      const hasPatchField =
        statusCheck.value !== undefined ||
        severityCheck.value !== undefined ||
        priorityCheck.value !== undefined ||
        categoryCheck.value !== undefined ||
        assignedAnalystId !== undefined ||
        readStringParam(body.title, 140) !== undefined ||
        readStringParam(body.description, 600) !== undefined ||
        hasResolutionSummary;

      if (!hasPatchField) {
        res.status(400).json({
          ok: false,
          error: 'At least one valid incident update field must be provided.',
        });
        return;
      }

      if (
        (statusCheck.value && ELEVATED_INCIDENT_STATUSES.has(statusCheck.value)) ||
        hasResolutionSummary
      ) {
        if (!hasPermission(req.authAnalyst?.role, 'incidents:workflow')) {
          await recordAuthorizationDenied(
            dataStore,
            req,
            `Missing permission 'incidents:workflow': elevated incident transition (${statusCheck.value ?? 'resolutionSummary'}) requires incidents:workflow.`,
          );
          res.status(403).json({
            ok: false,
            error: 'Forbidden: insufficient permissions for elevated incident lifecycle transitions.',
          });
          return;
        }
      }

      if (assignedAnalystId && assignedAnalystId !== req.authAnalyst?.id) {
        const existingIncident = await dataStore.incidents.findById(id);
        const isChangingAssignment =
          !existingIncident || existingIncident.assignedAnalystId !== assignedAnalystId;
        if (isChangingAssignment && !hasPermission(req.authAnalyst?.role, 'incidents:assign')) {
          await recordAuthorizationDenied(
            dataStore,
            req,
            "Missing permission 'incidents:assign': reassigning an incident to another analyst requires incidents:assign.",
          );
          res.status(403).json({
            ok: false,
            error: 'Forbidden: insufficient permissions to reassign incidents.',
          });
          return;
        }
      }

      const detail = await service.updateIncident(
        id,
        {
          status: statusCheck.value,
          severity: severityCheck.value,
          priority: priorityCheck.value,
          category: categoryCheck.value,
          assignedAnalystId,
          title: readStringParam(body.title, 140),
          description: readStringParam(body.description, 600),
          resolutionSummary: hasResolutionSummary
            ? (body.resolutionSummary as string).slice(0, 500)
            : undefined,
        },
        req.authAnalyst,
      );

      sendSuccess(res, detail);
    }),
  );

  router.post(
    '/incidents/:id/notes',
    requireCsrfAndPermission(dataStore, 'incidents:write'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id, 80);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid incident identifier.' });
        return;
      }
      const body = (req.body ?? {}) as Record<string, unknown>;
      const noteTypeCheck = validateEnumParam(
        readStringParam(body.noteType) ?? 'observation',
        VALID_NOTE_TYPES,
        'noteType',
      );
      if (noteTypeCheck.error || !noteTypeCheck.value) {
        res.status(400).json({
          ok: false,
          error: noteTypeCheck.error ?? 'Invalid noteType parameter.',
        });
        return;
      }
      const content = readStringParam(body.content, 1200);
      if (!content) {
        res.status(400).json({ ok: false, error: 'Note content is required.' });
        return;
      }

      const detail = await service.addInvestigationNote(
        id,
        {
          noteType: noteTypeCheck.value,
          content,
        },
        req.authAnalyst,
      );
      sendSuccess(res, detail, 201);
    }),
  );

  router.post(
    '/incidents/:id/tasks',
    requireCsrfAndPermission(dataStore, 'incidents:write'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id, 80);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid incident identifier.' });
        return;
      }
      const body = (req.body ?? {}) as Record<string, unknown>;
      const title = readStringParam(body.title, 140);
      if (!title) {
        res.status(400).json({ ok: false, error: 'Task title is required.' });
        return;
      }
      const priorityCheck = validateEnumParam(
        readStringParam(body.priority) ?? 'medium',
        VALID_TASK_PRIORITIES,
        'priority',
      );
      if (priorityCheck.error || !priorityCheck.value) {
        res.status(400).json({
          ok: false,
          error: priorityCheck.error ?? 'Invalid task priority.',
        });
        return;
      }

      const assignedAnalystId = readStringParam(body.assignedAnalystId, 80);
      if (
        assignedAnalystId &&
        assignedAnalystId !== req.authAnalyst?.id &&
        !hasPermission(req.authAnalyst?.role, 'incidents:assign')
      ) {
        await recordAuthorizationDenied(
          dataStore,
          req,
          "Missing permission 'incidents:assign': assigning an investigation task to another analyst requires incidents:assign.",
        );
        res.status(403).json({
          ok: false,
          error: 'Forbidden: insufficient permissions to assign tasks to another analyst.',
        });
        return;
      }

      const detail = await service.createInvestigationTask(
        id,
        {
          title,
          description: readStringParam(body.description, 400),
          assignedAnalystId,
          priority: priorityCheck.value,
        },
        req.authAnalyst,
      );
      sendSuccess(res, detail, 201);
    }),
  );

  router.patch(
    '/incidents/:id/tasks/:taskId',
    requireCsrfAndPermission(dataStore, 'incidents:write'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id, 80);
      const taskId = readStringParam(req.params.taskId, 80);
      if (!id || !taskId) {
        res.status(400).json({
          ok: false,
          error: 'Incident identifier and task identifier are required.',
        });
        return;
      }
      const body = (req.body ?? {}) as Record<string, unknown>;
      const statusCheck = validateEnumParam(
        readStringParam(body.status),
        VALID_TASK_STATUSES,
        'status',
      );
      const priorityCheck = validateEnumParam(
        readStringParam(body.priority),
        VALID_TASK_PRIORITIES,
        'priority',
      );
      if (statusCheck.error || priorityCheck.error) {
        res.status(400).json({
          ok: false,
          error: statusCheck.error ?? priorityCheck.error,
        });
        return;
      }

      const assignedAnalystId = readStringParam(body.assignedAnalystId, 80);
      if (
        assignedAnalystId &&
        assignedAnalystId !== req.authAnalyst?.id &&
        !hasPermission(req.authAnalyst?.role, 'incidents:assign')
      ) {
        await recordAuthorizationDenied(
          dataStore,
          req,
          "Missing permission 'incidents:assign': reassigning an investigation task to another analyst requires incidents:assign.",
        );
        res.status(403).json({
          ok: false,
          error: 'Forbidden: insufficient permissions to reassign tasks to another analyst.',
        });
        return;
      }

      const detail = await service.updateInvestigationTask(
        id,
        taskId,
        {
          status: statusCheck.value,
          priority: priorityCheck.value,
          assignedAnalystId,
        },
        req.authAnalyst,
      );
      sendSuccess(res, detail);
    }),
  );

  router.patch(
    '/incidents/:id/workflow/:phase',
    requireCsrfAndPermission(dataStore, 'incidents:workflow'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id, 80);
      const phaseCheck = validateEnumParam(
        readStringParam(req.params.phase, 80),
        VALID_WORKFLOW_PHASES,
        'phase',
      );
      if (!id || phaseCheck.error || !phaseCheck.value) {
        res.status(400).json({
          ok: false,
          error: phaseCheck.error ?? 'Valid incident identifier and workflow phase required.',
        });
        return;
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const statusCheck = validateEnumParam(
        readStringParam(body.decisionStatus),
        VALID_WORKFLOW_STATUSES,
        'decisionStatus',
      );
      if (statusCheck.error || !statusCheck.value) {
        res.status(400).json({
          ok: false,
          error: statusCheck.error ?? 'Valid decisionStatus is required.',
        });
        return;
      }

      const detail = await service.recordResponseWorkflowDecision(
        id,
        phaseCheck.value,
        {
          decisionStatus: statusCheck.value,
          decisionNote: readStringParam(body.decisionNote, 500),
        },
        req.authAnalyst,
      );
      sendSuccess(res, detail);
    }),
  );

  router.post(
    '/incidents/:id/evidence',
    requireCsrfAndPermission(dataStore, 'incidents:write'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id, 80);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid incident identifier.' });
        return;
      }
      const body = (req.body ?? {}) as Record<string, unknown>;
      const detail = await service.addIncidentEvidence(
        id,
        {
          detectionId: readStringParam(body.detectionId, 120),
          eventId: readStringParam(body.eventId, 80),
          indicatorId: readStringParam(body.indicatorId, 80),
          artifactLabel: readStringParam(body.artifactLabel, 120),
          affectedAccount: readStringParam(body.affectedAccount, 80),
        },
        req.authAnalyst,
      );
      sendSuccess(res, detail);
    }),
  );

  router.get(
    '/intelligence',
    asyncHandler(async (req: Request, res: Response) => {
      const typeCheck = validateEnumParam(
        readStringParam(req.query.type),
        VALID_IOC_TYPES,
        'type',
      );
      const reputationCheck = validateEnumParam(
        readStringParam(req.query.reputation),
        VALID_REPUTATIONS,
        'reputation',
      );
      const severityCheck = validateEnumParam(
        readStringParam(req.query.severity),
        VALID_SEVERITIES,
        'severity',
      );

      const validationError =
        typeCheck.error ?? reputationCheck.error ?? severityCheck.error;
      if (validationError) {
        res.status(400).json({ ok: false, error: validationError });
        return;
      }

      const sourceFeed = readStringParam(req.query.sourceFeed, 120);
      const search = readStringParam(req.query.search, 300);
      const rawReviewed = readStringParam(req.query.reviewed, 10);
      const reviewed =
        rawReviewed === 'true' ? true : rawReviewed === 'false' ? false : undefined;

      const indicators = await service.listThreatIndicators({
        type: typeCheck.value,
        reputation: reputationCheck.value,
        severity: severityCheck.value,
        sourceFeed,
        reviewed,
        search,
      });

      sendSuccess(res, indicators);
    }),
  );

  router.get(
    '/intelligence/workspace',
    asyncHandler(async (req: Request, res: Response) => {
      const typeCheck = validateEnumParam(
        readStringParam(req.query.type),
        VALID_IOC_TYPES,
        'type',
      );
      const reputationCheck = validateEnumParam(
        readStringParam(req.query.reputation),
        VALID_REPUTATIONS,
        'reputation',
      );
      const severityCheck = validateEnumParam(
        readStringParam(req.query.severity),
        VALID_SEVERITIES,
        'severity',
      );
      const sortByCheck = validateEnumParam(
        readStringParam(req.query.sortBy),
        VALID_IOC_SORT_BY,
        'sortBy',
      );
      const sortOrderCheck = validateEnumParam(
        readStringParam(req.query.sortOrder),
        VALID_SORT_ORDER,
        'sortOrder',
      );

      const validationError =
        typeCheck.error ??
        reputationCheck.error ??
        severityCheck.error ??
        sortByCheck.error ??
        sortOrderCheck.error;
      if (validationError) {
        res.status(400).json({ ok: false, error: validationError });
        return;
      }

      const sourceFeed = readStringParam(req.query.sourceFeed, 120);
      const search = readStringParam(req.query.search, 300);
      const rawReviewed = readStringParam(req.query.reviewed, 10);
      const reviewed =
        rawReviewed === 'true' ? true : rawReviewed === 'false' ? false : undefined;

      const workspace = await service.getThreatIntelligenceWorkspace({
        type: typeCheck.value,
        reputation: reputationCheck.value,
        severity: severityCheck.value,
        sourceFeed,
        reviewed,
        search,
        sortBy: sortByCheck.value,
        sortOrder: sortOrderCheck.value,
      });

      sendSuccess(res, workspace);
    }),
  );

  router.get(
    '/intelligence/providers',
    asyncHandler(async (_req: Request, res: Response) => {
      const providers = service.getExternalProviderStatuses();
      sendSuccess(res, providers);
    }),
  );

  router.post(
    '/intelligence/providers/:providerId/lookup',
    requireCsrfAndPermission(dataStore, 'intelligence:provider_lookup'),
    providerLookupGuard,
    asyncHandler(async (req: Request, res: Response) => {
      const providerCheck = validateEnumParam(
        readStringParam(req.params.providerId, 40),
        VALID_PROVIDER_IDS,
        'providerId',
      );
      if (providerCheck.error || !providerCheck.value) {
        res.status(400).json({
          ok: false,
          error: providerCheck.error ?? 'Unknown threat intelligence provider.',
        });
        return;
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const typeCheck = validateEnumParam(
        readStringParam(body.type, 40),
        VALID_IOC_TYPES,
        'type',
      );
      if (typeCheck.error) {
        res.status(400).json({ ok: false, error: typeCheck.error });
        return;
      }

      const result = await service.lookupExternalProvider(
        providerCheck.value,
        {
          indicatorId: readStringParam(body.indicatorId, 80),
          type: typeCheck.value,
          value: readStringParam(body.value, 2048),
        },
        req.authAnalyst,
      );

      sendSuccess(res, result);
    }),
  );

  router.post(
    '/intelligence',
    requireCsrfAndPermission(dataStore, 'intelligence:write'),
    asyncHandler(async (req: Request, res: Response) => {
      const body = (req.body ?? {}) as Record<string, unknown>;
      const typeCheck = validateEnumParam(
        readStringParam(body.type, 40),
        VALID_IOC_TYPES,
        'type',
      );
      if (typeCheck.error || !typeCheck.value) {
        res.status(400).json({
          ok: false,
          error: typeCheck.error ?? 'Valid IOC type is required.',
        });
        return;
      }

      const reputationCheck = validateEnumParam(
        readStringParam(body.reputation, 40),
        VALID_REPUTATIONS,
        'reputation',
      );
      const severityCheck = validateEnumParam(
        readStringParam(body.severity, 40),
        VALID_SEVERITIES,
        'severity',
      );
      const validationError = reputationCheck.error ?? severityCheck.error;
      if (validationError) {
        res.status(400).json({ ok: false, error: validationError });
        return;
      }

      const value = readStringParam(body.value, 2048);
      const description = readStringParam(body.description, 600);
      if (!value || !description) {
        res.status(400).json({
          ok: false,
          error: 'Both indicator value and description are required.',
        });
        return;
      }

      const payload: CreateIndicatorRequest = {
        type: typeCheck.value,
        value,
        reputation: reputationCheck.value,
        reputationScore:
          body.reputationScore === null
            ? null
            : typeof body.reputationScore === 'number' && Number.isFinite(body.reputationScore)
              ? body.reputationScore
              : undefined,
        confidence:
          typeof body.confidence === 'number' && Number.isFinite(body.confidence)
            ? body.confidence
            : undefined,
        severity: severityCheck.value,
        description,
        reputationRationale: readStringParam(body.reputationRationale, 500),
        sourceFeed: readStringParam(body.sourceFeed, 120),
        tags: readStringArrayParam(body.tags, 20),
        threatActor: readStringParam(body.threatActor, 100),
        campaign: readStringParam(body.campaign, 120),
        malwareFamily: readStringParam(body.malwareFamily, 100),
      };

      const created = await service.createThreatIndicator(payload, req.authAnalyst);
      sendSuccess(res, created, 201);
    }),
  );

  router.get(
    '/intelligence/:id',
    attachOptionalSession(dataStore),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id, 80);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid threat indicator identifier.' });
        return;
      }
      const detail = await service.getThreatIndicatorDetail(id);
      const isAuthenticated = Boolean(req.authAnalyst);
      const canReadAudit = hasPermission(req.authAnalyst?.role, 'audit:read');

      const relatedAuditLogs = isAuthenticated
        ? canReadAudit
          ? detail.relatedAuditLogs
          : []
        : detail.relatedAuditLogs.filter((log) => log.isSimulated === true);

      sendSuccess(res, {
        ...detail,
        relatedAuditLogs,
      });
    }),
  );

  router.patch(
    '/intelligence/:id',
    requireCsrfAndPermission(dataStore, 'intelligence:write'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id, 80);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid threat indicator identifier.' });
        return;
      }

      const body = (req.body ?? {}) as Record<string, unknown>;
      const reputationCheck = validateEnumParam(
        readStringParam(body.reputation, 40),
        VALID_REPUTATIONS,
        'reputation',
      );
      const severityCheck = validateEnumParam(
        readStringParam(body.severity, 40),
        VALID_SEVERITIES,
        'severity',
      );
      const validationError = reputationCheck.error ?? severityCheck.error;
      if (validationError) {
        res.status(400).json({ ok: false, error: validationError });
        return;
      }

      const rationale = readStringParam(body.rationale, 500);
      if (!rationale) {
        res.status(400).json({
          ok: false,
          error: 'Analyst rationale is required when updating indicator classification or tags.',
        });
        return;
      }

      const payload: UpdateIndicatorRequest = {
        reputation: reputationCheck.value,
        reputationScore:
          body.reputationScore === null
            ? null
            : typeof body.reputationScore === 'number' && Number.isFinite(body.reputationScore)
              ? body.reputationScore
              : undefined,
        severity: severityCheck.value,
        confidence:
          typeof body.confidence === 'number' && Number.isFinite(body.confidence)
            ? body.confidence
            : undefined,
        rationale,
        tags: Array.isArray(body.tags) ? readStringArrayParam(body.tags, 20) : undefined,
        description: readStringParam(body.description, 600),
        active: typeof body.active === 'boolean' ? body.active : undefined,
      };

      const detail = await service.updateThreatIndicator(id, payload, req.authAnalyst);
      sendSuccess(res, detail);
    }),
  );

  router.post(
    '/intelligence/:id/comments',
    requireCsrfAndPermission(dataStore, 'intelligence:write'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id, 80);
      const comment = readStringParam(req.body?.comment, 800);
      if (!id || !comment) {
        res.status(400).json({
          ok: false,
          error: 'Indicator identifier and analyst comment are required.',
        });
        return;
      }
      const detail = await service.addIndicatorComment(id, comment, req.authAnalyst);
      sendSuccess(res, detail, 201);
    }),
  );

  router.post(
    '/intelligence/:id/review',
    requireCsrfAndPermission(dataStore, 'intelligence:review'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id, 80);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid threat indicator identifier.' });
        return;
      }
      const reviewed =
        typeof req.body?.reviewed === 'boolean' ? req.body.reviewed : true;
      const detail = await service.markIndicatorReviewed(id, reviewed, req.authAnalyst);
      sendSuccess(res, detail);
    }),
  );

  router.get(
    '/analytics',
    asyncHandler(async (req: Request, res: Response) => {
      const timeRangeCheck = validateEnumParam(
        readStringParam(req.query.timeRange),
        VALID_ANALYTICS_TIME_RANGES,
        'timeRange',
      );
      const severityCheck = validateEnumParam(
        readStringParam(req.query.severity),
        VALID_SEVERITIES,
        'severity',
      );
      const eventCategoryCheck = validateEnumParam(
        readStringParam(req.query.eventCategory),
        VALID_EVENT_CATEGORIES,
        'eventCategory',
      );
      const incidentStatusCheck = validateEnumParam(
        readStringParam(req.query.incidentStatus),
        VALID_INCIDENT_STATUSES,
        'incidentStatus',
      );
      const detectionCategoryCheck = validateEnumParam(
        readStringParam(req.query.detectionCategory),
        VALID_DETECTION_CATEGORIES,
        'detectionCategory',
      );
      const originCheck = validateEnumParam(
        readStringParam(req.query.origin),
        VALID_ORIGINS,
        'origin',
      );

      const validationError =
        timeRangeCheck.error ??
        severityCheck.error ??
        eventCategoryCheck.error ??
        incidentStatusCheck.error ??
        detectionCategoryCheck.error ??
        originCheck.error;
      if (validationError) {
        res.status(400).json({ ok: false, error: validationError });
        return;
      }

      const analytics = await service.getSecurityAnalytics({
        timeRange: timeRangeCheck.value,
        severity: severityCheck.value,
        eventCategory: eventCategoryCheck.value,
        incidentStatus: incidentStatusCheck.value,
        detectionCategory: detectionCategoryCheck.value,
        origin: originCheck.value,
      });
      sendSuccess(res, analytics);
    }),
  );

  const parseAuditFilterParams = (req: Request) => {
    const outcomeCheck = validateEnumParam(
      readStringParam(req.query.outcome),
      VALID_AUDIT_OUTCOMES,
      'outcome',
    );
    const originCheck = validateEnumParam(
      readStringParam(req.query.origin),
      VALID_ORIGINS,
      'origin',
    );
    const resourceTypeCheck = validateEnumParam(
      readStringParam(req.query.resourceType),
      VALID_AUDIT_RESOURCE_TYPES,
      'resourceType',
    );
    const timeRangeCheck = validateEnumParam(
      readStringParam(req.query.timeRange),
      VALID_ANALYTICS_TIME_RANGES,
      'timeRange',
    );
    const sortByCheck = validateEnumParam(
      readStringParam(req.query.sortBy),
      VALID_AUDIT_SORT_FIELDS,
      'sortBy',
    );
    const sortOrderCheck = validateEnumParam(
      readStringParam(req.query.sortOrder),
      VALID_SORT_ORDER,
      'sortOrder',
    );

    const from = readStringParam(req.query.from, 40);
    const to = readStringParam(req.query.to, 40);
    let dateError: string | undefined;
    if (from && !Number.isFinite(Date.parse(from))) {
      dateError = 'Invalid "from" timestamp parameter.';
    } else if (to && !Number.isFinite(Date.parse(to))) {
      dateError = 'Invalid "to" timestamp parameter.';
    }

    const error =
      outcomeCheck.error ??
      originCheck.error ??
      resourceTypeCheck.error ??
      timeRangeCheck.error ??
      sortByCheck.error ??
      sortOrderCheck.error ??
      dateError;

    return {
      error,
      filter: {
        outcome: outcomeCheck.value,
        origin: originCheck.value,
        resourceType: resourceTypeCheck.value,
        action: readStringParam(req.query.action, 100),
        actor: readStringParam(req.query.actor, 100),
        timeRange: timeRangeCheck.value,
        from,
        to,
        search: readStringParam(req.query.search, 180),
        sortBy: sortByCheck.value,
        sortOrder: sortOrderCheck.value,
      },
    };
  };

  router.get(
    '/audit',
    requirePermission(dataStore, 'audit:read'),
    asyncHandler(async (req: Request, res: Response) => {
      const parsed = parseAuditFilterParams(req);
      if (parsed.error) {
        res.status(400).json({ ok: false, error: parsed.error });
        return;
      }
      const logs = await service.listAuditLogs(parsed.filter);
      sendSuccess(res, logs);
    }),
  );

  router.get(
    '/audit/explorer',
    requirePermission(dataStore, 'audit:read'),
    asyncHandler(async (req: Request, res: Response) => {
      const parsed = parseAuditFilterParams(req);
      if (parsed.error) {
        res.status(400).json({ ok: false, error: parsed.error });
        return;
      }
      const payload = await service.getAuditExplorer(parsed.filter);
      sendSuccess(res, payload);
    }),
  );

  const parseReportBodyRequest = (
    rawBody: unknown,
  ): { error?: string; request?: ReportGenerationRequest } => {
    const body = (rawBody ?? {}) as Record<string, unknown>;
    const reportTypeCheck = validateEnumParam(
      readStringParam(body.reportType, 60),
      VALID_REPORT_TYPES,
      'reportType',
    );
    if (reportTypeCheck.error || !reportTypeCheck.value) {
      return {
        error: reportTypeCheck.error ?? 'Valid reportType parameter is required.',
      };
    }

    const periodCheck = validateEnumParam(
      readStringParam(body.reportingPeriod, 20),
      VALID_ANALYTICS_TIME_RANGES,
      'reportingPeriod',
    );
    const severityCheck = validateEnumParam(
      readStringParam(body.severity, 20),
      VALID_SEVERITIES,
      'severity',
    );
    const originCheck = validateEnumParam(
      readStringParam(body.origin, 40),
      VALID_ORIGINS,
      'origin',
    );
    const outcomeCheck = validateEnumParam(
      readStringParam(body.outcome, 20),
      VALID_AUDIT_OUTCOMES,
      'outcome',
    );
    const incidentStatusCheck = validateEnumParam(
      readStringParam(body.incidentStatus, 30),
      VALID_INCIDENT_STATUSES,
      'incidentStatus',
    );

    const error =
      periodCheck.error ??
      severityCheck.error ??
      originCheck.error ??
      outcomeCheck.error ??
      incidentStatusCheck.error;
    if (error) {
      return { error };
    }

    return {
      request: {
        reportType: reportTypeCheck.value,
        reportingPeriod: periodCheck.value ?? 'all',
        severity: severityCheck.value,
        origin: originCheck.value,
        outcome: outcomeCheck.value,
        incidentStatus: incidentStatusCheck.value,
        search: readStringParam(body.search, 160),
      },
    };
  };

  router.get(
    '/reports',
    asyncHandler(async (_req: Request, res: Response) => {
      const history = await service.listReportHistory();
      sendSuccess(res, history);
    }),
  );

  router.post(
    '/reports/preview',
    requireCsrfAndPermission(dataStore, 'reports:export'),
    asyncHandler(async (req: Request, res: Response) => {
      const parsed = parseReportBodyRequest(req.body);
      if (parsed.error || !parsed.request) {
        res.status(400).json({ ok: false, error: parsed.error ?? 'Invalid report request.' });
        return;
      }
      const preview = await service.previewReport(parsed.request, req.authAnalyst);
      sendSuccess(res, preview);
    }),
  );

  router.post(
    '/reports/export',
    requireCsrfAndPermission(dataStore, 'reports:export'),
    reportExportGuard,
    asyncHandler(async (req: Request, res: Response) => {
      const parsed = parseReportBodyRequest(req.body);
      if (parsed.error || !parsed.request) {
        res.status(400).json({ ok: false, error: parsed.error ?? 'Invalid report request.' });
        return;
      }
      const body = (req.body ?? {}) as Record<string, unknown>;
      const formatCheck = validateEnumParam(
        readStringParam(body.format ?? req.query.format, 10),
        VALID_REPORT_FORMATS,
        'format',
      );
      if (formatCheck.error || !formatCheck.value) {
        res.status(400).json({
          ok: false,
          error: formatCheck.error ?? 'Valid export format ("pdf" or "csv") is required.',
        });
        return;
      }

      const result = await service.exportReport(
        parsed.request,
        formatCheck.value,
        req.authAnalyst,
      );
      res.setHeader('Content-Type', result.contentType);
      res.setHeader('Content-Disposition', `attachment; filename="${result.filename}"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.setHeader('X-Sentinel-Report-Id', result.historyEntry.id);
      res.status(200).send(result.payload);
    }),
  );

  router.get(
    '/reports/:id/preview',
    requirePermission(dataStore, 'reports:export'),
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id, 80);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid report identifier.' });
        return;
      }
      const snapshot = await service.getReportPreviewById(id);
      sendSuccess(res, snapshot);
    }),
  );

  router.get(
    '/reports/:id/download',
    requirePermission(dataStore, 'reports:export'),
    reportExportGuard,
    asyncHandler(async (req: Request, res: Response) => {
      const id = readStringParam(req.params.id, 80);
      if (!id) {
        res.status(400).json({ ok: false, error: 'Invalid report identifier.' });
        return;
      }
      const formatCheck = validateEnumParam(
        readStringParam(req.query.format, 10),
        VALID_REPORT_FORMATS,
        'format',
      );
      if (formatCheck.error) {
        res.status(400).json({ ok: false, error: formatCheck.error });
        return;
      }

      const result = await service.reexportStoredReport(id, formatCheck.value);
      res.setHeader('Content-Type', result.contentType);
      res.setHeader('Content-Disposition', `attachment; filename="${result.filename}"`);
      res.setHeader('X-Content-Type-Options', 'nosniff');
      res.status(200).send(result.payload);
    }),
  );

  router.get(
    '/sandbox',
    asyncHandler(async (req: Request, res: Response) => {
      const verdictCheck = validateEnumParam(
        readStringParam(req.query.verdict),
        VALID_SANDBOX_VERDICTS,
        'verdict',
      );

      if (verdictCheck.error) {
        res.status(400).json({ ok: false, error: verdictCheck.error });
        return;
      }

      const search = readStringParam(req.query.search);
      const scans = await service.listSandboxScans({
        verdict: verdictCheck.value,
        search,
      });
      sendSuccess(res, scans);
    }),
  );

  return router;
}
