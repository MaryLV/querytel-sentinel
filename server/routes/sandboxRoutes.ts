import { Router, type NextFunction, type Request, type Response } from 'express';
import {
  attachOptionalSession,
  requireCsrfAndPermission,
  requirePermission,
} from '../auth/middleware.ts';
import { hasPermission } from '../auth/roles.ts';
import { createSlidingWindowGuard } from '../http/securityMiddleware.ts';
import type {
  AnalyzeSandboxInvestigationRequest,
  ApiResponse,
  CreateSandboxInvestigationRequest,
  DataOrigin,
  LinkSandboxIncidentRequest,
  ReportExportFormat,
  SandboxInvestigationStatus,
  SandboxVerdict,
} from '../../src/shared/types/security.ts';
import {
  SentinelServiceError,
  type SentinelService,
} from '../services/sentinelService.ts';

const VALID_ORIGINS = new Set<DataOrigin>([
  'SIMULATED',
  'LOCAL_TELEMETRY',
  'EXTERNAL_THREAT_INTEL',
  'AI_GENERATED',
]);

const VALID_INVESTIGATION_STATUSES = new Set<SandboxInvestigationStatus>([
  'queued',
  'running',
  'completed',
  'partial',
  'blocked',
  'failed',
]);

const VALID_VERDICTS = new Set<SandboxVerdict>([
  'malicious',
  'suspicious',
  'benign',
  'inconclusive',
  'pending',
]);

const VALID_EXPORT_FORMATS = new Set<ReportExportFormat>(['pdf', 'csv']);

const ID_PATTERN = /^[A-Z0-9-]+$/i;

function respondSuccess<T>(
  res: Response,
  data: T,
  statusCode = 200,
  originMode: DataOrigin = 'LOCAL_TELEMETRY',
) {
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

function asOptionalString(value: unknown): string | undefined {
  if (typeof value !== 'string') return undefined;
  const trimmed = value.trim();
  return trimmed.length > 0 ? trimmed : undefined;
}

function asOptionalBoolean(value: unknown, fieldName: string): boolean | undefined {
  if (value === undefined) return undefined;
  if (typeof value !== 'boolean') {
    throw new SentinelServiceError(`'${fieldName}' must be a boolean.`, 400);
  }
  return value;
}

function validateIdParam(id: string, label: string): string {
  const trimmed = (id ?? '').trim();
  if (!trimmed || trimmed.length > 64 || !ID_PATTERN.test(trimmed)) {
    throw new SentinelServiceError(`Invalid ${label} parameter.`, 400);
  }
  return trimmed;
}

function handleError(err: unknown, res: Response, next: NextFunction) {
  if (err instanceof SentinelServiceError) {
    res.status(err.statusCode).json({
      ok: false,
      error: err.message,
    });
    return;
  }
  next(err);
}

export interface SandboxRouteLimiterOptions {
  windowMs?: number;
  maxRequestsPerWindow?: number;
  maxConcurrent?: number;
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

/**
 * Lightweight in-memory sliding-window request-rate and concurrency guard
 * scoped strictly to Sandbox investigation creation and analysis endpoints.
 * Read-only routes are never throttled by this middleware.
 */
function createSandboxMutationGuard(options?: SandboxRouteLimiterOptions) {
  const windowMs =
    options?.windowMs ?? parsePositiveIntEnv('SANDBOX_RATE_LIMIT_WINDOW_MS', 60_000);
  const maxRequestsPerWindow =
    options?.maxRequestsPerWindow ??
    parsePositiveIntEnv('SANDBOX_RATE_LIMIT_MAX_REQUESTS', 20);
  const maxConcurrent =
    options?.maxConcurrent ?? parsePositiveIntEnv('SANDBOX_MAX_CONCURRENT_ANALYSES', 4);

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
        error: `Sandbox investigation rate limit exceeded (${maxRequestsPerWindow} requests per ${Math.round(windowMs / 1000)}s). Retry after ${retryAfterSec}s.`,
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
        error: `Sandbox analysis concurrency limit reached (${maxConcurrent} active execution(s)). Please retry shortly.`,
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

    next();
  };
}

export function createSandboxRouter(
  service: SentinelService,
  limiterOptions?: SandboxRouteLimiterOptions,
  exportLimiterOptions?: SandboxRouteLimiterOptions,
): Router {
  /**
   * Route access policy (Stage 7.5B Final Security Corrections):
   *   Public read-only allowlist (sanitized demo queue browsing only):
   *     - GET /api/sandbox/investigations
   *         Unauthenticated callers receive queue summary metadata only
   *         (findings, evidence, modules, providerResults, aiAnalysis, notes,
   *         linkedEventIds, linkedIndicatorIds, and report are stripped).
   *         Authenticated callers without `reports:export` receive `report: null`.
   *
   *   Protected routes (authenticated session + RBAC; CSRF origin validation on writes):
   *     - GET  /api/sandbox/investigations/:id               (workspace:read; `relatedAuditLogs` requires `audit:read`, `investigation.report` requires `reports:export`)
   *     - GET  /api/sandbox/investigations/:id/report        (reports:export)
   *     - POST /api/sandbox/investigations                   (CSRF + sandbox:run)
   *     - POST /api/sandbox/investigations/:id/analyze       (CSRF + sandbox:run)
   *     - POST /api/sandbox/investigations/:id/link-incident (CSRF + incidents:write)
   *     - POST /api/sandbox/investigations/:id/report/export (CSRF + reports:export)
   */
  const router = Router();
  const dataStore = service.getDataStore();
  const sandboxMutationGuard = createSandboxMutationGuard(limiterOptions);
  const sandboxExportGuard = createSlidingWindowGuard({
    label: 'Sandbox report export',
    windowEnv: 'REPORT_EXPORT_RATE_LIMIT_WINDOW_MS',
    maxRequestsEnv: 'REPORT_EXPORT_RATE_LIMIT_MAX_REQUESTS',
    maxConcurrentEnv: 'REPORT_EXPORT_MAX_CONCURRENT',
    defaultWindowMs: 60_000,
    defaultMaxRequests: 20,
    defaultMaxConcurrent: 4,
    options: exportLimiterOptions,
  });

  // POST /api/sandbox/investigations
  router.post(
    '/investigations',
    requireCsrfAndPermission(dataStore, 'sandbox:run'),
    sandboxMutationGuard,
    async (req: Request, res: Response, next: NextFunction) => {
    try {
      const body = req.body as Record<string, unknown> | undefined;
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        res.status(400).json({ ok: false, error: 'Request body must be a JSON object.' });
        return;
      }

      if (typeof body.url !== 'string' || !body.url.trim()) {
        res.status(400).json({ ok: false, error: "Field 'url' is required and must be a non-empty string." });
        return;
      }

      if (body.notes !== undefined && typeof body.notes !== 'string') {
        res.status(400).json({ ok: false, error: "Field 'notes' must be a string." });
        return;
      }

      const payload: CreateSandboxInvestigationRequest = {
        url: body.url,
        notes: body.notes as string | undefined,
        runImmediately: asOptionalBoolean(body.runImmediately, 'runImmediately'),
        allowExternalProviders: asOptionalBoolean(
          body.allowExternalProviders,
          'allowExternalProviders',
        ),
        allowAiAnalysis: asOptionalBoolean(body.allowAiAnalysis, 'allowAiAnalysis'),
      };

      const created = await service.createSandboxInvestigation(payload, req.authAnalyst);
      respondSuccess(res, created, 201, created.investigation.origin);
    } catch (err) {
      handleError(err, res, next);
    }
  });

  // GET /api/sandbox/investigations (sanitized queue summary for visitors; full non-report fields when signed in)
  router.get(
    '/investigations',
    attachOptionalSession(dataStore),
    async (req: Request, res: Response, next: NextFunction) => {
    try {
      const statusRaw = asOptionalString(req.query.status);
      const verdictRaw = asOptionalString(req.query.verdict);
      const originRaw = asOptionalString(req.query.origin);
      const linkedIncidentId = asOptionalString(req.query.linkedIncidentId);
      const search = asOptionalString(req.query.search);

      if (statusRaw && !VALID_INVESTIGATION_STATUSES.has(statusRaw as SandboxInvestigationStatus)) {
        res.status(400).json({
          ok: false,
          error: `Invalid status filter '${statusRaw}'. Allowed values: ${[...VALID_INVESTIGATION_STATUSES].join(', ')}.`,
        });
        return;
      }

      if (verdictRaw && !VALID_VERDICTS.has(verdictRaw as SandboxVerdict)) {
        res.status(400).json({
          ok: false,
          error: `Invalid verdict filter '${verdictRaw}'. Allowed values: ${[...VALID_VERDICTS].join(', ')}.`,
        });
        return;
      }

      if (originRaw && !VALID_ORIGINS.has(originRaw as DataOrigin)) {
        res.status(400).json({
          ok: false,
          error: `Invalid origin filter '${originRaw}'. Allowed values: ${[...VALID_ORIGINS].join(', ')}.`,
        });
        return;
      }

      if (search && search.length > 200) {
        res.status(400).json({
          ok: false,
          error: 'Search query exceeds maximum length of 200 characters.',
        });
        return;
      }

      const data = await service.listSandboxInvestigations({
        status: statusRaw as SandboxInvestigationStatus | undefined,
        verdict: verdictRaw as SandboxVerdict | undefined,
        origin: originRaw as DataOrigin | undefined,
        linkedIncidentId,
        search,
      });

      const isAuthenticated = Boolean(req.authAnalyst);
      const canReadReports = hasPermission(req.authAnalyst?.role, 'reports:export');

      const sanitizedInvestigations = data.investigations.map((inv) => {
        if (!isAuthenticated) {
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
        if (!canReadReports) {
          return {
            ...inv,
            report: null,
          };
        }
        return inv;
      });

      respondSuccess(
        res,
        {
          ...data,
          investigations: sanitizedInvestigations,
        },
        200,
        'SIMULATED',
      );
    } catch (err) {
      handleError(err, res, next);
    }
  });

  // GET /api/sandbox/investigations/:id
  router.get(
    '/investigations/:id',
    requirePermission(dataStore, 'workspace:read'),
    async (req: Request, res: Response, next: NextFunction) => {
    try {
      const id = validateIdParam(req.params.id, 'investigation ID');
      const detail = await service.getSandboxInvestigationDetail(id);
      const canReadAudit = hasPermission(req.authAnalyst?.role, 'audit:read');
      const canReadReports = hasPermission(req.authAnalyst?.role, 'reports:export');

      respondSuccess(
        res,
        {
          ...detail,
          investigation: canReadReports
            ? detail.investigation
            : { ...detail.investigation, report: null },
          relatedAuditLogs: canReadAudit ? detail.relatedAuditLogs : [],
        },
        200,
        detail.investigation.origin,
      );
    } catch (err) {
      handleError(err, res, next);
    }
  });

  // POST /api/sandbox/investigations/:id/analyze
  router.post(
    '/investigations/:id/analyze',
    requireCsrfAndPermission(dataStore, 'sandbox:run'),
    sandboxMutationGuard,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const id = validateIdParam(req.params.id, 'investigation ID');
        const body =
          req.body && typeof req.body === 'object' && !Array.isArray(req.body)
            ? (req.body as Record<string, unknown>)
            : {};

        const options: AnalyzeSandboxInvestigationRequest = {
          allowExternalProviders: asOptionalBoolean(
            body.allowExternalProviders,
            'allowExternalProviders',
          ),
          allowAiAnalysis: asOptionalBoolean(body.allowAiAnalysis, 'allowAiAnalysis'),
        };

        const detail = await service.analyzeSandboxInvestigation(id, options, req.authAnalyst);
        respondSuccess(res, detail, 200, detail.investigation.origin);
      } catch (err) {
        handleError(err, res, next);
      }
    },
  );

  // POST /api/sandbox/investigations/:id/link-incident
  router.post(
    '/investigations/:id/link-incident',
    requireCsrfAndPermission(dataStore, 'incidents:write'),
    sandboxMutationGuard,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const id = validateIdParam(req.params.id, 'investigation ID');
        const body = req.body as Record<string, unknown> | undefined;
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          res.status(400).json({ ok: false, error: 'Request body must be a JSON object.' });
          return;
        }

        if (typeof body.incidentId !== 'string' || !body.incidentId.trim()) {
          res.status(400).json({
            ok: false,
            error: "Field 'incidentId' is required and must be a non-empty string.",
          });
          return;
        }

        if (body.note !== undefined && typeof body.note !== 'string') {
          res.status(400).json({ ok: false, error: "Field 'note' must be a string." });
          return;
        }

        const linkReq: LinkSandboxIncidentRequest = {
          incidentId: validateIdParam(body.incidentId, 'incidentId'),
          note: body.note as string | undefined,
        };

        const detail = await service.linkSandboxInvestigationToIncident(
          id,
          linkReq,
          req.authAnalyst,
        );
        respondSuccess(res, detail, 200, detail.investigation.origin);
      } catch (err) {
        handleError(err, res, next);
      }
    },
  );

  // GET /api/sandbox/investigations/:id/report
  router.get(
    '/investigations/:id/report',
    requirePermission(dataStore, 'reports:export'),
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const id = validateIdParam(req.params.id, 'investigation ID');
        const report = await service.getSandboxInvestigationReport(id);
        respondSuccess(res, report, 200, report.exportReport.origin);
      } catch (err) {
        handleError(err, res, next);
      }
    },
  );

  // POST /api/sandbox/investigations/:id/report/export
  router.post(
    '/investigations/:id/report/export',
    requireCsrfAndPermission(dataStore, 'reports:export'),
    sandboxExportGuard,
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        const id = validateIdParam(req.params.id, 'investigation ID');
        const body = req.body as Record<string, unknown> | undefined;
        const formatRaw = typeof body?.format === 'string' ? body.format.trim().toLowerCase() : '';
        if (!VALID_EXPORT_FORMATS.has(formatRaw as ReportExportFormat)) {
          res.status(400).json({
            ok: false,
            error: "Field 'format' must be either 'pdf' or 'csv'.",
          });
          return;
        }

        const exported = await service.exportSandboxInvestigationReport(
          id,
          formatRaw as ReportExportFormat,
          req.authAnalyst,
        );
        res.setHeader('Content-Type', exported.mimeType);
        res.setHeader('Content-Disposition', `attachment; filename="${exported.filename}"`);
        res.setHeader('X-Content-Type-Options', 'nosniff');
        res.status(200).send(exported.buffer);
      } catch (err) {
        handleError(err, res, next);
      }
    },
  );

  return router;
}
