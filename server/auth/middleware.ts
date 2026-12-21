import type { NextFunction, Request, Response } from 'express';
import type { Analyst } from '../../src/shared/types/security.ts';
import type { AuthSessionRecord, ISentinelDataStore } from '../repositories/interfaces.ts';
import {
  type AuthPermission,
  hasAnyAllowedRole,
  hasPermission,
  isKnownSocRole,
  type SocRole,
} from './roles.ts';
import {
  DEFAULT_ACTIVITY_REFRESH_INTERVAL_MS,
  hashSessionToken,
  readSessionTokenFromRequest,
  SESSION_COOKIE_NAME,
} from './session.ts';

declare global {
  namespace Express {
    interface Request {
      /**
       * Verified human analyst identity derived strictly from the server-side
       * `sentinel_session` cookie. Future machine-to-machine integrations
       * (e.g., Splunk) must attach a distinct service-principal property
       * instead of populating `authAnalyst`.
       */
      authAnalyst?: Analyst;
      authSession?: AuthSessionRecord;
      authChecked?: boolean;
    }
  }
}

export interface AuthMiddlewareOptions {
  cookieName?: string;
  activityRefreshIntervalMs?: number;
  now?: () => Date;
  appUrl?: string;
}

const STATE_CHANGING_METHODS = new Set(['POST', 'PUT', 'PATCH', 'DELETE']);

async function safeRecordAuthAudit(
  store: ISentinelDataStore,
  entry: {
    actorAnalystId: string;
    actorName: string;
    action: string;
    resourceId: string;
    outcome: 'success' | 'denied' | 'error';
    details: string;
  },
): Promise<void> {
  try {
    await store.auditLogs.create({
      id: await store.ids.nextId('audit', 'AUD-'),
      timestamp: new Date().toISOString(),
      actorAnalystId: entry.actorAnalystId,
      actorName: entry.actorName,
      action: entry.action,
      resourceType: 'system_config',
      resourceId: entry.resourceId,
      origin: 'LOCAL_TELEMETRY',
      isSimulated: false,
      outcome: entry.outcome,
      sourceContext: 'auth-middleware',
      details: entry.details,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.warn(`[Querytel Sentinel Auth Audit] Failed to record audit log: ${msg.slice(0, 160)}`);
  }
}

export async function recordAuthorizationDenied(
  store: ISentinelDataStore,
  req: Request,
  details: string,
): Promise<void> {
  const analyst = req.authAnalyst;
  await safeRecordAuthAudit(store, {
    actorAnalystId: analyst?.id ?? 'unauthenticated',
    actorName: analyst?.name ?? 'Unauthenticated',
    action: 'auth.access.denied',
    resourceId: req.originalUrl.split('?')[0].slice(0, 120),
    outcome: 'denied',
    details,
  });
}

function isOriginAllowedForRequest(
  rawOriginUrl: string,
  req: Request,
  appUrl: string | undefined,
): boolean {
  let parsedOrigin: URL;
  try {
    parsedOrigin = new URL(rawOriginUrl);
  } catch {
    return false;
  }

  if (parsedOrigin.protocol !== 'http:' && parsedOrigin.protocol !== 'https:') {
    return false;
  }

  const normalizedOrigin = parsedOrigin.origin.toLowerCase();

  if (appUrl && appUrl.trim() && !appUrl.startsWith('MY_')) {
    try {
      const expected = new URL(appUrl.trim()).origin.toLowerCase();
      if (normalizedOrigin === expected) {
        return true;
      }
    } catch {
      // Fall through to Host check below.
    }
  }

  const trustProxy = req.app?.get('trust proxy');
  const forwardedHost = trustProxy
    ? req.get('x-forwarded-host')?.split(',')[0]?.trim()
    : undefined;
  const hostHeader = (forwardedHost || req.get('host') || '').trim().toLowerCase();
  if (!hostHeader) {
    return false;
  }

  return parsedOrigin.host.toLowerCase() === hostHeader;
}

/**
 * Verifies same-origin for cookie-authenticated state-changing requests (CSRF defense).
 *
 * Evaluation order:
 * 1. If `Origin` header is present, it must strictly match `APP_URL` or request Host.
 *    (An opaque `Origin: null` value fails URL parsing and is rejected.)
 * 2. If `Origin` is absent and `Sec-Fetch-Site` is `cross-site`, reject.
 * 3. If `Origin` is absent and `Referer` is present, its origin must match `APP_URL`
 *    or request Host.
 * 4. If none of those browser cross-origin signals are present (e.g., direct CLI or
 *    server-to-server calls), allow the request to proceed to session validation.
 */
export function isAllowedRequestOrigin(
  req: Request,
  appUrl: string | undefined = process.env.APP_URL,
): boolean {
  const originHeader = req.get('origin');
  if (originHeader !== undefined) {
    return isOriginAllowedForRequest(originHeader, req, appUrl);
  }

  const fetchSite = req.get('sec-fetch-site')?.trim().toLowerCase();
  if (fetchSite === 'cross-site') {
    return false;
  }

  const refererHeader = req.get('referer');
  if (refererHeader !== undefined) {
    return isOriginAllowedForRequest(refererHeader, req, appUrl);
  }

  return true;
}

/**
 * Rejects cross-origin state-changing requests with HTTP 403 before rate limiters
 * or mutation handlers execute.
 */
export function requireSameOrigin(options?: {
  appUrl?: string;
  message?: string;
  store?: ISentinelDataStore;
}) {
  return (req: Request, res: Response, next: NextFunction): void => {
    if (!STATE_CHANGING_METHODS.has(req.method.toUpperCase())) {
      next();
      return;
    }

    if (!isAllowedRequestOrigin(req, options?.appUrl)) {
      if (options?.store) {
        void recordAuthorizationDenied(
          options.store,
          req,
          `Cross-origin request rejected for ${req.method} ${req.originalUrl.split('?')[0].slice(0, 120)}.`,
        );
      }
      res.status(403).json({
        ok: false,
        error: options?.message ?? 'Cross-origin request rejected.',
      });
      return;
    }

    next();
  };
}

/**
 * Attaches `req.authAnalyst` and `req.authSession` ONLY when a valid, unrevoked,
 * unexpired opaque session cookie resolves to an active account with a known SOC role.
 * Never reads identity or role claims from request bodies, query params, or headers.
 */
export function attachOptionalSession(
  store: ISentinelDataStore,
  options?: AuthMiddlewareOptions,
) {
  const cookieName = options?.cookieName ?? SESSION_COOKIE_NAME;
  const refreshIntervalMs =
    options?.activityRefreshIntervalMs ?? DEFAULT_ACTIVITY_REFRESH_INTERVAL_MS;
  const nowFn = options?.now ?? (() => new Date());

  return async (req: Request, _res: Response, next: NextFunction): Promise<void> => {
    try {
      req.authAnalyst = undefined;
      req.authSession = undefined;
      req.authChecked = true;

      const rawToken = readSessionTokenFromRequest(req, cookieName);
      if (!rawToken) {
        next();
        return;
      }

      const tokenHash = hashSessionToken(rawToken);
      const now = nowFn();
      const nowIso = now.toISOString();
      const resolved = await store.auth.findActiveSessionByTokenHash(tokenHash, nowIso);
      if (!resolved || !resolved.accountActive || !isKnownSocRole(resolved.analyst.role)) {
        next();
        return;
      }

      req.authAnalyst = { ...resolved.analyst };
      req.authSession = { ...resolved.session };

      const lastSeenMs = Date.parse(resolved.session.lastSeenAt);
      if (!Number.isFinite(lastSeenMs) || now.getTime() - lastSeenMs >= refreshIntervalMs) {
        void store.auth.touchSessionActivity(tokenHash, nowIso).catch((err) => {
          const msg = err instanceof Error ? err.message : String(err);
          console.warn(`[Querytel Sentinel Auth] Failed to refresh session activity: ${msg.slice(0, 160)}`);
        });
      }

      next();
    } catch (err) {
      next(err);
    }
  };
}

/**
 * Rejects unauthenticated requests with HTTP 401.
 */
export function requireAuth(
  store: ISentinelDataStore,
  options?: AuthMiddlewareOptions,
) {
  const optionalSession = attachOptionalSession(store, options);

  return (req: Request, res: Response, next: NextFunction): void => {
    const enforce = () => {
      if (!req.authAnalyst || !isKnownSocRole(req.authAnalyst.role)) {
        void recordAuthorizationDenied(
          store,
          req,
          `Unauthenticated request denied for ${req.method} ${req.originalUrl.split('?')[0].slice(0, 120)}.`,
        );
        res.status(401).json({ ok: false, error: 'Authentication required.' });
        return;
      }
      next();
    };

    if (req.authChecked) {
      enforce();
      return;
    }

    void optionalSession(req, res, (err?: unknown) => {
      if (err) {
        next(err);
        return;
      }
      enforce();
    });
  };
}

/**
 * Reusable role guard with default-deny semantics for unknown roles.
 */
export function requireRole(
  store: ISentinelDataStore,
  allowedRoles: readonly SocRole[],
  options?: AuthMiddlewareOptions,
) {
  const authGuard = requireAuth(store, options);

  return (req: Request, res: Response, next: NextFunction): void => {
    authGuard(req, res, () => {
      const analyst = req.authAnalyst;
      if (!analyst || !hasAnyAllowedRole(analyst.role, allowedRoles)) {
        void recordAuthorizationDenied(
          store,
          req,
          `Insufficient role permissions for ${req.method} ${req.originalUrl.split('?')[0].slice(0, 120)}.`,
        );
        res.status(403).json({ ok: false, error: 'Insufficient permissions.' });
        return;
      }
      next();
    });
  };
}

/**
 * Reusable capability guard with default-deny semantics for unknown roles.
 */
export function requirePermission(
  store: ISentinelDataStore,
  permission: AuthPermission,
  options?: AuthMiddlewareOptions,
) {
  const authGuard = requireAuth(store, options);

  return (req: Request, res: Response, next: NextFunction): void => {
    authGuard(req, res, () => {
      const analyst = req.authAnalyst;
      if (!analyst || !hasPermission(analyst.role, permission)) {
        void recordAuthorizationDenied(
          store,
          req,
          `Missing permission '${permission}' for ${req.method} ${req.originalUrl.split('?')[0].slice(0, 120)}.`,
        );
        res.status(403).json({ ok: false, error: 'Insufficient permissions.' });
        return;
      }
      next();
    });
  };
}

/**
 * Enforces same-origin CSRF validation followed by authentication and explicit
 * permission authorization for state-changing API endpoints.
 */
export function requireCsrfAndPermission(
  store: ISentinelDataStore,
  permission: AuthPermission,
  options?: AuthMiddlewareOptions,
) {
  const csrfGuard = requireSameOrigin({ appUrl: options?.appUrl, store });
  const permissionGuard = requirePermission(store, permission, options);

  return (req: Request, res: Response, next: NextFunction): void => {
    csrfGuard(req, res, () => {
      permissionGuard(req, res, next);
    });
  };
}
