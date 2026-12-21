import express, { type NextFunction, type Request, type Response, type Router } from 'express';
import {
  attachOptionalSession,
  isAllowedRequestOrigin,
} from '../auth/middleware.ts';
import {
  MAX_PASSWORD_LENGTH,
  normalizeEmail,
  validateEmailFormat,
  verifyDummyPassword,
  verifyPassword,
} from '../auth/password.ts';
import { getPermissionsForRole, isKnownSocRole } from '../auth/roles.ts';
import {
  clearSessionCookie,
  generateSessionToken,
  hashSessionToken,
  readSessionTokenFromRequest,
  resolveSessionCookieConfig,
  type SessionCookieConfig,
  setSessionCookie,
  summarizeUserAgent,
} from '../auth/session.ts';
import type { ISentinelDataStore } from '../repositories/interfaces.ts';

export interface LoginRateLimiterOptions {
  windowMs?: number;
  maxAttemptsPerIp?: number;
  maxAttemptsPerEmail?: number;
  maxConcurrent?: number;
}

export interface AuthRouterOptions {
  cookieConfig?: SessionCookieConfig;
  loginLimiter?: LoginRateLimiterOptions;
  appUrl?: string;
  now?: () => Date;
}

const DEFAULT_LOGIN_WINDOW_MS = 15 * 60 * 1000; // 15 minutes
const DEFAULT_LOGIN_MAX_PER_IP = 15;
const DEFAULT_LOGIN_MAX_PER_EMAIL = 5;
const DEFAULT_LOGIN_MAX_CONCURRENT = 6;
const GENERIC_LOGIN_ERROR = 'Invalid email or password.';

function parsePositiveIntEnv(name: string, fallback: number): number {
  const raw = process.env[name];
  if (!raw) return fallback;
  const parsed = Number.parseInt(raw, 10);
  return Number.isFinite(parsed) && parsed > 0 ? parsed : fallback;
}

function createLoginRateLimiter(options?: LoginRateLimiterOptions) {
  const windowMs =
    options?.windowMs ?? parsePositiveIntEnv('AUTH_LOGIN_RATE_LIMIT_WINDOW_MS', DEFAULT_LOGIN_WINDOW_MS);
  const maxAttemptsPerIp =
    options?.maxAttemptsPerIp ??
    parsePositiveIntEnv('AUTH_LOGIN_MAX_ATTEMPTS_PER_IP', DEFAULT_LOGIN_MAX_PER_IP);
  const maxAttemptsPerEmail =
    options?.maxAttemptsPerEmail ??
    parsePositiveIntEnv('AUTH_LOGIN_MAX_ATTEMPTS_PER_EMAIL', DEFAULT_LOGIN_MAX_PER_EMAIL);
  const maxConcurrent =
    options?.maxConcurrent ??
    parsePositiveIntEnv('AUTH_LOGIN_MAX_CONCURRENT', DEFAULT_LOGIN_MAX_CONCURRENT);

  const ipBuckets = new Map<string, number[]>();
  const emailBuckets = new Map<string, number[]>();
  let activeCount = 0;

  const pruneMap = (map: Map<string, number[]>, now: number) => {
    if (map.size <= 500) return;
    const cutoff = now - windowMs;
    for (const [k, list] of map.entries()) {
      const fresh = list.filter((ts) => ts > cutoff);
      if (fresh.length === 0) {
        map.delete(k);
      } else {
        map.set(k, fresh);
      }
    }
  };

  const checkBucket = (map: Map<string, number[]>, key: string, max: number, now: number) => {
    const cutoff = now - windowMs;
    const fresh = (map.get(key) ?? []).filter((ts) => ts > cutoff);
    if (fresh.length >= max) {
      const oldest = fresh[0] ?? now;
      const retryAfterSec = Math.max(1, Math.ceil((oldest + windowMs - now) / 1000));
      return { allowed: false as const, retryAfterSec };
    }
    fresh.push(now);
    map.set(key, fresh);
    return { allowed: true as const, remaining: max - fresh.length };
  };

  return (req: Request, res: Response, next: NextFunction): void => {
    const now = Date.now();
    pruneMap(ipBuckets, now);
    pruneMap(emailBuckets, now);

    const ipKey = (req.ip || req.socket?.remoteAddress || 'local').trim() || 'local';
    const ipResult = checkBucket(ipBuckets, ipKey, maxAttemptsPerIp, now);
    if (!ipResult.allowed) {
      res.setHeader('Retry-After', String(ipResult.retryAfterSec));
      res.status(429).json({
        ok: false,
        error: `Too many login attempts. Please retry after ${ipResult.retryAfterSec}s.`,
      });
      return;
    }

    const body = req.body as Record<string, unknown> | undefined;
    const rawEmail = typeof body?.email === 'string' ? normalizeEmail(body.email) : '';
    if (rawEmail) {
      const emailResult = checkBucket(emailBuckets, rawEmail.slice(0, 254), maxAttemptsPerEmail, now);
      if (!emailResult.allowed) {
        res.setHeader('Retry-After', String(emailResult.retryAfterSec));
        res.status(429).json({
          ok: false,
          error: `Too many login attempts. Please retry after ${emailResult.retryAfterSec}s.`,
        });
        return;
      }
    }

    if (activeCount >= maxConcurrent) {
      res.setHeader('Retry-After', '2');
      res.status(429).json({
        ok: false,
        error: 'Login service is temporarily busy. Please retry shortly.',
      });
      return;
    }

    activeCount += 1;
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

async function recordAuthAudit(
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
      sourceContext: 'auth-api',
      details: entry.details,
    });
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    console.warn(`[Querytel Sentinel Auth Audit] Failed to record audit log: ${msg.slice(0, 160)}`);
  }
}

export function createAuthRouter(
  store: ISentinelDataStore,
  options?: AuthRouterOptions,
): Router {
  const router = express.Router();
  const cookieConfig = options?.cookieConfig ?? resolveSessionCookieConfig();
  const loginRateLimiter = createLoginRateLimiter(options?.loginLimiter);
  const nowFn = options?.now ?? (() => new Date());
  const optionalSession = attachOptionalSession(store, {
    cookieName: cookieConfig.cookieName,
    now: nowFn,
  });

  // Never allow caching of authentication or session state responses.
  router.use((_req: Request, res: Response, next: NextFunction) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Pragma', 'no-cache');
    next();
  });

  // POST /api/v1/auth/login
  // Origin validation MUST run before rate limiting so rejected cross-origin
  // requests cannot consume a victim email's login rate-limit capacity.
  router.post(
    '/login',
    (req: Request, res: Response, next: NextFunction) => {
      if (!isAllowedRequestOrigin(req, options?.appUrl)) {
        void recordAuthAudit(store, {
          actorAnalystId: 'unauthenticated',
          actorName: 'Unauthenticated',
          action: 'auth.login.failed',
          resourceId: 'login',
          outcome: 'denied',
          details: 'Cross-origin login request rejected before authentication.',
        });
        res.status(403).json({ ok: false, error: 'Cross-origin login request rejected.' });
        return;
      }
      next();
    },
    loginRateLimiter,
    async (req: Request, res: Response, next: NextFunction) => {
      try {

        const body = req.body as Record<string, unknown> | undefined;
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          res.status(400).json({ ok: false, error: 'Request body must be a JSON object.' });
          return;
        }

        const rawEmail = typeof body.email === 'string' ? body.email : '';
        const rawPassword = typeof body.password === 'string' ? body.password : '';
        const emailNormalized = normalizeEmail(rawEmail);

        if (
          !emailNormalized ||
          !validateEmailFormat(emailNormalized) ||
          !rawPassword ||
          rawPassword.length > MAX_PASSWORD_LENGTH
        ) {
          await verifyDummyPassword(rawPassword);
          await recordAuthAudit(store, {
            actorAnalystId: 'unauthenticated',
            actorName: 'Unauthenticated',
            action: 'auth.login.failed',
            resourceId: 'login',
            outcome: 'denied',
            details: 'Login rejected due to invalid credentials payload.',
          });
          res.status(401).json({ ok: false, error: GENERIC_LOGIN_ERROR });
          return;
        }

        const credential = await store.auth.findCredentialByEmail(emailNormalized);
        if (!credential || !credential.isActive) {
          // Equalize timing regardless of whether the account exists or is inactive.
          await verifyDummyPassword(rawPassword);
          await recordAuthAudit(store, {
            actorAnalystId: credential?.analystId ?? 'unauthenticated',
            actorName: 'Unauthenticated',
            action: 'auth.login.failed',
            resourceId: credential?.analystId ?? 'login',
            outcome: 'denied',
            details: credential
              ? 'Login rejected for inactive account.'
              : 'Login rejected for unknown credentials.',
          });
          res.status(401).json({ ok: false, error: GENERIC_LOGIN_ERROR });
          return;
        }

        const passwordValid = await verifyPassword(rawPassword, credential.passwordHash);
        if (!passwordValid) {
          await recordAuthAudit(store, {
            actorAnalystId: credential.analystId,
            actorName: 'Unauthenticated',
            action: 'auth.login.failed',
            resourceId: credential.analystId,
            outcome: 'denied',
            details: 'Login rejected due to invalid credentials.',
          });
          res.status(401).json({ ok: false, error: GENERIC_LOGIN_ERROR });
          return;
        }

        const analysts = await store.analysts.findAll();
        const analyst = analysts.find((a) => a.id === credential.analystId);
        if (!analyst || !isKnownSocRole(analyst.role)) {
          await recordAuthAudit(store, {
            actorAnalystId: credential.analystId,
            actorName: 'Unauthenticated',
            action: 'auth.login.failed',
            resourceId: credential.analystId,
            outcome: 'denied',
            details: 'Login rejected due to missing analyst record or unrecognized role.',
          });
          res.status(401).json({ ok: false, error: GENERIC_LOGIN_ERROR });
          return;
        }

        const now = nowFn();
        const expiresAt = new Date(now.getTime() + cookieConfig.ttlSeconds * 1000);
        const rawToken = generateSessionToken();
        const tokenHash = hashSessionToken(rawToken);
        const userAgentSummary = summarizeUserAgent(req.get('user-agent'));

        await store.auth.createSession({
          tokenHash,
          analystId: analyst.id,
          createdAt: now.toISOString(),
          expiresAt: expiresAt.toISOString(),
          lastSeenAt: now.toISOString(),
          userAgentSummary,
        });

        setSessionCookie(res, rawToken, expiresAt, cookieConfig);

        await recordAuthAudit(store, {
          actorAnalystId: analyst.id,
          actorName: analyst.name,
          action: 'auth.login.succeeded',
          resourceId: tokenHash.slice(0, 12),
          outcome: 'success',
          details: `Authenticated session created for analyst ${analyst.id} (role=${analyst.role}).`,
        });

        res.status(200).json({
          ok: true,
          data: {
            authenticated: true,
            analyst,
            permissions: getPermissionsForRole(analyst.role),
            session: {
              expiresAt: expiresAt.toISOString(),
            },
          },
        });
      } catch (err) {
        next(err);
      }
    },
  );

  // POST /api/v1/auth/logout
  router.post(
    '/logout',
    async (req: Request, res: Response, next: NextFunction) => {
      try {
        if (!isAllowedRequestOrigin(req, options?.appUrl)) {
          res.status(403).json({ ok: false, error: 'Cross-origin logout request rejected.' });
          return;
        }

        const rawToken = readSessionTokenFromRequest(req, cookieConfig.cookieName);
        if (rawToken) {
          const tokenHash = hashSessionToken(rawToken);
          const nowIso = nowFn().toISOString();
          const active = await store.auth.findActiveSessionByTokenHash(tokenHash, nowIso);
          await store.auth.revokeSession(tokenHash, nowIso);

          if (active) {
            await recordAuthAudit(store, {
              actorAnalystId: active.analyst.id,
              actorName: active.analyst.name,
              action: 'auth.logout.succeeded',
              resourceId: tokenHash.slice(0, 12),
              outcome: 'success',
              details: `Session revoked for analyst ${active.analyst.id}.`,
            });
          }
        }

        clearSessionCookie(res, cookieConfig);
        res.status(200).json({
          ok: true,
          data: {
            loggedOut: true,
          },
        });
      } catch (err) {
        next(err);
      }
    },
  );

  // GET /api/v1/auth/me
  router.get(
    '/me',
    optionalSession,
    (req: Request, res: Response) => {
      if (!req.authAnalyst || !req.authSession) {
        res.status(200).json({
          ok: true,
          data: {
            authenticated: false,
            analyst: null,
            permissions: [],
            session: null,
          },
        });
        return;
      }

      res.status(200).json({
        ok: true,
        data: {
          authenticated: true,
          analyst: req.authAnalyst,
          permissions: getPermissionsForRole(req.authAnalyst.role),
          session: {
            expiresAt: req.authSession.expiresAt,
          },
        },
      });
    },
  );

  return router;
}
