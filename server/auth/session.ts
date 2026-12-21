import crypto from 'node:crypto';
import type { Request, Response } from 'express';

export const SESSION_COOKIE_NAME = 'sentinel_session';
export const DEFAULT_SESSION_TTL_SECONDS = 12 * 60 * 60; // 12 hours
export const MIN_SESSION_TTL_SECONDS = 5 * 60; // 5 minutes
export const MAX_SESSION_TTL_SECONDS = 7 * 24 * 60 * 60; // 7 days
export const DEFAULT_ACTIVITY_REFRESH_INTERVAL_MS = 5 * 60 * 1000; // 5 minutes
export const SESSION_TOKEN_BYTES = 32; // 256 bits of entropy

export interface SessionCookieConfig {
  cookieName: string;
  secure: boolean;
  sameSite: 'Lax';
  path: '/';
  httpOnly: true;
  ttlSeconds: number;
}

/**
 * Resolves deliberately hardened session cookie attributes for production HTTPS.
 *
 * - Always HttpOnly, SameSite=Lax, Path=/, host-only (no Domain attribute).
 * - Always Secure in production; refuses `AUTH_COOKIE_SECURE=false` when
 *   NODE_ENV === 'production'.
 * - Never weakens cookies to SameSite=None to accommodate cross-site iframes.
 */
export function resolveSessionCookieConfig(
  env: Record<string, string | undefined> = process.env,
): SessionCookieConfig {
  const isProduction = env.NODE_ENV === 'production';
  const rawSecure = env.AUTH_COOKIE_SECURE?.trim().toLowerCase();

  if (isProduction && rawSecure === 'false') {
    throw new Error(
      'Refusing to disable Secure flag on authentication cookies when NODE_ENV=production.',
    );
  }

  const secure = isProduction ? true : rawSecure === 'true';

  const rawTtl = env.AUTH_SESSION_TTL_SECONDS?.trim();
  let ttlSeconds = DEFAULT_SESSION_TTL_SECONDS;
  if (rawTtl) {
    const parsed = Number.parseInt(rawTtl, 10);
    if (
      !Number.isSafeInteger(parsed) ||
      parsed < MIN_SESSION_TTL_SECONDS ||
      parsed > MAX_SESSION_TTL_SECONDS
    ) {
      throw new Error(
        `Invalid AUTH_SESSION_TTL_SECONDS "${rawTtl}". Expected integer between ${MIN_SESSION_TTL_SECONDS} and ${MAX_SESSION_TTL_SECONDS}.`,
      );
    }
    ttlSeconds = parsed;
  }

  return {
    cookieName: SESSION_COOKIE_NAME,
    secure,
    sameSite: 'Lax',
    path: '/',
    httpOnly: true,
    ttlSeconds,
  };
}

export function generateSessionToken(): string {
  return crypto.randomBytes(SESSION_TOKEN_BYTES).toString('base64url');
}

export function hashSessionToken(rawToken: string): string {
  return crypto.createHash('sha256').update(rawToken, 'utf8').digest('hex');
}

/**
 * Parses a raw Cookie header into a map without introducing extra dependencies.
 */
export function parseCookieHeader(headerValue: string | undefined): Record<string, string> {
  const cookies: Record<string, string> = {};
  if (!headerValue || typeof headerValue !== 'string') {
    return cookies;
  }
  const pairs = headerValue.split(';');
  for (const pair of pairs) {
    const eqIdx = pair.indexOf('=');
    if (eqIdx <= 0) continue;
    const rawName = pair.slice(0, eqIdx).trim();
    const rawVal = pair.slice(eqIdx + 1).trim();
    if (!rawName || Object.prototype.hasOwnProperty.call(cookies, rawName)) {
      continue;
    }
    try {
      cookies[rawName] = decodeURIComponent(rawVal);
    } catch {
      cookies[rawName] = rawVal;
    }
  }
  return cookies;
}

export function readSessionTokenFromRequest(
  req: Request,
  cookieName = SESSION_COOKIE_NAME,
): string | null {
  const cookies = parseCookieHeader(req.headers.cookie);
  const raw = cookies[cookieName];
  if (!raw || raw.length < 32 || raw.length > 256) {
    return null;
  }
  // Reject unexpected characters (base64url only).
  if (!/^[A-Za-z0-9_-]+$/.test(raw)) {
    return null;
  }
  return raw;
}

function serializeCookie(
  name: string,
  value: string,
  options: {
    httpOnly: true;
    secure: boolean;
    sameSite: 'Lax';
    path: '/';
    maxAgeSeconds: number;
    expires: Date;
  },
): string {
  const parts = [
    `${name}=${encodeURIComponent(value)}`,
    `Path=${options.path}`,
    `Max-Age=${Math.max(0, Math.floor(options.maxAgeSeconds))}`,
    `Expires=${options.expires.toUTCString()}`,
    'HttpOnly',
    `SameSite=${options.sameSite}`,
  ];
  if (options.secure) {
    parts.push('Secure');
  }
  return parts.join('; ');
}

export function setSessionCookie(
  res: Response,
  rawToken: string,
  expiresAt: Date,
  config: SessionCookieConfig,
): void {
  const maxAgeSeconds = Math.max(0, Math.floor((expiresAt.getTime() - Date.now()) / 1000));
  const cookieHeader = serializeCookie(config.cookieName, rawToken, {
    httpOnly: config.httpOnly,
    secure: config.secure,
    sameSite: config.sameSite,
    path: config.path,
    maxAgeSeconds,
    expires: expiresAt,
  });
  res.append('Set-Cookie', cookieHeader);
}

export function clearSessionCookie(res: Response, config: SessionCookieConfig): void {
  const cookieHeader = serializeCookie(config.cookieName, '', {
    httpOnly: config.httpOnly,
    secure: config.secure,
    sameSite: config.sameSite,
    path: config.path,
    maxAgeSeconds: 0,
    expires: new Date(0),
  });
  res.append('Set-Cookie', cookieHeader);
}

/**
 * Normalizes and truncates User-Agent strictly for audit/session listing context.
 * Strips control characters and caps length to match DB CHECK (<= 200 chars).
 */
export function summarizeUserAgent(rawUserAgent: string | undefined): string | null {
  if (!rawUserAgent || typeof rawUserAgent !== 'string') {
    return null;
  }
  const cleaned = rawUserAgent.replace(/[\u0000-\u001F\u007F]+/g, ' ').trim();
  if (!cleaned) {
    return null;
  }
  return cleaned.slice(0, 160);
}
