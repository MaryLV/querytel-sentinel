import type { NextFunction, Request, Response } from 'express';

export interface RouteRateLimiterOptions {
  windowMs?: number;
  maxRequestsPerWindow?: number;
  maxConcurrent?: number;
}

export type TrustProxyConfig = boolean | number | string | string[];

const NAMED_TRUST_PROXY_PRESETS = new Set(['loopback', 'linklocal', 'uniquelocal']);

/**
 * Resolves Express `trust proxy` configuration safely from TRUST_PROXY.
 *
 * - Default (unset / empty / "false" / "0"): returns `false` so spoofed
 *   X-Forwarded-For headers are never trusted without explicit topology config.
 * - Bare "true": rejected loudly because blindly trusting every proxy hop
 *   allows clients to spoof arbitrary client IPs and bypass rate limits.
 * - Non-negative integer (e.g. "1"): trusted reverse-proxy hop count.
 * - Named preset(s) or explicit IP/CIDR list (comma-separated).
 */
export function resolveTrustProxySetting(
  rawValue: string | undefined = process.env.TRUST_PROXY,
): TrustProxyConfig {
  const trimmed = rawValue?.trim() ?? '';
  if (!trimmed) {
    return false;
  }

  const lower = trimmed.toLowerCase();
  if (lower === 'false' || lower === '0') {
    return false;
  }

  if (lower === 'true') {
    throw new Error(
      'Refusing to set Express trust proxy to bare "true". Configure TRUST_PROXY with an explicit proxy hop count (e.g., "1" behind a single load balancer) or explicit IP/CIDR/subnet list.',
    );
  }

  if (/^\d+$/.test(trimmed)) {
    const hops = Number.parseInt(trimmed, 10);
    if (!Number.isSafeInteger(hops) || hops < 0 || hops > 10) {
      throw new Error(
        `Invalid TRUST_PROXY hop count "${trimmed}". Expected an integer between 0 and 10.`,
      );
    }
    return hops === 0 ? false : hops;
  }

  const parts = trimmed
    .split(',')
    .map((entry) => entry.trim())
    .filter(Boolean);

  if (parts.length === 0) {
    return false;
  }

  for (const part of parts) {
    const normalized = part.toLowerCase();
    const isPreset = NAMED_TRUST_PROXY_PRESETS.has(normalized);
    const isIpv4OrCidr =
      /^(?:\d{1,3}\.){3}\d{1,3}(?:\/(?:[0-9]|[12][0-9]|3[0-2]))?$/.test(part);
    const isIpv6OrCidr =
      /^[0-9a-fA-F:]+(?:\/(?:[0-9]|[1-9][0-9]|1[01][0-9]|12[0-8]))?$/.test(part) &&
      part.includes(':');
    if (!isPreset && !isIpv4OrCidr && !isIpv6OrCidr) {
      throw new Error(
        `Invalid TRUST_PROXY entry "${part}". Expected a hop count (0-10), loopback/linklocal/uniquelocal, or IP/CIDR address.`,
      );
    }
  }

  return parts.length === 1 ? parts[0] : parts;
}

/**
 * Global baseline HTTP security headers applied before API and static handlers.
 */
export function securityHeadersMiddleware(
  _req: Request,
  res: Response,
  next: NextFunction,
): void {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  next();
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

export function createSlidingWindowGuard(config: {
  label: string;
  windowEnv: string;
  maxRequestsEnv: string;
  maxConcurrentEnv: string;
  defaultWindowMs: number;
  defaultMaxRequests: number;
  defaultMaxConcurrent: number;
  options?: RouteRateLimiterOptions;
}) {
  const windowMs =
    config.options?.windowMs ?? parsePositiveIntEnv(config.windowEnv, config.defaultWindowMs);
  const maxRequestsPerWindow =
    config.options?.maxRequestsPerWindow ??
    parsePositiveIntEnv(config.maxRequestsEnv, config.defaultMaxRequests);
  const maxConcurrent =
    config.options?.maxConcurrent ??
    parsePositiveIntEnv(config.maxConcurrentEnv, config.defaultMaxConcurrent);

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
        error: `${config.label} rate limit exceeded (${maxRequestsPerWindow} requests per ${Math.round(windowMs / 1000)}s). Retry after ${retryAfterSec}s.`,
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
        error: `${config.label} concurrency limit reached (${maxConcurrent} active execution(s)). Please retry shortly.`,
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
