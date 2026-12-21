import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import fs from 'node:fs';
import http from 'node:http';
import path from 'node:path';
import express from 'express';
import type { QueryResult, QueryResultRow } from 'pg';
import type { Analyst } from '../../src/shared/types/security.ts';
import { parseProvisionArgs } from '../db/cliCreateAuthAccount.ts';
import { DEFAULT_MIGRATIONS_DIR, loadMigrationFiles } from '../db/migrator.ts';
import type { SqlQueryExecutor } from '../db/client.ts';
import { PostgresAuthRepository } from '../repositories/postgres/PostgresAuthRepository.ts';
import { SimulatedSentinelRepository } from '../repositories/simulated/SimulatedSentinelRepository.ts';
import { createAuthRouter } from '../routes/authRoutes.ts';
import {
  attachOptionalSession,
  requireAuth,
  requirePermission,
  requireRole,
} from './middleware.ts';
import {
  DEFAULT_SCRYPT_PARAMS,
  hashPassword,
  MAX_PASSWORD_LENGTH,
  MIN_PASSWORD_LENGTH,
  normalizeEmail,
  parsePasswordHash,
  passwordHashNeedsRehash,
  validatePasswordForProvisioning,
  verifyDummyPassword,
  verifyPassword,
} from './password.ts';
import {
  hasAnyAllowedRole,
  hasPermission,
  isKnownSocRole,
  type SocRole,
} from './roles.ts';
import {
  generateSessionToken,
  hashSessionToken,
  resolveSessionCookieConfig,
  SESSION_COOKIE_NAME,
  summarizeUserAgent,
} from './session.ts';

type TestFn = () => Promise<void> | void;
const tests: Array<{ name: string; fn: TestFn }> = [];

function registerTest(name: string, fn: TestFn): void {
  tests.push({ name, fn });
}

function makeQueryResult<T extends QueryResultRow>(rows: T[], rowCount?: number): QueryResult<T> {
  return {
    command: 'SELECT',
    rowCount: rowCount ?? rows.length,
    oid: 0,
    fields: [],
    rows,
  };
}

function stripSqlComments(sql: string): string {
  return sql.replace(/--[^\n]*/g, '').replace(/\/\*[\s\S]*?\*\//g, '');
}

async function withServer(
  app: express.Express,
  fn: (baseUrl: string) => Promise<void>,
): Promise<void> {
  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', () => resolve()));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;
  try {
    await fn(baseUrl);
  } finally {
    await new Promise<void>((resolve, reject) =>
      server.close((err) => (err ? reject(err) : resolve())),
    );
  }
}

function extractCookieValue(setCookies: string[], cookieName: string): string | null {
  for (const header of setCookies) {
    const first = header.split(';')[0] ?? '';
    const idx = first.indexOf('=');
    if (idx <= 0) continue;
    const name = first.slice(0, idx).trim();
    if (name === cookieName) {
      return decodeURIComponent(first.slice(idx + 1).trim());
    }
  }
  return null;
}

registerTest('1. Password hashing uses versioned scrypt, unique salts, and constant-time verify', async () => {
  const sample = 'Correct-Horse-Battery-Staple-99!';
  const hashA = await hashPassword(sample);
  const hashB = await hashPassword(sample);

  assert.notEqual(hashA, hashB, 'Same password must produce distinct salted hashes');
  assert.equal(hashA.includes(sample), false, 'Plaintext password must never appear in hash');
  assert.match(
    hashA,
    /^scrypt\$v1\$N=16384\$r=8\$p=1\$dkLen=64\$[a-f0-9]{32}\$[a-f0-9]{128}$/,
  );

  const parsed = parsePasswordHash(hashA);
  assert.ok(parsed);
  assert.equal(parsed.N, DEFAULT_SCRYPT_PARAMS.N);
  assert.equal(parsed.r, DEFAULT_SCRYPT_PARAMS.r);
  assert.equal(parsed.p, DEFAULT_SCRYPT_PARAMS.p);
  assert.equal(parsed.dkLen, DEFAULT_SCRYPT_PARAMS.dkLen);
  assert.equal(parsed.salt.length, 16);
  assert.equal(parsed.hash.length, 64);

  assert.equal(await verifyPassword(sample, hashA), true);
  assert.equal(await verifyPassword(sample, hashB), true);
  assert.equal(await verifyPassword('Wrong-Password-Attempt-123!', hashA), false);
  assert.equal(await verifyPassword('', hashA), false);
  assert.equal(await verifyPassword(sample, 'not-a-valid-hash'), false);
  assert.equal(await verifyPassword(sample, 'scrypt$v99$N=16384$r=8$p=1$dkLen=64$' + 'a'.repeat(32) + '$' + 'b'.repeat(128)), false);
  // Excessively large N parameter must be rejected before scrypt executes
  assert.equal(parsePasswordHash('scrypt$v1$N=1048576$r=8$p=1$dkLen=64$' + 'a'.repeat(32) + '$' + 'b'.repeat(128)), null);

  assert.equal(passwordHashNeedsRehash(hashA), false);
  assert.equal(
    passwordHashNeedsRehash(hashA, { ...DEFAULT_SCRYPT_PARAMS, N: 32768 }),
    true,
  );
  assert.equal(passwordHashNeedsRehash('corrupt'), true);

  assert.equal(validatePasswordForProvisioning('short'), `Password must be at least ${MIN_PASSWORD_LENGTH} characters long.`);
  assert.equal(validatePasswordForProvisioning('x'.repeat(MAX_PASSWORD_LENGTH + 1)), `Password must not exceed ${MAX_PASSWORD_LENGTH} characters.`);
  assert.equal(validatePasswordForProvisioning('a-valid-long-passphrase'), null);

  // Timing-equalization helper completes cleanly
  await verifyDummyPassword('non-existent-attempt');
});

registerTest('2. Session token generation and hardened cookie config enforce production HTTPS security', () => {
  const tokens = new Set<string>();
  for (let i = 0; i < 20; i += 1) {
    const t = generateSessionToken();
    assert.match(t, /^[A-Za-z0-9_-]{43}$/, '32 random bytes base64url encoded should be 43 chars');
    tokens.add(t);
  }
  assert.equal(tokens.size, 20, 'Generated session tokens must be unique');

  const first = Array.from(tokens)[0];
  const digest = hashSessionToken(first);
  assert.match(digest, /^[a-f0-9]{64}$/);
  assert.notEqual(digest, first);

  const prodConfig = resolveSessionCookieConfig({ NODE_ENV: 'production' });
  assert.equal(prodConfig.httpOnly, true);
  assert.equal(prodConfig.sameSite, 'Lax');
  assert.equal(prodConfig.path, '/');
  assert.equal(prodConfig.secure, true);

  assert.throws(
    () => resolveSessionCookieConfig({ NODE_ENV: 'production', AUTH_COOKIE_SECURE: 'false' }),
    /Refusing to disable Secure flag/,
  );

  assert.throws(
    () => resolveSessionCookieConfig({ NODE_ENV: 'development', AUTH_SESSION_TTL_SECONDS: '30' }),
    /Invalid AUTH_SESSION_TTL_SECONDS/,
  );

  const devConfig = resolveSessionCookieConfig({ NODE_ENV: 'development' });
  assert.equal(devConfig.secure, false);
  assert.equal(devConfig.sameSite, 'Lax');
  assert.equal(devConfig.httpOnly, true);

  assert.equal(summarizeUserAgent('Mozilla/5.0\r\nEvil: Header'), 'Mozilla/5.0 Evil: Header');
  assert.equal((summarizeUserAgent('A'.repeat(300)) ?? '').length, 160);
  assert.equal(summarizeUserAgent('   '), null);
});

registerTest('3. Login, /me, logout, hashed-only storage, expiry, inactive account, and generic errors', async () => {
  const store = new SimulatedSentinelRepository();
  const analysts = await store.analysts.findAll();
  const activeAnalyst = analysts.find((a) => a.id === 'analyst-elena-vance');
  const inactiveAnalyst = analysts.find((a) => a.id !== 'analyst-elena-vance');
  assert.ok(activeAnalyst && inactiveAnalyst);

  const validPass = 'Sentinel-Strong-Passphrase-42!';
  const activeHash = await hashPassword(validPass);
  const inactiveHash = await hashPassword('Another-Strong-Passphrase-99!');

  await store.auth.createCredential({
    analystId: activeAnalyst.id,
    emailNormalized: normalizeEmail('Elena.Vance@Example.Org'),
    passwordHash: activeHash,
    isActive: true,
  });
  await store.auth.createCredential({
    analystId: inactiveAnalyst.id,
    emailNormalized: 'disabled.user@example.org',
    passwordHash: inactiveHash,
    isActive: false,
  });

  let currentTime = new Date('2026-04-15T12:00:00.000Z');
  const app = express();
  app.use(express.json());
  app.use(
    '/api/v1/auth',
    createAuthRouter(store, {
      cookieConfig: resolveSessionCookieConfig({
        NODE_ENV: 'development',
        AUTH_SESSION_TTL_SECONDS: '3600',
      }),
      loginLimiter: {
        windowMs: 60_000,
        maxAttemptsPerIp: 50,
        maxAttemptsPerEmail: 20,
      },
      now: () => currentTime,
    }),
  );

  await withServer(app, async (baseUrl) => {
    // Unauthenticated /me returns clean false state with no-store
    const unauthMe = await fetch(`${baseUrl}/api/v1/auth/me`);
    assert.equal(unauthMe.status, 200);
    assert.equal(unauthMe.headers.get('cache-control'), 'no-store');
    const unauthBody = (await unauthMe.json()) as { ok: boolean; data: { authenticated: boolean; analyst: null } };
    assert.equal(unauthBody.ok, true);
    assert.equal(unauthBody.data.authenticated, false);
    assert.equal(unauthBody.data.analyst, null);

    // Wrong password, unknown email, and inactive account all share identical generic error
    const failCases = [
      { email: 'elena.vance@example.org', password: 'wrong-password-attempt' },
      { email: 'nobody@example.org', password: 'wrong-password-attempt' },
      { email: 'disabled.user@example.org', password: 'Another-Strong-Passphrase-99!' },
    ];
    for (const creds of failCases) {
      const res = await fetch(`${baseUrl}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json' },
        body: JSON.stringify(creds),
      });
      assert.equal(res.status, 401);
      assert.equal(res.headers.get('set-cookie'), null);
      const body = (await res.json()) as { ok: boolean; error: string };
      assert.equal(body.ok, false);
      assert.equal(body.error, 'Invalid email or password.');
    }

    // Successful login (case-insensitive trimmed email)
    const loginRes = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'user-agent': 'SentinelTestSuite/1.0',
      },
      body: JSON.stringify({ email: '  ELENA.VANCE@example.org ', password: validPass }),
    });
    assert.equal(loginRes.status, 200);
    assert.equal(loginRes.headers.get('cache-control'), 'no-store');
    const setCookies = loginRes.headers.getSetCookie();
    assert.equal(setCookies.length, 1);
    assert.match(setCookies[0], /HttpOnly/i);
    assert.match(setCookies[0], /SameSite=Lax/i);
    assert.match(setCookies[0], /Path=\//i);
    assert.equal(/SameSite=None/i.test(setCookies[0]), false);

    const rawToken = extractCookieValue(setCookies, SESSION_COOKIE_NAME);
    assert.ok(rawToken && rawToken.length >= 32);

    const loginText = await loginRes.text();
    assert.equal(loginText.includes(validPass), false);
    assert.equal(loginText.includes(activeHash), false);
    assert.equal(loginText.includes(rawToken), false);

    // Repository stores ONLY SHA-256 hash, never raw token
    const tokenHash = hashSessionToken(rawToken);
    assert.equal(await store.auth.findActiveSessionByTokenHash(rawToken, currentTime.toISOString()), null);
    const stored = await store.auth.findActiveSessionByTokenHash(tokenHash, currentTime.toISOString());
    assert.ok(stored);
    assert.equal(stored.session.tokenHash, tokenHash);
    assert.equal(stored.analyst.id, activeAnalyst.id);

    // /me succeeds with session cookie
    const authMe = await fetch(`${baseUrl}/api/v1/auth/me`, {
      headers: { cookie: `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}` },
    });
    assert.equal(authMe.status, 200);
    const authMeBody = (await authMe.json()) as { ok: boolean; data: { authenticated: boolean; analyst: Analyst } };
    assert.equal(authMeBody.data.authenticated, true);
    assert.equal(authMeBody.data.analyst.id, activeAnalyst.id);
    assert.equal(authMeBody.data.analyst.role, activeAnalyst.role);

    // Activity touch updates lastSeenAt when interval elapses
    currentTime = new Date('2026-04-15T12:10:00.000Z');
    await fetch(`${baseUrl}/api/v1/auth/me`, {
      headers: { cookie: `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}` },
    });
    // Allow fire-and-forget touch microtask to complete
    await new Promise((r) => setTimeout(r, 15));
    const afterTouch = await store.auth.findActiveSessionByTokenHash(tokenHash, currentTime.toISOString());
    assert.equal(afterTouch?.session.lastSeenAt, currentTime.toISOString());

    // Expired session is rejected
    const expiredTime = new Date('2026-04-15T13:00:01.000Z');
    assert.equal(
      await store.auth.findActiveSessionByTokenHash(tokenHash, expiredTime.toISOString()),
      null,
    );

    // Logout softly revokes session and clears cookie
    const logoutRes = await fetch(`${baseUrl}/api/v1/auth/logout`, {
      method: 'POST',
      headers: { cookie: `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}` },
    });
    assert.equal(logoutRes.status, 200);
    const clearedCookies = logoutRes.headers.getSetCookie();
    assert.ok(clearedCookies.some((c) => c.includes('Max-Age=0')));

    // Reusing revoked token fails immediately
    assert.equal(
      await store.auth.findActiveSessionByTokenHash(tokenHash, currentTime.toISOString()),
      null,
    );
    const revokedMe = await fetch(`${baseUrl}/api/v1/auth/me`, {
      headers: { cookie: `${SESSION_COOKIE_NAME}=${encodeURIComponent(rawToken)}` },
    });
    const revokedBody = (await revokedMe.json()) as { data: { authenticated: boolean } };
    assert.equal(revokedBody.data.authenticated, false);

    // Audit logs never contain plaintext password or password hash or raw session token
    const auditLogs = await store.auditLogs.findAll();
    const auditSerialized = JSON.stringify(auditLogs);
    assert.equal(auditSerialized.includes(validPass), false);
    assert.equal(auditSerialized.includes(activeHash), false);
    assert.equal(auditSerialized.includes(rawToken), false);
  });
});

registerTest('4. Login rate limiting enforces both email and IP caps and rejects cross-origin requests', async () => {
  const store = new SimulatedSentinelRepository();
  const app = express();
  app.use(express.json());
  app.use(
    '/api/v1/auth',
    createAuthRouter(store, {
      appUrl: 'https://sentinel.example.org',
      cookieConfig: resolveSessionCookieConfig({ NODE_ENV: 'development' }),
      loginLimiter: {
        windowMs: 60_000,
        maxAttemptsPerEmail: 2,
        maxAttemptsPerIp: 4,
      },
    }),
  );

  await withServer(app, async (baseUrl) => {
    // Cross-origin login rejected with 403
    const crossOriginLogin = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://evil.example.net',
      },
      body: JSON.stringify({ email: 'alice@example.org', password: 'wrong-password-123' }),
    });
    assert.equal(crossOriginLogin.status, 403);

    // Cross-origin logout rejected with 403
    const crossOriginLogout = await fetch(`${baseUrl}/api/v1/auth/logout`, {
      method: 'POST',
      headers: { origin: 'https://evil.example.net' },
    });
    assert.equal(crossOriginLogout.status, 403);

    // Email rate limit triggers on 3rd attempt (cross-origin login above must NOT consume IP quota)
    const emailAttempt1 = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'Target@Example.org', password: 'wrong-password-123' }),
    });
    assert.equal(emailAttempt1.status, 401);

    const emailAttempt2 = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'target@example.org', password: 'wrong-password-123' }),
    });
    assert.equal(emailAttempt2.status, 401);

    const emailAttempt3 = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'TARGET@example.org', password: 'wrong-password-123' }),
    });
    assert.equal(emailAttempt3.status, 429);
    assert.ok(emailAttempt3.headers.get('retry-after'));

    // 4th legitimate attempt (different email) still allowed since cross-origin did not consume IP #1
    const otherEmailAllowed = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'other@example.org', password: 'wrong-password-123' }),
    });
    assert.equal(otherEmailAllowed.status, 401);

    // 5th legitimate attempt triggers IP cap (maxAttemptsPerIp: 4)
    const ipLimited = await fetch(`${baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: { 'content-type': 'application/json' },
      body: JSON.stringify({ email: 'third@example.org', password: 'wrong-password-123' }),
    });
    assert.equal(ipLimited.status, 429);
    assert.ok(ipLimited.headers.get('retry-after'));
  });
});

registerTest('5. Role mapping and middleware enforce default-deny and ignore client identity spoofing', async () => {
  // Default-deny role helpers
  assert.equal(isKnownSocRole('soc_lead'), true);
  assert.equal(isKnownSocRole('tier1_analyst'), true);
  assert.equal(isKnownSocRole('superadmin'), false);
  assert.equal(isKnownSocRole(''), false);
  assert.equal(isKnownSocRole(undefined), false);

  assert.equal(hasPermission('soc_lead', 'detection_rules:admin'), true);
  assert.equal(hasPermission('tier1_analyst', 'detection_rules:admin'), false);
  assert.equal(hasPermission('unknown_role', 'workspace:read'), false);
  assert.equal(hasAnyAllowedRole('unknown_role', ['soc_lead', 'tier1_analyst']), false);

  const store = new SimulatedSentinelRepository();
  const analysts = await store.analysts.findAll();
  const tier1Analyst = analysts.find((a) => a.role === 'tier1_analyst') ?? analysts[0];
  assert.ok(tier1Analyst);

  // Override role temporarily via unknown role test using a custom store wrapper
  const unknownToken = generateSessionToken();
  const validToken = generateSessionToken();
  const now = new Date('2026-04-15T12:00:00.000Z');
  const expires = new Date('2026-04-15T18:00:00.000Z');

  await store.auth.createCredential({
    analystId: tier1Analyst.id,
    emailNormalized: 'responder@example.org',
    passwordHash: await hashPassword('Responder-Passphrase-77!'),
    isActive: true,
  });
  await store.auth.createSession({
    tokenHash: hashSessionToken(validToken),
    analystId: tier1Analyst.id,
    createdAt: now.toISOString(),
    expiresAt: expires.toISOString(),
    lastSeenAt: now.toISOString(),
    userAgentSummary: null,
  });

  // Wrap findActiveSessionByTokenHash so unknownToken returns an unrecognized role
  const originalLookup = store.auth.findActiveSessionByTokenHash.bind(store.auth);
  store.auth.findActiveSessionByTokenHash = async (tokenHash: string, nowIso: string) => {
    if (tokenHash === hashSessionToken(unknownToken)) {
      return {
        session: {
          tokenHash,
          analystId: 'analyst-unknown',
          createdAt: now.toISOString(),
          expiresAt: expires.toISOString(),
          lastSeenAt: now.toISOString(),
          revokedAt: null,
          userAgentSummary: null,
        },
        analyst: {
          ...tier1Analyst,
          id: 'analyst-unknown',
          role: 'bogus_role' as SocRole,
        },
        accountActive: true,
      };
    }
    return originalLookup(tokenHash, nowIso);
  };

  const app = express();
  app.use(express.json());
  app.use(attachOptionalSession(store, { now: () => now }));
  app.post('/protected', requireAuth(store, { now: () => now }), (req, res) => {
    res.json({ ok: true, analystId: req.authAnalyst?.id, role: req.authAnalyst?.role });
  });
  app.get(
    '/lead-only',
    requireRole(store, ['soc_lead'], { now: () => now }),
    (_req, res) => res.json({ ok: true }),
  );
  app.get(
    '/admin-perm',
    requirePermission(store, 'detection_rules:admin', { now: () => now }),
    (_req, res) => res.json({ ok: true }),
  );

  await withServer(app, async (baseUrl) => {
    // Spoofed body/headers must NEVER authenticate
    const spoofed = await fetch(`${baseUrl}/protected`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        'x-analyst-id': 'analyst-elena-vance',
        'x-analyst-role': 'soc_lead',
      },
      body: JSON.stringify({ analystId: 'analyst-elena-vance', role: 'soc_lead' }),
    });
    assert.equal(spoofed.status, 401);

    // Unknown role rejected even when session exists
    const unknownRes = await fetch(`${baseUrl}/protected`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        cookie: `${SESSION_COOKIE_NAME}=${encodeURIComponent(unknownToken)}`,
      },
      body: '{}',
    });
    assert.equal(unknownRes.status, 401);

    // Valid session succeeds with server-resolved identity (ignoring body claim)
    const okRes = await fetch(`${baseUrl}/protected`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        cookie: `${SESSION_COOKIE_NAME}=${encodeURIComponent(validToken)}`,
      },
      body: JSON.stringify({ analystId: 'spoofed-id', role: 'soc_lead' }),
    });
    assert.equal(okRes.status, 200);
    const okBody = (await okRes.json()) as { analystId: string; role: string };
    assert.equal(okBody.analystId, tier1Analyst.id);
    assert.equal(okBody.role, tier1Analyst.role);

    // Role & permission checks deny tier1 analyst on soc_lead-only endpoints
    if (tier1Analyst.role !== 'soc_lead') {
      const deniedRole = await fetch(`${baseUrl}/lead-only`, {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${encodeURIComponent(validToken)}` },
      });
      assert.equal(deniedRole.status, 403);

      const deniedPerm = await fetch(`${baseUrl}/admin-perm`, {
        headers: { cookie: `${SESSION_COOKIE_NAME}=${encodeURIComponent(validToken)}` },
      });
      assert.equal(deniedPerm.status, 403);
    }
  });
});

registerTest('6. PostgresAuthRepository uses strictly parameterized SQL and active-session join guards', async () => {
  const captured: Array<{ text: string; values: readonly unknown[] }> = [];
  const executor: SqlQueryExecutor = {
    query: async <T extends QueryResultRow = QueryResultRow>(
      text: string,
      values: readonly unknown[] = [],
    ): Promise<QueryResult<T>> => {
      captured.push({ text, values });
      return makeQueryResult<T>([], 0);
    },
  };

  const repo = new PostgresAuthRepository(executor);
  const sampleHash = 'a'.repeat(64);
  const injectedEmail = "admin@example.org'; DROP TABLE auth_credentials; --";

  await repo.findCredentialByEmail(injectedEmail);
  await repo.findActiveSessionByTokenHash(sampleHash, '2026-04-15T12:00:00.000Z');
  await repo.touchSessionActivity(sampleHash, '2026-04-15T12:05:00.000Z');
  await repo.revokeSession(sampleHash, '2026-04-15T12:10:00.000Z');

  assert.equal(captured[0].text.includes('DROP TABLE'), false);
  assert.deepEqual(captured[0].values, [injectedEmail.trim().toLowerCase()]);
  assert.match(captured[0].text, /\$1/);

  assert.match(captured[1].text, /revoked_at IS NULL/i);
  assert.match(captured[1].text, /expires_at > \$2::timestamptz/i);
  assert.match(captured[1].text, /is_active = TRUE/i);
  assert.deepEqual(captured[1].values, [sampleHash, '2026-04-15T12:00:00.000Z']);

  // Soft revocation only (never DELETE)
  for (const call of captured) {
    assert.equal(/\bDELETE\s+FROM\b/i.test(call.text), false);
    assert.equal(/\bTRUNCATE\b/i.test(call.text), false);
  }
});

registerTest('7. Migrations 0005 and 0006 enforce checksum integrity and least-privilege grants', () => {
  const migrations = loadMigrationFiles(DEFAULT_MIGRATIONS_DIR);
  const mig0005 = migrations.find((m) => m.version === '0005');
  const mig0006 = migrations.find((m) => m.version === '0006');
  assert.ok(mig0005 && mig0006);

  const sha0005 = crypto
    .createHash('sha256')
    .update(fs.readFileSync(path.join(DEFAULT_MIGRATIONS_DIR, mig0005.fileName)))
    .digest('hex');
  const sha0006 = crypto
    .createHash('sha256')
    .update(fs.readFileSync(path.join(DEFAULT_MIGRATIONS_DIR, mig0006.fileName)))
    .digest('hex');
  assert.equal(mig0005.checksumSha256, sha0005);
  assert.equal(mig0006.checksumSha256, sha0006);

  const sql0005 = stripSqlComments(mig0005.sql);
  assert.equal(/^\s*(BEGIN|COMMIT|ROLLBACK)\s*;/im.test(sql0005), false);
  assert.match(sql0005, /CREATE TABLE IF NOT EXISTS auth_credentials/i);
  assert.match(sql0005, /CREATE TABLE IF NOT EXISTS auth_sessions/i);
  assert.match(sql0005, /ON DELETE RESTRICT/i);

  const sql0006 = stripSqlComments(mig0006.sql);
  assert.match(sql0006, /GRANT SELECT ON TABLE auth_credentials TO querytel_app/i);
  assert.match(
    sql0006,
    /REVOKE INSERT, UPDATE, DELETE, TRUNCATE ON TABLE auth_credentials FROM PUBLIC, querytel_app/i,
  );
  assert.match(
    sql0006,
    /GRANT SELECT, INSERT, UPDATE ON TABLE auth_sessions TO querytel_app/i,
  );
  assert.match(
    sql0006,
    /REVOKE DELETE, TRUNCATE ON TABLE auth_sessions FROM PUBLIC, querytel_app/i,
  );
  assert.equal(/GRANT[^\n;]*(DELETE|TRUNCATE)[^\n;]*querytel_app/i.test(sql0006), false);
});

registerTest('8. Account provisioning CLI strictly rejects password arguments without echoing secrets', () => {
  const secretValue = 'Never-Echo-This-Secret-99!';
  for (const args of [
    ['--analyst-id', 'analyst-elena-vance', '--email', 'elena@example.org', '--password', secretValue],
    ['--analyst-id', 'analyst-elena-vance', '--email', 'elena@example.org', `--password=${secretValue}`],
    ['--analyst-id', 'analyst-elena-vance', '--email', 'elena@example.org', '-p', secretValue],
    ['--analyst-id', 'analyst-elena-vance', '--email', 'elena@example.org', `--pwd=${secretValue}`],
  ]) {
    assert.throws(
      () => parseProvisionArgs(args),
      (err: unknown) => {
        assert.ok(err instanceof Error);
        assert.equal(err.message.includes(secretValue), false);
        assert.match(err.message, /prohibited/i);
        return true;
      },
    );
  }

  const parsed = parseProvisionArgs([
    '--analyst-id',
    'analyst-elena-vance',
    '--email',
    '  Elena@Example.Org ',
    '--password-stdin',
  ]);
  assert.deepEqual(parsed, {
    analystId: 'analyst-elena-vance',
    emailNormalized: 'elena@example.org',
    isActive: true,
    passwordStdin: true,
  });
});

async function run(): Promise<void> {
  console.log('=== Stage 7.5A Authentication Foundation Tests ===');
  let passed = 0;
  for (const test of tests) {
    try {
      await test.fn();
      passed += 1;
      console.log(`PASS  ${test.name}`);
    } catch (err) {
      console.error(`FAIL  ${test.name}`);
      console.error(err);
      process.exitCode = 1;
    }
  }
  console.log(`=== Results: ${passed}/${tests.length} passed ===`);
}

void run();
