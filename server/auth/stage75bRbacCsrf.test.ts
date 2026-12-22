import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import type { Analyst } from '../../src/shared/types/security.ts';
import { hasAuthPermission } from '../../src/shared/types/auth.ts';
import { SecurityDetectionEngine } from '../detection/detectionEngine.ts';
import { SimulatedSentinelRepository } from '../repositories/simulated/SimulatedSentinelRepository.ts';
import { createAuthRouter } from '../routes/authRoutes.ts';
import { createSandboxRouter } from '../routes/sandboxRoutes.ts';
import { createSentinelRouter } from '../routes/sentinelRoutes.ts';
import { SentinelService, SentinelServiceError } from '../services/sentinelService.ts';
import { hashPassword } from './password.ts';
import { getPermissionsForRole, hasPermission, type SocRole } from './roles.ts';
import {
  generateSessionToken,
  hashSessionToken,
  resolveSessionCookieConfig,
  SESSION_COOKIE_NAME,
} from './session.ts';

type TestFn = () => Promise<void> | void;
const tests: Array<{ name: string; fn: TestFn }> = [];

function registerTest(name: string, fn: TestFn): void {
  tests.push({ name, fn });
}

interface TestEnv {
  baseUrl: string;
  repo: SimulatedSentinelRepository;
  service: SentinelService;
  tokens: {
    socLead: string;
    tier2: string;
    hunter: string;
    tier1: string;
    unknownRole: string;
    expired: string;
  };
  analysts: {
    socLead: Analyst;
    tier2: Analyst;
    hunter: Analyst;
    tier1: Analyst;
  };
  setClock: (date: Date) => void;
  close: () => Promise<void>;
}

function cookieHeader(token: string): string {
  return `${SESSION_COOKIE_NAME}=${encodeURIComponent(token)}`;
}

function extractCookieValue(setCookies: string[], cookieName: string): string | null {
  for (const header of setCookies) {
    const first = header.split(';')[0] ?? '';
    const idx = first.indexOf('=');
    if (idx <= 0) continue;
    if (first.slice(0, idx).trim() === cookieName) {
      return decodeURIComponent(first.slice(idx + 1).trim());
    }
  }
  return null;
}

async function createStage75bTestEnv(options?: {
  appUrl?: string;
  maxAttemptsPerEmail?: number;
  maxAttemptsPerIp?: number;
}): Promise<TestEnv> {
  const repo = new SimulatedSentinelRepository();
  const seededAnalysts = await repo.analysts.findAll();
  const socLead = seededAnalysts.find((a) => a.role === 'soc_lead');
  const tier2 = seededAnalysts.find((a) => a.role === 'tier2_responder');
  const hunter = seededAnalysts.find((a) => a.role === 'threat_hunter');
  assert.ok(socLead && tier2 && hunter);

  const tier1: Analyst = {
    id: 'analyst-tier1-test',
    name: 'Sam TierOne',
    email: 'tier1@querytel-demo.local',
    title: 'Tier 1 SOC Analyst (Test)',
    role: 'tier1_analyst',
    shift: 'North America · Shift C',
    status: 'on_duty',
    avatarUrl: '',
    activeIncidentsCount: 0,
    isDemoProfile: true,
  };

  let currentTime = new Date();
  const expiresIso = new Date(currentTime.getTime() + 8 * 3_600_000).toISOString();
  const pastExpiresIso = new Date(currentTime.getTime() - 60_000).toISOString();

  const passwordHash = await hashPassword('Stage75B-Strong-Passphrase-99!');
  await repo.auth.createCredential({
    analystId: socLead.id,
    emailNormalized: socLead.email.toLowerCase(),
    passwordHash,
    isActive: true,
  });
  await repo.auth.createCredential({
    analystId: tier2.id,
    emailNormalized: tier2.email.toLowerCase(),
    passwordHash,
    isActive: true,
  });
  await repo.auth.createCredential({
    analystId: hunter.id,
    emailNormalized: hunter.email.toLowerCase(),
    passwordHash,
    isActive: true,
  });

  const socLeadToken = generateSessionToken();
  const tier2Token = generateSessionToken();
  const hunterToken = generateSessionToken();
  const tier1Token = generateSessionToken();
  const unknownRoleToken = generateSessionToken();
  const expiredToken = generateSessionToken();

  await repo.auth.createSession({
    tokenHash: hashSessionToken(socLeadToken),
    analystId: socLead.id,
    createdAt: currentTime.toISOString(),
    expiresAt: expiresIso,
    lastSeenAt: currentTime.toISOString(),
    userAgentSummary: 'Stage75BTest/1.0',
  });
  await repo.auth.createSession({
    tokenHash: hashSessionToken(tier2Token),
    analystId: tier2.id,
    createdAt: currentTime.toISOString(),
    expiresAt: expiresIso,
    lastSeenAt: currentTime.toISOString(),
    userAgentSummary: 'Stage75BTest/1.0',
  });
  await repo.auth.createSession({
    tokenHash: hashSessionToken(hunterToken),
    analystId: hunter.id,
    createdAt: currentTime.toISOString(),
    expiresAt: expiresIso,
    lastSeenAt: currentTime.toISOString(),
    userAgentSummary: 'Stage75BTest/1.0',
  });
  await repo.auth.createSession({
    tokenHash: hashSessionToken(expiredToken),
    analystId: socLead.id,
    createdAt: new Date(currentTime.getTime() - 7_200_000).toISOString(),
    expiresAt: pastExpiresIso,
    lastSeenAt: new Date(currentTime.getTime() - 3_600_000).toISOString(),
    userAgentSummary: 'Stage75BTest/1.0',
  });

  // Synthetic sessions for tier1_analyst (not in default 3-analyst seed) and an unknown role
  const originalLookup = repo.auth.findActiveSessionByTokenHash.bind(repo.auth);
  repo.auth.findActiveSessionByTokenHash = async (tokenHash: string, nowIso: string) => {
    if (tokenHash === hashSessionToken(tier1Token)) {
      return {
        session: {
          tokenHash,
          analystId: tier1.id,
          createdAt: currentTime.toISOString(),
          expiresAt: expiresIso,
          lastSeenAt: currentTime.toISOString(),
          revokedAt: null,
          userAgentSummary: 'Stage75BTest/1.0',
        },
        analyst: tier1,
        accountActive: true,
      };
    }
    if (tokenHash === hashSessionToken(unknownRoleToken)) {
      return {
        session: {
          tokenHash,
          analystId: 'analyst-bogus-role',
          createdAt: currentTime.toISOString(),
          expiresAt: expiresIso,
          lastSeenAt: currentTime.toISOString(),
          revokedAt: null,
          userAgentSummary: 'Stage75BTest/1.0',
        },
        analyst: {
          ...tier1,
          id: 'analyst-bogus-role',
          role: 'bogus_admin' as SocRole,
        },
        accountActive: true,
      };
    }
    return originalLookup(tokenHash, nowIso);
  };

  const service = new SentinelService(repo, new SecurityDetectionEngine(), undefined, {
    requireExplicitActor: true,
  });

  const app = express();
  app.disable('x-powered-by');
  app.use(express.json({ limit: '1mb' }));
  app.use(
    '/api/v1/auth',
    createAuthRouter(repo, {
      appUrl: options?.appUrl,
      cookieConfig: resolveSessionCookieConfig({
        NODE_ENV: 'development',
        AUTH_SESSION_TTL_SECONDS: '3600',
      }),
      loginLimiter: {
        windowMs: 60_000,
        maxAttemptsPerEmail: options?.maxAttemptsPerEmail ?? 5,
        maxAttemptsPerIp: options?.maxAttemptsPerIp ?? 20,
      },
      now: () => currentTime,
    }),
  );
  app.use('/api/v1', createSentinelRouter(service));
  app.use('/api/sandbox', createSandboxRouter(service));
  app.use((err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    const status = err instanceof SentinelServiceError ? err.statusCode : 500;
    const message = err instanceof Error ? err.message : 'Internal server error.';
    res.status(status).json({ ok: false, error: message });
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const address = server.address();
  assert.ok(address && typeof address === 'object');
  const baseUrl = `http://127.0.0.1:${address.port}`;

  return {
    baseUrl,
    repo,
    service,
    tokens: {
      socLead: socLeadToken,
      tier2: tier2Token,
      hunter: hunterToken,
      tier1: tier1Token,
      unknownRole: unknownRoleToken,
      expired: expiredToken,
    },
    analysts: { socLead, tier2, hunter, tier1 },
    setClock: (date: Date) => {
      currentTime = date;
    },
    close: () =>
      new Promise<void>((resolve, reject) =>
        server.close((err) => (err ? reject(err) : resolve())),
      ),
  };
}

registerTest('1. Public read-only allowlist endpoints return 200 without authentication', async () => {
  const env = await createStage75bTestEnv();
  try {
    const detections = (await env.service.getDetectionsWorkspace()).detections;
    const incidents = await env.repo.incidents.findAll();
    const indicators = await env.repo.indicators.findAll();

    const publicPaths = [
      '/api/v1/health',
      '/api/v1/profile',
      '/api/v1/notifications',
      '/api/v1/overview',
      '/api/v1/datasets',
      '/api/v1/datasets/imports',
      '/api/v1/events',
      '/api/v1/detection/rules',
      '/api/v1/detections',
      '/api/v1/detections/rules',
      `/api/v1/detections/${detections[0].id}`,
      '/api/v1/incidents',
      `/api/v1/incidents/${incidents[0].id}`,
      '/api/v1/intelligence',
      '/api/v1/intelligence/workspace',
      '/api/v1/intelligence/providers',
      `/api/v1/intelligence/${indicators[0].id}`,
      '/api/v1/analytics',
      '/api/v1/reports',
      '/api/v1/sandbox',
      '/api/sandbox/investigations',
    ];

    for (const p of publicPaths) {
      const res = await fetch(`${env.baseUrl}${p}`);
      assert.equal(res.status, 200, `Expected 200 for public route ${p}, got ${res.status}`);
    }

    // Unauthenticated sandbox queue returns sanitized summary records only (no findings/evidence/report/notes)
    const publicSbxRes = await fetch(`${env.baseUrl}/api/sandbox/investigations`);
    const publicSbxJson = (await publicSbxRes.json()) as {
      data: {
        investigations: Array<{
          modules: unknown[];
          findings: unknown[];
          evidence: unknown[];
          providerResults: unknown[];
          aiAnalysis: unknown;
          report: unknown;
          notes: unknown[];
          linkedEventIds: unknown[];
          linkedIndicatorIds: unknown[];
        }>;
      };
    };
    assert.ok(publicSbxJson.data.investigations.length >= 1);
    for (const inv of publicSbxJson.data.investigations) {
      assert.deepEqual(inv.modules, []);
      assert.deepEqual(inv.findings, []);
      assert.deepEqual(inv.evidence, []);
      assert.deepEqual(inv.providerResults, []);
      assert.equal(inv.aiAnalysis, null);
      assert.equal(inv.report, null);
      assert.deepEqual(inv.notes, []);
      assert.deepEqual(inv.linkedEventIds, []);
      assert.deepEqual(inv.linkedIndicatorIds, []);
    }
  } finally {
    await env.close();
  }
});

registerTest('2. Unauthenticated business mutations and protected reads return 401', async () => {
  const env = await createStage75bTestEnv();
  try {
    const detections = (await env.service.getDetectionsWorkspace()).detections;
    const incidents = await env.repo.incidents.findAll();
    const indicators = await env.repo.indicators.findAll();
    const rules = await env.service.getDetectionRules();
    const notifications = await env.repo.notifications.findAll();
    const reports = await env.repo.reports.findAll();
    const reportId = reports[0]?.id ?? 'RPT-SEED-001';

    const protectedCalls: Array<{ method: string; path: string; body?: unknown }> = [
      { method: 'GET', path: '/api/v1/audit' },
      { method: 'GET', path: '/api/v1/audit/explorer' },
      { method: 'GET', path: `/api/v1/reports/${reportId}/preview` },
      { method: 'GET', path: `/api/v1/reports/${reportId}/download?format=csv` },
      { method: 'PATCH', path: `/api/v1/notifications/${notifications[0].id}/read`, body: {} },
      { method: 'POST', path: '/api/v1/notifications/read-all', body: {} },
      { method: 'POST', path: '/api/v1/datasets/import', body: {} },
      { method: 'PATCH', path: `/api/v1/detection/rules/${rules[0].id}`, body: { enabled: true } },
      { method: 'PATCH', path: `/api/v1/detections/rules/${rules[0].id}/threshold`, body: { threshold: 5 } },
      { method: 'PATCH', path: `/api/v1/detections/${detections[0].id}/status`, body: { status: 'investigating' } },
      { method: 'POST', path: `/api/v1/detections/${detections[0].id}/incidents`, body: { title: 'x' } },
      { method: 'POST', path: `/api/v1/detections/${detections[0].id}/link-incident`, body: { incidentId: incidents[0].id } },
      { method: 'POST', path: '/api/v1/incidents', body: { title: 'Unauth Incident' } },
      { method: 'PATCH', path: `/api/v1/incidents/${incidents[0].id}`, body: { status: 'triaged' } },
      { method: 'POST', path: `/api/v1/incidents/${incidents[0].id}/notes`, body: { content: 'note' } },
      { method: 'POST', path: `/api/v1/incidents/${incidents[0].id}/tasks`, body: { title: 'task' } },
      { method: 'PATCH', path: `/api/v1/incidents/${incidents[0].id}/tasks/TSK-1`, body: { status: 'completed' } },
      { method: 'PATCH', path: `/api/v1/incidents/${incidents[0].id}/workflow/containment`, body: { status: 'in_progress' } },
      { method: 'POST', path: `/api/v1/incidents/${incidents[0].id}/evidence`, body: { indicatorId: indicators[0].id } },
      { method: 'POST', path: '/api/v1/intelligence', body: { type: 'domain', value: 'evil.example' } },
      { method: 'PATCH', path: `/api/v1/intelligence/${indicators[0].id}`, body: { confidence: 'high' } },
      { method: 'POST', path: `/api/v1/intelligence/${indicators[0].id}/comments`, body: { content: 'c' } },
      { method: 'POST', path: `/api/v1/intelligence/${indicators[0].id}/review`, body: { decision: 'verified' } },
      { method: 'POST', path: '/api/v1/intelligence/providers/virustotal/lookup', body: { type: 'domain', value: 'example.com' } },
      { method: 'POST', path: '/api/v1/reports/preview', body: { reportType: 'executive_security_summary' } },
      { method: 'POST', path: '/api/v1/reports/export', body: { reportType: 'executive_security_summary', format: 'csv' } },
      { method: 'GET', path: '/api/sandbox/investigations/SBX-INV-1001' },
      { method: 'GET', path: '/api/sandbox/investigations/SBX-INV-1001/report' },
      { method: 'POST', path: '/api/sandbox/investigations', body: { url: 'https://example.com' } },
      { method: 'POST', path: '/api/sandbox/investigations/SBX-INV-1001/analyze', body: {} },
      { method: 'POST', path: '/api/sandbox/investigations/SBX-INV-1001/link-incident', body: { incidentId: incidents[0].id } },
      { method: 'POST', path: '/api/sandbox/investigations/SBX-INV-1001/report/export', body: { format: 'csv' } },
    ];

    for (const call of protectedCalls) {
      const res = await fetch(`${env.baseUrl}${call.path}`, {
        method: call.method,
        headers: call.body !== undefined ? { 'content-type': 'application/json' } : undefined,
        body: call.body !== undefined ? JSON.stringify(call.body) : undefined,
      });
      assert.equal(res.status, 401, `Expected 401 for ${call.method} ${call.path}, got ${res.status}`);
      const json = (await res.json()) as { ok: boolean; error: string };
      assert.equal(json.ok, false);
      assert.equal(json.error, 'Authentication required.');
    }
  } finally {
    await env.close();
  }
});

registerTest('3. Authenticated RBAC enforces least-privilege matrix including elevated status & assignment checks', async () => {
  const env = await createStage75bTestEnv();
  try {
    const incidents = await env.repo.incidents.findAll();
    const indicators = await env.repo.indicators.findAll();
    const rules = await env.service.getDetectionRules();
    const targetIncident = incidents[0];
    const targetIndicator = indicators[0];
    const targetRule = rules[0];

    const callAs = (token: string, method: string, path: string, body?: unknown) =>
      fetch(`${env.baseUrl}${path}`, {
        method,
        headers: {
          cookie: cookieHeader(token),
          ...(body !== undefined ? { 'content-type': 'application/json' } : {}),
        },
        body: body !== undefined ? JSON.stringify(body) : undefined,
      });

    // Tier 1 denied elevated operations
    assert.equal((await callAs(env.tokens.tier1, 'GET', '/api/v1/audit')).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'GET', '/api/v1/audit/explorer')).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'PATCH', `/api/v1/detection/rules/${targetRule.id}`, { enabled: false })).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'PATCH', `/api/v1/detections/rules/${targetRule.id}/threshold`, { threshold: 5 })).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'POST', '/api/v1/datasets/import', {})).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'POST', '/api/v1/reports/preview', { reportType: 'executive_security_summary' })).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'POST', '/api/v1/reports/export', { reportType: 'executive_security_summary', format: 'csv' })).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'GET', '/api/v1/reports/RPT-NONEXISTENT/preview')).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'GET', '/api/v1/reports/RPT-NONEXISTENT/download?format=csv')).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'GET', '/api/sandbox/investigations/SBX-INV-1001/report')).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'POST', '/api/sandbox/investigations/SBX-INV-1001/report/export', { format: 'csv' })).status, 403);
    // Create one real audit log entry for SBX-INV-1001 as socLead so redaction vs visibility is proven
    assert.equal((await callAs(env.tokens.socLead, 'POST', '/api/sandbox/investigations/SBX-INV-1001/report/export', { format: 'csv' })).status, 200);
    // Tier 1 can read sandbox detail (workspace:read) but audit logs and report MUST be redacted
    const tier1SbxDetailRes = await callAs(env.tokens.tier1, 'GET', '/api/sandbox/investigations/SBX-INV-1001');
    assert.equal(tier1SbxDetailRes.status, 200);
    const tier1SbxDetail = (await tier1SbxDetailRes.json()) as {
      data: { investigation: { report: unknown }; relatedAuditLogs: unknown[] };
    };
    assert.equal(tier1SbxDetail.data.investigation.report, null);
    assert.deepEqual(tier1SbxDetail.data.relatedAuditLogs, []);
    // Tier 1 sandbox queue also omits embedded report objects
    const tier1SbxListRes = await callAs(env.tokens.tier1, 'GET', '/api/sandbox/investigations');
    assert.equal(tier1SbxListRes.status, 200);
    const tier1SbxList = (await tier1SbxListRes.json()) as {
      data: { investigations: Array<{ report: unknown }> };
    };
    assert.ok(tier1SbxList.data.investigations.every((inv) => inv.report === null));
    // Tier 2, Threat Hunter, and SOC Lead (all have reports:export) can view sandbox report preview
    assert.equal((await callAs(env.tokens.tier2, 'GET', '/api/sandbox/investigations/SBX-INV-1001/report')).status, 200);
    assert.equal((await callAs(env.tokens.hunter, 'GET', '/api/sandbox/investigations/SBX-INV-1001/report')).status, 200);
    assert.equal((await callAs(env.tokens.socLead, 'GET', '/api/sandbox/investigations/SBX-INV-1001/report')).status, 200);
    // SOC Lead receives full relatedAuditLogs and non-null report in detail view
    const leadSbxDetailRes = await callAs(env.tokens.socLead, 'GET', '/api/sandbox/investigations/SBX-INV-1001');
    assert.equal(leadSbxDetailRes.status, 200);
    const leadSbxDetail = (await leadSbxDetailRes.json()) as {
      data: { investigation: { report: unknown }; relatedAuditLogs: unknown[] };
    };
    assert.ok(leadSbxDetail.data.relatedAuditLogs.length >= 1);
    assert.equal((await callAs(env.tokens.tier1, 'POST', `/api/v1/intelligence/${targetIndicator.id}/review`, { notes: 'ok' })).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'POST', '/api/v1/intelligence/providers/virustotal/lookup', { type: 'domain', value: 'example.com' })).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'PATCH', `/api/v1/incidents/${targetIncident.id}/workflow/containment`, { decision: 'approved' })).status, 403);
    // Elevated incident statuses & resolutionSummary blocked for Tier 1
    assert.equal((await callAs(env.tokens.tier1, 'PATCH', `/api/v1/incidents/${targetIncident.id}`, { status: 'containment' })).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'PATCH', `/api/v1/incidents/${targetIncident.id}`, { status: 'resolved' })).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'PATCH', `/api/v1/incidents/${targetIncident.id}`, { status: 'closed' })).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'PATCH', `/api/v1/incidents/${targetIncident.id}`, { resolutionSummary: 'premature close' })).status, 403);
    // Assigning incident/task to another analyst blocked for Tier 1
    assert.equal((await callAs(env.tokens.tier1, 'POST', '/api/v1/incidents', {
      title: 'Assigned Elsewhere',
      description: 'Should fail assignee RBAC',
      severity: 'medium',
      category: 'credential_attack',
      assignedAnalystId: env.analysts.socLead.id,
    })).status, 403);
    assert.equal((await callAs(env.tokens.tier1, 'POST', `/api/v1/incidents/${targetIncident.id}/tasks`, {
      title: 'Assign To Lead',
      assignedAnalystId: env.analysts.socLead.id,
    })).status, 403);
    // Tier 1 IS allowed basic triage/comment/note creation (e.g., self-assigned incident)
    const tier1Inc = await callAs(env.tokens.tier1, 'POST', '/api/v1/incidents', {
      title: 'Tier 1 Self Incident',
      description: 'Allowed for tier1_analyst.',
      severity: 'low',
      category: 'policy_anomaly',
      assignedAnalystId: env.analysts.tier1.id,
    });
    assert.equal(tier1Inc.status, 201);

    // Tier 2 Responder denied detection rules, dataset import, intel review, provider lookup
    assert.equal((await callAs(env.tokens.tier2, 'PATCH', `/api/v1/detection/rules/${targetRule.id}`, { enabled: false })).status, 403);
    assert.equal((await callAs(env.tokens.tier2, 'POST', '/api/v1/datasets/import', {})).status, 403);
    assert.equal((await callAs(env.tokens.tier2, 'POST', `/api/v1/intelligence/${targetIndicator.id}/review`, {})).status, 403);
    assert.equal((await callAs(env.tokens.tier2, 'POST', '/api/v1/intelligence/providers/virustotal/lookup', { type: 'domain', value: 'example.com' })).status, 403);
    // Tier 2 CAN assign another analyst and read audit logs
    assert.equal((await callAs(env.tokens.tier2, 'POST', '/api/v1/incidents', {
      title: 'Tier 2 Assigned Incident',
      description: 'Allowed for tier2_responder.',
      severity: 'medium',
      category: 'credential_attack',
      assignedAnalystId: env.analysts.socLead.id,
    })).status, 201);

    // Threat Hunter denied workflow, assigning others, detection rules, dataset import
    assert.equal((await callAs(env.tokens.hunter, 'PATCH', `/api/v1/incidents/${targetIncident.id}/workflow/containment`, { decision: 'approved' })).status, 403);
    assert.equal((await callAs(env.tokens.hunter, 'PATCH', `/api/v1/incidents/${targetIncident.id}`, { status: 'containment' })).status, 403);
    assert.equal((await callAs(env.tokens.hunter, 'POST', '/api/v1/incidents', {
      title: 'Hunter Assigns Other',
      description: 'Should be rejected.',
      severity: 'low',
      category: 'reconnaissance_scanning',
      assignedAnalystId: env.analysts.socLead.id,
    })).status, 403);
    assert.equal((await callAs(env.tokens.hunter, 'PATCH', `/api/v1/detection/rules/${targetRule.id}`, { enabled: false })).status, 403);
    assert.equal((await callAs(env.tokens.hunter, 'POST', '/api/v1/datasets/import', {})).status, 403);
    // Threat Hunter CAN perform provider lookup and review IOC
    assert.equal((await callAs(env.tokens.hunter, 'POST', '/api/v1/intelligence/providers/virustotal/lookup', { type: 'domain', value: 'example.com' })).status, 200);
    assert.equal((await callAs(env.tokens.hunter, 'POST', `/api/v1/intelligence/${targetIndicator.id}/review`, {})).status, 200);
  } finally {
    await env.close();
  }
});

registerTest('4. Unknown role resolves to empty permissions and is denied by default', async () => {
  assert.deepEqual(getPermissionsForRole('unknown_role'), []);
  assert.deepEqual(getPermissionsForRole(''), []);
  assert.deepEqual(getPermissionsForRole(undefined), []);
  assert.equal(hasPermission('unknown_role', 'workspace:read'), false);

  const env = await createStage75bTestEnv();
  try {
    const res = await fetch(`${env.baseUrl}/api/v1/incidents`, {
      method: 'POST',
      headers: {
        cookie: cookieHeader(env.tokens.unknownRole),
        'content-type': 'application/json',
      },
      body: JSON.stringify({ title: 'Should Fail', description: 'Unknown role', severity: 'low' }),
    });
    assert.equal(res.status, 401);

    const auditRes = await fetch(`${env.baseUrl}/api/v1/audit`, {
      headers: { cookie: cookieHeader(env.tokens.unknownRole) },
    });
    assert.equal(auditRes.status, 401);
  } finally {
    await env.close();
  }
});

registerTest('5. Caller-supplied analystId, role, or headers cannot spoof authenticated identity', async () => {
  const env = await createStage75bTestEnv();
  try {
    const res = await fetch(`${env.baseUrl}/api/v1/incidents`, {
      method: 'POST',
      headers: {
        cookie: cookieHeader(env.tokens.hunter),
        'content-type': 'application/json',
        'x-analyst-id': env.analysts.socLead.id,
        'x-analyst-role': 'soc_lead',
      },
      body: JSON.stringify({
        title: 'Spoof Attempt Incident',
        description: 'Testing actor attribution.',
        severity: 'low',
        category: 'policy_anomaly',
        analystId: env.analysts.socLead.id,
        role: 'soc_lead',
      }),
    });
    assert.equal(res.status, 201);
    const created = (await res.json()) as { data: { incident: { id: string } } };

    // Audit log must attribute creation to the real session analyst (Priya Nair), NOT Elena Vance
    const logs = await env.repo.auditLogs.findAll();
    const creationLog = logs.find(
      (l) => l.resourceId === created.data.incident.id && l.action === 'incident.created',
    );
    assert.ok(creationLog, 'Expected incident.created audit entry');
    assert.equal(creationLog.actorAnalystId, env.analysts.hunter.id);
    assert.equal(creationLog.actorName, env.analysts.hunter.name);
    assert.notEqual(creationLog.actorAnalystId, env.analysts.socLead.id);

    // Spoofed role header/body must NOT grant elevated permission
    const elevatedAttempt = await fetch(`${env.baseUrl}/api/v1/detection/rules/SIM-RULE-001`, {
      method: 'PATCH',
      headers: {
        cookie: cookieHeader(env.tokens.hunter),
        'content-type': 'application/json',
        'x-analyst-role': 'soc_lead',
      },
      body: JSON.stringify({ enabled: false, role: 'soc_lead' }),
    });
    assert.equal(elevatedAttempt.status, 403);
  } finally {
    await env.close();
  }
});

registerTest('6. Audit-log endpoints require authentication and audit:read permission', async () => {
  const env = await createStage75bTestEnv();
  try {
    for (const path of ['/api/v1/audit', '/api/v1/audit/explorer']) {
      assert.equal((await fetch(`${env.baseUrl}${path}`)).status, 401);
      assert.equal(
        (await fetch(`${env.baseUrl}${path}`, { headers: { cookie: cookieHeader(env.tokens.tier1) } })).status,
        403,
      );
      assert.equal(
        (await fetch(`${env.baseUrl}${path}`, { headers: { cookie: cookieHeader(env.tokens.tier2) } })).status,
        200,
      );
      assert.equal(
        (await fetch(`${env.baseUrl}${path}`, { headers: { cookie: cookieHeader(env.tokens.hunter) } })).status,
        200,
      );
      assert.equal(
        (await fetch(`${env.baseUrl}${path}`, { headers: { cookie: cookieHeader(env.tokens.socLead) } })).status,
        200,
      );
    }
  } finally {
    await env.close();
  }
});

registerTest('7. CSRF origin checks reject cross-origin, null, Sec-Fetch-Site cross-site, and foreign Referer', async () => {
  const prevAppUrl = process.env.APP_URL;
  process.env.APP_URL = 'https://sentinel.example.org';
  const env = await createStage75bTestEnv({ appUrl: 'https://sentinel.example.org' });
  try {
    const badHeadersList: Array<Record<string, string>> = [
      { origin: 'https://evil.example' },
      { origin: 'null' },
      { 'sec-fetch-site': 'cross-site' },
      { referer: 'https://attacker.example/exploit.html' },
    ];

    for (const badHeaders of badHeadersList) {
      // Login
      const loginRes = await fetch(`${env.baseUrl}/api/v1/auth/login`, {
        method: 'POST',
        headers: { 'content-type': 'application/json', ...badHeaders },
        body: JSON.stringify({
          email: env.analysts.socLead.email,
          password: 'Stage75B-Strong-Passphrase-99!',
        }),
      });
      assert.equal(loginRes.status, 403, `Login should reject ${JSON.stringify(badHeaders)}`);

      // Logout
      const logoutRes = await fetch(`${env.baseUrl}/api/v1/auth/logout`, {
        method: 'POST',
        headers: { cookie: cookieHeader(env.tokens.socLead), ...badHeaders },
      });
      assert.equal(logoutRes.status, 403, `Logout should reject ${JSON.stringify(badHeaders)}`);

      // Authenticated business mutation
      const mutateRes = await fetch(`${env.baseUrl}/api/v1/notifications/read-all`, {
        method: 'POST',
        headers: { cookie: cookieHeader(env.tokens.socLead), ...badHeaders },
      });
      assert.equal(mutateRes.status, 403, `Mutation should reject ${JSON.stringify(badHeaders)}`);
    }

    // Same-origin matching APP_URL is permitted
    const okSameOrigin = await fetch(`${env.baseUrl}/api/v1/notifications/read-all`, {
      method: 'POST',
      headers: {
        cookie: cookieHeader(env.tokens.socLead),
        origin: 'https://sentinel.example.org',
      },
    });
    assert.equal(okSameOrigin.status, 200);
  } finally {
    if (prevAppUrl === undefined) {
      delete process.env.APP_URL;
    } else {
      process.env.APP_URL = prevAppUrl;
    }
    await env.close();
  }
});

registerTest('8. Login origin validation executes BEFORE login rate limiting', async () => {
  const env = await createStage75bTestEnv({
    appUrl: 'https://sentinel.example.org',
    maxAttemptsPerEmail: 2,
    maxAttemptsPerIp: 2,
  });
  try {
    // Flood cross-origin attempts for the victim email (more than BOTH email & IP limits)
    for (let i = 0; i < 6; i += 1) {
      const res = await fetch(`${env.baseUrl}/api/v1/auth/login`, {
        method: 'POST',
        headers: {
          'content-type': 'application/json',
          origin: 'https://evil.example',
        },
        body: JSON.stringify({
          email: env.analysts.socLead.email,
          password: 'wrong-password-guess',
        }),
      });
      assert.equal(res.status, 403);
    }

    // Victim's legitimate same-origin login must STILL succeed on the first attempt!
    const legitLogin = await fetch(`${env.baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://sentinel.example.org',
      },
      body: JSON.stringify({
        email: env.analysts.socLead.email,
        password: 'Stage75B-Strong-Passphrase-99!',
      }),
    });
    assert.equal(legitLogin.status, 200);
  } finally {
    await env.close();
  }
});

registerTest('9. Login, /me permissions payload, logout, and expired session handling', async () => {
  const env = await createStage75bTestEnv({ appUrl: 'https://sentinel.example.org' });
  try {
    const loginRes = await fetch(`${env.baseUrl}/api/v1/auth/login`, {
      method: 'POST',
      headers: {
        'content-type': 'application/json',
        origin: 'https://sentinel.example.org',
      },
      body: JSON.stringify({
        email: env.analysts.socLead.email,
        password: 'Stage75B-Strong-Passphrase-99!',
      }),
    });
    assert.equal(loginRes.status, 200);
    const sessionToken = extractCookieValue(loginRes.headers.getSetCookie(), SESSION_COOKIE_NAME);
    assert.ok(sessionToken);

    const loginBody = (await loginRes.json()) as {
      data: { authenticated: boolean; permissions: string[]; analyst: Analyst };
    };
    assert.equal(loginBody.data.authenticated, true);
    assert.ok(loginBody.data.permissions.includes('detection_rules:admin'));
    assert.ok(loginBody.data.permissions.includes('audit:read'));

    // /me with valid session returns permissions array
    const meAuth = await fetch(`${env.baseUrl}/api/v1/auth/me`, {
      headers: { cookie: cookieHeader(sessionToken) },
    });
    const meAuthBody = (await meAuth.json()) as {
      data: { authenticated: boolean; permissions: string[] };
    };
    assert.equal(meAuthBody.data.authenticated, true);
    assert.deepEqual(meAuthBody.data.permissions.sort(), getPermissionsForRole('soc_lead').sort());

    // /me with expired session returns unauthenticated + empty permissions
    const meExpired = await fetch(`${env.baseUrl}/api/v1/auth/me`, {
      headers: { cookie: cookieHeader(env.tokens.expired) },
    });
    const meExpiredBody = (await meExpired.json()) as {
      data: { authenticated: boolean; permissions: string[]; analyst: null };
    };
    assert.equal(meExpiredBody.data.authenticated, false);
    assert.deepEqual(meExpiredBody.data.permissions, []);
    assert.equal(meExpiredBody.data.analyst, null);

    // Protected route with expired session returns 401
    const expiredProtected = await fetch(`${env.baseUrl}/api/v1/audit`, {
      headers: { cookie: cookieHeader(env.tokens.expired) },
    });
    assert.equal(expiredProtected.status, 401);

    // Logout revokes session
    const logoutRes = await fetch(`${env.baseUrl}/api/v1/auth/logout`, {
      method: 'POST',
      headers: {
        cookie: cookieHeader(sessionToken),
        origin: 'https://sentinel.example.org',
      },
    });
    assert.equal(logoutRes.status, 200);
    const afterLogout = await fetch(`${env.baseUrl}/api/v1/audit`, {
      headers: { cookie: cookieHeader(sessionToken) },
    });
    assert.equal(afterLogout.status, 401);
  } finally {
    await env.close();
  }
});

registerTest('10. SentinelService requireExplicitActor rejects missing actor & frontend hasAuthPermission matches matrix', async () => {
  const repo = new SimulatedSentinelRepository();
  const strictService = new SentinelService(repo, new SecurityDetectionEngine(), undefined, {
    requireExplicitActor: true,
  });

  await assert.rejects(
    () =>
      strictService.createIncident({
        title: 'No Actor Incident',
        description: 'Should fail closed with 401.',
        severity: 'low',
        category: 'policy_anomaly',
      }),
    (err: unknown) => err instanceof SentinelServiceError && err.statusCode === 401,
  );

  await assert.rejects(
    () => strictService.lookupExternalProvider('virustotal', { type: 'domain', value: 'example.com' }),
    (err: unknown) => err instanceof SentinelServiceError && err.statusCode === 401,
  );

  // Frontend permission helper checks
  assert.equal(hasAuthPermission(false, getPermissionsForRole('soc_lead'), 'incidents:write'), false);
  assert.equal(hasAuthPermission(true, [], 'incidents:write'), false);
  const tier1Perms = getPermissionsForRole('tier1_analyst');
  assert.equal(hasAuthPermission(true, tier1Perms, 'detections:triage'), true);
  assert.equal(hasAuthPermission(true, tier1Perms, 'audit:read'), false);
  assert.equal(hasAuthPermission(true, tier1Perms, 'detection_rules:admin'), false);
  const leadPerms = getPermissionsForRole('soc_lead');
  assert.equal(hasAuthPermission(true, leadPerms, 'datasets:import'), true);
  assert.equal(hasAuthPermission(true, leadPerms, 'audit:read'), true);
});

registerTest('11. Public incident and intelligence details redact linked sandbox investigations and non-simulated audit logs', async () => {
  const env = await createStage75bTestEnv();
  try {
    const incidents = await env.repo.incidents.findAll();
    const indicators = await env.repo.indicators.findAll();
    const targetIncident = incidents[0];
    const targetIndicator = indicators[0];
    assert.ok(targetIncident && targetIndicator);

    const existingSimSbx = await env.repo.sandboxInvestigations.findById('SBX-INV-1001');
    assert.ok(existingSimSbx && existingSimSbx.riskAssessment);

    const nowIso = new Date().toISOString();

    // Link a simulated sandbox investigation populated with private/sensitive detail fields
    await env.repo.sandboxInvestigations.update(existingSimSbx.id, {
      isSimulated: true,
      origin: 'SIMULATED',
      linkedIncidentId: targetIncident.id,
      notes: ['SIM_PRIVATE_ANALYST_NOTE'],
      linkedEventIds: ['SIM-EVT-PRIVATE-1'],
      linkedIndicatorIds: [targetIndicator.id],
      aiAnalysis: {
        status: 'completed',
        provenance: 'AI_GENERATED',
        model: 'test-model',
        generatedAt: nowIso,
        summary: 'SIM_PRIVATE_AI_SUMMARY',
        correlatedPatterns: ['pattern'],
        verifiedEvidenceRefs: ['ev-1'],
        hypotheses: ['hyp'],
        uncertaintyNotes: ['note'],
        recommendedSteps: ['step'],
      },
      report: {
        investigationId: existingSimSbx.id,
        generatedAt: nowIso,
        targetUrl: existingSimSbx.target.normalizedUrl,
        status: existingSimSbx.status,
        overallProvenance: 'SIMULATED',
        executiveSummary: 'SIM_PRIVATE_REPORT_SUMMARY',
        riskAssessment: existingSimSbx.riskAssessment,
        moduleSummaries: [],
        findingsCount: existingSimSbx.findings.length,
        limitations: ['test'],
        aiAnalysis: null,
      },
    });

    // Also link a non-simulated live sandbox investigation to the same incident
    const liveSbxId = 'SBX-INV-LIVE-TEST-1';
    await env.repo.sandboxInvestigations.create({
      ...existingSimSbx,
      id: liveSbxId,
      origin: 'LOCAL_TELEMETRY',
      isSimulated: false,
      inspectionMode: 'controlled_live',
      target: {
        ...existingSimSbx.target,
        rawInput: 'https://live-target.example.org/private-path',
        normalizedUrl: 'https://live-target.example.org/private-path',
        hostname: 'live-target.example.org',
      },
      linkedIncidentId: targetIncident.id,
      notes: ['LIVE_PRIVATE_ANALYST_NOTE'],
      linkedEventIds: ['LIVE-EVT-1'],
      linkedIndicatorIds: [targetIndicator.id],
    });

    // Seed both simulated and non-simulated audit logs for the incident and indicator
    const simIncAuditId = 'SIM-AUD-TEST-INC-1';
    const liveIncAuditId = 'LIVE-AUD-TEST-INC-1';
    const simIocAuditId = 'SIM-AUD-TEST-IOC-1';
    const liveIocAuditId = 'LIVE-AUD-TEST-IOC-1';

    await env.repo.auditLogs.create({
      id: simIncAuditId,
      timestamp: nowIso,
      actorAnalystId: env.analysts.socLead.id,
      actorName: env.analysts.socLead.name,
      action: 'incident.simulated.test',
      resourceType: 'incident',
      resourceId: targetIncident.id,
      origin: 'SIMULATED',
      isSimulated: true,
      outcome: 'success',
      sourceContext: 'test',
      details: 'Simulated incident audit entry',
    });
    await env.repo.auditLogs.create({
      id: liveIncAuditId,
      timestamp: nowIso,
      actorAnalystId: env.analysts.socLead.id,
      actorName: env.analysts.socLead.name,
      action: 'incident.live.test',
      resourceType: 'incident',
      resourceId: targetIncident.id,
      origin: 'LOCAL_TELEMETRY',
      isSimulated: false,
      outcome: 'success',
      sourceContext: 'test',
      details: 'Real operational incident audit entry',
    });
    await env.repo.auditLogs.create({
      id: simIocAuditId,
      timestamp: nowIso,
      actorAnalystId: env.analysts.socLead.id,
      actorName: env.analysts.socLead.name,
      action: 'indicator.simulated.test',
      resourceType: 'indicator',
      resourceId: targetIndicator.id,
      origin: 'SIMULATED',
      isSimulated: true,
      outcome: 'success',
      sourceContext: 'test',
      details: `Simulated IOC audit entry for ${targetIndicator.id}`,
    });
    await env.repo.auditLogs.create({
      id: liveIocAuditId,
      timestamp: nowIso,
      actorAnalystId: env.analysts.socLead.id,
      actorName: env.analysts.socLead.name,
      action: 'indicator.live.test',
      resourceType: 'indicator',
      resourceId: targetIndicator.id,
      origin: 'EXTERNAL_THREAT_INTEL',
      isSimulated: false,
      outcome: 'success',
      sourceContext: 'test',
      details: `Real operational IOC audit entry for ${targetIndicator.id}`,
    });

    // 1. Unauthenticated incident detail
    const anonIncRes = await fetch(`${env.baseUrl}/api/v1/incidents/${targetIncident.id}`);
    assert.equal(anonIncRes.status, 200);
    const anonInc = (await anonIncRes.json()) as {
      data: {
        incident: { id: string };
        relatedAuditLogs: Array<{ id: string; isSimulated: boolean }>;
        linkedSandboxInvestigations: Array<{
          id: string;
          isSimulated: boolean;
          modules: unknown[];
          findings: unknown[];
          evidence: unknown[];
          providerResults: unknown[];
          aiAnalysis: unknown;
          report: unknown;
          linkedEventIds: unknown[];
          linkedIndicatorIds: unknown[];
          notes: unknown[];
        }>;
      };
    };
    assert.equal(anonInc.data.incident.id, targetIncident.id);
    // Only simulated sandbox investigation summary is returned; non-simulated is omitted
    assert.deepEqual(
      anonInc.data.linkedSandboxInvestigations.map((inv) => inv.id),
      [existingSimSbx.id],
    );
    const anonSimSbx = anonInc.data.linkedSandboxInvestigations[0];
    assert.equal(anonSimSbx.isSimulated, true);
    assert.deepEqual(anonSimSbx.modules, []);
    assert.deepEqual(anonSimSbx.findings, []);
    assert.deepEqual(anonSimSbx.evidence, []);
    assert.deepEqual(anonSimSbx.providerResults, []);
    assert.equal(anonSimSbx.aiAnalysis, null);
    assert.equal(anonSimSbx.report, null);
    assert.deepEqual(anonSimSbx.linkedEventIds, []);
    assert.deepEqual(anonSimSbx.linkedIndicatorIds, []);
    assert.deepEqual(anonSimSbx.notes, []);
    // Only simulated audit logs are returned to unauthenticated visitors
    assert.ok(anonInc.data.relatedAuditLogs.some((l) => l.id === simIncAuditId));
    assert.ok(anonInc.data.relatedAuditLogs.every((l) => l.isSimulated === true));
    assert.equal(
      anonInc.data.relatedAuditLogs.some((l) => l.id === liveIncAuditId),
      false,
    );

    // 2. Unauthenticated intelligence detail
    const anonIocRes = await fetch(`${env.baseUrl}/api/v1/intelligence/${targetIndicator.id}`);
    assert.equal(anonIocRes.status, 200);
    const anonIoc = (await anonIocRes.json()) as {
      data: {
        indicator: { id: string };
        relatedAuditLogs: Array<{ id: string; isSimulated: boolean }>;
      };
    };
    assert.equal(anonIoc.data.indicator.id, targetIndicator.id);
    assert.ok(anonIoc.data.relatedAuditLogs.some((l) => l.id === simIocAuditId));
    assert.ok(anonIoc.data.relatedAuditLogs.every((l) => l.isSimulated === true));
    assert.equal(
      anonIoc.data.relatedAuditLogs.some((l) => l.id === liveIocAuditId),
      false,
    );

    // 3. Tier 1 analyst (workspace:read, NO audit:read, NO reports:export)
    const tier1IncRes = await fetch(`${env.baseUrl}/api/v1/incidents/${targetIncident.id}`, {
      headers: { cookie: cookieHeader(env.tokens.tier1) },
    });
    assert.equal(tier1IncRes.status, 200);
    const tier1Inc = (await tier1IncRes.json()) as {
      data: {
        relatedAuditLogs: unknown[];
        linkedSandboxInvestigations: Array<{ id: string; report: unknown }>;
      };
    };
    assert.deepEqual(tier1Inc.data.relatedAuditLogs, []);
    assert.equal(tier1Inc.data.linkedSandboxInvestigations.length, 2);
    assert.ok(tier1Inc.data.linkedSandboxInvestigations.every((inv) => inv.report === null));

    const tier1IocRes = await fetch(`${env.baseUrl}/api/v1/intelligence/${targetIndicator.id}`, {
      headers: { cookie: cookieHeader(env.tokens.tier1) },
    });
    assert.equal(tier1IocRes.status, 200);
    const tier1Ioc = (await tier1IocRes.json()) as { data: { relatedAuditLogs: unknown[] } };
    assert.deepEqual(tier1Ioc.data.relatedAuditLogs, []);

    // 4. Unknown-role session is treated by attachOptionalSession as unauthenticated (visitor mode)
    const unknownIncRes = await fetch(`${env.baseUrl}/api/v1/incidents/${targetIncident.id}`, {
      headers: { cookie: cookieHeader(env.tokens.unknownRole) },
    });
    assert.equal(unknownIncRes.status, 200);
    const unknownInc = (await unknownIncRes.json()) as {
      data: {
        relatedAuditLogs: Array<{ id: string; isSimulated: boolean }>;
        linkedSandboxInvestigations: Array<{ id: string; notes: unknown[]; report: unknown }>;
      };
    };
    assert.ok(unknownInc.data.relatedAuditLogs.every((l) => l.isSimulated === true));
    assert.equal(
      unknownInc.data.relatedAuditLogs.some((l) => l.id === liveIncAuditId),
      false,
    );
    assert.deepEqual(
      unknownInc.data.linkedSandboxInvestigations.map((inv) => inv.id),
      [existingSimSbx.id],
    );
    assert.deepEqual(unknownInc.data.linkedSandboxInvestigations[0].notes, []);
    assert.equal(unknownInc.data.linkedSandboxInvestigations[0].report, null);

    // 5. Authorized SOC Lead (workspace:read, audit:read, reports:export)
    const leadIncRes = await fetch(`${env.baseUrl}/api/v1/incidents/${targetIncident.id}`, {
      headers: { cookie: cookieHeader(env.tokens.socLead) },
    });
    assert.equal(leadIncRes.status, 200);
    const leadInc = (await leadIncRes.json()) as {
      data: {
        relatedAuditLogs: Array<{ id: string }>;
        linkedSandboxInvestigations: Array<{ id: string; notes: string[]; report: unknown }>;
      };
    };
    assert.ok(leadInc.data.relatedAuditLogs.some((l) => l.id === simIncAuditId));
    assert.ok(leadInc.data.relatedAuditLogs.some((l) => l.id === liveIncAuditId));
    const leadSimSbx = leadInc.data.linkedSandboxInvestigations.find(
      (inv) => inv.id === existingSimSbx.id,
    );
    const leadLiveSbx = leadInc.data.linkedSandboxInvestigations.find(
      (inv) => inv.id === liveSbxId,
    );
    assert.ok(leadSimSbx && leadLiveSbx);
    assert.ok(leadSimSbx.notes.includes('SIM_PRIVATE_ANALYST_NOTE'));
    assert.ok(leadSimSbx.report !== null);
    assert.ok(leadLiveSbx.notes.includes('LIVE_PRIVATE_ANALYST_NOTE'));

    const leadIocRes = await fetch(`${env.baseUrl}/api/v1/intelligence/${targetIndicator.id}`, {
      headers: { cookie: cookieHeader(env.tokens.socLead) },
    });
    assert.equal(leadIocRes.status, 200);
    const leadIoc = (await leadIocRes.json()) as {
      data: { relatedAuditLogs: Array<{ id: string }> };
    };
    assert.ok(leadIoc.data.relatedAuditLogs.some((l) => l.id === simIocAuditId));
    assert.ok(leadIoc.data.relatedAuditLogs.some((l) => l.id === liveIocAuditId));

    // Dedicated audit endpoints remain unchanged
    assert.equal((await fetch(`${env.baseUrl}/api/v1/audit`)).status, 401);
    assert.equal(
      (
        await fetch(`${env.baseUrl}/api/v1/audit`, {
          headers: { cookie: cookieHeader(env.tokens.tier1) },
        })
      ).status,
      403,
    );
  } finally {
    await env.close();
  }
});

async function run(): Promise<void> {
  console.log('=== Stage 7.5B Route Protection, RBAC & CSRF Tests ===');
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
