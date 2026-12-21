import assert from 'node:assert/strict';
import http from 'node:http';
import express from 'express';
import { SecurityDetectionEngine } from './detection/detectionEngine.ts';
import {
  resolveTrustProxySetting,
  securityHeadersMiddleware,
} from './http/securityMiddleware.ts';
import { validateAndNormalizeIndicator } from './intel/indicatorValidator.ts';
import { ExternalThreatIntelRegistry, normalizeIndicatorValue } from './intel/providers.ts';
import type { ISentinelDataStore } from './repositories/interfaces.ts';
import { PostgresSandboxInvestigationRepository } from './repositories/postgres/PostgresSandboxInvestigationRepository.ts';
import { SimulatedSentinelRepository } from './repositories/simulated/SimulatedSentinelRepository.ts';
import { createSandboxRouter } from './routes/sandboxRoutes.ts';
import { createSentinelRouter } from './routes/sentinelRoutes.ts';
import {
  generateSessionToken,
  hashSessionToken,
  SESSION_COOKIE_NAME,
} from './auth/session.ts';
import { safeFetchStaticWebsite } from './sandbox/safeHttpClient.ts';
import { SentinelService, SentinelServiceError } from './services/sentinelService.ts';

interface TestResult {
  name: string;
  passed: boolean;
  error?: string;
}

const results: TestResult[] = [];

async function runTest(name: string, fn: () => Promise<void> | void): Promise<void> {
  try {
    await fn();
    results.push({ name, passed: true });
    console.log(`  PASS  ${name}`);
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    results.push({ name, passed: false, error: message });
    console.error(`  FAIL  ${name}\n        ${message}`);
  }
}

/**
 * Wraps SimulatedSentinelRepository with a FIFO mutex simulating PostgreSQL
 * row-level locking on runInTransaction plus call tracking for lock methods.
 */
function createSerializingLockedStore(base: SimulatedSentinelRepository) {
  let queue: Promise<unknown> = Promise.resolve();
  const lockCalls: string[] = [];

  const wrap = (store: ISentinelDataStore, insideTx: boolean): ISentinelDataStore => ({
    ...store,
    incidents: {
      ...store.incidents,
      findByIdForUpdate: async (id: string) => {
        assert.equal(insideTx, true, 'incidents.findByIdForUpdate must run inside transaction');
        lockCalls.push(`incident:${id}`);
        return store.incidents.findByIdForUpdate(id);
      },
    },
    investigations: {
      ...store.investigations,
      findByIncidentIdForUpdate: async (incidentId: string) => {
        assert.equal(
          insideTx,
          true,
          'investigations.findByIncidentIdForUpdate must run inside transaction',
        );
        lockCalls.push(`investigation:${incidentId}`);
        return store.investigations.findByIncidentIdForUpdate(incidentId);
      },
    },
    indicators: {
      ...store.indicators,
      findByIdForUpdate: async (id: string) => {
        assert.equal(insideTx, true, 'indicators.findByIdForUpdate must run inside transaction');
        lockCalls.push(`indicator:${id}`);
        return store.indicators.findByIdForUpdate(id);
      },
    },
    runInTransaction: async <T>(work: (tx: ISentinelDataStore) => Promise<T>): Promise<T> => {
      const next = queue.then(() =>
        store.runInTransaction((innerTx) => work(wrap(innerTx, true))),
      );
      queue = next.catch(() => undefined);
      return next;
    },
  });

  return {
    store: wrap(base, false),
    lockCalls,
    clearLocks: () => {
      lockCalls.length = 0;
    },
  };
}

async function startTestApp(options?: {
  store?: SimulatedSentinelRepository;
  providerLookupMax?: number;
  reportExportMax?: number;
  sandboxMax?: number;
  sandboxExportMax?: number;
}) {
  const repo = options?.store ?? new SimulatedSentinelRepository();
  const analysts = await repo.analysts.findAll();
  const lead = analysts.find((a) => a.role === 'soc_lead') ?? analysts[0];
  const sessionToken = generateSessionToken();
  const nowIso = new Date().toISOString();
  const expiresIso = new Date(Date.now() + 3_600_000).toISOString();
  await repo.auth.createSession({
    tokenHash: hashSessionToken(sessionToken),
    analystId: lead.id,
    createdAt: nowIso,
    expiresAt: expiresIso,
    lastSeenAt: nowIso,
    userAgentSummary: 'Stage74GTest/1.0',
  });
  const authCookie = `${SESSION_COOKIE_NAME}=${encodeURIComponent(sessionToken)}`;
  await repo.auth.createCredential({
    analystId: lead.id,
    emailNormalized: lead.email.toLowerCase(),
    passwordHash: 'scrypt$v1$N=16384$r=8$p=1$dkLen=64$' + '0'.repeat(32) + '$' + '0'.repeat(128),
    isActive: true,
  });
  const service = new SentinelService(repo, new SecurityDetectionEngine());
  const app = express();
  app.disable('x-powered-by');
  app.use(securityHeadersMiddleware);
  app.use(express.json({ limit: '1mb' }));
  app.use(
    '/api/v1',
    createSentinelRouter(service, {
      providerLookupLimiter: {
        windowMs: 60_000,
        maxRequestsPerWindow: options?.providerLookupMax ?? 10,
        maxConcurrent: 4,
      },
      reportExportLimiter: {
        windowMs: 60_000,
        maxRequestsPerWindow: options?.reportExportMax ?? 10,
        maxConcurrent: 4,
      },
    }),
  );
  app.use(
    '/api/sandbox',
    createSandboxRouter(
      service,
      {
        windowMs: 60_000,
        maxRequestsPerWindow: options?.sandboxMax ?? 10,
        maxConcurrent: 4,
      },
      {
        windowMs: 60_000,
        maxRequestsPerWindow: options?.sandboxExportMax ?? 10,
        maxConcurrent: 4,
      },
    ),
  );
  app.use('/api', (_req, res) => {
    res.status(404).json({ ok: false, error: 'API endpoint not found.' });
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
    authCookie,
    close: () => new Promise<void>((resolve, reject) => server.close((err) => (err ? reject(err) : resolve()))),
  };
}

async function main() {
  console.log('\nStage 7.4G Hardening Verification Suite\n');

  // =========================================================================
  // G-2: Incident & investigation concurrency safety
  // =========================================================================
  await runTest('G-2.1: all 7 incident/investigation mutation methods lock incident, investigation, and IOC inside tx', async () => {
    const base = new SimulatedSentinelRepository();
    const { store, lockCalls, clearLocks } = createSerializingLockedStore(base);
    const service = new SentinelService(store, new SecurityDetectionEngine());

    const created = await service.createIncident({
      title: 'Stage 7.4G Lock Verification Incident',
      description: 'Verifies transactional FOR UPDATE calls across incident/investigation mutations.',
      severity: 'high',
      category: 'credential_attack',
    });
    const incidentId = created.incident.id;
    const allIndicators = await base.indicators.findAll();
    const targetIoc = allIndicators[0];
    assert.ok(targetIoc);

    // 1. updateIncident
    clearLocks();
    await service.updateIncident(incidentId, { status: 'investigating' });
    assert.ok(lockCalls.includes(`incident:${incidentId}`));
    assert.ok(lockCalls.includes(`investigation:${incidentId}`));

    // 2. addInvestigationNote
    clearLocks();
    await service.addInvestigationNote(incidentId, { noteType: 'observation', content: 'Lock test note' });
    assert.ok(lockCalls.includes(`incident:${incidentId}`));
    assert.ok(lockCalls.includes(`investigation:${incidentId}`));

    // 3. createInvestigationTask
    clearLocks();
    const withTask = await service.createInvestigationTask(incidentId, {
      title: 'Lock test task',
      priority: 'high',
    });
    const taskId = withTask.investigation.tasks[0]?.id;
    assert.ok(taskId);
    assert.ok(lockCalls.includes(`incident:${incidentId}`));
    assert.ok(lockCalls.includes(`investigation:${incidentId}`));

    // 4. updateInvestigationTask
    clearLocks();
    await service.updateInvestigationTask(incidentId, taskId, { status: 'in_progress' });
    assert.ok(lockCalls.includes(`incident:${incidentId}`));
    assert.ok(lockCalls.includes(`investigation:${incidentId}`));

    // 5. recordResponseWorkflowDecision
    clearLocks();
    await service.recordResponseWorkflowDecision(incidentId, 'initial_triage', {
      decisionStatus: 'completed',
      decisionNote: 'Lock test decision',
    });
    assert.ok(lockCalls.includes(`incident:${incidentId}`));
    assert.ok(lockCalls.includes(`investigation:${incidentId}`));

    // 6. addIncidentEvidence (must also lock IOC before modifying history!)
    clearLocks();
    await service.addIncidentEvidence(incidentId, { indicatorId: targetIoc.id });
    assert.ok(lockCalls.includes(`incident:${incidentId}`));
    assert.ok(lockCalls.includes(`investigation:${incidentId}`));
    assert.ok(lockCalls.includes(`indicator:${targetIoc.id}`));

    // 7. linkDetectionToIncident
    const detections = await service.getDetectionsWorkspace();
    const firstDetection = detections.detections[0];
    assert.ok(firstDetection);
    clearLocks();
    await service.linkDetectionToIncident(firstDetection.id, incidentId);
    assert.ok(lockCalls.includes(`incident:${incidentId}`));
    assert.ok(lockCalls.includes(`investigation:${incidentId}`));
  });

  await runTest('G-2.2: concurrent updateIncident revalidates VALID_INCIDENT_TRANSITIONS after acquiring lock', async () => {
    const base = new SimulatedSentinelRepository();
    const { store } = createSerializingLockedStore(base);
    const service = new SentinelService(store, new SecurityDetectionEngine());

    const created = await service.createIncident({
      title: 'Concurrent Transition Race Test',
      description: 'Validates post-lock transition check.',
      severity: 'medium',
      category: 'policy_anomaly',
    });
    const incidentId = created.incident.id;
    assert.equal(created.incident.status, 'new');
    await service.updateIncident(incidentId, { status: 'open' });

    // Race: open -> resolved (wins lock) vs open -> containment (waits on lock; resolved -> containment is INVALID)
    const outcomes = await Promise.allSettled([
      service.updateIncident(incidentId, { status: 'resolved', resolutionSummary: 'Done' }),
      service.updateIncident(incidentId, { status: 'containment' }),
    ]);

    assert.equal(outcomes[0].status, 'fulfilled');
    assert.equal(outcomes[1].status, 'rejected');
    const err = outcomes[1].reason;
    assert.ok(err instanceof SentinelServiceError);
    assert.equal(err.statusCode, 400);
    assert.match(err.message, /Invalid status transition from "resolved" to "containment"/i);
  });

  await runTest('G-2.3: concurrent addIncidentEvidence and notes preserve all updates without lost writes', async () => {
    const base = new SimulatedSentinelRepository();
    const { store } = createSerializingLockedStore(base);
    const service = new SentinelService(store, new SecurityDetectionEngine());

    const created = await service.createIncident({
      title: 'Concurrent Evidence Race Test',
      description: 'Ensures serialized reads/locks avoid lost array updates.',
      severity: 'high',
      category: 'malware_execution',
    });
    const incidentId = created.incident.id;
    const allIndicators = await base.indicators.findAll();
    const ioc = allIndicators[0];
    assert.ok(ioc);
    const priorHistoryLen = ioc.history.length;

    await Promise.all([
      service.addIncidentEvidence(incidentId, { artifactLabel: 'art-alpha', indicatorId: ioc.id }),
      service.addIncidentEvidence(incidentId, { artifactLabel: 'art-beta', affectedAccount: 'svc-backup' }),
      service.addInvestigationNote(incidentId, { noteType: 'observation', content: 'note-one' }),
      service.addInvestigationNote(incidentId, { noteType: 'observation', content: 'note-two' }),
    ]);

    const finalDetail = await service.getIncidentDetail(incidentId);
    assert.ok(finalDetail.investigation.evidenceArtifacts.includes('art-alpha'));
    assert.ok(finalDetail.investigation.evidenceArtifacts.includes('art-beta'));
    assert.ok(finalDetail.investigation.evidenceArtifacts.includes(ioc.id));
    assert.ok(finalDetail.incident.affectedAccounts.includes('svc-backup'));
    const noteContents = new Set(finalDetail.investigation.notes.map((n) => n.content));
    assert.ok(noteContents.has('note-one'));
    assert.ok(noteContents.has('note-two'));

    const updatedIoc = await base.indicators.findById(ioc.id);
    assert.ok(updatedIoc && updatedIoc.history.length === priorHistoryLen + 1);
  });

  // =========================================================================
  // G-3: Threat indicator URL credential rejection & redaction
  // =========================================================================
  await runTest('G-3.1: indicatorValidator rejects URL credentials and redacts query/fragment secrets', () => {
    const withCreds = validateAndNormalizeIndicator(
      'url',
      'https://alice:superSecretPass@example.com/login?token=abc123',
    );
    assert.equal(withCreds.valid, false);
    assert.match(withCreds.error ?? '', /credentials/i);
    assert.equal((withCreds.error ?? '').includes('superSecretPass'), false);
    assert.equal((withCreds.error ?? '').includes('alice'), false);

    const userOnly = validateAndNormalizeIndicator('url', 'https://admin@example.com/path');
    assert.equal(userOnly.valid, false);

    const sensitive = validateAndNormalizeIndicator(
      'url',
      'https://example.com/reset?user=alice&token=TOP_SECRET_TOK&api_key=MY_KEY_999#access_token=HASH_SECRET',
    );
    assert.equal(sensitive.valid, true);
    assert.equal(sensitive.normalizedValue.includes('TOP_SECRET_TOK'), false);
    assert.equal(sensitive.normalizedValue.includes('MY_KEY_999'), false);
    assert.equal(sensitive.normalizedValue.includes('HASH_SECRET'), false);
    assert.ok(sensitive.normalizedValue.includes('user=alice'));
    assert.ok(sensitive.normalizedValue.includes('[REDACTED]'));

    // Non-URL indicators unchanged
    assert.equal(validateAndNormalizeIndicator('domain', 'Example.COM.').normalizedValue, 'example.com');
    assert.equal(validateAndNormalizeIndicator('ipv4', '198.51.100.25').normalizedValue, '198.51.100.25');
    assert.equal(validateAndNormalizeIndicator('cve', 'cve-2024-1234').normalizedValue, 'CVE-2024-1234');
  });

  await runTest('G-3.2: createThreatIndicator and lookupExternalProvider never persist or transmit raw secrets', async () => {
    const repo = new SimulatedSentinelRepository();
    const service = new SentinelService(repo, new SecurityDetectionEngine());

    // Credential-bearing URL rejected on create
    await assert.rejects(
      () =>
        service.createThreatIndicator({
          type: 'url',
          value: 'https://bob:s3cr3t!@phish.example/auth',
          description: 'Should be rejected',
        }),
      (err: unknown) =>
        err instanceof SentinelServiceError &&
        err.statusCode === 400 &&
        !err.message.includes('s3cr3t!'),
    );

    // Query-secret URL redacted in indicator row, history, and audit log
    const created = await service.createThreatIndicator({
      type: 'url',
      value: 'https://phish.example/verify?page=home&api_key=SECRET_API_42&token=SECRET_TOK_99',
      description: 'Test redacted IOC URL',
    });
    assert.equal(created.indicator.value.includes('SECRET_API_42'), false);
    assert.equal(created.indicator.value.includes('SECRET_TOK_99'), false);
    const allAudits = await repo.auditLogs.findAll();
    const serializedAll = JSON.stringify({
      indicator: created.indicator,
      audits: allAudits,
    });
    assert.equal(serializedAll.includes('SECRET_API_42'), false);
    assert.equal(serializedAll.includes('SECRET_TOK_99'), false);

    // Direct provider lookup rejects credential-bearing URLs
    await assert.rejects(
      () =>
        service.lookupExternalProvider('virustotal', {
          type: 'url',
          value: 'https://user:pass999@phish.example/check',
        }),
      (err: unknown) => err instanceof SentinelServiceError && err.statusCode === 400,
    );

    // Legacy stored credential-bearing URL is also blocked before provider call
    const legacy = await repo.indicators.create({
      ...created.indicator,
      id: 'IOC-LEGACY-CRED',
      value: 'https://legacy:pw777@legacy.example/a',
    });
    await assert.rejects(
      () => service.lookupExternalProvider('virustotal', { indicatorId: legacy.id }),
      (err: unknown) => err instanceof SentinelServiceError && err.statusCode === 400,
    );

    // Direct provider registry defense-in-depth never sends raw credentials or query tokens
    const capturedUrls: string[] = [];
    const capturedBodies: string[] = [];
    const registry = new ExternalThreatIntelRegistry({
      apiKeyOverrides: {
        virustotal: 'vt-test-key',
        urlhaus: 'uh-test-key',
        alienvault_otx: 'otx-test-key',
      },
      fetchFn: async (input, init) => {
        capturedUrls.push(String(input));
        if (init?.body) capturedBodies.push(String(init.body));
        return new Response(JSON.stringify({ query_status: 'no_results', pulse_info: { count: 0 } }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      },
    });
    const rawUrl = 'https://user:CRED_XYZ@evil.example/p?token=TOK_XYZ&ok=1';
    const normalized = normalizeIndicatorValue('url', rawUrl);
    assert.equal(normalized.includes('CRED_XYZ'), false);
    assert.equal(normalized.includes('TOK_XYZ'), false);

    const vt = registry.getProvider('virustotal')!;
    const vtRes = await vt.lookupIndicator(rawUrl, 'url');
    assert.equal(vtRes.indicatorValue.includes('CRED_XYZ'), false);
    assert.equal(vtRes.indicatorValue.includes('TOK_XYZ'), false);

    const uh = registry.getProvider('urlhaus')!;
    await uh.lookupIndicator(rawUrl, 'url');

    const otx = registry.getProvider('alienvault_otx')!;
    await otx.lookupIndicator(rawUrl, 'url');

    const sentData = `${capturedUrls.join('\n')}\n${capturedBodies.join('\n')}`;
    assert.equal(sentData.includes('CRED_XYZ'), false);
    assert.equal(sentData.includes('TOK_XYZ'), false);
    // Also confirm VT base64url segment did not encode secret
    const encodedSecret = Buffer.from(rawUrl).toString('base64url');
    assert.equal(sentData.includes(encodedSecret), false);
  });

  // =========================================================================
  // G-4: Sandbox DNS timeout & stale-running recovery
  // =========================================================================
  await runTest('G-4.1: safeFetchStaticWebsite bounds hanging initial and revalidation DNS lookups', async () => {
    const policy = {
      liveInspectionEnabled: true,
      allowedDomains: [],
      allowedPorts: [80, 443],
      maxRedirects: 2,
      maxResponseBytes: 65536,
      connectTimeoutMs: 1000,
      totalTimeoutMs: 2000,
    };

    const startInitial = Date.now();
    const initialTimeoutRes = await safeFetchStaticWebsite('https://slow-dns.example/', {
      policy,
      dnsTimeoutMs: 60,
      dnsLookup: () => new Promise(() => undefined), // hangs forever
    });
    assert.equal(initialTimeoutRes.outcome, 'timeout');
    assert.match(initialTimeoutRes.reason, /DNS resolution timed out/i);
    assert.ok(Date.now() - startInitial < 1000);

    let callCount = 0;
    const startReval = Date.now();
    const revalTimeoutRes = await safeFetchStaticWebsite('https://slow-reval.example/', {
      policy,
      dnsTimeoutMs: 60,
      dnsLookup: async () => {
        callCount += 1;
        if (callCount === 1) {
          return [{ address: '93.184.216.34', family: 4 }];
        }
        return new Promise(() => undefined); // hangs on revalidation
      },
    });
    assert.equal(callCount, 2);
    assert.equal(revalTimeoutRes.outcome, 'timeout');
    assert.match(revalTimeoutRes.reason, /DNS revalidation timed out/i);
    assert.ok(Date.now() - startReval < 1000);
  });

  await runTest('G-4.2: stale-running lease protects active analyses (409) and recovers expired leases', async () => {
    // 1. Check PostgreSQL claimForAnalysis SQL passes staleBeforeIso as $3::timestamptz
    let capturedSql = '';
    let capturedParams: readonly unknown[] = [];
    const pgRepo = new PostgresSandboxInvestigationRepository({
      query: async (sql: string, values?: readonly unknown[]) => {
        capturedSql = sql;
        capturedParams = values ?? [];
        return { rows: [], rowCount: 0 } as never;
      },
    });
    await pgRepo.claimForAnalysis('SBX-TEST', '2026-12-20T12:00:00.000Z', '2026-12-20T11:58:00.000Z');
    assert.match(capturedSql, /updated_at <= \$3::timestamptz/);
    assert.equal(capturedParams[2], '2026-12-20T11:58:00.000Z');

    // 2. Service-level active lease rejection vs expired lease recovery
    const prevLive = process.env.SANDBOX_LIVE_INSPECTION_ENABLED;
    process.env.SANDBOX_LIVE_INSPECTION_ENABLED = 'false';
    try {
      const repo = new SimulatedSentinelRepository();
      const service = new SentinelService(repo, new SecurityDetectionEngine(), undefined, {
        sandboxRunningLeaseMs: 60_000,
      });

      const created = await service.createSandboxInvestigation({
        url: 'https://stale-recovery.example/check',
        runImmediately: false,
      });
      const id = created.investigation.id;

      // Active running lease (updated 5 seconds ago) -> must reject with 409
      const freshRunningAt = new Date(Date.now() - 5_000).toISOString();
      await repo.sandboxInvestigations.update(id, {
        status: 'running',
        updatedAt: freshRunningAt,
      });
      await assert.rejects(
        () => service.analyzeSandboxInvestigation(id, { allowExternalProviders: false, allowAiAnalysis: false }),
        (err: unknown) => err instanceof SentinelServiceError && err.statusCode === 409,
      );

      // Expired running lease (updated 5 minutes ago > 60s lease) -> must reclaim and complete!
      const staleRunningAt = new Date(Date.now() - 300_000).toISOString();
      await repo.sandboxInvestigations.update(id, {
        status: 'running',
        updatedAt: staleRunningAt,
      });
      const recovered = await service.analyzeSandboxInvestigation(id, {
        allowExternalProviders: false,
        allowAiAnalysis: false,
      });
      assert.notEqual(recovered.investigation.status, 'running');
      assert.ok(recovered.investigation.completedAt);

      const audits = await repo.auditLogs.findAll();
      assert.ok(
        audits.some(
          (entry) =>
            entry.resourceId === id &&
            entry.action === 'sandbox.investigation.lease_reclaimed',
        ),
      );
    } finally {
      if (prevLive === undefined) {
        delete process.env.SANDBOX_LIVE_INSPECTION_ENABLED;
      } else {
        process.env.SANDBOX_LIVE_INSPECTION_ENABLED = prevLive;
      }
    }
  });

  await runTest('G-4.3: lease renewal prevents reclaiming active long-running analysis past leaseMs and stops on completion', async () => {
    // 1. Verify PostgreSQL renewAnalysisLease SQL is atomic and conditional on status + updated_at
    let capturedSql = '';
    let capturedParams: readonly unknown[] = [];
    const pgRepo = new PostgresSandboxInvestigationRepository({
      query: async (sql: string, values?: readonly unknown[]) => {
        capturedSql = sql;
        capturedParams = values ?? [];
        return { rows: [], rowCount: 0 } as never;
      },
    });
    await pgRepo.renewAnalysisLease(
      'SBX-RENEW',
      '2026-12-20T12:00:00.000Z',
      '2026-12-20T12:00:40.000Z',
    );
    assert.match(capturedSql, /SET updated_at = \$3::timestamptz/);
    assert.match(capturedSql, /status = 'running'/);
    assert.match(capturedSql, /updated_at = \$2::timestamptz/);
    assert.deepEqual(capturedParams, [
      'SBX-RENEW',
      '2026-12-20T12:00:00.000Z',
      '2026-12-20T12:00:40.000Z',
    ]);

    // 2. Service-level long-running analysis past leaseMs keeps renewing & blocks reclaim with 409
    const prevLive = process.env.SANDBOX_LIVE_INSPECTION_ENABLED;
    process.env.SANDBOX_LIVE_INSPECTION_ENABLED = 'false';
    try {
      const repo = new SimulatedSentinelRepository();
      let renewAttempts = 0;
      let renewSuccesses = 0;
      let lastSeenRenewedAt = 0;
      let activeTxDepth = 0;
      let renewSawActiveTx = false;

      const origRunInTx = repo.runInTransaction.bind(repo);
      repo.runInTransaction = async <T>(work: (tx: ISentinelDataStore) => Promise<T>) => {
        activeTxDepth += 1;
        try {
          return await origRunInTx(work);
        } finally {
          activeTxDepth -= 1;
        }
      };

      const origRenew = repo.sandboxInvestigations.renewAnalysisLease.bind(repo.sandboxInvestigations);
      repo.sandboxInvestigations.renewAnalysisLease = async (id, expectedUpdatedAt, nextUpdatedAt) => {
        renewAttempts += 1;
        if (activeTxDepth > 0) renewSawActiveTx = true;
        const result = await origRenew(id, expectedUpdatedAt, nextUpdatedAt);
        if (result) {
          renewSuccesses += 1;
          const ts = Date.parse(result.updatedAt);
          assert.ok(ts > lastSeenRenewedAt, 'Renewed updatedAt must advance monotonically');
          lastSeenRenewedAt = ts;
        }
        return result;
      };

      let releaseAnalysis!: () => void;
      let enteredWork!: () => void;
      const workStarted = new Promise<void>((resolve) => {
        enteredWork = resolve;
      });
      const holdWork = new Promise<void>((resolve) => {
        releaseAnalysis = resolve;
      });
      const service = new SentinelService(repo, new SecurityDetectionEngine(), undefined, {
        sandboxRunningLeaseMs: 120,
        sandboxLeaseRenewIntervalMs: 30,
      });

      const created = await service.createSandboxInvestigation({
        url: 'https://lease-renewal-active.example/check',
        runImmediately: false,
      });
      const id = created.investigation.id;

      const origFindEvents = repo.events.findAll.bind(repo.events);
      let blockOnce = true;
      repo.events.findAll = async (...args) => {
        if (blockOnce) {
          blockOnce = false;
          enteredWork();
          await holdWork;
        }
        return origFindEvents(...args);
      };

      const analysisPromise = service.analyzeSandboxInvestigation(id, {
        allowExternalProviders: false,
        allowAiAnalysis: false,
      });

      await workStarted;
      // Wait well past 2x the 120ms lease while work is still actively running
      await new Promise((resolve) => setTimeout(resolve, 280));
      assert.ok(renewSuccesses >= 2, `Expected >=2 lease renewals, got ${renewSuccesses}`);
      assert.equal(renewSawActiveTx, false, 'Lease renewal must not run inside a long-held DB transaction');

      // Linking an incident while running must preserve the active claim token (updatedAt)
      const beforeLink = (await repo.sandboxInvestigations.findById(id))!;
      const inc = (await repo.incidents.findAll())[0];
      await service.linkSandboxInvestigationToIncident(id, { incidentId: inc.id });
      const afterLink = (await repo.sandboxInvestigations.findById(id))!;
      assert.equal(afterLink.linkedIncidentId, inc.id);
      assert.equal(afterLink.updatedAt, beforeLink.updatedAt);

      // Reclaim attempt while actively renewing MUST fail with HTTP 409
      await assert.rejects(
        () => service.analyzeSandboxInvestigation(id, { allowExternalProviders: false, allowAiAnalysis: false }),
        (err: unknown) => err instanceof SentinelServiceError && err.statusCode === 409,
      );

      releaseAnalysis();
      const finished = await analysisPromise;
      assert.notEqual(finished.investigation.status, 'running');
      assert.ok(finished.investigation.completedAt);

      // Renewal must stop completely once analysis completes
      const attemptsAtCompletion = renewAttempts;
      await new Promise((resolve) => setTimeout(resolve, 100));
      assert.equal(renewAttempts, attemptsAtCompletion, 'Renewal timer must stop after completion');

      const audits = await repo.auditLogs.findAll();
      assert.equal(
        audits.some((a) => a.resourceId === id && a.action === 'sandbox.investigation.lease_reclaimed'),
        false,
      );
    } finally {
      if (prevLive === undefined) {
        delete process.env.SANDBOX_LIVE_INSPECTION_ENABLED;
      } else {
        process.env.SANDBOX_LIVE_INSPECTION_ENABLED = prevLive;
      }
    }
  });

  await runTest('G-4.4: stale analysis cannot overwrite newer claim on success or failure, and handles transient renewal errors', async () => {
    const prevLive = process.env.SANDBOX_LIVE_INSPECTION_ENABLED;
    process.env.SANDBOX_LIVE_INSPECTION_ENABLED = 'false';
    try {
      // Scenario A: Newer claim takes over; stale analysis SUCCEEDS -> must throw 409 and NOT overwrite
      {
        const repo = new SimulatedSentinelRepository();
        let renewNullCount = 0;
        let renewAttempts = 0;
        const origRenew = repo.sandboxInvestigations.renewAnalysisLease.bind(repo.sandboxInvestigations);
        repo.sandboxInvestigations.renewAnalysisLease = async (id, expected, next) => {
          renewAttempts += 1;
          const res = await origRenew(id, expected, next);
          if (!res) renewNullCount += 1;
          return res;
        };

        let enteredWork!: () => void;
        let releaseWork!: () => void;
        const workStarted = new Promise<void>((r) => { enteredWork = r; });
        const holdWork = new Promise<void>((r) => { releaseWork = r; });
        const service = new SentinelService(repo, new SecurityDetectionEngine(), undefined, {
          sandboxRunningLeaseMs: 120,
          sandboxLeaseRenewIntervalMs: 30,
        });
        const created = await service.createSandboxInvestigation({
          url: 'https://stale-overwrite-success.example/check',
          runImmediately: false,
        });
        const id = created.investigation.id;

        const origFindEvents = repo.events.findAll.bind(repo.events);
        let blockOnce = true;
        repo.events.findAll = async (...args) => {
          if (blockOnce) {
            blockOnce = false;
            enteredWork();
            await holdWork;
          }
          return origFindEvents(...args);
        };

        const staleRun = service.analyzeSandboxInvestigation(id, {
          allowExternalProviders: false,
          allowAiAnalysis: false,
        });
        await workStarted;

        // Simulate newer analysis reclaiming the lease with a newer running token
        const newerClaimToken = new Date(Date.now() + 60_000).toISOString();
        await repo.sandboxInvestigations.update(id, {
          status: 'running',
          updatedAt: newerClaimToken,
          notes: ['owned-by-newer-analysis'],
        });

        // Wait briefly so renewal attempts observe claim loss and stop
        await new Promise((resolve) => setTimeout(resolve, 100));
        assert.equal(renewNullCount, 1, 'Renewal must stop immediately after observing claim loss');
        const attemptsAfterLoss = renewAttempts;
        await new Promise((resolve) => setTimeout(resolve, 80));
        assert.equal(renewAttempts, attemptsAfterLoss, 'No further renewals after claim loss');

        releaseWork();
        await assert.rejects(
          () => staleRun,
          (err: unknown) => err instanceof SentinelServiceError && err.statusCode === 409,
        );

        const preserved = (await repo.sandboxInvestigations.findById(id))!;
        assert.equal(preserved.status, 'running');
        assert.equal(preserved.updatedAt, newerClaimToken);
        assert.deepEqual(preserved.notes, ['owned-by-newer-analysis']);
        const audits = await repo.auditLogs.findAll();
        assert.equal(
          audits.some((a) => a.resourceId === id && a.action === 'sandbox.investigation.analyzed'),
          false,
        );
        assert.equal(
          audits.some((a) => a.resourceId === id && a.action === 'sandbox.investigation.analysis_failed'),
          false,
        );
      }

      // Scenario B: Newer claim takes over; stale analysis FAILS -> must NOT overwrite with failed state
      {
        const repo = new SimulatedSentinelRepository();
        let enteredWork!: () => void;
        let failWork!: (err: Error) => void;
        const workStarted = new Promise<void>((r) => { enteredWork = r; });
        const holdWork = new Promise<void>((_r, reject) => { failWork = reject; });
        const service = new SentinelService(repo, new SecurityDetectionEngine(), undefined, {
          sandboxRunningLeaseMs: 120,
          sandboxLeaseRenewIntervalMs: 30,
        });
        const created = await service.createSandboxInvestigation({
          url: 'https://stale-overwrite-failure.example/check',
          runImmediately: false,
        });
        const id = created.investigation.id;

        const origFindEvents = repo.events.findAll.bind(repo.events);
        let blockOnce = true;
        repo.events.findAll = async (...args) => {
          if (blockOnce) {
            blockOnce = false;
            enteredWork();
            await holdWork;
          }
          return origFindEvents(...args);
        };

        const staleRun = service.analyzeSandboxInvestigation(id, {
          allowExternalProviders: false,
          allowAiAnalysis: false,
        });
        await workStarted;

        const newerClaimToken = new Date(Date.now() + 60_000).toISOString();
        await repo.sandboxInvestigations.update(id, {
          status: 'running',
          updatedAt: newerClaimToken,
          notes: ['owned-by-newer-analysis-b'],
        });

        // Fail stale analysis immediately (even before renewal timer notices) -> fenced by findByIdForUpdate!
        failWork(new Error('STALE_NETWORK_FAILURE'));
        await assert.rejects(() => staleRun, /STALE_NETWORK_FAILURE/);

        const preserved = (await repo.sandboxInvestigations.findById(id))!;
        assert.equal(preserved.status, 'running');
        assert.equal(preserved.updatedAt, newerClaimToken);
        assert.deepEqual(preserved.notes, ['owned-by-newer-analysis-b']);
        const audits = await repo.auditLogs.findAll();
        assert.equal(
          audits.some((a) => a.resourceId === id && a.action === 'sandbox.investigation.analysis_failed'),
          false,
        );
      }

      // Scenario C: Transient renewal error is caught cleanly and next renewal succeeds
      {
        const repo = new SimulatedSentinelRepository();
        let calls = 0;
        let recoveredRenew = false;
        const origRenew = repo.sandboxInvestigations.renewAnalysisLease.bind(repo.sandboxInvestigations);
        repo.sandboxInvestigations.renewAnalysisLease = async (id, expected, next) => {
          calls += 1;
          if (calls === 1) {
            throw new Error('transient renewal error');
          }
          const res = await origRenew(id, expected, next);
          if (res) recoveredRenew = true;
          return res;
        };

        let enteredWork!: () => void;
        let releaseWork!: () => void;
        const workStarted = new Promise<void>((r) => { enteredWork = r; });
        const holdWork = new Promise<void>((r) => { releaseWork = r; });
        const service = new SentinelService(repo, new SecurityDetectionEngine(), undefined, {
          sandboxRunningLeaseMs: 120,
          sandboxLeaseRenewIntervalMs: 30,
        });
        const created = await service.createSandboxInvestigation({
          url: 'https://transient-renewal-error.example/check',
          runImmediately: false,
        });
        const id = created.investigation.id;

        const origFindEvents = repo.events.findAll.bind(repo.events);
        let blockOnce = true;
        repo.events.findAll = async (...args) => {
          if (blockOnce) {
            blockOnce = false;
            enteredWork();
            await holdWork;
          }
          return origFindEvents(...args);
        };

        const run = service.analyzeSandboxInvestigation(id, {
          allowExternalProviders: false,
          allowAiAnalysis: false,
        });
        await workStarted;
        await new Promise((resolve) => setTimeout(resolve, 110));
        assert.equal(recoveredRenew, true, 'Renewal must recover cleanly after transient error');
        releaseWork();
        const completed = await run;
        assert.notEqual(completed.investigation.status, 'running');
      }
    } finally {
      if (prevLive === undefined) {
        delete process.env.SANDBOX_LIVE_INSPECTION_ENABLED;
      } else {
        process.env.SANDBOX_LIVE_INSPECTION_ENABLED = prevLive;
      }
    }
  });

  // =========================================================================
  // G-5, G-6, G-9: Trust proxy, route rate limits, GET report audit & headers
  // =========================================================================
  await runTest('G-5.1: resolveTrustProxySetting enforces explicit safe values and rejects bare true', () => {
    assert.equal(resolveTrustProxySetting(undefined), false);
    assert.equal(resolveTrustProxySetting(''), false);
    assert.equal(resolveTrustProxySetting('false'), false);
    assert.equal(resolveTrustProxySetting('0'), false);
    assert.equal(resolveTrustProxySetting('1'), 1);
    assert.equal(resolveTrustProxySetting('2'), 2);
    assert.equal(resolveTrustProxySetting('loopback'), 'loopback');
    assert.deepEqual(resolveTrustProxySetting('loopback, 10.0.0.0/8'), ['loopback', '10.0.0.0/8']);
    assert.throws(() => resolveTrustProxySetting('true'), /Refusing to set Express trust proxy/i);
    assert.throws(() => resolveTrustProxySetting('invalid-host'), /Invalid TRUST_PROXY/i);
  });

  await runTest('G-5.2, G-6, G-9: rate limiting on lookup/export/link, no audit writes on GET reports, and global security headers', async () => {
    const appCtx = await startTestApp({
      providerLookupMax: 1,
      reportExportMax: 2,
      sandboxMax: 1,
      sandboxExportMax: 1,
    });
    try {
      // Global security headers on health & 404 & absence of x-powered-by
      const healthRes = await fetch(`${appCtx.baseUrl}/api/v1/health`);
      assert.equal(healthRes.status, 200);
      assert.equal(healthRes.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(healthRes.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');
      assert.equal(healthRes.headers.get('x-powered-by'), null);

      const notFoundRes = await fetch(`${appCtx.baseUrl}/api/does-not-exist`);
      assert.equal(notFoundRes.status, 404);
      assert.equal(notFoundRes.headers.get('x-content-type-options'), 'nosniff');
      assert.equal(notFoundRes.headers.get('referrer-policy'), 'strict-origin-when-cross-origin');

      // Provider lookup rate limiting (limit=1)
      const lookup1 = await fetch(`${appCtx.baseUrl}/api/v1/intelligence/providers/virustotal/lookup`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: appCtx.authCookie },
        body: JSON.stringify({ type: 'domain', value: 'example.com' }),
      });
      assert.equal(lookup1.status, 200);
      const lookup2 = await fetch(`${appCtx.baseUrl}/api/v1/intelligence/providers/virustotal/lookup`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: appCtx.authCookie },
        body: JSON.stringify({ type: 'domain', value: 'example.com' }),
      });
      assert.equal(lookup2.status, 429);
      assert.ok(lookup2.headers.get('retry-after'));

      // Explicit POST report export writes audit log & sets nosniff
      const auditsBeforeExport = (await appCtx.repo.auditLogs.findAll()).length;
      const exportRes = await fetch(`${appCtx.baseUrl}/api/v1/reports/export`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: appCtx.authCookie },
        body: JSON.stringify({ reportType: 'executive_security_summary', format: 'csv', reportingPeriod: 'all' }),
      });
      assert.equal(exportRes.status, 200);
      assert.equal(exportRes.headers.get('x-content-type-options'), 'nosniff');
      const reportId = exportRes.headers.get('x-sentinel-report-id');
      assert.ok(reportId);
      const auditsAfterExport = (await appCtx.repo.auditLogs.findAll()).length;
      assert.equal(auditsAfterExport, auditsBeforeExport + 1);

      // GET report download must NOT create an audit log entry
      const dlRes = await fetch(`${appCtx.baseUrl}/api/v1/reports/${reportId}/download?format=csv`, {
        headers: { Cookie: appCtx.authCookie },
      });
      assert.equal(dlRes.status, 200);
      assert.equal(dlRes.headers.get('x-content-type-options'), 'nosniff');
      assert.equal((await appCtx.repo.auditLogs.findAll()).length, auditsAfterExport);

      // Third report export/download request hits reportExportLimiter (limit=2)
      const dlBlocked = await fetch(`${appCtx.baseUrl}/api/v1/reports/${reportId}/download?format=csv`, {
        headers: { Cookie: appCtx.authCookie },
      });
      assert.equal(dlBlocked.status, 429);

      // GET sandbox report preview must NOT create an audit log entry
      const auditsBeforeSbxPreview = (await appCtx.repo.auditLogs.findAll()).length;
      const sbxPreview = await fetch(`${appCtx.baseUrl}/api/sandbox/investigations/SBX-INV-1001/report`, {
        headers: { Cookie: appCtx.authCookie },
      });
      assert.equal(sbxPreview.status, 200);
      assert.equal((await appCtx.repo.auditLogs.findAll()).length, auditsBeforeSbxPreview);

      // POST sandbox report export writes audit log & enforces sandboxExportGuard (limit=1)
      const sbxExport1 = await fetch(`${appCtx.baseUrl}/api/sandbox/investigations/SBX-INV-1001/report/export`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: appCtx.authCookie },
        body: JSON.stringify({ format: 'csv' }),
      });
      assert.equal(sbxExport1.status, 200);
      assert.equal((await appCtx.repo.auditLogs.findAll()).length, auditsBeforeSbxPreview + 1);

      const sbxExport2 = await fetch(`${appCtx.baseUrl}/api/sandbox/investigations/SBX-INV-1001/report/export`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: appCtx.authCookie },
        body: JSON.stringify({ format: 'csv' }),
      });
      assert.equal(sbxExport2.status, 429);

      // POST sandbox link-incident enforces sandboxMutationGuard (limit=1)
      const allIncidents = await appCtx.repo.incidents.findAll();
      const link1 = await fetch(`${appCtx.baseUrl}/api/sandbox/investigations/SBX-INV-1001/link-incident`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: appCtx.authCookie },
        body: JSON.stringify({ incidentId: allIncidents[0].id }),
      });
      assert.equal(link1.status, 200);
      const link2 = await fetch(`${appCtx.baseUrl}/api/sandbox/investigations/SBX-INV-1001/link-incident`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: appCtx.authCookie },
        body: JSON.stringify({ incidentId: allIncidents[0].id }),
      });
      assert.equal(link2.status, 429);
    } finally {
      await appCtx.close();
    }
  });

  const failed = results.filter((r) => !r.passed);
  console.log(`\nSummary: ${results.length - failed.length}/${results.length} passed.`);
  if (failed.length > 0) {
    process.exitCode = 1;
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
