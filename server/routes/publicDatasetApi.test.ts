import assert from 'node:assert/strict';
import express from 'express';
import http from 'node:http';
import type { AddressInfo } from 'node:net';
import { SecurityDetectionEngine } from '../detection/detectionEngine.ts';
import { SimulatedSentinelRepository } from '../repositories/simulated/SimulatedSentinelRepository.ts';
import { SentinelService } from '../services/sentinelService.ts';
import { createSentinelRouter, type SentinelRouterOptions } from './sentinelRoutes.ts';
import {
  generateSessionToken,
  hashSessionToken,
  SESSION_COOKIE_NAME,
} from '../auth/session.ts';

const testServerAuthCookies = new Map<number, string>();

interface HttpJsonResponse {
  status: number;
  headers: http.IncomingHttpHeaders;
  rawBody: string;
  json: any;
}

function buildMultipartBody(params: {
  boundary: string;
  fields?: Record<string, string>;
  files?: Array<{
    fieldName: string;
    fileName: string;
    contentType?: string;
    content: Buffer | string;
  }>;
}): Buffer {
  const chunks: Buffer[] = [];
  const { boundary, fields = {}, files = [] } = params;

  for (const [key, value] of Object.entries(fields)) {
    chunks.push(
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="${key}"\r\n\r\n${value}\r\n`,
        'utf8',
      ),
    );
  }

  for (const file of files) {
    const dataBuf = Buffer.isBuffer(file.content)
      ? file.content
      : Buffer.from(file.content, 'utf8');
    chunks.push(
      Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="${file.fieldName}"; filename="${file.fileName}"\r\nContent-Type: ${file.contentType ?? 'text/plain'}\r\n\r\n`,
        'utf8',
      ),
    );
    chunks.push(dataBuf);
    chunks.push(Buffer.from('\r\n', 'utf8'));
  }

  chunks.push(Buffer.from(`--${boundary}--\r\n`, 'utf8'));
  return Buffer.concat(chunks);
}

function sendHttpRequest(
  port: number,
  method: string,
  path: string,
  options?: {
    headers?: Record<string, string>;
    body?: Buffer | string;
  },
): Promise<HttpJsonResponse> {
  const mergedHeaders: Record<string, string> = { ...(options?.headers ?? {}) };
  const hasCookieHeader = Object.keys(mergedHeaders).some((k) => k.toLowerCase() === 'cookie');
  const portCookie = testServerAuthCookies.get(port);
  if (!hasCookieHeader && portCookie) {
    mergedHeaders.Cookie = portCookie;
  }
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        hostname: '127.0.0.1',
        port,
        method,
        path,
        headers: mergedHeaders,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
        res.on('end', () => {
          const rawBody = Buffer.concat(chunks).toString('utf8');
          let json: any = null;
          try {
            json = JSON.parse(rawBody);
          } catch {
            json = null;
          }
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            rawBody,
            json,
          });
        });
      },
    );

    req.on('error', reject);
    if (options?.body !== undefined) {
      req.write(options.body);
    }
    req.end();
  });
}

async function createTestServer(routerOptions?: SentinelRouterOptions) {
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
    userAgentSummary: 'PublicDatasetApiTest/1.0',
  });
  const authCookie = `${SESSION_COOKIE_NAME}=${encodeURIComponent(sessionToken)}`;
  const engine = new SecurityDetectionEngine();
  const service = new SentinelService(repo, engine);

  const app = express();
  app.use(express.json({ limit: '1mb' }));
  app.use('/api/v1', createSentinelRouter(service, routerOptions));
  app.use((err: unknown, _req: express.Request, res: express.Response, _next: express.NextFunction) => {
    res.status(500).json({ ok: false, error: 'Internal server error.' });
  });

  const server = http.createServer(app);
  await new Promise<void>((resolve) => server.listen(0, '127.0.0.1', resolve));
  const port = (server.address() as AddressInfo).port;
  testServerAuthCookies.set(port, authCookie);

  return {
    port,
    repo,
    engine,
    service,
    authCookie,
    close: () => {
      testServerAuthCookies.delete(port);
      return new Promise<void>((resolve) => server.close(() => resolve()));
    },
  };
}

function buildSyntheticOpenSshFixture(): string {
  // Synthetic RFC 5737 TEST-NET OpenSSH log fixture (no bundled Loghub data)
  // Triggers PUB-RULE-SSH-001 (5+ failures from 198.51.100.42),
  // PUB-RULE-SSH-002 (3+ distinct invalid users from 203.0.113.77),
  // and PUB-RULE-SSH-003 (5 failures followed by 1 accepted login from 198.51.100.42).
  return [
    'Dec 10 06:55:46 LabSZ sshd[24200]: Failed password for root from 198.51.100.42 port 51201 ssh2',
    'Dec 10 06:55:50 LabSZ sshd[24201]: Failed password for root from 198.51.100.42 port 51202 ssh2',
    'Dec 10 06:55:54 LabSZ sshd[24202]: Failed password for root from 198.51.100.42 port 51203 ssh2',
    'Dec 10 06:55:58 LabSZ sshd[24203]: Failed password for root from 198.51.100.42 port 51204 ssh2',
    'Dec 10 06:56:02 LabSZ sshd[24204]: Failed password for root from 198.51.100.42 port 51205 ssh2',
    'Dec 10 06:56:30 LabSZ sshd[24205]: Accepted password for opsadmin from 198.51.100.42 port 51206 ssh2',
    'Dec 10 07:01:01 LabSZ sshd[24301]: Invalid user oracle from 203.0.113.77',
    'Dec 10 07:01:05 LabSZ sshd[24302]: Invalid user postgres from 203.0.113.77',
    'Dec 10 07:01:09 LabSZ sshd[24303]: Invalid user deploy from 203.0.113.77',
    'Dec 10 07:01:12 LabSZ sshd[24304]: Invalid user backup from 203.0.113.77',
  ].join('\n');
}

async function runTests() {
  let passed = 0;
  const run = async (name: string, fn: () => Promise<void>) => {
    try {
      await fn();
      passed += 1;
      console.log(`  PASS: ${name}`);
    } catch (err) {
      console.error(`  FAIL: ${name}`);
      throw err;
    }
  };

  console.log('Stage 6D — Public Dataset APIs, Import Management & Detection Configuration Tests');

  // -------------------------------------------------------------------------
  // 1. Dataset Catalog API
  // -------------------------------------------------------------------------
  await run('1. GET /api/v1/datasets returns catalog, attribution, user-supplied notice, and limits', async () => {
    const ctx = await createTestServer();
    try {
      const res = await sendHttpRequest(ctx.port, 'GET', '/api/v1/datasets');
      assert.equal(res.status, 200);
      assert.equal(res.json.ok, true);
      assert.equal(res.json.meta.originMode, 'PUBLIC_DATASET');
      assert.equal(res.json.meta.isSimulated, false);

      const datasets = res.json.data.datasets;
      assert.ok(Array.isArray(datasets) && datasets.length >= 1);
      const loghub = datasets.find((d: any) => d.datasetId === 'loghub-openssh-2k');
      assert.ok(loghub);
      assert.equal(loghub.adapterId, 'loghub_openssh');
      assert.equal(loghub.origin, 'PUBLIC_DATASET');
      assert.equal(loghub.requiresUserSuppliedFile, true);
      assert.equal(loghub.isHistorical, true);
      assert.equal(loghub.adapterEnabled, true);
      assert.ok(loghub.attribution.includes('Loghub'));
      assert.ok(loghub.redistributionNote.includes('does not bundle'));

      const limits = res.json.data.limits;
      assert.equal(limits.maxFileBytes, 2 * 1024 * 1024);
      assert.equal(limits.maxRecordsPerImport, 5000);
      assert.equal(limits.maxLineLength, 2048);
      assert.deepEqual(limits.allowedExtensions, ['.log', '.txt']);
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 2. Valid Upload, No Raw File Content Exposure, and Idempotent Duplicate
  // -------------------------------------------------------------------------
  await run('2. POST /api/v1/datasets/import ingests valid OpenSSH file (201), omits raw content, and handles duplicate re-import idempotently (200)', async () => {
    const ctx = await createTestServer();
    try {
      const fixture = buildSyntheticOpenSshFixture();
      const boundary = '----SentinelTestBoundary01';
      const body = buildMultipartBody({
        boundary,
        fields: {
          datasetId: 'loghub-openssh-2k',
          adapterId: 'loghub_openssh',
          sourceIdentifier: 'stage6d-test-openssh',
          hasStableSourceLineNumbers: 'true',
          sourceLineOffset: '0',
        },
        files: [
          {
            fieldName: 'file',
            fileName: 'openssh_sample.log',
            content: fixture,
          },
        ],
      });

      const res1 = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(body.byteLength),
        },
        body,
      });

      assert.equal(res1.status, 201);
      assert.equal(res1.json.ok, true);
      assert.equal(res1.json.meta.originMode, 'PUBLIC_DATASET');
      assert.equal(res1.json.data.idempotentDuplicate, false);
      assert.equal(res1.json.data.importRecord.origin, 'PUBLIC_DATASET');
      assert.equal(res1.json.data.importRecord.isSimulated, false);
      assert.equal(res1.json.data.importRecord.importedEventsCount, 10);
      assert.equal(res1.json.data.importRecord.timestampYearInferredCount, 10);
      assert.equal(res1.json.data.importRecord.status, 'completed_with_warnings');
      assert.ok(
        res1.json.data.importRecord.warnings.some((w: string) => w.includes('lacked a calendar year')),
      );
      // Verify raw log contents are NOT returned verbatim in the import response
      assert.ok(!res1.rawBody.includes('Failed password for root from 198.51.100.42'));
      assert.ok(!res1.rawBody.includes('Accepted password for opsadmin'));

      // Duplicate re-upload of identical file
      const res2 = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(body.byteLength),
        },
        body,
      });

      assert.equal(res2.status, 200);
      assert.equal(res2.json.ok, true);
      assert.equal(res2.json.data.idempotentDuplicate, true);
      assert.equal(res2.json.data.importRecord.status, 'duplicate_skipped');
      assert.equal(res2.json.data.importRecord.importedEventsCount, 0);

      // Verify audit logs do not contain raw log content
      const auditRes = await sendHttpRequest(ctx.port, 'GET', '/api/v1/audit?resourceType=dataset_import');
      assert.equal(auditRes.status, 200);
      assert.ok(auditRes.json.data.length >= 2);
      assert.ok(!auditRes.rawBody.includes('Failed password for root from 198.51.100.42'));
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 3. Upload Security Rejections (>2MB, Binary, Invalid UTF-8, Traversal, Bad Ext, Record Limit, Bad Metadata)
  // -------------------------------------------------------------------------
  await run('3. POST /api/v1/datasets/import enforces 413 oversized, binary, UTF-8, path traversal, extension, record limit, and metadata validation', async () => {
    const ctx = await createTestServer({
      datasetImportLimiter: { maxRequestsPerWindow: 50, maxConcurrent: 5 },
    });
    try {
      const postUpload = (
        fields: Record<string, string>,
        fileName: string,
        content: Buffer | string,
      ) => {
        const boundary = '----SentinelSecBoundary';
        const body = buildMultipartBody({
          boundary,
          fields,
          files: [{ fieldName: 'file', fileName, content }],
        });
        return sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
          headers: {
            'Content-Type': `multipart/form-data; boundary=${boundary}`,
            'Content-Length': String(body.byteLength),
          },
          body,
        });
      };

      // (a) Oversized > 2 MB -> HTTP 413
      const oversizedBuf = Buffer.alloc(2 * 1024 * 1024 + 128, 0x61); // 'a'
      const resOversized = await postUpload(
        { datasetId: 'loghub-openssh-2k' },
        'huge.log',
        oversizedBuf,
      );
      assert.equal(resOversized.status, 413);
      assert.equal(resOversized.json.ok, false);
      assert.equal(resOversized.json.errorCode, 'FILE_TOO_LARGE');

      // (b) Binary ELF payload -> HTTP 400
      const elfBuf = Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]);
      const resBinary = await postUpload(
        { datasetId: 'loghub-openssh-2k' },
        'binary.log',
        elfBuf,
      );
      assert.equal(resBinary.status, 400);
      assert.equal(resBinary.json.errorCode, 'BINARY_CONTENT_REJECTED');

      // (c) Invalid UTF-8 bytes -> HTTP 400
      const badUtf8 = Buffer.from([0x44, 0x65, 0x63, 0x20, 0x80, 0xff, 0xfe, 0x0a]);
      const resUtf8 = await postUpload(
        { datasetId: 'loghub-openssh-2k' },
        'bad_utf8.log',
        badUtf8,
      );
      assert.equal(resUtf8.status, 400);
      assert.equal(resUtf8.json.errorCode, 'INVALID_UTF8');

      // (d) Path traversal filename -> HTTP 400
      const resTraversal = await postUpload(
        { datasetId: 'loghub-openssh-2k' },
        '../../etc/passwd.log',
        'Dec 10 06:55:46 LabSZ sshd[1]: Failed password for root from 198.51.100.1 port 1234 ssh2\n',
      );
      assert.equal(resTraversal.status, 400);
      assert.equal(resTraversal.json.errorCode, 'PATH_TRAVERSAL_REJECTED');

      // (e) Unsupported file extension -> HTTP 400
      const resExt = await postUpload(
        { datasetId: 'loghub-openssh-2k' },
        'payload.exe',
        'Dec 10 06:55:46 LabSZ sshd[1]: Failed password for root from 198.51.100.1 port 1234 ssh2\n',
      );
      assert.equal(resExt.status, 400);
      assert.equal(resExt.json.errorCode, 'UNSUPPORTED_EXTENSION');

      // (f) Record limit > 5,000 -> HTTP 400
      const lines5005: string[] = [];
      for (let i = 0; i < 5005; i++) {
        lines5005.push(
          `Dec 10 06:55:46 LabSZ sshd[${10000 + i}]: Failed password for root from 198.51.100.9 port ${20000 + i} ssh2`,
        );
      }
      const resRecordLimit = await postUpload(
        { datasetId: 'loghub-openssh-2k' },
        'too_many.log',
        lines5005.join('\n'),
      );
      assert.equal(resRecordLimit.status, 400);
      assert.equal(resRecordLimit.json.errorCode, 'RECORD_LIMIT_EXCEEDED');

      // (g) Unknown datasetId -> HTTP 404
      const resUnknownDataset = await postUpload(
        { datasetId: 'nonexistent-dataset' },
        'valid.log',
        'Dec 10 06:55:46 LabSZ sshd[1]: Failed password for root from 198.51.100.1 port 1234 ssh2\n',
      );
      assert.equal(resUnknownDataset.status, 404);

      // (h) Malformed metadata (bad referenceYear, bad boolean, bad offset, unknown form field) -> HTTP 400
      const resBadYear = await postUpload(
        { datasetId: 'loghub-openssh-2k', referenceYear: '1899' },
        'valid.log',
        'Dec 10 06:55:46 LabSZ sshd[1]: Failed password for root from 198.51.100.1 port 1234 ssh2\n',
      );
      assert.equal(resBadYear.status, 400);

      const resBadBool = await postUpload(
        { datasetId: 'loghub-openssh-2k', hasStableSourceLineNumbers: 'maybe' },
        'valid.log',
        'Dec 10 06:55:46 LabSZ sshd[1]: Failed password for root from 198.51.100.1 port 1234 ssh2\n',
      );
      assert.equal(resBadBool.status, 400);

      const resBadOffset = await postUpload(
        { datasetId: 'loghub-openssh-2k', sourceLineOffset: '-5' },
        'valid.log',
        'Dec 10 06:55:46 LabSZ sshd[1]: Failed password for root from 198.51.100.1 port 1234 ssh2\n',
      );
      assert.equal(resBadOffset.status, 400);

      const resUnknownField = await postUpload(
        { datasetId: 'loghub-openssh-2k', injectedField: 'evil' },
        'valid.log',
        'Dec 10 06:55:46 LabSZ sshd[1]: Failed password for root from 198.51.100.1 port 1234 ssh2\n',
      );
      assert.equal(resUnknownField.status, 400);

      // Verify zero stack traces or local filesystem paths leaked
      for (const r of [resOversized, resBinary, resUtf8, resTraversal, resExt, resRecordLimit, resUnknownDataset]) {
        assert.ok(!r.rawBody.includes('/app/applet'));
        assert.ok(!r.rawBody.includes('at Object.'));
      }
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 4. Import History, Pagination & Lookup API
  // -------------------------------------------------------------------------
  await run('4. GET /api/v1/datasets/imports and /:importId support newest-first sorting, filtering, pagination, 400, and 404', async () => {
    const ctx = await createTestServer();
    try {
      const uploadFile = async (
        fileName: string,
        content: string,
        sourceIdentifier: string,
        extraFields: Record<string, string> = {},
      ) => {
        const boundary = '----SentinelHistBoundary';
        const body = buildMultipartBody({
          boundary,
          fields: { datasetId: 'loghub-openssh-2k', sourceIdentifier, ...extraFields },
          files: [{ fieldName: 'file', fileName, content }],
        });
        return sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
          headers: {
            'Content-Type': `multipart/form-data; boundary=${boundary}`,
            'Content-Length': String(body.byteLength),
          },
          body,
        });
      };

      const r1 = await uploadFile(
        'batch_one.log',
        'Dec 10 06:55:46 LabSZ sshd[101]: Failed password for root from 198.51.100.11 port 41001 ssh2\n',
        'batch-alpha',
        { referenceYear: '2016' },
      );
      assert.equal(r1.status, 201);
      assert.equal(r1.json.data.importRecord.status, 'completed');
      assert.equal(r1.json.data.importRecord.referenceYearUsed, 2016);
      assert.equal(r1.json.data.importRecord.timestampYearInferredCount, 1);
      const id1 = r1.json.data.importRecord.importId;

      await new Promise((r) => setTimeout(r, 15));

      const r2 = await uploadFile(
        'batch_two.log',
        [
          'Dec 10 06:56:46 LabSZ sshd[102]: Failed password for admin from 198.51.100.12 port 41002 ssh2',
          'NOT A VALID SYSLOG LINE AT ALL',
        ].join('\n'),
        'batch-beta',
      );
      assert.equal(r2.status, 201);
      const id2 = r2.json.data.importRecord.importId;
      assert.equal(r2.json.data.importRecord.status, 'completed_with_warnings');

      // List newest-first with pagination
      const page1 = await sendHttpRequest(ctx.port, 'GET', '/api/v1/datasets/imports?limit=1&offset=0');
      assert.equal(page1.status, 200);
      assert.equal(page1.json.data.pagination.total, 2);
      assert.equal(page1.json.data.pagination.returned, 1);
      assert.equal(page1.json.data.pagination.hasMore, true);
      assert.equal(page1.json.data.imports[0].importId, id2);

      const page2 = await sendHttpRequest(ctx.port, 'GET', '/api/v1/datasets/imports?limit=1&offset=1');
      assert.equal(page2.status, 200);
      assert.equal(page2.json.data.imports[0].importId, id1);
      assert.equal(page2.json.data.pagination.hasMore, false);

      // Filter by status & search
      const warnOnly = await sendHttpRequest(
        ctx.port,
        'GET',
        '/api/v1/datasets/imports?status=completed_with_warnings&search=batch-beta',
      );
      assert.equal(warnOnly.status, 200);
      assert.equal(warnOnly.json.data.imports.length, 1);
      assert.equal(warnOnly.json.data.imports[0].importId, id2);

      // Lookup by ID
      const byId = await sendHttpRequest(ctx.port, 'GET', `/api/v1/datasets/imports/${id1}`);
      assert.equal(byId.status, 200);
      assert.equal(byId.json.data.importId, id1);
      assert.equal(byId.json.data.sourceIdentifier, 'batch-alpha');

      // Unknown ID -> 404
      const missing = await sendHttpRequest(ctx.port, 'GET', '/api/v1/datasets/imports/DS-IMP-9999');
      assert.equal(missing.status, 404);

      // Malformed pagination/status -> 400
      const badLimit = await sendHttpRequest(ctx.port, 'GET', '/api/v1/datasets/imports?limit=999');
      assert.equal(badLimit.status, 400);
      const badOffset = await sendHttpRequest(ctx.port, 'GET', '/api/v1/datasets/imports?offset=-1');
      assert.equal(badOffset.status, 400);
      const badStatus = await sendHttpRequest(ctx.port, 'GET', '/api/v1/datasets/imports?status=unknown');
      assert.equal(badStatus.status, 400);
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 5. Security Event API Filtering & Backward Compatibility
  // -------------------------------------------------------------------------
  await run('5. GET /api/v1/events filters by origin, datasetId, importId, and bounded limit/offset while preserving simulated backward compatibility', async () => {
    const ctx = await createTestServer();
    try {
      const beforeRes = await sendHttpRequest(ctx.port, 'GET', '/api/v1/events');
      assert.equal(beforeRes.status, 200);
      assert.ok(Array.isArray(beforeRes.json.data));
      const initialSimCount = beforeRes.json.data.length;
      assert.ok(initialSimCount > 0);
      assert.ok(beforeRes.json.data.every((e: any) => e.origin === 'SIMULATED'));

      // Import public dataset
      const boundary = '----SentinelEvtBoundary';
      const body = buildMultipartBody({
        boundary,
        fields: { datasetId: 'loghub-openssh-2k' },
        files: [{ fieldName: 'file', fileName: 'ssh.log', content: buildSyntheticOpenSshFixture() }],
      });
      const impRes = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(body.byteLength),
        },
        body,
      });
      assert.equal(impRes.status, 201);
      const importId = impRes.json.data.importRecord.importId;

      // Filter PUBLIC_DATASET only
      const pubEvents = await sendHttpRequest(
        ctx.port,
        'GET',
        `/api/v1/events?origin=PUBLIC_DATASET&datasetId=loghub-openssh-2k&importId=${importId}`,
      );
      assert.equal(pubEvents.status, 200);
      assert.equal(pubEvents.json.data.length, 10);
      assert.ok(pubEvents.json.data.every((e: any) => e.origin === 'PUBLIC_DATASET' && e.isSimulated === false));

      // Filter SIMULATED only -> exact baseline preserved
      const simEvents = await sendHttpRequest(ctx.port, 'GET', '/api/v1/events?origin=SIMULATED');
      assert.equal(simEvents.status, 200);
      assert.equal(simEvents.json.data.length, initialSimCount);

      // Bounded pagination
      const paged = await sendHttpRequest(
        ctx.port,
        'GET',
        `/api/v1/events?origin=PUBLIC_DATASET&limit=3&offset=2`,
      );
      assert.equal(paged.status, 200);
      assert.equal(paged.json.data.length, 3);
      assert.equal(paged.json.data[0].id, pubEvents.json.data[2].id);

      // Invalid limit/origin -> 400
      const badEvt = await sendHttpRequest(ctx.port, 'GET', '/api/v1/events?limit=0');
      assert.equal(badEvt.status, 400);
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 6. Detections API Filtering, Read-Only Idempotency & Detail Provenance
  // -------------------------------------------------------------------------
  await run('6. GET /api/v1/detections and /:id filter by origin/datasetId/importId, preserve provenance, and remain strictly read-only', async () => {
    const ctx = await createTestServer();
    try {
      const simBefore = await sendHttpRequest(ctx.port, 'GET', '/api/v1/detections?origin=SIMULATED');
      assert.equal(simBefore.status, 200);
      const simIdsBefore = simBefore.json.data.detections.map((d: any) => d.id).sort();
      assert.ok(simIdsBefore.length > 0);
      assert.ok(simIdsBefore.every((id: string) => id.startsWith('SIM-DET-')));

      const boundary = '----SentinelDetBoundary';
      const body = buildMultipartBody({
        boundary,
        fields: { datasetId: 'loghub-openssh-2k' },
        files: [{ fieldName: 'file', fileName: 'ssh.log', content: buildSyntheticOpenSshFixture() }],
      });
      const impRes = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(body.byteLength),
        },
        body,
      });
      const importId = impRes.json.data.importRecord.importId;

      // Filter by PUBLIC_DATASET + datasetId + importId
      const pubDet1 = await sendHttpRequest(
        ctx.port,
        'GET',
        `/api/v1/detections?origin=PUBLIC_DATASET&datasetId=loghub-openssh-2k&importId=${importId}`,
      );
      assert.equal(pubDet1.status, 200);
      const pubDets = pubDet1.json.data.detections;
      assert.equal(pubDets.length, 3, 'Expected PUB-RULE-SSH-001, 002, and 003 to trigger');
      assert.ok(pubDets.every((d: any) => d.id.startsWith('PUB-DET-') && d.origin === 'PUBLIC_DATASET' && d.isSimulated === false));
      assert.equal(pubDet1.json.data.summary.totalDetections, 3);

      // Re-reading detections is strictly read-only and idempotent (same IDs, no duplicate alerts or incidents)
      const pubDet2 = await sendHttpRequest(ctx.port, 'GET', '/api/v1/detections?origin=PUBLIC_DATASET');
      assert.deepEqual(
        pubDet2.json.data.detections.map((d: any) => d.id),
        pubDets.map((d: any) => d.id),
      );

      // Simulated detections completely unchanged after public dataset import
      const simAfter = await sendHttpRequest(ctx.port, 'GET', '/api/v1/detections?origin=SIMULATED');
      assert.deepEqual(
        simAfter.json.data.detections.map((d: any) => d.id).sort(),
        simIdsBefore,
      );

      // Single detection detail includes datasetMeta, timestamps, uncertaintyNote
      const targetDetId = pubDets[0].id;
      const detailRes = await sendHttpRequest(ctx.port, 'GET', `/api/v1/detections/${targetDetId}`);
      assert.equal(detailRes.status, 200);
      assert.equal(detailRes.json.meta.originMode, 'PUBLIC_DATASET');
      assert.equal(detailRes.json.data.detection.id, targetDetId);
      assert.ok(detailRes.json.data.detection.datasetMeta);
      assert.equal(detailRes.json.data.detection.datasetMeta.isHistorical, true);
      assert.equal(detailRes.json.data.detection.datasetMeta.timestampYearInferred, true);
      assert.ok(detailRes.json.data.detection.datasetMeta.uncertaintyNote.length > 20);
      assert.ok(detailRes.json.data.relatedEvents.length > 0);
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 7. Detection Rule Listing & Threshold Configuration API
  // -------------------------------------------------------------------------
  await run('7. GET /api/v1/detections/rules and PATCH /:ruleId/threshold validate bounds, reject simulated/immutable edits, affect re-evaluation, and write audit logs', async () => {
    const ctx = await createTestServer();
    try {
      // Import fixture first
      const boundary = '----SentinelRuleBoundary';
      const body = buildMultipartBody({
        boundary,
        fields: { datasetId: 'loghub-openssh-2k' },
        files: [{ fieldName: 'file', fileName: 'ssh.log', content: buildSyntheticOpenSshFixture() }],
      });
      await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(body.byteLength),
        },
        body,
      });

      // List all 14 rules via GET /api/v1/detections/rules
      const rulesRes = await sendHttpRequest(ctx.port, 'GET', '/api/v1/detections/rules');
      assert.equal(rulesRes.status, 200);
      assert.equal(rulesRes.json.data.length, 14);
      const sshRule1 = rulesRes.json.data.find((r: any) => r.id === 'PUB-RULE-SSH-001');
      assert.ok(sshRule1);
      assert.equal(sshRule1.origin, 'PUBLIC_DATASET');
      assert.equal(sshRule1.isSimulated, false);
      assert.deepEqual(sshRule1.thresholdConfig, { minCount: 5, windowMinutes: 5 });

      // Legacy alias GET /api/v1/detection/rules still works identically
      const legacyRulesRes = await sendHttpRequest(ctx.port, 'GET', '/api/v1/detection/rules');
      assert.equal(legacyRulesRes.status, 200);
      assert.equal(legacyRulesRes.json.data.length, 14);

      const patchJson = (ruleId: string, payload: unknown) => {
        const raw = JSON.stringify(payload);
        return sendHttpRequest(ctx.port, 'PATCH', `/api/v1/detections/rules/${ruleId}/threshold`, {
          headers: {
            'Content-Type': 'application/json',
            'Content-Length': String(Buffer.byteLength(raw)),
          },
          body: raw,
        });
      };

      // Reject simulated rule modification
      const simReject = await patchJson('SIM-RULE-001', { minCount: 4 });
      assert.equal(simReject.status, 400);
      assert.equal(simReject.json.ok, false);

      // Reject unknown rule -> 404
      const unknownReject = await patchJson('PUB-RULE-SSH-999', { minCount: 4 });
      assert.equal(unknownReject.status, 404);

      // Reject invalid threshold bounds -> 400
      assert.equal((await patchJson('PUB-RULE-SSH-001', { minCount: 1 })).status, 400);
      assert.equal((await patchJson('PUB-RULE-SSH-001', { minCount: 101 })).status, 400);
      assert.equal((await patchJson('PUB-RULE-SSH-001', { minCount: 4.5 })).status, 400);
      assert.equal((await patchJson('PUB-RULE-SSH-001', { windowMinutes: 0 })).status, 400);
      assert.equal((await patchJson('PUB-RULE-SSH-001', { windowMinutes: 61 })).status, 400);
      assert.equal((await patchJson('PUB-RULE-SSH-001', {})).status, 400);

      // Reject disallowed immutable fields -> 400
      assert.equal(
        (await patchJson('PUB-RULE-SSH-001', { minCount: 6, severity: 'critical' })).status,
        400,
      );
      assert.equal(
        (await patchJson('PUB-RULE-SSH-001', { minCount: 6, origin: 'SIMULATED' })).status,
        400,
      );
      assert.equal(
        (await patchJson('PUB-RULE-SSH-001', { minCount: 6, mitreTechnique: 'T0000' })).status,
        400,
      );

      // Valid threshold update raises PUB-RULE-SSH-001 minCount to 6 (fixture has 5 failures -> alert stops triggering)
      const validPatch = await patchJson('PUB-RULE-SSH-001', { minCount: 6, windowMinutes: 10 });
      assert.equal(validPatch.status, 200);
      assert.equal(validPatch.json.ok, true);
      assert.equal(validPatch.json.meta.originMode, 'PUBLIC_DATASET');
      assert.deepEqual(validPatch.json.data.thresholdConfig, { minCount: 6, windowMinutes: 10 });

      // Subsequent detection evaluation reflects updated threshold
      const detAfterRaise = await sendHttpRequest(ctx.port, 'GET', '/api/v1/detections?origin=PUBLIC_DATASET');
      assert.equal(
        detAfterRaise.json.data.detections.some((d: any) => d.ruleId === 'PUB-RULE-SSH-001'),
        false,
        'PUB-RULE-SSH-001 should not trigger when minCount=6 and fixture has 5 failures',
      );

      // Verify audit log entry records actor, ruleId, old and new config
      const auditRes = await sendHttpRequest(
        ctx.port,
        'GET',
        '/api/v1/audit?resourceType=detection_rule&action=detection_rule.threshold.updated',
      );
      assert.equal(auditRes.status, 200);
      assert.equal(auditRes.json.data.length, 1);
      const entry = auditRes.json.data[0];
      assert.equal(entry.resourceId, 'PUB-RULE-SSH-001');
      assert.equal(entry.origin, 'PUBLIC_DATASET');
      assert.equal(entry.isSimulated, false);
      assert.ok(entry.actorAnalystId && entry.actorName);
      assert.ok(entry.details.includes('minCount: 5'));
      assert.ok(entry.details.includes('minCount: 6'));
      assert.ok(entry.details.includes('windowMinutes: 10'));
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 8. Incident Escalation, Provenance, Historical Disclosure & Duplicate Guard
  // -------------------------------------------------------------------------
  await run('8. Incident API preserves PUBLIC_DATASET provenance, historical disclosure, advisory workflow, duplicate escalation 409, and additive filtering', async () => {
    const ctx = await createTestServer();
    try {
      const boundary = '----SentinelIncBoundary';
      const body = buildMultipartBody({
        boundary,
        fields: { datasetId: 'loghub-openssh-2k' },
        files: [{ fieldName: 'file', fileName: 'ssh.log', content: buildSyntheticOpenSshFixture() }],
      });
      const impRes = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(body.byteLength),
        },
        body,
      });
      const importId = impRes.json.data.importRecord.importId;

      const detRes = await sendHttpRequest(ctx.port, 'GET', '/api/v1/detections?origin=PUBLIC_DATASET');
      const pubDets = detRes.json.data.detections;
      assert.ok(pubDets.length >= 2);
      const detA = pubDets[0];
      const detB = pubDets[1];

      // Escalate detA -> 201 Created
      const escPayload = JSON.stringify({});
      const escA = await sendHttpRequest(ctx.port, 'POST', `/api/v1/detections/${detA.id}/incidents`, {
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': String(Buffer.byteLength(escPayload)),
        },
        body: escPayload,
      });
      assert.equal(escA.status, 201);
      const incA = escA.json.data.incident;
      assert.ok(incA.id.startsWith('PUB-INC-'));
      assert.equal(incA.origin, 'PUBLIC_DATASET');
      assert.equal(incA.isSimulated, false);
      assert.ok(incA.linkedDetectionIds.includes(detA.id));
      assert.ok(incA.datasetMeta?.historicalDisclosure.includes('Historical public dataset'));

      // Change detection status and verify duplicate escalation is STILL blocked with 409
      const statusBody = JSON.stringify({ status: 'acknowledged' });
      const statusPatch = await sendHttpRequest(ctx.port, 'PATCH', `/api/v1/detections/${detA.id}/status`, {
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': String(Buffer.byteLength(statusBody)),
        },
        body: statusBody,
      });
      assert.equal(statusPatch.status, 200);

      const dupEsc = await sendHttpRequest(ctx.port, 'POST', `/api/v1/detections/${detA.id}/incidents`, {
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': String(Buffer.byteLength(escPayload)),
        },
        body: escPayload,
      });
      assert.equal(dupEsc.status, 409);

      // Escalate detB -> distinct sequential PUB-INC-* ID
      const escB = await sendHttpRequest(ctx.port, 'POST', `/api/v1/detections/${detB.id}/incidents`, {
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': String(Buffer.byteLength(escPayload)),
        },
        body: escPayload,
      });
      assert.equal(escB.status, 201);
      assert.notEqual(escB.json.data.incident.id, incA.id);
      assert.ok(escB.json.data.incident.id.startsWith('PUB-INC-'));

      // Filter GET /api/v1/incidents by origin, datasetId, importId
      const pubIncList = await sendHttpRequest(
        ctx.port,
        'GET',
        `/api/v1/incidents?origin=PUBLIC_DATASET&datasetId=loghub-openssh-2k&importId=${importId}`,
      );
      assert.equal(pubIncList.status, 200);
      assert.equal(pubIncList.json.data.incidents.length, 2);
      assert.ok(
        pubIncList.json.data.incidents.every(
          (i: any) => i.origin === 'PUBLIC_DATASET' && i.isSimulated === false,
        ),
      );

      // GET /api/v1/incidents/:id returns dossier & advisory-only workflow
      const incDetail = await sendHttpRequest(ctx.port, 'GET', `/api/v1/incidents/${incA.id}`);
      assert.equal(incDetail.status, 200);
      assert.equal(incDetail.json.meta.originMode, 'PUBLIC_DATASET');
      assert.equal(incDetail.json.data.incident.id, incA.id);
      assert.equal(incDetail.json.data.investigation.origin, 'PUBLIC_DATASET');
      assert.equal(incDetail.json.data.investigation.isSimulated, false);
      assert.ok(
        incDetail.json.data.investigation.responseWorkflow.every(
          (w: any) => w.isSimulatedDecision === false,
        ),
      );
      assert.ok(
        incDetail.json.data.investigation.responseWorkflow.some((w: any) =>
          w.title.includes('Advisory Only'),
        ),
      );
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 9. Import Rate Limiter Guard (HTTP 429)
  // -------------------------------------------------------------------------
  await run('9. POST /api/v1/datasets/import enforces lightweight rate limit with HTTP 429 and Retry-After', async () => {
    const ctx = await createTestServer({
      datasetImportLimiter: { windowMs: 60_000, maxRequestsPerWindow: 2, maxConcurrent: 2 },
    });
    try {
      const boundary = '----SentinelRateBoundary';
      const body = buildMultipartBody({
        boundary,
        fields: { datasetId: 'loghub-openssh-2k' },
        files: [
          {
            fieldName: 'file',
            fileName: 'rate.log',
            content: 'Dec 10 06:55:46 LabSZ sshd[900]: Failed password for root from 198.51.100.88 port 50001 ssh2\n',
          },
        ],
      });
      const headers = {
        'Content-Type': `multipart/form-data; boundary=${boundary}`,
        'Content-Length': String(body.byteLength),
      };

      const r1 = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', { headers, body });
      const r2 = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', { headers, body });
      const r3 = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', { headers, body });

      assert.equal(r1.status, 201);
      assert.equal(r2.status, 200);
      assert.equal(r3.status, 429);
      assert.equal(r3.json.ok, false);
      assert.ok(r3.headers['retry-after']);
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 10. Chunked Transfer Encoding Exceeding Limit (No Content-Length, HTTP 413)
  // -------------------------------------------------------------------------
  await run('10. POST /api/v1/datasets/import enforces bounded streaming on chunked uploads without Content-Length', async () => {
    const ctx = await createTestServer();
    try {
      const boundary = '----SentinelChunkedOversize';
      const response = await new Promise<HttpJsonResponse>((resolve, reject) => {
        let settled = false;
        let stopWriting = false;

        const req = http.request(
          {
            hostname: '127.0.0.1',
            port: ctx.port,
            method: 'POST',
            path: '/api/v1/datasets/import',
            headers: {
              // No Content-Length => Node automatically sends Transfer-Encoding: chunked
              'Content-Type': `multipart/form-data; boundary=${boundary}`,
              Cookie: ctx.authCookie,
            },
          },
          (res) => {
            stopWriting = true;
            const chunks: Buffer[] = [];
            res.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
            res.on('end', () => {
              if (settled) return;
              settled = true;
              const rawBody = Buffer.concat(chunks).toString('utf8');
              let json: any = null;
              try {
                json = JSON.parse(rawBody);
              } catch {
                json = null;
              }
              resolve({
                status: res.statusCode ?? 0,
                headers: res.headers,
                rawBody,
                json,
              });
            });
          },
        );

        req.on('error', (err) => {
          // Expected when server closes socket after writing 413 response
          if (!settled && !stopWriting) {
            settled = true;
            reject(err);
          }
        });

        req.write(
          `--${boundary}\r\nContent-Disposition: form-data; name="datasetId"\r\n\r\nloghub-openssh-2k\r\n` +
            `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="chunked_huge.log"\r\nContent-Type: text/plain\r\n\r\n`,
        );

        const chunk64k = Buffer.alloc(64 * 1024, 'A');
        let writtenChunks = 0;
        const writeNext = () => {
          if (stopWriting || req.destroyed) return;
          // 40 * 64KB = 2.5 MB (> 2 MB + 64 KB hard request cap)
          if (writtenChunks >= 40) {
            req.end(`\r\n--${boundary}--\r\n`);
            return;
          }
          writtenChunks += 1;
          req.write(chunk64k, () => {
            setImmediate(writeNext);
          });
        };
        writeNext();
      });

      assert.equal(response.status, 413);
      assert.equal(response.json.ok, false);
      assert.equal(response.json.errorCode, 'FILE_TOO_LARGE');
      assert.equal(response.headers.connection, 'close');

      // Server remains healthy and concurrency slot was released for subsequent valid upload
      const okBoundary = '----SentinelAfterChunked413';
      const okBody = buildMultipartBody({
        boundary: okBoundary,
        fields: { datasetId: 'loghub-openssh-2k', referenceYear: '2016' },
        files: [
          {
            fieldName: 'file',
            fileName: 'after_chunked_413.log',
            content:
              'Dec 10 06:55:46 LabSZ sshd[1001]: Failed password for root from 198.51.100.10 port 51001 ssh2\n',
          },
        ],
      });
      const followUp = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${okBoundary}`,
          'Content-Length': String(okBody.byteLength),
        },
        body: okBody,
      });
      assert.equal(followUp.status, 201);
      assert.equal(followUp.json.data.summary.importedEventsCount, 1);
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 11. Malformed & Incomplete Multipart Bodies (HTTP 400)
  // -------------------------------------------------------------------------
  await run('11. POST /api/v1/datasets/import rejects missing closing delimiters, truncated boundaries, empty bodies, and non-multipart Content-Type', async () => {
    const ctx = await createTestServer();
    try {
      const boundary = '----SentinelMalformedBoundary';
      const validPartsPrefix =
        `--${boundary}\r\nContent-Disposition: form-data; name="datasetId"\r\n\r\nloghub-openssh-2k\r\n` +
        `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="truncated.log"\r\nContent-Type: text/plain\r\n\r\n` +
        'Dec 10 06:55:46 LabSZ sshd[1101]: Failed password for root from 198.51.100.11 port 51101 ssh2\n';

      // A. Body ends right after --<boundary> (missing closing --)
      const endingWithPartBoundary = Buffer.from(`${validPartsPrefix}\r\n--${boundary}`, 'utf8');
      const r1 = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(endingWithPartBoundary.byteLength),
        },
        body: endingWithPartBoundary,
      });
      assert.equal(r1.status, 400);
      assert.equal(r1.json.ok, false);

      // B. Body ends right after --<boundary>\r
      const endingWithBareCr = Buffer.from(`${validPartsPrefix}\r\n--${boundary}\r`, 'utf8');
      const r2 = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(endingWithBareCr.byteLength),
        },
        body: endingWithBareCr,
      });
      assert.equal(r2.status, 400);

      // C. Body truncated mid-file with no closing delimiter at all
      const truncatedMidFile = Buffer.from(validPartsPrefix, 'utf8');
      const r3 = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(truncatedMidFile.byteLength),
        },
        body: truncatedMidFile,
      });
      assert.equal(r3.status, 400);

      // D. Missing opening boundary
      const missingOpening = Buffer.from(
        `Content-Disposition: form-data; name="datasetId"\r\n\r\nloghub-openssh-2k\r\n--${boundary}--\r\n`,
        'utf8',
      );
      const r4 = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(missingOpening.byteLength),
        },
        body: missingOpening,
      });
      assert.equal(r4.status, 400);

      // E. Empty multipart body
      const r5 = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': '0',
        },
        body: Buffer.alloc(0),
      });
      assert.equal(r5.status, 400);

      // F. Non-multipart Content-Type
      const jsonBody = JSON.stringify({ datasetId: 'loghub-openssh-2k' });
      const r6 = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': 'application/json',
          'Content-Length': String(Buffer.byteLength(jsonBody)),
        },
        body: jsonBody,
      });
      assert.equal(r6.status, 400);

      // Confirm nothing was silently imported from any malformed request
      const importsList = await sendHttpRequest(ctx.port, 'GET', '/api/v1/datasets/imports');
      assert.equal(importsList.status, 200);
      assert.equal(importsList.json.data.imports.length, 0);
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 12. Multiple File Parts Rejected (HTTP 400)
  // -------------------------------------------------------------------------
  await run('12. POST /api/v1/datasets/import rejects requests containing multiple file parts', async () => {
    const ctx = await createTestServer();
    try {
      const boundary = '----SentinelMultiFileBoundary';
      const body = buildMultipartBody({
        boundary,
        fields: { datasetId: 'loghub-openssh-2k' },
        files: [
          {
            fieldName: 'file',
            fileName: 'first.log',
            content:
              'Dec 10 06:55:46 LabSZ sshd[1201]: Failed password for root from 198.51.100.12 port 51201 ssh2\n',
          },
          {
            fieldName: 'file2',
            fileName: 'second.log',
            content:
              'Dec 10 06:55:50 LabSZ sshd[1202]: Failed password for root from 198.51.100.12 port 51202 ssh2\n',
          },
        ],
      });

      const res = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(body.byteLength),
        },
        body,
      });
      assert.equal(res.status, 400);
      assert.equal(res.json.ok, false);
      assert.match(res.json.error, /Only 1 file may be uploaded/i);
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 13. Duplicate Metadata Fields & Prototype-Related Field Names Rejected
  // -------------------------------------------------------------------------
  await run('13. POST /api/v1/datasets/import rejects duplicate metadata fields and prototype-pollution field names', async () => {
    const ctx = await createTestServer();
    try {
      const boundary = '----SentinelDupAndProtoBoundary';
      const sampleLine =
        'Dec 10 06:55:46 LabSZ sshd[1301]: Failed password for root from 198.51.100.13 port 51301 ssh2\n';

      // A. Duplicate datasetId field
      const dupDatasetBody = Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="datasetId"\r\n\r\nloghub-openssh-2k\r\n` +
          `--${boundary}\r\nContent-Disposition: form-data; name="datasetId"\r\n\r\nloghub-openssh-2k\r\n` +
          `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="dup.log"\r\nContent-Type: text/plain\r\n\r\n` +
          `${sampleLine}\r\n--${boundary}--\r\n`,
        'utf8',
      );
      const rDup1 = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(dupDatasetBody.byteLength),
        },
        body: dupDatasetBody,
      });
      assert.equal(rDup1.status, 400);
      assert.match(rDup1.json.error, /Duplicate multipart metadata field/i);

      // B. Duplicate referenceYear field
      const dupYearBody = Buffer.from(
        `--${boundary}\r\nContent-Disposition: form-data; name="datasetId"\r\n\r\nloghub-openssh-2k\r\n` +
          `--${boundary}\r\nContent-Disposition: form-data; name="referenceYear"\r\n\r\n2016\r\n` +
          `--${boundary}\r\nContent-Disposition: form-data; name="referenceYear"\r\n\r\n2017\r\n` +
          `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="dup_year.log"\r\nContent-Type: text/plain\r\n\r\n` +
          `${sampleLine}\r\n--${boundary}--\r\n`,
        'utf8',
      );
      const rDup2 = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(dupYearBody.byteLength),
        },
        body: dupYearBody,
      });
      assert.equal(rDup2.status, 400);
      assert.match(rDup2.json.error, /Duplicate multipart metadata field/i);

      // C. Prototype-related field names (__proto__, constructor, prototype)
      for (const dangerousName of ['__proto__', 'constructor', 'prototype']) {
        const protoBody = Buffer.from(
          `--${boundary}\r\nContent-Disposition: form-data; name="datasetId"\r\n\r\nloghub-openssh-2k\r\n` +
            `--${boundary}\r\nContent-Disposition: form-data; name="${dangerousName}"\r\n\r\npolluted\r\n` +
            `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="proto.log"\r\nContent-Type: text/plain\r\n\r\n` +
            `${sampleLine}\r\n--${boundary}--\r\n`,
          'utf8',
        );
        const rProto = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
          headers: {
            'Content-Type': `multipart/form-data; boundary=${boundary}`,
            'Content-Length': String(protoBody.byteLength),
          },
          body: protoBody,
        });
        assert.equal(rProto.status, 400, `Expected 400 for field name "${dangerousName}"`);
        assert.equal(({} as any).polluted, undefined);
      }
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 14. Content-Disposition & RFC 5987 Hardening
  // -------------------------------------------------------------------------
  await run('14. POST /api/v1/datasets/import hardens Content-Disposition, RFC 5987 filename*, and quoted semicolons', async () => {
    const ctx = await createTestServer();
    try {
      const boundary = '----SentinelDispositionBoundary';
      const sampleLine =
        'Dec 10 06:55:46 LabSZ sshd[1401]: Failed password for root from 198.51.100.14 port 51401 ssh2\n';

      const postWithDisposition = (dispositionHeader: string) => {
        const body = Buffer.from(
          `--${boundary}\r\nContent-Disposition: form-data; name="datasetId"\r\n\r\nloghub-openssh-2k\r\n` +
            `--${boundary}\r\nContent-Disposition: ${dispositionHeader}\r\nContent-Type: text/plain\r\n\r\n` +
            `${sampleLine}\r\n--${boundary}--\r\n`,
          'utf8',
        );
        return sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
          headers: {
            'Content-Type': `multipart/form-data; boundary=${boundary}`,
            'Content-Length': String(body.byteLength),
          },
          body,
        });
      };

      // A. Valid RFC 5987 traversal filename => 400 PATH_TRAVERSAL_REJECTED
      const rTraversal5987 = await postWithDisposition(
        `form-data; name="file"; filename*=UTF-8''..%2F..%2Fetc%2Fpasswd.log`,
      );
      assert.equal(rTraversal5987.status, 400);
      assert.equal(rTraversal5987.json.errorCode, 'PATH_TRAVERSAL_REJECTED');

      // B. Dual filename + filename* where fallback filename contains traversal => 400 PATH_TRAVERSAL_REJECTED
      const rDualTraversal = await postWithDisposition(
        `form-data; name="file"; filename="../evil.log"; filename*=UTF-8''safe.log`,
      );
      assert.equal(rDualTraversal.status, 400);
      assert.equal(rDualTraversal.json.errorCode, 'PATH_TRAVERSAL_REJECTED');

      // C. Malformed RFC 5987 percent-encoding => 400 INVALID_INPUT
      const rBadHex = await postWithDisposition(`form-data; name="file"; filename*=UTF-8''bad%ZZ.log`);
      assert.equal(rBadHex.status, 400);
      assert.equal(rBadHex.json.errorCode, 'INVALID_INPUT');

      const rBadUtf8 = await postWithDisposition(`form-data; name="file"; filename*=UTF-8''%C0%AF.log`);
      assert.equal(rBadUtf8.status, 400);
      assert.equal(rBadUtf8.json.errorCode, 'INVALID_INPUT');

      // D. Non-form-data disposition => 400
      const rNonFormData = await postWithDisposition(`attachment; name="file"; filename="test.log"`);
      assert.equal(rNonFormData.status, 400);

      // E. Duplicate Content-Disposition parameter => 400
      const rDupParam = await postWithDisposition(
        `form-data; name="file"; name="other"; filename="test.log"`,
      );
      assert.equal(rDupParam.status, 400);

      // F. Quoted filename containing a semicolon => accepted without splitting on semicolon
      const rQuotedSemi = await postWithDisposition(
        `form-data; name="file"; filename="ssh;part.log"`,
      );
      assert.equal(rQuotedSemi.status, 201);
      assert.equal(rQuotedSemi.json.data.importRecord.sourceFileName, 'ssh;part.log');
      assert.equal(rQuotedSemi.json.data.summary.importedEventsCount, 1);
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 15. Boundary-Like Text Inside Uploaded File Content
  // -------------------------------------------------------------------------
  await run('15. POST /api/v1/datasets/import preserves boundary-like text inside uploaded file content', async () => {
    const ctx = await createTestServer();
    try {
      const boundary = '----SentinelInnerBoundaryTest';
      const contentWithBoundaryLikeLines = [
        'Dec 10 06:55:46 LabSZ sshd[1501]: Failed password for root from 198.51.100.15 port 51501 ssh2',
        `--${boundary}EXTRA_SUFFIX_NOT_A_DELIMITER`,
        `--${boundary}-not-closing-delimiter`,
        'Dec 10 06:55:50 LabSZ sshd[1502]: Failed password for root from 198.51.100.15 port 51502 ssh2',
        'Dec 10 06:55:54 LabSZ sshd[1503]: Accepted password for opsadmin from 198.51.100.15 port 51503 ssh2',
      ].join('\n');

      const body = buildMultipartBody({
        boundary,
        fields: { datasetId: 'loghub-openssh-2k', referenceYear: '2016' },
        files: [
          {
            fieldName: 'file',
            fileName: 'boundary_like_content.log',
            content: contentWithBoundaryLikeLines,
          },
        ],
      });

      const res = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${boundary}`,
          'Content-Length': String(body.byteLength),
        },
        body,
      });

      assert.equal(res.status, 201);
      assert.equal(res.json.ok, true);
      // All 3 valid OpenSSH events (including the two after the boundary-like lines) were parsed
      assert.equal(res.json.data.summary.importedEventsCount, 3);
      assert.equal(res.json.data.summary.totalLinesRead, 5);
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 16. Slow/Stalled Upload Timeouts (HTTP 408) & Concurrency Slot Release
  // -------------------------------------------------------------------------
  await run('16. POST /api/v1/datasets/import enforces inactivity & total upload timeouts (408) and releases concurrency slots', async () => {
    const ctx = await createTestServer({
      datasetImportLimiter: { windowMs: 60_000, maxRequestsPerWindow: 20, maxConcurrent: 2 },
      multipartLimits: { inactivityTimeoutMs: 120, uploadTimeoutMs: 360 },
    });
    try {
      const openStalledUpload = (boundary: string): Promise<HttpJsonResponse> =>
        new Promise((resolve, reject) => {
          let settled = false;
          const req = http.request(
            {
              hostname: '127.0.0.1',
              port: ctx.port,
              method: 'POST',
              path: '/api/v1/datasets/import',
              headers: {
                'Content-Type': `multipart/form-data; boundary=${boundary}`,
                Cookie: ctx.authCookie,
              },
            },
            (res) => {
              const chunks: Buffer[] = [];
              res.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
              res.on('end', () => {
                if (settled) return;
                settled = true;
                const rawBody = Buffer.concat(chunks).toString('utf8');
                let json: any = null;
                try {
                  json = JSON.parse(rawBody);
                } catch {
                  json = null;
                }
                resolve({
                  status: res.statusCode ?? 0,
                  headers: res.headers,
                  rawBody,
                  json,
                });
              });
            },
          );
          req.on('error', (err) => {
            if (!settled) {
              settled = true;
              reject(err);
            }
          });
          // Send opening header only and stall without ending the request
          req.write(
            `--${boundary}\r\nContent-Disposition: form-data; name="datasetId"\r\n\r\nloghub-openssh-2k\r\n`,
          );
        });

      // Part A: Two stalled uploads fill maxConcurrent=2; 3rd concurrent request gets 429
      const stalled1Promise = openStalledUpload('----SentinelStall1');
      const stalled2Promise = openStalledUpload('----SentinelStall2');

      // Allow both stalled requests to reach Express middleware and acquire concurrency slots
      await new Promise((r) => setTimeout(r, 30));

      const thirdBoundary = '----SentinelStall3';
      const thirdBody = buildMultipartBody({
        boundary: thirdBoundary,
        fields: { datasetId: 'loghub-openssh-2k', referenceYear: '2016' },
        files: [
          {
            fieldName: 'file',
            fileName: 'concurrent_blocked.log',
            content:
              'Dec 10 06:55:46 LabSZ sshd[1601]: Failed password for root from 198.51.100.16 port 51601 ssh2\n',
          },
        ],
      });
      const rConcurrent429 = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${thirdBoundary}`,
          'Content-Length': String(thirdBody.byteLength),
        },
        body: thirdBody,
      });
      assert.equal(rConcurrent429.status, 429);

      // Both stalled uploads must time out with 408 UPLOAD_TIMEOUT and Connection: close
      const [stalled1, stalled2] = await Promise.all([stalled1Promise, stalled2Promise]);
      for (const r of [stalled1, stalled2]) {
        assert.equal(r.status, 408);
        assert.equal(r.json.ok, false);
        assert.equal(r.json.errorCode, 'UPLOAD_TIMEOUT');
        assert.equal(r.headers.connection, 'close');
      }

      // Concurrency slots are released => valid upload now succeeds with 201
      const rAfterInactivity = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': `multipart/form-data; boundary=${thirdBoundary}`,
          'Content-Length': String(thirdBody.byteLength),
        },
        body: thirdBody,
      });
      assert.equal(rAfterInactivity.status, 201);

      // Part B: Trickle upload resets inactivity timer every 50ms but hits total uploadTimeoutMs (360ms)
      const trickleRes = await new Promise<HttpJsonResponse>((resolve, reject) => {
        let settled = false;
        let timer: ReturnType<typeof setInterval> | null = null;
        const boundary = '----SentinelTrickle';

        const req = http.request(
          {
            hostname: '127.0.0.1',
            port: ctx.port,
            method: 'POST',
            path: '/api/v1/datasets/import',
            headers: {
              'Content-Type': `multipart/form-data; boundary=${boundary}`,
              Cookie: ctx.authCookie,
            },
          },
          (res) => {
            if (timer) {
              clearInterval(timer);
              timer = null;
            }
            const chunks: Buffer[] = [];
            res.on('data', (chunk) => chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk)));
            res.on('end', () => {
              if (settled) return;
              settled = true;
              const rawBody = Buffer.concat(chunks).toString('utf8');
              let json: any = null;
              try {
                json = JSON.parse(rawBody);
              } catch {
                json = null;
              }
              resolve({
                status: res.statusCode ?? 0,
                headers: res.headers,
                rawBody,
                json,
              });
            });
          },
        );
        req.on('error', () => {
          if (timer) {
            clearInterval(timer);
            timer = null;
          }
          if (!settled) {
            settled = true;
            reject(new Error('Trickle request errored before receiving 408 response'));
          }
        });

        req.write(
          `--${boundary}\r\nContent-Disposition: form-data; name="datasetId"\r\n\r\nloghub-openssh-2k\r\n` +
            `--${boundary}\r\nContent-Disposition: form-data; name="file"; filename="trickle.log"\r\nContent-Type: text/plain\r\n\r\n`,
        );

        timer = setInterval(() => {
          if (req.destroyed || settled) {
            if (timer) clearInterval(timer);
            return;
          }
          req.write('Dec 10 06:55:46 LabSZ sshd[1602]: Failed password for root from 198.51.100.16 port 51602 ssh2\n');
        }, 50);
      });

      assert.equal(trickleRes.status, 408);
      assert.equal(trickleRes.json.errorCode, 'UPLOAD_TIMEOUT');
      assert.equal(trickleRes.headers.connection, 'close');

      // Subsequent valid upload still succeeds after total timeout
      const finalBody = buildMultipartBody({
        boundary: '----SentinelAfterTrickle',
        fields: { datasetId: 'loghub-openssh-2k', referenceYear: '2016' },
        files: [
          {
            fieldName: 'file',
            fileName: 'after_trickle.log',
            content:
              'Dec 10 06:56:00 LabSZ sshd[1603]: Failed password for root from 198.51.100.17 port 51603 ssh2\n',
          },
        ],
      });
      const rAfterTrickle = await sendHttpRequest(ctx.port, 'POST', '/api/v1/datasets/import', {
        headers: {
          'Content-Type': 'multipart/form-data; boundary=----SentinelAfterTrickle',
          'Content-Length': String(finalBody.byteLength),
        },
        body: finalBody,
      });
      assert.equal(rAfterTrickle.status, 201);
    } finally {
      await ctx.close();
    }
  });

  // -------------------------------------------------------------------------
  // 17. Threshold Update Regression Suite (Partial, Atomic, Types, Audit)
  // -------------------------------------------------------------------------
  await run('17. PATCH /api/v1/detections/rules/:ruleId/threshold enforces partial preservation, atomic rejection, strict types, and clean audit logs', async () => {
    const ctx = await createTestServer();
    try {
      const countThresholdAudits = async () => {
        const res = await sendHttpRequest(
          ctx.port,
          'GET',
          '/api/v1/audit?resourceType=detection_rule&action=detection_rule.threshold.updated',
        );
        assert.equal(res.status, 200);
        return res.json.data.length;
      };

      const getRule = async (ruleId: string) => {
        const res = await sendHttpRequest(ctx.port, 'GET', '/api/v1/detections/rules');
        assert.equal(res.status, 200);
        return res.json.data.find((r: any) => r.id === ruleId);
      };

      const initialRule = await getRule('PUB-RULE-SSH-001');
      assert.equal(initialRule.thresholdConfig.minCount, 5);
      assert.equal(initialRule.thresholdConfig.windowMinutes, 5);
      assert.equal(await countThresholdAudits(), 0);

      // A. Partial update: { minCount: 7 } preserves windowMinutes (5)
      const patchMinOnly = await sendHttpRequest(
        ctx.port,
        'PATCH',
        '/api/v1/detections/rules/PUB-RULE-SSH-001/threshold',
        {
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ minCount: 7 }),
        },
      );
      assert.equal(patchMinOnly.status, 200);
      assert.equal(patchMinOnly.json.data.thresholdConfig.minCount, 7);
      assert.equal(patchMinOnly.json.data.thresholdConfig.windowMinutes, 5);
      assert.equal(await countThresholdAudits(), 1);

      // B. Partial update: { windowMinutes: 12 } preserves minCount (7)
      const patchWinOnly = await sendHttpRequest(
        ctx.port,
        'PATCH',
        '/api/v1/detections/rules/PUB-RULE-SSH-001/threshold',
        {
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ windowMinutes: 12 }),
        },
      );
      assert.equal(patchWinOnly.status, 200);
      assert.equal(patchWinOnly.json.data.thresholdConfig.minCount, 7);
      assert.equal(patchWinOnly.json.data.thresholdConfig.windowMinutes, 12);
      assert.equal(await countThresholdAudits(), 2);

      // C. Atomic mixed valid + invalid update: { minCount: 8, windowMinutes: 999 }
      const patchMixedInvalid = await sendHttpRequest(
        ctx.port,
        'PATCH',
        '/api/v1/detections/rules/PUB-RULE-SSH-001/threshold',
        {
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ minCount: 8, windowMinutes: 999 }),
        },
      );
      assert.equal(patchMixedInvalid.status, 400);
      const afterMixed = await getRule('PUB-RULE-SSH-001');
      assert.equal(afterMixed.thresholdConfig.minCount, 7);
      assert.equal(afterMixed.thresholdConfig.windowMinutes, 12);
      assert.equal(await countThresholdAudits(), 2);

      // D. Invalid types rejected cleanly without mutation or false audit entries
      const invalidPayloads = [
        JSON.stringify({ minCount: null }),
        JSON.stringify({ minCount: '5' }),
        JSON.stringify({ minCount: true }),
        JSON.stringify({ windowMinutes: null }),
        JSON.stringify({ windowMinutes: '10' }),
        JSON.stringify({ windowMinutes: false }),
        JSON.stringify([1, 2]),
        JSON.stringify({}),
      ];
      for (const payload of invalidPayloads) {
        const res = await sendHttpRequest(
          ctx.port,
          'PATCH',
          '/api/v1/detections/rules/PUB-RULE-SSH-001/threshold',
          {
            headers: { 'Content-Type': 'application/json' },
            body: payload,
          },
        );
        assert.equal(res.status, 400, `Expected 400 for payload ${payload}`);
      }
      const afterInvalidTypes = await getRule('PUB-RULE-SSH-001');
      assert.equal(afterInvalidTypes.thresholdConfig.minCount, 7);
      assert.equal(afterInvalidTypes.thresholdConfig.windowMinutes, 12);
      assert.equal(await countThresholdAudits(), 2);

      // E. Existing allowlist & immutable property protections preserved
      const simBlocked = await sendHttpRequest(
        ctx.port,
        'PATCH',
        '/api/v1/detections/rules/SIM-RULE-001/threshold',
        {
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ minCount: 4 }),
        },
      );
      assert.equal(simBlocked.status, 400);

      const unknownBlocked = await sendHttpRequest(
        ctx.port,
        'PATCH',
        '/api/v1/detections/rules/PUB-RULE-SSH-999/threshold',
        {
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ minCount: 4 }),
        },
      );
      assert.equal(unknownBlocked.status, 404);

      for (const immutableField of ['id', 'origin', 'isSimulated', 'severity', 'mitreTechnique']) {
        const res = await sendHttpRequest(
          ctx.port,
          'PATCH',
          '/api/v1/detections/rules/PUB-RULE-SSH-001/threshold',
          {
            headers: { 'Content-Type': 'application/json' },
            body: JSON.stringify({ minCount: 6, [immutableField]: 'tampered' }),
          },
        );
        assert.equal(res.status, 400, `Expected 400 for immutable field "${immutableField}"`);
      }
      assert.equal(await countThresholdAudits(), 2);
    } finally {
      await ctx.close();
    }
  });

  console.log(`\nStage 6D / 6D.1 API test suite complete: ${passed}/17 passed.`);
}

runTests().catch((err) => {
  console.error(err);
  process.exit(1);
});
