import assert from 'node:assert/strict';
import { SecurityDetectionEngine } from '../detection/detectionEngine.ts';
import { SimulatedSentinelRepository } from '../repositories/simulated/SimulatedSentinelRepository.ts';
import {
  DatasetIngestionError,
  DatasetIngestionService,
  INGESTION_LIMITS,
  OpenSshLogAdapter,
  PUBLIC_DATASET_CATALOG,
  buildSafeRawExcerpt,
  validateSafeFileName,
} from './index.ts';

interface TestCase {
  name: string;
  run: () => Promise<void> | void;
}

const tests: TestCase[] = [];

function registerTest(name: string, run: () => Promise<void> | void): void {
  tests.push({ name, run });
}

// Synthetic RFC 5737 test fixtures matching Loghub OpenSSH syslog grammar
// (does NOT bundle third-party Loghub OpenSSH_2k.log data).
const SAMPLE_FAILED_PASSWORD =
  'Dec 10 06:55:48 LabSZ sshd[24200]: Failed password for invalid user webmaster from 203.0.113.10 port 38926 ssh2';
const SAMPLE_FAILED_ROOT =
  'Dec 10 06:55:50 LabSZ sshd[24202]: Failed password for root from 203.0.113.10 port 38930 ssh2';
const SAMPLE_INVALID_USER =
  'Dec 10 06:55:46 LabSZ sshd[24200]: Invalid user webmaster from 203.0.113.10';
const SAMPLE_PAM_AUTH_FAILURE =
  'Dec 10 06:55:48 LabSZ sshd[24200]: pam_unix(sshd:auth): authentication failure; logname= uid=0 euid=0 tty=ssh ruser= rhost=203.0.113.10 user=root';
const SAMPLE_MAX_ATTEMPTS =
  'Dec 10 07:02:11 LabSZ sshd[24310]: error: maximum authentication attempts exceeded for root from 203.0.113.10 port 41112 ssh2 [preauth]';
const SAMPLE_ACCEPTED_PASSWORD =
  'Dec 10 07:15:02 LabSZ sshd[24400]: Accepted password for opsadmin from 198.51.100.42 port 51200 ssh2';
const SAMPLE_ACCEPTED_PUBKEY =
  'Dec 10 07:18:19 LabSZ sshd[24415]: Accepted publickey for deploy from 198.51.100.42 port 51244 ssh2: RSA SHA256:abcdef0123456789';
const SAMPLE_REVERSE_MAPPING =
  'Dec 10 07:20:05 LabSZ sshd[24420]: reverse mapping checking getaddrinfo for bad-host.example.test [192.0.2.77] failed - POSSIBLE BREAK-IN ATTEMPT!';
const SAMPLE_PREAUTH_DISCONNECT =
  'Dec 10 07:21:00 LabSZ sshd[24425]: Received disconnect from 192.0.2.77: 11: Bye Bye [preauth]';
const SAMPLE_NOISE_SESSION_CLOSED =
  'Dec 10 07:22:00 LabSZ sshd[24400]: pam_unix(sshd:session): session closed for user opsadmin';

function createFreshStack() {
  const repo = new SimulatedSentinelRepository();
  const ingestion = new DatasetIngestionService(repo);
  const detectionEngine = new SecurityDetectionEngine();
  return { repo, ingestion, detectionEngine };
}

registerTest('1. Parses OpenSSH authentication failures without asserting network blocking', async () => {
  const { ingestion } = createFreshStack();
  const payload = [
    SAMPLE_FAILED_PASSWORD,
    SAMPLE_FAILED_ROOT,
    SAMPLE_PAM_AUTH_FAILURE,
    SAMPLE_MAX_ATTEMPTS,
  ].join('\n');

  const result = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'openssh_auth_failures.log',
    content: payload,
  });

  assert.equal(result.idempotentDuplicate, false);
  assert.equal(result.importedEvents.length, 4);
  // Yearless RFC 3164 lines transparently emit a year-placeholder warning
  assert.equal(result.importRecord.status, 'completed_with_warnings');
  assert.ok(result.importRecord.warnings.some((w) => w.includes('1970')));

  const [failedInvalid, failedRoot, pamFailure, maxAttempts] = result.importedEvents;

  // Mandatory correction #3: Failed password is NOT proof of network blocking
  for (const evt of [failedInvalid, failedRoot, pamFailure, maxAttempts]) {
    assert.notEqual(evt.disposition, 'blocked');
    assert.equal(evt.disposition, 'flagged');
    assert.equal(evt.authOutcome, 'failed');
    assert.equal(evt.origin, 'PUBLIC_DATASET');
    assert.equal(evt.isSimulated, false);
    // Mandatory correction #4: inbound direction and never fabricated destinationIp
    assert.equal(evt.direction, 'inbound');
    assert.equal(evt.destinationIp, '');
    assert.equal(evt.protocol, 'SSH');
    assert.equal(evt.host, 'LabSZ');
  }

  assert.equal(failedInvalid.eventType, 'SSH Authentication Failure (Invalid User)');
  assert.equal(failedInvalid.actorUsername, 'webmaster');
  assert.equal(failedInvalid.sourceIp, '203.0.113.10');
  assert.equal(failedRoot.eventType, 'SSH Authentication Failure');
  assert.equal(failedRoot.actorUsername, 'root');
  assert.equal(pamFailure.eventType, 'SSH PAM Authentication Failure');
  assert.equal(maxAttempts.eventType, 'SSH Max Authentication Attempts Exceeded');
  assert.equal(maxAttempts.severity, 'high');
});

registerTest('2. Preserves successful SSH logins neutrally without inferring compromise', async () => {
  const { ingestion } = createFreshStack();
  const payload = [SAMPLE_ACCEPTED_PASSWORD, SAMPLE_ACCEPTED_PUBKEY].join('\n');

  const result = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'openssh_success.log',
    content: payload,
  });

  assert.equal(result.importedEvents.length, 2);
  for (const evt of result.importedEvents) {
    assert.equal(evt.eventType, 'SSH Authentication Succeeded');
    assert.equal(evt.authOutcome, 'succeeded');
    assert.equal(evt.severity, 'info');
    assert.equal(evt.disposition, 'allowed');
    assert.equal(evt.direction, 'inbound');
    assert.equal(evt.destinationIp, '');
    assert.equal(evt.sourceIp, '198.51.100.42');
    // Must explicitly disclaim compromise from a successful login alone
    assert.match(evt.summary, /does not indicate compromise/i);
    assert.doesNotMatch(evt.summary, /breach|malicious|intrusion/i);
  }
  assert.equal(result.importedEvents[0].actorUsername, 'opsadmin');
  assert.equal(result.importedEvents[1].actorUsername, 'deploy');
});

registerTest('3. Parses invalid username probes, reverse-DNS alerts, pre-auth disconnects, and ignores routine session noise', async () => {
  const { ingestion } = createFreshStack();
  const payload = [
    SAMPLE_INVALID_USER,
    SAMPLE_REVERSE_MAPPING,
    SAMPLE_PREAUTH_DISCONNECT,
    SAMPLE_NOISE_SESSION_CLOSED,
  ].join('\n');

  const result = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'openssh_mixed.log',
    content: payload,
  });

  assert.equal(result.importedEvents.length, 3);
  assert.equal(result.importRecord.ignoredNoiseLines, 1);
  assert.equal(result.importRecord.malformedLinesSkipped, 0);

  assert.equal(result.importedEvents[0].eventType, 'SSH Invalid Username Probe');
  assert.equal(result.importedEvents[0].actorUsername, 'webmaster');
  assert.equal(result.importedEvents[0].authOutcome, 'invalid_user');
  assert.equal(result.importedEvents[0].disposition, 'flagged');

  assert.equal(result.importedEvents[1].eventType, 'SSH Reverse-DNS Mismatch Warning');
  assert.equal(result.importedEvents[1].sourceIp, '192.0.2.77');

  assert.equal(result.importedEvents[2].eventType, 'SSH Pre-Auth Disconnect / Probe');
  assert.equal(result.importedEvents[2].sourceIp, '192.0.2.77');
});

registerTest('4. Skips malformed and oversized lines (>2,048 chars), caps raw excerpts at 512 chars, and strips control chars', async () => {
  const { ingestion } = createFreshStack();
  const oversizedLine = `${SAMPLE_FAILED_ROOT} ${'A'.repeat(INGESTION_LIMITS.maxLineLength + 50)}`;
  const longValidLine = `${SAMPLE_FAILED_ROOT} ${'extra '.repeat(120)}`.slice(0, 900);
  const malformedLine = 'THIS IS NOT A SYSLOG LINE AT ALL';

  const payload = [SAMPLE_FAILED_PASSWORD, malformedLine, oversizedLine, longValidLine].join('\n');

  const result = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'openssh_malformed.log',
    content: payload,
  });

  assert.equal(result.importedEvents.length, 2);
  assert.equal(result.importRecord.malformedLinesSkipped, 2);
  assert.equal(result.importRecord.status, 'completed_with_warnings');
  assert.ok(result.importRecord.warnings.length >= 2);

  for (const evt of result.importedEvents) {
    assert.ok((evt.datasetMeta?.rawLogExcerpt.length ?? 0) <= INGESTION_LIMITS.maxRawExcerptLength);
  }
  assert.equal(
    result.importedEvents[1].datasetMeta?.rawLogExcerpt.length,
    INGESTION_LIMITS.maxRawExcerptLength,
  );

  // Verify excerpt sanitizer removes control characters
  const cleaned = buildSafeRawExcerpt('Dec 10\x07\x1b[31m alert\x7f line');
  assert.doesNotMatch(cleaned, /[\u0000-\u001f\u007f]/);
});

registerTest('5. Rejects binary files, NUL bytes, invalid UTF-8, path traversal filenames, and disallowed extensions', async () => {
  const { repo, ingestion } = createFreshStack();

  // Binary headers (ELF, PE/MZ, ZIP, PNG, PDF, NUL byte)
  const binarySamples: Array<{ name: string; buf: Buffer }> = [
    { name: 'elf.log', buf: Buffer.from([0x7f, 0x45, 0x4c, 0x46, 0x02, 0x01, 0x01, 0x00]) },
    { name: 'pe.log', buf: Buffer.from([0x4d, 0x5a, 0x90, 0x00, 0x03, 0x00, 0x00, 0x00]) },
    { name: 'zip.log', buf: Buffer.from([0x50, 0x4b, 0x03, 0x04, 0x14, 0x00, 0x00, 0x00]) },
    { name: 'png.log', buf: Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]) },
    { name: 'pdf.log', buf: Buffer.from('%PDF-1.7\n1 0 obj\n', 'ascii') },
    { name: 'nul.log', buf: Buffer.from('Dec 10 06:55:48 LabSZ sshd[1]: test\x00byte', 'utf8') },
  ];

  for (const sample of binarySamples) {
    await assert.rejects(
      () =>
        ingestion.importDataset({
          adapterId: 'loghub_openssh',
          sourceFileName: sample.name,
          content: sample.buf,
        }),
      (err: unknown) =>
        err instanceof DatasetIngestionError && err.errorCode === 'BINARY_CONTENT_REJECTED',
      `Expected BINARY_CONTENT_REJECTED for ${sample.name}`,
    );
  }

  // Invalid UTF-8 byte sequence (without NUL or binary magic header)
  await assert.rejects(
    () =>
      ingestion.importDataset({
        adapterId: 'loghub_openssh',
        sourceFileName: 'bad_utf8.log',
        content: Buffer.from([0x44, 0x65, 0x63, 0x20, 0xc3, 0x28, 0xff, 0xfe]),
      }),
    (err: unknown) => err instanceof DatasetIngestionError && err.errorCode === 'INVALID_UTF8',
  );

  // Path traversal & invalid extension checks
  for (const badName of ['../etc/passwd.log', 'dir/file.log', 'dir\\file.log']) {
    assert.throws(
      () => validateSafeFileName(badName, INGESTION_LIMITS.allowedExtensions),
      (err: unknown) =>
        err instanceof DatasetIngestionError && err.errorCode === 'PATH_TRAVERSAL_REJECTED',
    );
  }
  for (const badExt of ['payload.sh', 'script.exe']) {
    assert.throws(
      () => validateSafeFileName(badExt, INGESTION_LIMITS.allowedExtensions),
      (err: unknown) =>
        err instanceof DatasetIngestionError && err.errorCode === 'UNSUPPORTED_EXTENSION',
    );
  }

  // Verify rejected attempts were audit logged
  const deniedAudits = await repo.auditLogs.findAll({
    resourceType: 'dataset_import',
    outcome: 'denied',
  });
  assert.ok(deniedAudits.length >= binarySamples.length + 1);
});

registerTest('6. Enforces 2 MB file size limit and 5,000 record per-import limit', async () => {
  const { ingestion } = createFreshStack();

  // File size > 2 MB
  const oversizedBytes = Buffer.alloc(INGESTION_LIMITS.maxFileBytes + 64, 0x41);
  await assert.rejects(
    () =>
      ingestion.importDataset({
        adapterId: 'loghub_openssh',
        sourceFileName: 'too_large.log',
        content: oversizedBytes,
      }),
    (err: unknown) => err instanceof DatasetIngestionError && err.errorCode === 'FILE_TOO_LARGE',
  );

  // Record count > 5,000 (5,001 valid short SSH lines, well under 2 MB)
  const manyLines: string[] = [];
  for (let i = 0; i < INGESTION_LIMITS.maxRecordsPerImport + 1; i++) {
    manyLines.push(
      `Dec 10 06:55:48 LabSZ sshd[${10000 + i}]: Failed password for root from 203.0.113.10 port 22000 ssh2`,
    );
  }
  const bulkContent = manyLines.join('\n');
  assert.ok(Buffer.byteLength(bulkContent, 'utf8') < INGESTION_LIMITS.maxFileBytes);

  await assert.rejects(
    () =>
      ingestion.importDataset({
        adapterId: 'loghub_openssh',
        sourceFileName: 'over_5000_records.log',
        content: bulkContent,
      }),
    (err: unknown) =>
      err instanceof DatasetIngestionError && err.errorCode === 'RECORD_LIMIT_EXCEEDED',
  );
});

registerTest('7. Preserves repeated identical authentication lines within a single file (never collapses legitimate bursts)', async () => {
  const { ingestion } = createFreshStack();
  // 4 byte-for-byte identical authentication failure lines (same second, PID, user, IP, port)
  const payload = [
    SAMPLE_FAILED_ROOT,
    SAMPLE_FAILED_ROOT,
    SAMPLE_FAILED_ROOT,
    SAMPLE_FAILED_ROOT,
  ].join('\n');

  const result = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'repeated_burst.log',
    content: payload,
    hasStableSourceLineNumbers: true,
  });

  assert.equal(result.importedEvents.length, 4);
  assert.equal(result.importRecord.duplicateEventsSkipped, 0);

  const primaryFps = new Set(result.importedEvents.map((e) => e.datasetMeta?.contentFingerprint));
  const occFps = new Set(
    result.importedEvents.map((e) => e.datasetMeta?.contentOccurrenceFingerprint),
  );
  assert.equal(primaryFps.size, 4);
  assert.equal(occFps.size, 4);
  assert.deepEqual(
    result.importedEvents.map((e) => e.datasetMeta?.sourceLineNumber),
    [1, 2, 3, 4],
  );
});

registerTest('8. Identical full-file re-import is strictly idempotent and logs duplicate_skipped', async () => {
  const { repo, ingestion } = createFreshStack();
  const payload = [SAMPLE_FAILED_PASSWORD, SAMPLE_FAILED_ROOT, SAMPLE_ACCEPTED_PASSWORD].join('\n');

  const first = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'openssh_sample.log',
    content: payload,
  });
  assert.equal(first.importedEvents.length, 3);
  assert.equal(first.idempotentDuplicate, false);

  const countAfterFirst = await repo.events.count();

  const second = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'openssh_sample.log',
    content: payload,
  });
  assert.equal(second.idempotentDuplicate, true);
  assert.equal(second.importedEvents.length, 0);
  assert.equal(second.importRecord.status, 'duplicate_skipped');
  assert.equal(await repo.events.count(), countAfterFirst);

  const dupAudits = await repo.auditLogs.findAll({
    resourceType: 'dataset_import',
    search: 'duplicate_skipped',
  });
  assert.equal(dupAudits.length, 1);
});

registerTest('9. Overlapping imports deduplicate cleanly BOTH with stable line numbers and in content_occurrence fallback mode', async () => {
  // 9A: Stable source line numbers (including a NEW identical line after the overlap!)
  const stackA = createFreshStack();
  const masterLines = [
    SAMPLE_FAILED_ROOT, // line 1 (identical text to line 5)
    SAMPLE_FAILED_PASSWORD, // line 2
    SAMPLE_INVALID_USER, // line 3 (overlap)
    SAMPLE_MAX_ATTEMPTS, // line 4 (overlap)
    SAMPLE_FAILED_ROOT, // line 5 (genuinely NEW repeated attempt identical to line 1!)
    SAMPLE_ACCEPTED_PASSWORD, // line 6 (new)
  ];

  const slice1 = await stackA.ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceIdentifier: 'loghub_openssh:master_slice_test',
    sourceFileName: 'part1.log',
    content: masterLines.slice(0, 4).join('\n'),
    hasStableSourceLineNumbers: true,
    sourceLineOffset: 0,
  });
  assert.equal(slice1.importedEvents.length, 4);
  assert.equal(slice1.importedEvents[0].datasetMeta?.deduplicationMode, 'source_line_ref');

  const slice2 = await stackA.ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceIdentifier: 'loghub_openssh:master_slice_test',
    sourceFileName: 'part2.log',
    content: masterLines.slice(2, 6).join('\n'),
    hasStableSourceLineNumbers: true,
    sourceLineOffset: 2, // lines 3..6 in the original source file
  });
  // Lines 3 & 4 skipped as duplicates; lines 5 (even though text matches line 1!) & 6 imported!
  assert.equal(slice2.importRecord.duplicateEventsSkipped, 2);
  assert.equal(slice2.importedEvents.length, 2);
  assert.deepEqual(
    slice2.importedEvents.map((e) => e.datasetMeta?.sourceLineNumber),
    [5, 6],
  );

  // 9B: Fallback content_occurrence mode (no stable source line offset)
  const stackB = createFreshStack();
  const distinctLines = [
    SAMPLE_FAILED_PASSWORD,
    SAMPLE_FAILED_ROOT,
    SAMPLE_INVALID_USER,
    SAMPLE_MAX_ATTEMPTS,
    SAMPLE_ACCEPTED_PASSWORD,
    SAMPLE_ACCEPTED_PUBKEY,
  ];

  const fb1 = await stackB.ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceIdentifier: 'loghub_openssh:fallback_slice_test',
    sourceFileName: 'fb_part1.log',
    content: distinctLines.slice(0, 4).join('\n'),
    hasStableSourceLineNumbers: false,
  });
  assert.equal(fb1.importedEvents.length, 4);
  assert.equal(fb1.importedEvents[0].datasetMeta?.deduplicationMode, 'content_occurrence');

  const fb2 = await stackB.ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceIdentifier: 'loghub_openssh:fallback_slice_test',
    sourceFileName: 'fb_part2.log',
    content: distinctLines.slice(2, 6).join('\n'),
    hasStableSourceLineNumbers: false,
  });
  assert.equal(fb2.importRecord.duplicateEventsSkipped, 2);
  assert.equal(fb2.importedEvents.length, 2);
});

registerTest('10. Handles historical timestamps accurately (never uses Date.now(), preserves raw string, records year inference, supports Dec->Jan rollover & ISO-8601)', async () => {
  const { ingestion } = createFreshStack();
  const currentYear = new Date().getUTCFullYear();

  // 10A: Yearless RFC 3164 without referenceYear -> placeholder 1970 + Dec->Jan rollover to 1971
  const rolloverLog = [
    'Dec 31 23:59:50 LabSZ sshd[1001]: Failed password for root from 203.0.113.10 port 40001 ssh2',
    'Jan  1 00:00:05 LabSZ sshd[1002]: Failed password for root from 203.0.113.10 port 40002 ssh2',
  ].join('\n');

  const resDefault = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'rollover_default.log',
    content: rolloverLog,
  });

  assert.equal(resDefault.importedEvents.length, 2);
  const [decEvt, janEvt] = resDefault.importedEvents;
  assert.equal(decEvt.timestamp, '1970-12-31T23:59:50.000Z');
  assert.equal(janEvt.timestamp, '1971-01-01T00:00:05.000Z');
  assert.equal(decEvt.datasetMeta?.originalTimestampRaw, 'Dec 31 23:59:50');
  assert.equal(janEvt.datasetMeta?.originalTimestampRaw, 'Jan  1 00:00:05');
  assert.equal(decEvt.datasetMeta?.timestampYearInferred, true);
  assert.equal(janEvt.datasetMeta?.timestampYearInferred, true);
  assert.equal(decEvt.datasetMeta?.isHistorical, true);
  assert.notEqual(new Date(decEvt.timestamp).getUTCFullYear(), currentYear);

  // 10B: Explicit caller referenceYear
  const resRefYear = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'explicit_ref_year.log',
    content: SAMPLE_FAILED_PASSWORD,
    referenceYear: 2016,
  });
  assert.equal(resRefYear.importedEvents[0].timestamp, '2016-12-10T06:55:48.000Z');
  assert.equal(resRefYear.importedEvents[0].datasetMeta?.timestampYearInferred, true);
  assert.equal(resRefYear.importRecord.referenceYearUsed, 2016);

  // 10C: ISO-8601 timestamp -> timestampYearInferred = false & clean 'completed' status
  const isoLine =
    '2021-11-04T14:22:09Z LabSZ sshd[5501]: Accepted publickey for opsadmin from 198.51.100.42 port 50122 ssh2';
  const resIso = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'iso_timestamps.log',
    content: isoLine,
  });
  assert.equal(resIso.importedEvents[0].timestamp, '2021-11-04T14:22:09.000Z');
  assert.equal(resIso.importedEvents[0].datasetMeta?.originalTimestampRaw, '2021-11-04T14:22:09Z');
  assert.equal(resIso.importedEvents[0].datasetMeta?.timestampYearInferred, false);
  assert.equal(resIso.importRecord.status, 'completed');
});

registerTest('11. Records complete dataset provenance, Loghub licensing metadata, and prevents inbound SSH events from triggering outbound C2 rule SIM-RULE-010', async () => {
  const { repo, ingestion, detectionEngine } = createFreshStack();

  // Verify catalog metadata enforces user-supplied file due to Loghub academic/research-only terms
  const catalog = ingestion.listCatalog();
  assert.equal(catalog.length, 1);
  assert.equal(catalog[0].datasetId, 'loghub-openssh-2k');
  assert.equal(catalog[0].adapterId, 'loghub_openssh');
  assert.equal(catalog[0].requiresUserSuppliedFile, true);
  assert.match(catalog[0].sourceUrl, /github\.com\/logpai\/loghub/);
  assert.match(catalog[0].attribution, /Loghub/i);

  // Import multiple flagged inbound SSH events from the same external IP (including a seeded malicious IP if present)
  const existingIndicators = await repo.indicators.findAll();
  const maliciousIpIndicator = existingIndicators.find(
    (ind) => (ind.type === 'ipv4' || ind.type === 'ipv6') && ind.reputation === 'malicious',
  );
  assert.ok(maliciousIpIndicator, 'Expected seeded malicious ipv4/ipv6 indicator');
  const attackerIp = maliciousIpIndicator.value;

  const inboundBurst = [
    `Dec 10 09:00:01 LabSZ sshd[99001]: Failed password for root from ${attackerIp} port 44123 ssh2`,
    `Dec 10 09:00:02 LabSZ sshd[99002]: Failed password for root from ${attackerIp} port 44124 ssh2`,
    `Dec 10 09:00:03 LabSZ sshd[99003]: Failed password for root from ${attackerIp} port 44125 ssh2`,
  ].join('\n');
  const importRes = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'inbound_ioc_test.log',
    content: inboundBurst,
  });

  assert.equal(importRes.importedEvents.length, 3);
  const importedEvent = importRes.importedEvents[0];
  assert.equal(importedEvent.direction, 'inbound');
  assert.equal(importedEvent.destinationIp, '');
  assert.equal(importedEvent.datasetMeta?.datasetId, 'loghub-openssh-2k');
  assert.equal(importedEvent.datasetMeta?.importId, importRes.importRecord.importId);
  assert.match(importedEvent.datasetMeta?.attribution ?? '', /Loghub/i);

  // Run existing detection engine across ALL events (simulated + imported inbound SSH)
  const allEvents = await repo.events.findAll();
  const incidents = await repo.incidents.findAll();
  const { detections } = detectionEngine.evaluateDetections(
    allEvents,
    existingIndicators,
    incidents,
  );

  // SIM-RULE-010 must NOT match any of the inbound SSH events
  const c2Alerts = detections.filter((a) => a.ruleId === 'SIM-RULE-010');
  assert.ok(c2Alerts.length >= 1, 'Existing simulated SIM-RULE-010 alert must still exist');
  const importedIds = new Set(importRes.importedEvents.map((e) => e.id));
  for (const c2Alert of c2Alerts) {
    assert.ok(
      c2Alert.associatedEventIds.every((id) => !importedIds.has(id)),
      'Inbound SSH events must NEVER be linked to outbound C2 rule SIM-RULE-010',
    );
  }
});

registerTest('12. Preserves all existing simulated repository data, origin isolation, and SIM-DET-* alert stability', async () => {
  const { repo, ingestion, detectionEngine } = createFreshStack();

  const simEventsBefore = await repo.events.findAll({ origin: 'SIMULATED' });
  const indicators = await repo.indicators.findAll();
  const incidents = await repo.incidents.findAll();
  const simAlertsBefore = detectionEngine.evaluateDetections(
    simEventsBefore,
    indicators,
    incidents,
  ).detections;
  const simAlertIdsBefore = simAlertsBefore.map((a) => a.id).sort();

  assert.equal(simEventsBefore.length, 25);
  assert.ok(simAlertIdsBefore.length > 0);
  assert.ok(simAlertIdsBefore.every((id) => id.startsWith('SIM-DET-')));

  // Import public dataset events
  const importRes = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'coexistence_test.log',
    content: [SAMPLE_FAILED_PASSWORD, SAMPLE_ACCEPTED_PASSWORD, SAMPLE_INVALID_USER].join('\n'),
  });

  // Verify origin & dataset filtering isolation
  const simEventsAfter = await repo.events.findAll({ origin: 'SIMULATED' });
  const pubEventsAfter = await repo.events.findAll({ origin: 'PUBLIC_DATASET' });
  const byImportId = await repo.events.findAll({ importId: importRes.importRecord.importId });
  const byDatasetId = await repo.events.findAll({ datasetId: 'loghub-openssh-2k' });

  assert.equal(simEventsAfter.length, 25);
  assert.equal(pubEventsAfter.length, 3);
  assert.equal(byImportId.length, 3);
  assert.equal(byDatasetId.length, 3);
  assert.ok(simEventsAfter.every((e) => e.isSimulated === true && e.origin === 'SIMULATED'));
  assert.ok(pubEventsAfter.every((e) => e.isSimulated === false && e.origin === 'PUBLIC_DATASET'));

  // Re-run simulated detection evaluation across combined events — SIM-DET-* set remains identical
  const evaluatedAfter = detectionEngine.evaluateDetections(
    await repo.events.findAll(),
    indicators,
    incidents,
  ).detections;
  const simAlertIdsAfter = evaluatedAfter.map((a) => a.id).sort();
  assert.deepEqual(simAlertIdsAfter, simAlertIdsBefore);

  // Verify OpenSshLogAdapter metadata contract
  const adapter = new OpenSshLogAdapter();
  assert.equal(adapter.adapterId, 'loghub_openssh');
  assert.equal(adapter.targetOrigin, 'PUBLIC_DATASET');
  assert.equal(adapter.isHistoricalSource, true);
  assert.equal(PUBLIC_DATASET_CATALOG[0].adapterId, adapter.adapterId);
});

registerTest('13. Isolates PUBLIC_DATASET provenance from Zero-Day Sandbox risk scoring (0.0 weight)', async () => {
  const { calculateSandboxRiskAssessment } = await import('../sandbox/riskEngine.ts');
  const now = new Date().toISOString();
  const pubFinding = {
    id: 'f-pub-1',
    moduleId: 'threat_intel_correlation' as const,
    title: 'Historical SSH Log Reference',
    description: 'Historical PUBLIC_DATASET record must never alter Sandbox risk score.',
    severity: 'critical' as const,
    confidence: 95,
    evidence: [],
    source: 'Loghub OpenSSH',
    provenance: 'PUBLIC_DATASET' as const,
    timestamp: now,
    analysisStatus: 'completed' as const,
  };
  const assessment = calculateSandboxRiskAssessment({
    modules: [
      {
        moduleId: 'threat_intel_correlation',
        name: 'Threat Intel Correlation',
        status: 'completed',
        provenance: 'PUBLIC_DATASET',
        startedAt: now,
        completedAt: now,
        summary: 'Historical dataset reference only',
        limitations: [],
        findings: [pubFinding],
      },
    ],
    findings: [pubFinding],
    providerResults: [],
  });
  assert.equal(assessment.score, 0);
  assert.equal(assessment.contributingFindings.length, 0);
});

async function runAllTests(): Promise<void> {
  let passed = 0;
  let failed = 0;

  for (const tc of tests) {
    try {
      await tc.run();
      console.log(`PASS  ${tc.name}`);
      passed += 1;
    } catch (err) {
      failed += 1;
      console.error(`FAIL  ${tc.name}`);
      console.error(err);
    }
  }

  console.log(`\nStage 6B Dataset Ingestion Suite: ${passed}/${tests.length} passed, ${failed} failed.`);
  if (failed > 0) {
    process.exitCode = 1;
  }
}

void runAllTests();
