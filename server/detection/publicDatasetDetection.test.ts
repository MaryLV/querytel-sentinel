import assert from 'node:assert/strict';
import { DatasetIngestionService } from '../ingestion/datasetIngestionService.ts';
import { SimulatedSentinelRepository } from '../repositories/simulated/SimulatedSentinelRepository.ts';
import { SentinelService, SentinelServiceError } from '../services/sentinelService.ts';
import { SecurityDetectionEngine } from './detectionEngine.ts';

interface TestCase {
  name: string;
  run: () => Promise<void> | void;
}

const tests: TestCase[] = [];

function registerTest(name: string, run: () => Promise<void> | void): void {
  tests.push({ name, run });
}

function createStack() {
  const repo = new SimulatedSentinelRepository();
  const engine = new SecurityDetectionEngine();
  const ingestion = new DatasetIngestionService(repo);
  const service = new SentinelService(repo, engine);
  return { repo, engine, ingestion, service };
}

function failLine(ts: string, host: string, pid: number, user: string, ip: string, port = 40000): string {
  return `${ts} ${host} sshd[${pid}]: Failed password for ${user} from ${ip} port ${port} ssh2`;
}

function invalidUserLine(ts: string, host: string, pid: number, user: string, ip: string): string {
  return `${ts} ${host} sshd[${pid}]: Invalid user ${user} from ${ip}`;
}

function acceptLine(ts: string, host: string, pid: number, user: string, ip: string, port = 51000): string {
  return `${ts} ${host} sshd[${pid}]: Accepted password for ${user} from ${ip} port ${port} ssh2`;
}

// ============================================================================
// 1. DETECTION PROVENANCE & ISOLATION
// ============================================================================
registerTest('1. Origin isolation: PUBLIC_DATASET and SIMULATED never share clusters, SIM-DET-* IDs remain unchanged, PUB-DET-* uses distinct deterministic namespace', async () => {
  const { repo, engine, ingestion } = createStack();

  const simEventsBefore = await repo.events.findAll({ origin: 'SIMULATED' });
  const indicators = await repo.indicators.findAll();
  const incidents = await repo.incidents.findAll();

  const beforeEval = engine.evaluateDetections(simEventsBefore, indicators, incidents);
  const simSnapshotBefore = beforeEval.detections.map((d) => ({
    id: d.id,
    origin: d.origin,
    isSimulated: d.isSimulated,
    severity: d.severity,
    matchedEventCount: d.matchedEventCount,
    associatedEventIds: d.associatedEventIds,
  }));

  // Pick a simulated SSH attacker IP and host from existing simulated data to deliberately attempt cross-origin collision!
  const simSshEvent = simEventsBefore.find((e) => e.protocol === 'SSH');
  assert.ok(simSshEvent, 'Expected seeded simulated SSH event');

  // Import 5 historical public-dataset SSH failures using the SAME IP and SAME host as the simulated SSH event
  const publicBurst = [
    failLine('Dec 10 08:00:01', simSshEvent.host, 5001, 'root', simSshEvent.sourceIp, 41001),
    failLine('Dec 10 08:00:15', simSshEvent.host, 5002, 'root', simSshEvent.sourceIp, 41002),
    failLine('Dec 10 08:00:30', simSshEvent.host, 5003, 'root', simSshEvent.sourceIp, 41003),
    failLine('Dec 10 08:00:45', simSshEvent.host, 5004, 'root', simSshEvent.sourceIp, 41004),
    failLine('Dec 10 08:01:00', simSshEvent.host, 5005, 'root', simSshEvent.sourceIp, 41005),
  ].join('\n');

  await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'mixed_origin_isolation.log',
    content: publicBurst,
  });

  const allEvents = await repo.events.findAll();
  const afterEval = engine.evaluateDetections(allEvents, indicators, incidents);

  const simDetectionsAfter = afterEval.detections.filter((d) => d.origin === 'SIMULATED');
  const pubDetectionsAfter = afterEval.detections.filter((d) => d.origin === 'PUBLIC_DATASET');

  // Existing simulated alerts must remain 100% identical (counts, IDs, severity, event IDs)
  assert.deepEqual(
    simDetectionsAfter.map((d) => ({
      id: d.id,
      origin: d.origin,
      isSimulated: d.isSimulated,
      severity: d.severity,
      matchedEventCount: d.matchedEventCount,
      associatedEventIds: d.associatedEventIds,
    })),
    simSnapshotBefore,
  );
  assert.ok(simDetectionsAfter.every((d) => d.id.startsWith('SIM-DET-') && d.isSimulated === true));

  // Public dataset alerts must use PUB-DET-* namespace, origin PUBLIC_DATASET, isSimulated false
  assert.ok(pubDetectionsAfter.length >= 1, 'Expected at least one PUBLIC_DATASET alert');
  const eventOriginById = new Map(allEvents.map((e) => [e.id, e.origin]));

  for (const det of pubDetectionsAfter) {
    assert.ok(det.id.startsWith('PUB-DET-'), `Expected PUB-DET-* prefix, got ${det.id}`);
    assert.equal(det.origin, 'PUBLIC_DATASET');
    assert.equal(det.isSimulated, false);
    // Every event in a PUBLIC_DATASET alert must be PUBLIC_DATASET (zero simulated mixing)
    assert.ok(det.associatedEventIds.every((id) => eventOriginById.get(id) === 'PUBLIC_DATASET'));
    // Simulated seed IOCs must not pollute public dataset alerts
    assert.equal(det.relatedIndicatorIds.length, 0);
  }

  // Repeated evaluation must be strictly deterministic and produce zero duplicates
  const repeatEval = engine.evaluateDetections(allEvents, indicators, incidents);
  assert.deepEqual(
    repeatEval.detections.map((d) => d.id),
    afterEval.detections.map((d) => d.id),
  );
  assert.equal(new Set(repeatEval.detections.map((d) => d.id)).size, repeatEval.detections.length);
});

// ============================================================================
// 2. RULE A — SSH AUTHENTICATION FAILURE BURST (PUB-RULE-SSH-001)
// ============================================================================
registerTest('2. Rule A triggers at >=5 failures in 5m, ignores <5, excludes successes, separates IPs and usernames, and supports configurable thresholds', async () => {
  const { repo, engine, ingestion } = createStack();

  const log = [
    // Group 1: 5 failures for root from 203.0.113.10 on LabSZ within 2 minutes -> SHOULD TRIGGER
    failLine('Dec 10 09:00:01', 'LabSZ', 1001, 'root', '203.0.113.10', 40001),
    failLine('Dec 10 09:00:25', 'LabSZ', 1002, 'root', '203.0.113.10', 40002),
    failLine('Dec 10 09:00:50', 'LabSZ', 1003, 'root', '203.0.113.10', 40003),
    failLine('Dec 10 09:01:15', 'LabSZ', 1004, 'root', '203.0.113.10', 40004),
    failLine('Dec 10 09:01:40', 'LabSZ', 1005, 'root', '203.0.113.10', 40005),

    // Group 2: Only 4 failures + 2 successes for opsadmin from 203.0.113.20 -> MUST NOT TRIGGER Rule A
    failLine('Dec 10 09:00:01', 'LabSZ', 2001, 'opsadmin', '203.0.113.20', 40101),
    failLine('Dec 10 09:00:10', 'LabSZ', 2002, 'opsadmin', '203.0.113.20', 40102),
    failLine('Dec 10 09:00:20', 'LabSZ', 2003, 'opsadmin', '203.0.113.20', 40103),
    failLine('Dec 10 09:00:30', 'LabSZ', 2004, 'opsadmin', '203.0.113.20', 40104),
    acceptLine('Dec 10 09:00:40', 'LabSZ', 2005, 'opsadmin', '203.0.113.20', 40105),
    acceptLine('Dec 10 09:00:50', 'LabSZ', 2006, 'opsadmin', '203.0.113.20', 40106),

    // Group 3: 3 failures from 203.0.113.30 + 3 failures from 203.0.113.31 (different IPs) -> MUST NOT MERGE
    failLine('Dec 10 09:00:01', 'LabSZ', 3001, 'root', '203.0.113.30', 40201),
    failLine('Dec 10 09:00:10', 'LabSZ', 3002, 'root', '203.0.113.30', 40202),
    failLine('Dec 10 09:00:20', 'LabSZ', 3003, 'root', '203.0.113.30', 40203),
    failLine('Dec 10 09:00:05', 'LabSZ', 3004, 'root', '203.0.113.31', 40204),
    failLine('Dec 10 09:00:15', 'LabSZ', 3005, 'root', '203.0.113.31', 40205),
    failLine('Dec 10 09:00:25', 'LabSZ', 3006, 'root', '203.0.113.31', 40206),

    // Group 4: 3 failures for userA + 3 failures for userB from SAME IP 203.0.113.40 -> MUST NOT MERGE across usernames
    failLine('Dec 10 09:00:01', 'LabSZ', 4001, 'alice', '203.0.113.40', 40301),
    failLine('Dec 10 09:00:10', 'LabSZ', 4002, 'alice', '203.0.113.40', 40302),
    failLine('Dec 10 09:00:20', 'LabSZ', 4003, 'alice', '203.0.113.40', 40303),
    failLine('Dec 10 09:00:30', 'LabSZ', 4004, 'bob', '203.0.113.40', 40304),
    failLine('Dec 10 09:00:40', 'LabSZ', 4005, 'bob', '203.0.113.40', 40305),
    failLine('Dec 10 09:00:50', 'LabSZ', 4006, 'bob', '203.0.113.40', 40306),
  ].join('\n');

  await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'rule_a_cases.log',
    content: log,
  });

  const allEvents = await repo.events.findAll();
  const { detections } = engine.evaluateDetections(allEvents, [], []);
  const ruleA = detections.filter((d) => d.ruleId === 'PUB-RULE-SSH-001');

  assert.equal(ruleA.length, 1);
  assert.deepEqual(ruleA[0].sourceIps, ['203.0.113.10']);
  assert.deepEqual(ruleA[0].affectedHosts, ['LabSZ']);
  assert.deepEqual(ruleA[0].destinationIps, []); // Never fabricates destination IP
  assert.equal(ruleA[0].matchedEventCount, 5);
  assert.equal(ruleA[0].datasetMeta?.failedAttemptCount, 5);
  assert.deepEqual(ruleA[0].datasetMeta?.actorUsernames, ['root']);
  assert.match(ruleA[0].explanation, /not proof of network blocking/i);

  // Verify configurable threshold mechanism works cleanly (lowering threshold to 3 activates groups 2, 3, 4)
  const updatedCfg = engine.setRuleThreshold('PUB-RULE-SSH-001', { minCount: 3 });
  assert.equal(updatedCfg?.minCount, 3);
  const reEval = engine.evaluateDetections(allEvents, [], []);
  const ruleALower = reEval.detections.filter((d) => d.ruleId === 'PUB-RULE-SSH-001');
  assert.equal(ruleALower.length, 6); // 203.0.113.10, .20, .30, .31, .40(alice), .40(bob)
});

// ============================================================================
// 3. RULE B — SSH INVALID USER ENUMERATION (PUB-RULE-SSH-002)
// ============================================================================
registerTest('3. Rule B counts distinct invalid usernames (>=3 in 5m), rejects single-user volume, and isolates source IPs', async () => {
  const { repo, engine, ingestion } = createStack();

  const log = [
    // IP 198.51.100.10: 3 DISTINCT invalid usernames within 2 minutes -> SHOULD TRIGGER
    invalidUserLine('Dec 10 10:00:01', 'LabSZ', 5001, 'webmaster', '198.51.100.10'),
    invalidUserLine('Dec 10 10:00:30', 'LabSZ', 5002, 'oracle', '198.51.100.10'),
    invalidUserLine('Dec 10 10:01:00', 'LabSZ', 5003, 'hadoop', '198.51.100.10'),

    // IP 198.51.100.20: 5 attempts for the SAME invalid username "guest" -> MUST NOT TRIGGER Rule B
    invalidUserLine('Dec 10 10:00:01', 'LabSZ', 5101, 'guest', '198.51.100.20'),
    invalidUserLine('Dec 10 10:00:10', 'LabSZ', 5102, 'guest', '198.51.100.20'),
    invalidUserLine('Dec 10 10:00:20', 'LabSZ', 5103, 'guest', '198.51.100.20'),
    invalidUserLine('Dec 10 10:00:30', 'LabSZ', 5104, 'guest', '198.51.100.20'),
    invalidUserLine('Dec 10 10:00:40', 'LabSZ', 5105, 'guest', '198.51.100.20'),

    // Split across two IPs (.30 has 2 users, .31 has 2 users) -> MUST NOT MERGE
    invalidUserLine('Dec 10 10:00:01', 'LabSZ', 5201, 'test1', '198.51.100.30'),
    invalidUserLine('Dec 10 10:00:15', 'LabSZ', 5202, 'test2', '198.51.100.30'),
    invalidUserLine('Dec 10 10:00:20', 'LabSZ', 5203, 'test3', '198.51.100.31'),
    invalidUserLine('Dec 10 10:00:35', 'LabSZ', 5204, 'test4', '198.51.100.31'),
  ].join('\n');

  await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'rule_b_cases.log',
    content: log,
  });

  const { detections } = engine.evaluateDetections(await repo.events.findAll(), [], []);
  const ruleB = detections.filter((d) => d.ruleId === 'PUB-RULE-SSH-002');

  assert.equal(ruleB.length, 1);
  assert.deepEqual(ruleB[0].sourceIps, ['198.51.100.10']);
  assert.equal(ruleB[0].datasetMeta?.distinctInvalidUsernameCount, 3);
  assert.deepEqual(ruleB[0].datasetMeta?.actorUsernames, ['hadoop', 'oracle', 'webmaster']);
  assert.match(ruleB[0].explanation, /does not indicate account compromise/i);
});

// ============================================================================
// 4. RULE C — SSH SUCCESSFUL LOGIN FOLLOWING FAILURES (PUB-RULE-SSH-003)
// ============================================================================
registerTest('4. Rule C triggers only when >=5 failures precede a success from same IP & host within 15m, includes both failure and success evidence', async () => {
  const { repo, engine, ingestion } = createStack();

  const log = [
    // Case 4A (VALID): 5 failures followed by 1 success from 192.0.2.50 -> host-alpha within 10m -> MUST TRIGGER
    failLine('Dec 10 11:00:00', 'host-alpha', 6001, 'root', '192.0.2.50', 42001),
    failLine('Dec 10 11:01:00', 'host-alpha', 6002, 'root', '192.0.2.50', 42002),
    failLine('Dec 10 11:02:00', 'host-alpha', 6003, 'root', '192.0.2.50', 42003),
    failLine('Dec 10 11:03:00', 'host-alpha', 6004, 'admin', '192.0.2.50', 42004),
    failLine('Dec 10 11:04:00', 'host-alpha', 6005, 'opsadmin', '192.0.2.50', 42005),
    acceptLine('Dec 10 11:10:00', 'host-alpha', 6006, 'opsadmin', '192.0.2.50', 42006),

    // Case 4B (NEGATIVE — success BEFORE failures): 192.0.2.51 on host-alpha -> MUST NOT TRIGGER
    acceptLine('Dec 10 11:00:00', 'host-alpha', 6101, 'opsadmin', '192.0.2.51', 42101),
    failLine('Dec 10 11:01:00', 'host-alpha', 6102, 'root', '192.0.2.51', 42102),
    failLine('Dec 10 11:02:00', 'host-alpha', 6103, 'root', '192.0.2.51', 42103),
    failLine('Dec 10 11:03:00', 'host-alpha', 6104, 'root', '192.0.2.51', 42104),
    failLine('Dec 10 11:04:00', 'host-alpha', 6105, 'root', '192.0.2.51', 42105),
    failLine('Dec 10 11:05:00', 'host-alpha', 6106, 'root', '192.0.2.51', 42106),

    // Case 4C (NEGATIVE — success from ANOTHER IP): failures from .52, success from .53 -> MUST NOT TRIGGER
    failLine('Dec 10 11:00:00', 'host-alpha', 6201, 'root', '192.0.2.52', 42201),
    failLine('Dec 10 11:00:10', 'host-alpha', 6202, 'root', '192.0.2.52', 42202),
    failLine('Dec 10 11:00:20', 'host-alpha', 6203, 'root', '192.0.2.52', 42203),
    failLine('Dec 10 11:00:30', 'host-alpha', 6204, 'root', '192.0.2.52', 42204),
    failLine('Dec 10 11:00:40', 'host-alpha', 6205, 'root', '192.0.2.52', 42205),
    acceptLine('Dec 10 11:01:00', 'host-alpha', 6206, 'opsadmin', '192.0.2.53', 42206),

    // Case 4D (NEGATIVE — success on ANOTHER HOST): failures on host-alpha, success on host-beta -> MUST NOT TRIGGER
    failLine('Dec 10 11:00:00', 'host-alpha', 6301, 'root', '192.0.2.54', 42301),
    failLine('Dec 10 11:00:10', 'host-alpha', 6302, 'root', '192.0.2.54', 42302),
    failLine('Dec 10 11:00:20', 'host-alpha', 6303, 'root', '192.0.2.54', 42303),
    failLine('Dec 10 11:00:30', 'host-alpha', 6304, 'root', '192.0.2.54', 42304),
    failLine('Dec 10 11:00:40', 'host-alpha', 6305, 'root', '192.0.2.54', 42305),
    acceptLine('Dec 10 11:01:00', 'host-beta', 6306, 'opsadmin', '192.0.2.54', 42306),

    // Case 4E (NEGATIVE — failures without success): 6 failures from 192.0.2.55 -> MUST NOT TRIGGER Rule C
    failLine('Dec 10 11:00:00', 'host-alpha', 6401, 'root', '192.0.2.55', 42401),
    failLine('Dec 10 11:00:10', 'host-alpha', 6402, 'root', '192.0.2.55', 42402),
    failLine('Dec 10 11:00:20', 'host-alpha', 6403, 'root', '192.0.2.55', 42403),
    failLine('Dec 10 11:00:30', 'host-alpha', 6404, 'root', '192.0.2.55', 42404),
    failLine('Dec 10 11:00:40', 'host-alpha', 6405, 'root', '192.0.2.55', 42405),
    failLine('Dec 10 11:00:50', 'host-alpha', 6406, 'root', '192.0.2.55', 42406),

    // Case 4F (NEGATIVE — success alone): 3 accepted logins from 192.0.2.56 -> MUST NOT TRIGGER any rule
    acceptLine('Dec 10 11:00:00', 'host-alpha', 6501, 'deploy', '192.0.2.56', 42501),
    acceptLine('Dec 10 11:01:00', 'host-alpha', 6502, 'deploy', '192.0.2.56', 42502),
    acceptLine('Dec 10 11:02:00', 'host-alpha', 6503, 'deploy', '192.0.2.56', 42503),

    // Case 4G (NEGATIVE — outside 15m window): 5 failures at 11:00, success at 11:25 -> MUST NOT TRIGGER Rule C
    failLine('Dec 10 11:00:00', 'host-alpha', 6601, 'root', '192.0.2.57', 42601),
    failLine('Dec 10 11:00:10', 'host-alpha', 6602, 'root', '192.0.2.57', 42602),
    failLine('Dec 10 11:00:20', 'host-alpha', 6603, 'root', '192.0.2.57', 42603),
    failLine('Dec 10 11:00:30', 'host-alpha', 6604, 'root', '192.0.2.57', 42604),
    failLine('Dec 10 11:00:40', 'host-alpha', 6605, 'root', '192.0.2.57', 42605),
    acceptLine('Dec 10 11:25:00', 'host-alpha', 6606, 'opsadmin', '192.0.2.57', 42606),
  ].join('\n');

  const importRes = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'rule_c_cases.log',
    content: log,
  });

  const allEvents = await repo.events.findAll();
  const { detections } = engine.evaluateDetections(allEvents, [], []);
  const ruleC = detections.filter((d) => d.ruleId === 'PUB-RULE-SSH-003');

  assert.equal(ruleC.length, 1);
  const alert = ruleC[0];
  assert.equal(alert.severity, 'high');
  assert.deepEqual(alert.sourceIps, ['192.0.2.50']);
  assert.deepEqual(alert.affectedHosts, ['host-alpha']);
  assert.equal(alert.matchedEventCount, 6); // 5 failures + 1 success
  assert.equal(alert.datasetMeta?.failedAttemptCount, 5);
  assert.equal(alert.datasetMeta?.relatedSuccessfulEventIds?.length, 1);
  assert.match(alert.explanation, /NOT treated as automatic proof of account compromise/i);

  // Confirm evidence set contains both failed and succeeded events
  const evidenceEvents = importRes.importedEvents.filter((e) =>
    alert.associatedEventIds.includes(e.id),
  );
  assert.equal(evidenceEvents.filter((e) => e.authOutcome === 'failed').length, 5);
  assert.equal(evidenceEvents.filter((e) => e.authOutcome === 'succeeded').length, 1);

  // Confirm successful-login-only IP generated zero alerts across ALL rules
  assert.equal(
    detections.filter((d) => d.sourceIps.includes('192.0.2.56')).length,
    0,
  );
});

// ============================================================================
// 5. HISTORICAL TIMESTAMPS: MIDNIGHT, DEC->JAN ROLLOVER, INFERRED YEAR, IMPORT TIME INDEPENDENCE
// ============================================================================
registerTest('5. Historical event-time windows work across midnight and Dec->Jan rollover, preserve inferred-year metadata, and ignore import timestamps', async () => {
  const { repo, engine, ingestion } = createStack();

  // 5A: 5-minute failure burst across midnight + Dec->Jan rollover (Dec 31 23:58 -> Jan 1 00:02)
  // AND 15-minute post-failure success across midnight + Dec->Jan rollover (Jan 1 00:08)
  const rolloverLog = [
    failLine('Dec 31 23:58:00', 'LabSZ', 7001, 'root', '203.0.113.70', 43001),
    failLine('Dec 31 23:59:00', 'LabSZ', 7002, 'root', '203.0.113.70', 43002),
    failLine('Dec 31 23:59:50', 'LabSZ', 7003, 'root', '203.0.113.70', 43003),
    failLine('Jan  1 00:00:30', 'LabSZ', 7004, 'root', '203.0.113.70', 43004),
    failLine('Jan  1 00:02:00', 'LabSZ', 7005, 'root', '203.0.113.70', 43005),
    acceptLine('Jan  1 00:08:00', 'LabSZ', 7006, 'root', '203.0.113.70', 43006),

    // 5B: Events imported in the EXACT same millisecond, but 2 hours apart in event time -> MUST NOT trigger 5-min burst
    failLine('Jan  1 01:00:00', 'LabSZ', 7101, 'root', '203.0.113.71', 43101),
    failLine('Jan  1 03:00:00', 'LabSZ', 7102, 'root', '203.0.113.71', 43102),
    failLine('Jan  1 05:00:00', 'LabSZ', 7103, 'root', '203.0.113.71', 43103),
    failLine('Jan  1 07:00:00', 'LabSZ', 7104, 'root', '203.0.113.71', 43104),
    failLine('Jan  1 09:00:00', 'LabSZ', 7105, 'root', '203.0.113.71', 43105),
  ].join('\n');

  await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'rollover_window_test.log',
    content: rolloverLog,
  });

  const { detections } = engine.evaluateDetections(await repo.events.findAll(), [], []);
  const ruleA = detections.filter(
    (d) => d.ruleId === 'PUB-RULE-SSH-001' && d.sourceIps.includes('203.0.113.70'),
  );
  const ruleC = detections.filter(
    (d) => d.ruleId === 'PUB-RULE-SSH-003' && d.sourceIps.includes('203.0.113.70'),
  );
  const spacedOut = detections.filter((d) => d.sourceIps.includes('203.0.113.71'));

  assert.equal(ruleA.length, 1, 'Expected 5-min Rule A burst to cross Dec 31 -> Jan 1 midnight');
  assert.equal(ruleC.length, 1, 'Expected 15-min Rule C login-after-failure to cross Dec 31 -> Jan 1 midnight');
  assert.equal(spacedOut.length, 0, 'Import time must NOT collapse events spaced 2 hours apart in event time');

  // Verify inferred-year metadata & original timestamps are exposed cleanly
  assert.equal(ruleA[0].firstEventAt, '1970-12-31T23:58:00.000Z');
  assert.equal(ruleA[0].lastEventAt, '1971-01-01T00:02:00.000Z');
  assert.equal(ruleA[0].datasetMeta?.timestampYearInferred, true);
  assert.ok((ruleA[0].datasetMeta?.originalTimestampsSample.length ?? 0) >= 2);
  assert.match(ruleA[0].datasetMeta?.uncertaintyNote ?? '', /omitted a calendar year/i);
  assert.equal(ruleC[0].lastEventAt, '1971-01-01T00:08:00.000Z');
});

// ============================================================================
// 6. SSH SEMANTICS & OUTBOUND C2 ISOLATION
// ============================================================================
registerTest('6. Preserves inbound SSH semantics, empty destinationIp, non-blocking auth failures, and SIM-RULE-010 isolation', async () => {
  const { repo, engine, ingestion } = createStack();
  const indicators = await repo.indicators.findAll();
  const maliciousIp = indicators.find(
    (i) => (i.type === 'ipv4' || i.type === 'ipv6') && i.reputation === 'malicious',
  );
  assert.ok(maliciousIp, 'Expected seeded malicious IP indicator');

  const log = [
    failLine('Dec 10 12:00:00', 'LabSZ', 8001, 'root', maliciousIp.value, 44001),
    failLine('Dec 10 12:00:10', 'LabSZ', 8002, 'root', maliciousIp.value, 44002),
    failLine('Dec 10 12:00:20', 'LabSZ', 8003, 'root', maliciousIp.value, 44003),
    failLine('Dec 10 12:00:30', 'LabSZ', 8004, 'root', maliciousIp.value, 44004),
    failLine('Dec 10 12:00:40', 'LabSZ', 8005, 'root', maliciousIp.value, 44005),
  ].join('\n');

  const imported = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'ssh_semantics_check.log',
    content: log,
  });

  for (const evt of imported.importedEvents) {
    assert.equal(evt.direction, 'inbound');
    assert.equal(evt.destinationIp, '');
    assert.equal(evt.disposition, 'flagged');
    assert.notEqual(evt.disposition, 'blocked');
  }

  const allEvents = await repo.events.findAll();
  const { detections } = engine.evaluateDetections(allEvents, indicators, []);
  const importedIds = new Set(imported.importedEvents.map((e) => e.id));

  // SIM-RULE-010 must NEVER include inbound SSH events
  for (const c2 of detections.filter((d) => d.ruleId === 'SIM-RULE-010')) {
    assert.ok(c2.associatedEventIds.every((id) => !importedIds.has(id)));
  }

  // Public SSH alert must have empty destinationIps (never fabricated)
  const pubAlert = detections.find((d) => d.ruleId === 'PUB-RULE-SSH-001');
  assert.ok(pubAlert);
  assert.deepEqual(pubAlert.destinationIps, []);
});

// ============================================================================
// 7. INCIDENT INTEGRATION & WORKFLOW PRESERVATION
// ============================================================================
registerTest('7. Public dataset detections create PUBLIC_DATASET incidents with historical disclosure, prevent duplicates, and preserve simulated incident creation', async () => {
  const { repo, ingestion, service } = createStack();

  const log = [
    failLine('Dec 10 13:00:00', 'LabSZ', 9001, 'root', '203.0.113.88', 45001),
    failLine('Dec 10 13:00:10', 'LabSZ', 9002, 'root', '203.0.113.88', 45002),
    failLine('Dec 10 13:00:20', 'LabSZ', 9003, 'root', '203.0.113.88', 45003),
    failLine('Dec 10 13:00:30', 'LabSZ', 9004, 'root', '203.0.113.88', 45004),
    failLine('Dec 10 13:00:40', 'LabSZ', 9005, 'root', '203.0.113.88', 45005),
    acceptLine('Dec 10 13:02:00', 'LabSZ', 9006, 'opsadmin', '203.0.113.88', 45006),
  ].join('\n');

  const importRes = await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'incident_escalation_test.log',
    content: log,
  });

  // Verify default workspace (all time ranges) surfaces historical public dataset detections alongside simulated detections
  const workspace = await service.getDetectionsWorkspace();
  const pubDetection = workspace.detections.find((d) => d.ruleId === 'PUB-RULE-SSH-003');
  assert.ok(pubDetection, 'Expected PUB-RULE-SSH-003 detection in workspace');
  assert.equal(pubDetection.origin, 'PUBLIC_DATASET');
  assert.equal(pubDetection.isSimulated, false);

  // Create incident from PUBLIC_DATASET detection
  const { incident, detail } = await service.createIncidentFromDetection(pubDetection.id);
  assert.ok(incident.id.startsWith('PUB-INC-'), `Expected PUB-INC-* ID, got ${incident.id}`);
  assert.equal(incident.origin, 'PUBLIC_DATASET');
  assert.equal(incident.isSimulated, false);
  assert.deepEqual(incident.linkedDetectionIds, [pubDetection.id]);
  assert.ok(incident.affectedAccounts.includes('opsadmin'));
  assert.ok(incident.affectedAccounts.includes('root'));
  assert.equal(incident.datasetMeta?.isHistorical, true);
  assert.ok(incident.datasetMeta?.datasetNames.includes('Loghub OpenSSH Server Logs'));
  assert.ok(incident.datasetMeta?.importIds.includes(importRes.importRecord.importId));
  assert.match(incident.datasetMeta?.historicalDisclosure ?? '', /no automated containment/i);

  // Verify detection detail links back to the created incident
  assert.equal(detail.detection.linkedIncidentId, incident.id);
  assert.equal(detail.linkedIncident?.id, incident.id);

  // Verify investigation dossier preserves provenance, historical disclosure, and advisory-only workflow
  const dossier = await repo.investigations.findByIncidentId(incident.id);
  assert.ok(dossier);
  assert.equal(dossier.origin, 'PUBLIC_DATASET');
  assert.equal(dossier.isSimulated, false);
  assert.ok(dossier.findings.some((f) => f.includes('Loghub OpenSSH Server Logs')));
  assert.ok(dossier.findings.some((f) => /Historical disclosure/i.test(f)));
  assert.ok(dossier.responseWorkflow.length === 7);
  assert.ok(dossier.responseWorkflow.every((item) => item.isSimulatedDecision === false));
  assert.ok(
    dossier.responseWorkflow.some(
      (item) =>
        item.phase === 'containment_planning' &&
        /No automated containment/i.test(item.recommendation),
    ),
  );

  // Verify duplicate incident creation from the SAME detection is rejected with HTTP 409
  await assert.rejects(
    () => service.createIncidentFromDetection(pubDetection.id),
    (err: unknown) => err instanceof SentinelServiceError && err.statusCode === 409,
  );

  // Verify audit log records PUBLIC_DATASET provenance
  const pubIncidentAudits = await repo.auditLogs.findAll({
    resourceType: 'incident',
    origin: 'PUBLIC_DATASET',
  });
  assert.ok(
    pubIncidentAudits.some(
      (a) =>
        a.resourceId === incident.id &&
        a.action === 'incident.created_from_detection' &&
        a.isSimulated === false,
    ),
  );

  // Verify existing simulated incident creation still works identically
  const unlinkedSimDet = workspace.detections.find(
    (d) => d.origin === 'SIMULATED' && !d.linkedIncidentId,
  );
  if (unlinkedSimDet) {
    const simResult = await service.createIncidentFromDetection(unlinkedSimDet.id);
    assert.ok(simResult.incident.id.startsWith('SIM-INC-'));
    assert.equal(simResult.incident.origin, 'SIMULATED');
    assert.equal(simResult.incident.isSimulated, true);
  }
});

// ============================================================================
// 8. RULE TOGGLING & SANDBOX ISOLATION VERIFICATION
// ============================================================================
registerTest('8. Public dataset rules can be toggled with accurate audit provenance and Sandbox risk engine keeps PUBLIC_DATASET at 0.0 weight', async () => {
  const { repo, ingestion, service } = createStack();

  await ingestion.importDataset({
    adapterId: 'loghub_openssh',
    sourceFileName: 'toggle_test.log',
    content: [
      failLine('Dec 10 14:00:00', 'LabSZ', 9501, 'root', '203.0.113.95', 46001),
      failLine('Dec 10 14:00:10', 'LabSZ', 9502, 'root', '203.0.113.95', 46002),
      failLine('Dec 10 14:00:20', 'LabSZ', 9503, 'root', '203.0.113.95', 46003),
      failLine('Dec 10 14:00:30', 'LabSZ', 9504, 'root', '203.0.113.95', 46004),
      failLine('Dec 10 14:00:40', 'LabSZ', 9505, 'root', '203.0.113.95', 46005),
    ].join('\n'),
  });

  const beforeDisable = await service.getDetectionsWorkspace({ origin: 'PUBLIC_DATASET' });
  assert.ok(beforeDisable.detections.some((d) => d.ruleId === 'PUB-RULE-SSH-001'));

  const disabledRule = await service.toggleDetectionRule('PUB-RULE-SSH-001', false);
  assert.equal(disabledRule.enabled, false);
  assert.equal(disabledRule.origin, 'PUBLIC_DATASET');
  assert.equal(disabledRule.isSimulated, false);

  const afterDisable = await service.getDetectionsWorkspace({ origin: 'PUBLIC_DATASET' });
  assert.equal(afterDisable.detections.filter((d) => d.ruleId === 'PUB-RULE-SSH-001').length, 0);

  const ruleAudits = await repo.auditLogs.findAll({
    resourceType: 'detection_rule',
    origin: 'PUBLIC_DATASET',
  });
  assert.ok(ruleAudits.some((a) => a.resourceId === 'PUB-RULE-SSH-001' && a.isSimulated === false));

  // Verify Sandbox risk engine continues isolating PUBLIC_DATASET at 0.0 weight
  const { calculateSandboxRiskAssessment } = await import('../sandbox/riskEngine.ts');
  const now = new Date().toISOString();
  const finding = {
    id: 'sbx-pub-iso',
    moduleId: 'threat_intel_correlation' as const,
    title: 'Historical SSH alert reference',
    description: 'Must not inflate Sandbox score',
    severity: 'critical' as const,
    confidence: 99,
    evidence: [],
    source: 'Public Dataset',
    provenance: 'PUBLIC_DATASET' as const,
    timestamp: now,
    analysisStatus: 'completed' as const,
  };
  const sbxAssessment = calculateSandboxRiskAssessment({
    modules: [
      {
        moduleId: 'threat_intel_correlation',
        name: 'Threat Intel Correlation',
        status: 'completed',
        provenance: 'PUBLIC_DATASET',
        startedAt: now,
        completedAt: now,
        summary: 'Historical reference only',
        limitations: [],
        findings: [finding],
      },
    ],
    findings: [finding],
    providerResults: [],
  });
  assert.equal(sbxAssessment.score, 0);
  assert.equal(sbxAssessment.contributingFindings.length, 0);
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

  console.log(`\nStage 6C Public Dataset Detection Suite: ${passed}/${tests.length} passed, ${failed} failed.`);
  if (failed > 0) {
    process.exitCode = 1;
  }
}

void runAllTests();
