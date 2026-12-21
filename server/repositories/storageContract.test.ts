import assert from 'node:assert/strict';
import { SecurityDetectionEngine } from '../detection/detectionEngine.ts';
import { DatasetIngestionService } from '../ingestion/datasetIngestionService.ts';
import type { IdSequenceScope, ISentinelDataStore } from './interfaces.ts';
import { SimulatedSentinelRepository } from './simulated/SimulatedSentinelRepository.ts';
import { SentinelService } from '../services/sentinelService.ts';

interface TestCase {
  name: string;
  run: () => Promise<void> | void;
}

const tests: TestCase[] = [];

function registerTest(name: string, run: () => Promise<void> | void): void {
  tests.push({ name, run });
}

function makeOpenSshBatch(seedIpSuffix: number, count = 3): string {
  const lines: string[] = [];
  for (let i = 0; i < count; i += 1) {
    const sec = String(10 + i).padStart(2, '0');
    lines.push(
      `Dec 10 06:55:${sec} LabSZ sshd[${24000 + seedIpSuffix * 100 + i}]: Failed password for invalid user admin${i} from 198.51.100.${seedIpSuffix} port ${41000 + i} ssh2`,
    );
  }
  return lines.join('\n');
}

registerTest(
  '1. Detection rule enabled-state overrides persist through storage across independent service/engine instances',
  async () => {
    const sharedStore = new SimulatedSentinelRepository();
    const serviceA = new SentinelService(sharedStore, new SecurityDetectionEngine());
    const serviceB = new SentinelService(sharedStore, new SecurityDetectionEngine());

    const initialRulesB = await serviceB.getDetectionRules();
    const targetRule = initialRulesB.find((r) => r.origin === 'SIMULATED' && r.enabled);
    assert.ok(targetRule, 'Expected an enabled simulated detection rule');

    const disabledRule = await serviceA.toggleDetectionRule(targetRule.id, false);
    assert.equal(disabledRule.enabled, false);

    // Service B uses a separate SecurityDetectionEngine instance and must read the persisted state
    const refreshedRulesB = await serviceB.getDetectionRules();
    const observedByB = refreshedRulesB.find((r) => r.id === targetRule.id);
    assert.ok(observedByB);
    assert.equal(observedByB.enabled, false);

    const workspaceB = await serviceB.getDetectionsWorkspace({ origin: 'SIMULATED' });
    assert.equal(
      workspaceB.detections.some((d) => d.ruleId === targetRule.id),
      false,
      'Disabled rule should emit zero detections on a separate engine instance',
    );

    const storedRecord = await sharedStore.detectionConfig.getRuleConfig(targetRule.id);
    assert.ok(storedRecord);
    assert.equal(storedRecord.enabled, false);

    // Re-enabling through Service B must immediately propagate back to Service A
    await serviceB.toggleDetectionRule(targetRule.id, true);
    const observedByA = (await serviceA.getDetectionRules()).find((r) => r.id === targetRule.id);
    assert.equal(observedByA?.enabled, true);
  },
);

registerTest(
  '2. Detection rule threshold overrides and partial threshold patches persist across independent instances',
  async () => {
    const sharedStore = new SimulatedSentinelRepository();
    const serviceA = new SentinelService(sharedStore, new SecurityDetectionEngine());
    const serviceB = new SentinelService(sharedStore, new SecurityDetectionEngine());

    const initialRule = (await serviceA.getDetectionRules()).find(
      (r) => r.id === 'PUB-RULE-SSH-001',
    );
    assert.ok(initialRule?.thresholdConfig, 'Expected default threshold config on PUB-RULE-SSH-001');
    const defaultWindow = initialRule.thresholdConfig.windowMinutes;

    const afterMinCount = await serviceA.updateDetectionRuleThreshold('PUB-RULE-SSH-001', {
      minCount: 7,
    });
    assert.deepEqual(afterMinCount.thresholdConfig, { minCount: 7, windowMinutes: defaultWindow });

    // Service B sees Service A's persisted threshold and preserves minCount when patching only windowMinutes
    const afterWindowPatch = await serviceB.updateDetectionRuleThreshold('PUB-RULE-SSH-001', {
      windowMinutes: 25,
    });
    assert.deepEqual(afterWindowPatch.thresholdConfig, { minCount: 7, windowMinutes: 25 });

    const observedByA = (await serviceA.getDetectionRules()).find(
      (r) => r.id === 'PUB-RULE-SSH-001',
    );
    assert.deepEqual(observedByA?.thresholdConfig, { minCount: 7, windowMinutes: 25 });

    // Defensive clone check: mutating returned config record must not mutate store state
    const cfg = await sharedStore.detectionConfig.getRuleConfig('PUB-RULE-SSH-001');
    assert.ok(cfg?.thresholdConfig);
    cfg.thresholdConfig.minCount = 999;
    const reRead = await sharedStore.detectionConfig.getRuleConfig('PUB-RULE-SSH-001');
    assert.equal(reRead?.thresholdConfig?.minCount, 7);
  },
);

registerTest(
  '3. Detection alert status overrides and manual incident links persist through storage across instances',
  async () => {
    const sharedStore = new SimulatedSentinelRepository();
    const serviceA = new SentinelService(sharedStore, new SecurityDetectionEngine());
    const serviceB = new SentinelService(sharedStore, new SecurityDetectionEngine());

    const workspaceA = await serviceA.getDetectionsWorkspace({ origin: 'SIMULATED' });
    const targetDetection = workspaceA.detections[0];
    assert.ok(targetDetection, 'Expected at least one simulated detection');

    await serviceA.updateDetectionStatus(targetDetection.id, 'acknowledged');

    const observedStatusB = (await serviceB.getDetectionDetail(targetDetection.id)).detection.status;
    assert.equal(observedStatusB, 'acknowledged');

    const incidents = await serviceA.listIncidents({ origin: 'SIMULATED' });
    const targetIncident = incidents[0];
    assert.ok(targetIncident, 'Expected at least one simulated incident');

    await serviceA.linkDetectionToIncident(targetDetection.id, targetIncident.id);

    const observedDetailB = await serviceB.getDetectionDetail(targetDetection.id);
    assert.equal(observedDetailB.detection.linkedIncidentId, targetIncident.id);
    // Because status was already 'acknowledged' (not 'open'), it should remain 'acknowledged'
    assert.equal(observedDetailB.detection.status, 'acknowledged');

    const storedOverride = await sharedStore.detectionConfig.getAlertOverride(targetDetection.id);
    assert.ok(storedOverride);
    assert.equal(storedOverride.linkedIncidentId, targetIncident.id);
    assert.equal(storedOverride.status, 'acknowledged');
  },
);

registerTest(
  '4. Transaction contract honestly declares no in-memory rollback and is actively used by multi-entity writes',
  async () => {
    const store = new SimulatedSentinelRepository();

    assert.equal(store.transactionCapabilities.supportsRollback, false);
    assert.equal(store.transactionCapabilities.isolationMode, 'in_memory_no_rollback');

    // Return value & error propagation
    const value = await store.runInTransaction(async (tx) => {
      assert.equal(tx, store);
      return 42;
    });
    assert.equal(value, 42);

    await assert.rejects(
      () =>
        store.runInTransaction(async () => {
          throw new Error('simulated failure');
        }),
      /simulated failure/,
    );

    // Spy on runInTransaction to confirm service and ingestion workflows use it
    let txCalls = 0;
    const originalRun = store.runInTransaction.bind(store);
    store.runInTransaction = async <T>(work: (tx: ISentinelDataStore) => Promise<T>) => {
      txCalls += 1;
      return originalRun(work);
    };

    const ingestion = new DatasetIngestionService(store);
    const service = new SentinelService(store, new SecurityDetectionEngine(), ingestion);

    await service.toggleDetectionRule('SIM-RULE-001', false);
    assert.equal(txCalls, 1, 'toggleDetectionRule should run inside runInTransaction');

    await service.updateDetectionRuleThreshold('PUB-RULE-SSH-001', { minCount: 5 });
    assert.equal(txCalls, 2, 'updateDetectionRuleThreshold should run inside runInTransaction');

    const createdInc = await service.createIncident({
      title: 'Storage Contract Test Incident',
      description: 'Verifying transactional unit-of-work boundary for incident creation.',
      severity: 'medium',
      category: 'policy_anomaly',
    });
    assert.equal(txCalls, 3, 'createIncident should run inside runInTransaction');

    await service.addInvestigationNote(createdInc.incident.id, {
      noteType: 'observation',
      content: 'Transaction verification note',
    });
    assert.equal(txCalls, 4, 'addInvestigationNote should run inside runInTransaction');

    await ingestion.importDataset({
      adapterId: 'loghub_openssh',
      sourceFileName: 'tx-check.log',
      content: makeOpenSshBatch(11, 2),
      referenceYear: 2024,
    });
    assert.equal(txCalls, 5, 'DatasetIngestionService.importDataset should run inside runInTransaction');

    await service.exportReport(
      { reportType: 'incident_investigation', reportingPeriod: 'all', origin: 'SIMULATED' },
      'csv',
    );
    assert.equal(txCalls, 6, 'exportReport should run inside runInTransaction');
  },
);

registerTest(
  '5. External provider lookup and sandbox analysis never hold an active transaction during external I/O',
  async () => {
    const store = new SimulatedSentinelRepository();
    let activeTxDepth = 0;
    let txCalls = 0;
    const originalRun = store.runInTransaction.bind(store);

    store.runInTransaction = async <T>(work: (tx: ISentinelDataStore) => Promise<T>) => {
      txCalls += 1;
      activeTxDepth += 1;
      try {
        return await originalRun(work);
      } finally {
        activeTxDepth -= 1;
      }
    };

    const service = new SentinelService(store, new SecurityDetectionEngine());

    // Spy on claimForAnalysis and update to confirm short claim tx and post-analysis tx boundaries
    let claimTxDepth = -1;
    let finalUpdateTxDepth = -1;
    const originalClaim = store.sandboxInvestigations.claimForAnalysis.bind(store.sandboxInvestigations);
    store.sandboxInvestigations.claimForAnalysis = async (id, updatedAt, staleBeforeIso) => {
      claimTxDepth = activeTxDepth;
      return originalClaim(id, updatedAt, staleBeforeIso);
    };
    const originalSbxUpdate = store.sandboxInvestigations.update.bind(store.sandboxInvestigations);
    store.sandboxInvestigations.update = async (id, patch) => {
      finalUpdateTxDepth = activeTxDepth;
      return originalSbxUpdate(id, patch);
    };

    // Create + run sandbox investigation with external providers/AI disabled (still executes full orchestration boundary)
    const sbx = await service.createSandboxInvestigation({
      url: 'https://storage-contract-check.example/login',
      runImmediately: true,
      allowExternalProviders: false,
      allowAiAnalysis: false,
    });
    assert.ok(sbx.investigation.id.startsWith('SBX-INV-'));
    assert.equal(claimTxDepth, 1, 'Atomic claimForAnalysis must run inside a short transaction');
    assert.equal(finalUpdateTxDepth, 1, 'Post-analysis persistence + audit write must run inside transaction');
    assert.equal(txCalls, 3, 'Expected 1 tx for creation, 1 short tx for atomic claim, and 1 tx for post-analysis persistence');
    assert.equal(activeTxDepth, 0);

    // External provider lookup (returns NOT_CONFIGURED without network call, still persists audit inside tx AFTER lookup)
    const txBeforeLookup = txCalls;
    await service.lookupExternalProvider('virustotal', {
      type: 'domain',
      value: 'tx-boundary-check.example',
    });
    assert.equal(txCalls, txBeforeLookup + 1, 'lookupExternalProvider should persist audit log inside runInTransaction');
    assert.equal(activeTxDepth, 0);
  },
);

registerTest(
  '6. Collision-safe ID generator preserves prefixes, avoids seeded collisions, and survives restart simulation',
  async () => {
    const storeA = new SimulatedSentinelRepository();
    const storeB = new SimulatedSentinelRepository();

    const routeIdPattern = /^[A-Z0-9-]+$/i;
    const safeIdentifierPattern = /^[A-Za-z0-9._-]+$/;

    const scopePrefixes: Array<[IdSequenceScope, string]> = [
      ['incident', 'SIM-INC-2026-'],
      ['incident', 'PUB-INC-2026-'],
      ['investigation', 'SIM-INV-'],
      ['investigation', 'PUB-INV-'],
      ['audit', 'SIM-AUD-'],
      ['audit', 'PUB-AUD-'],
      ['audit', 'DS-AUD-'],
      ['audit', 'AUD-'],
      ['notification', 'SIM-NTF-'],
      ['notification', 'PUB-NTF-'],
      ['note', 'NOTE-'],
      ['task', 'TASK-'],
      ['timeline', 'TL-'],
      ['indicator', 'SIM-IOC-'],
      ['indicator_comment', 'SIM-CMT-'],
      ['indicator_history', 'IOC-H-'],
      ['indicator_source', 'SIM-SRC-'],
      ['indicator_source', 'EXT-SRC-'],
      ['report', 'SIM-RPT-'],
      ['report', 'RPT-'],
      ['dataset_import', 'DS-IMP-'],
      ['sandbox_investigation', 'SBX-INV-'],
    ];

    const seededKnownIds = new Set([
      'SIM-INC-2026-013',
      'SBX-INV-1001',
      'SIM-IOC-404',
      ...(await storeA.incidents.findAll()).map((i) => i.id),
      ...(await storeA.indicators.findAll()).map((i) => i.id),
      ...(await storeA.auditLogs.findAll()).map((i) => i.id),
    ]);

    const seen = new Set<string>();
    for (const [scope, prefix] of scopePrefixes) {
      const id = await storeA.ids.nextId(scope, prefix);
      assert.ok(id.startsWith(prefix), `ID "${id}" must preserve prefix "${prefix}"`);
      assert.ok(id.length <= 64, `ID "${id}" exceeds route max length of 64`);
      assert.match(id, routeIdPattern, `ID "${id}" must match sandbox route ID_PATTERN`);
      assert.match(id, safeIdentifierPattern, `ID "${id}" must match sentinel route SAFE_IDENTIFIER_PATTERN`);
      assert.equal(seededKnownIds.has(id), false, `ID "${id}" collided with a seeded record`);
      assert.equal(seen.has(id), false, `ID "${id}" duplicated within test run`);
      seen.add(id);
    }

    // High-volume uniqueness check
    const bulk = new Set<string>();
    for (let i = 0; i < 500; i += 1) {
      bulk.add(await storeA.ids.nextId('incident', 'SIM-INC-2026-'));
    }
    assert.equal(bulk.size, 500, 'Expected 500 strictly unique IDs');

    // Restart / multi-instance collision resistance: two fresh stores generate distinct first IDs
    const firstImpA = await storeA.ids.nextId('dataset_import', 'DS-IMP-');
    const firstImpB = await storeB.ids.nextId('dataset_import', 'DS-IMP-');
    assert.notEqual(
      firstImpA,
      firstImpB,
      'Independent repository instances must not generate identical IDs after restart',
    );

    // Deterministic lexicographical tie-breaking order within a store for dataset_import
    const imp1 = await storeB.ids.nextId('dataset_import', 'DS-IMP-');
    const imp2 = await storeB.ids.nextId('dataset_import', 'DS-IMP-');
    assert.ok(
      imp2.localeCompare(imp1) > 0,
      `Expected later dataset_import ID (${imp2}) to sort after earlier ID (${imp1}) for same-ms tie-breaking`,
    );
  },
);

registerTest(
  '7. Repository-level findPage and filtered count work on events and datasetImports and are wired into SentinelService',
  async () => {
    const store = new SimulatedSentinelRepository();
    const ingestion = new DatasetIngestionService(store);
    const service = new SentinelService(store, new SecurityDetectionEngine(), ingestion);

    const simulatedEventCount = await store.events.count({ origin: 'SIMULATED' });
    const totalBefore = await store.events.count();
    assert.equal(simulatedEventCount, totalBefore);
    assert.ok(simulatedEventCount > 0);

    // Import 3 distinct public dataset batches
    const imp1 = await ingestion.importDataset({
      adapterId: 'loghub_openssh',
      sourceFileName: 'batch-1.log',
      content: makeOpenSshBatch(21, 3),
      referenceYear: 2024,
    });
    const imp2 = await ingestion.importDataset({
      adapterId: 'loghub_openssh',
      sourceFileName: 'batch-2.log',
      content: makeOpenSshBatch(22, 4),
      referenceYear: 2024,
    });
    const imp3 = await ingestion.importDataset({
      adapterId: 'loghub_openssh',
      sourceFileName: 'batch-3.log',
      content: `${makeOpenSshBatch(23, 2)}\nMALFORMED_LINE_TO_TRIGGER_WARNING`,
      referenceYear: 2024,
    });

    // Filtered event counts
    const pubEventCount = await store.events.count({ origin: 'PUBLIC_DATASET' });
    assert.equal(pubEventCount, 9);
    const batch2Count = await store.events.count({ importId: imp2.importRecord.importId });
    assert.equal(batch2Count, 4);
    assert.equal(await store.events.count(), simulatedEventCount + 9);

    // Event findPage pagination
    const evPage1 = await service.listSecurityEventsPage({
      origin: 'PUBLIC_DATASET',
      limit: 4,
      offset: 0,
    });
    assert.equal(evPage1.total, 9);
    assert.equal(evPage1.items.length, 4);
    assert.equal(evPage1.limit, 4);
    assert.equal(evPage1.offset, 0);
    assert.equal(evPage1.hasMore, true);

    const evPage3 = await service.listSecurityEventsPage({
      origin: 'PUBLIC_DATASET',
      limit: 4,
      offset: 8,
    });
    assert.equal(evPage3.total, 9);
    assert.equal(evPage3.items.length, 1);
    assert.equal(evPage3.hasMore, false);

    // Verify listSecurityEvents delegates to findPage when limit/offset is supplied
    let eventFindPageCalls = 0;
    const origEventFindPage = store.events.findPage.bind(store.events);
    store.events.findPage = async (filter) => {
      eventFindPageCalls += 1;
      return origEventFindPage(filter);
    };
    const slicedEvents = await service.listSecurityEvents({
      origin: 'PUBLIC_DATASET',
      limit: 3,
      offset: 1,
    });
    assert.equal(slicedEvents.length, 3);
    assert.equal(eventFindPageCalls, 1);

    // Dataset import filtered count & findPage
    assert.equal(await store.datasetImports.count(), 3);
    assert.equal(await store.datasetImports.count({ status: 'completed_with_warnings' }), 1);
    assert.equal(await store.datasetImports.count({ status: 'completed' }), 2);
    assert.equal(await store.datasetImports.count({ search: 'batch-2.log' }), 1);

    // Spy on datasetImports.findPage vs findAll to prove SentinelService.listDatasetImports uses findPage
    let importFindPageCalls = 0;
    let importFindAllCalls = 0;
    const origImportFindPage = store.datasetImports.findPage.bind(store.datasetImports);
    const origImportFindAll = store.datasetImports.findAll.bind(store.datasetImports);
    store.datasetImports.findPage = async (filter) => {
      importFindPageCalls += 1;
      return origImportFindPage(filter);
    };
    store.datasetImports.findAll = async (filter) => {
      importFindAllCalls += 1;
      return origImportFindAll(filter);
    };

    const page1 = await service.listDatasetImports({ limit: 2, offset: 0 });
    assert.equal(page1.pagination.total, 3);
    assert.equal(page1.pagination.returned, 2);
    assert.equal(page1.pagination.hasMore, true);
    assert.equal(page1.imports[0].importId, imp3.importRecord.importId);
    assert.equal(page1.imports[1].importId, imp2.importRecord.importId);

    const page2 = await service.listDatasetImports({ limit: 2, offset: 2 });
    assert.equal(page2.pagination.total, 3);
    assert.equal(page2.pagination.returned, 1);
    assert.equal(page2.pagination.hasMore, false);
    assert.equal(page2.imports[0].importId, imp1.importRecord.importId);

    assert.equal(importFindPageCalls, 2, 'SentinelService.listDatasetImports must delegate to datasetImports.findPage');
    assert.equal(importFindAllCalls, 0, 'SentinelService.listDatasetImports must not fetch the full table via findAll');
  },
);

async function main(): Promise<void> {
  let passed = 0;
  let failed = 0;

  for (const tc of tests) {
    try {
      await tc.run();
      console.log(`PASS  ${tc.name}`);
      passed += 1;
    } catch (err) {
      console.error(`FAIL  ${tc.name}`);
      console.error(err);
      failed += 1;
    }
  }

  console.log(`\nStorage Contract Foundation Tests: ${passed}/${tests.length} passed, ${failed} failed.`);
  if (failed > 0) {
    process.exit(1);
  }
}

main();
