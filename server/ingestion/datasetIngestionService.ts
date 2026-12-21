import type {
  Analyst,
  DatasetCatalogEntry,
  DatasetImportRecord,
  DatasetImportStatus,
} from '../../src/shared/types/security.ts';
import type {
  DatasetImportQueryFilter,
  ISentinelDataStore,
  PaginatedResult,
} from '../repositories/interfaces.ts';
import { OpenSshLogAdapter } from './adapters/openSshAdapter.ts';
import { validateIngestionPayload } from './ingestionGuard.ts';
import {
  DatasetIngestionError,
  INGESTION_LIMITS,
  LOGHUB_OPENSSH_ATTRIBUTION,
  LOGHUB_OPENSSH_LICENSE_NOTICE,
  PUBLIC_DATASET_CATALOG,
  type DatasetImportRequest,
  type DatasetImportResult,
  type ISecurityLogAdapter,
} from './types.ts';

export class DatasetIngestionService {
  private readonly store: ISentinelDataStore;
  private readonly adapters = new Map<string, ISecurityLogAdapter>();
  private readonly requireExplicitActor: boolean;

  constructor(
    store: ISentinelDataStore,
    extraAdapters: ISecurityLogAdapter[] = [],
    options?: { requireExplicitActor?: boolean },
  ) {
    this.store = store;
    this.requireExplicitActor = Boolean(options?.requireExplicitActor);
    this.registerAdapter(new OpenSshLogAdapter());
    for (const adapter of extraAdapters) {
      this.registerAdapter(adapter);
    }
  }

  private async resolveActingAnalyst(actor?: Analyst): Promise<Analyst> {
    if (actor) {
      return actor;
    }
    if (this.requireExplicitActor) {
      throw new DatasetIngestionError(
        'Authenticated analyst context is required.',
        'UNAUTHORIZED_ACTOR',
        401,
      );
    }
    return this.store.analysts.getActiveDemoAnalyst();
  }

  public registerAdapter(adapter: ISecurityLogAdapter): void {
    this.adapters.set(adapter.adapterId, adapter);
  }

  public getAdapter(adapterId: string): ISecurityLogAdapter | null {
    return this.adapters.get(adapterId) ?? null;
  }

  public listAdapters(): Array<{
    adapterId: string;
    displayName: string;
    targetOrigin: 'PUBLIC_DATASET' | 'LOCAL_TELEMETRY';
    isHistoricalSource: boolean;
    supportedExtensions: readonly string[];
  }> {
    return Array.from(this.adapters.values()).map((a) => ({
      adapterId: a.adapterId,
      displayName: a.displayName,
      targetOrigin: a.targetOrigin,
      isHistoricalSource: a.isHistoricalSource,
      supportedExtensions: [...a.supportedExtensions],
    }));
  }

  public listCatalog(): DatasetCatalogEntry[] {
    return PUBLIC_DATASET_CATALOG.map((entry) => ({
      ...entry,
      supportedExtensions: [...entry.supportedExtensions],
    }));
  }

  public async listImports(
    filter?: DatasetImportQueryFilter,
  ): Promise<DatasetImportRecord[]> {
    return this.store.datasetImports.findAll(filter);
  }

  public async listImportsPage(
    filter?: DatasetImportQueryFilter,
  ): Promise<PaginatedResult<DatasetImportRecord>> {
    return this.store.datasetImports.findPage(filter);
  }

  public async getImportById(importId: string): Promise<DatasetImportRecord | null> {
    return this.store.datasetImports.findById(importId);
  }

  public async importDataset(req: DatasetImportRequest): Promise<DatasetImportResult> {
    const adapter = this.adapters.get(req.adapterId);
    if (!adapter) {
      throw new DatasetIngestionError(
        `Unsupported dataset adapter "${req.adapterId}".`,
        'UNSUPPORTED_ADAPTER',
        400,
      );
    }

    const catalogEntry = PUBLIC_DATASET_CATALOG.find(
      (entry) => entry.adapterId === adapter.adapterId,
    );
    const datasetId =
      (req.datasetId?.trim() || catalogEntry?.datasetId || adapter.adapterId).slice(0, 80);
    const datasetName =
      (req.datasetName?.trim() || catalogEntry?.datasetName || adapter.displayName).slice(
        0,
        140,
      );
    const attribution =
      req.attribution?.trim() || catalogEntry?.attribution || LOGHUB_OPENSSH_ATTRIBUTION;
    const licenseNotice =
      req.licenseNotice?.trim() ||
      catalogEntry?.redistributionNote ||
      LOGHUB_OPENSSH_LICENSE_NOTICE;

    const analyst = await this.resolveActingAnalyst(req.actorAnalyst);
    const nowIso = new Date().toISOString();

    let validated;
    try {
      validated = validateIngestionPayload({
        adapterId: adapter.adapterId,
        datasetId,
        sourceFileName: req.sourceFileName,
        content: req.content,
        allowedExtensions: adapter.supportedExtensions,
        sourceLineOffset: req.sourceLineOffset,
        referenceYear: req.referenceYear,
      });
    } catch (err) {
      const reason =
        err instanceof Error ? err.message : 'Dataset payload failed security validation.';
      await this.store.auditLogs.create({
        id: await this.store.ids.nextId('audit', 'DS-AUD-'),
        timestamp: nowIso,
        actorAnalystId: analyst.id,
        actorName: analyst.name,
        action: 'dataset.import.rejected',
        resourceType: 'dataset_import',
        resourceId: datasetId,
        origin: adapter.targetOrigin,
        isSimulated: false,
        outcome: 'denied',
        sourceContext: 'Dataset Ingestion Service',
        details: `Rejected dataset import for ${datasetId}: ${reason}`,
      });
      throw err;
    }

    const sourceIdentifier = (
      req.sourceIdentifier?.trim() || `${datasetId}:${validated.safeFileName}`
    ).slice(0, 180);

    // Layer 1 fast-path: Idempotent full-file duplicate detection before parsing
    const existingBatch = await this.store.datasetImports.findByFileHash(
      adapter.adapterId,
      datasetId,
      validated.fileSha256,
    );
    if (existingBatch) {
      await this.store.auditLogs.create({
        id: await this.store.ids.nextId('audit', 'DS-AUD-'),
        timestamp: nowIso,
        actorAnalystId: analyst.id,
        actorName: analyst.name,
        action: 'dataset.import.duplicate_skipped',
        resourceType: 'dataset_import',
        resourceId: existingBatch.importId,
        origin: adapter.targetOrigin,
        isSimulated: false,
        outcome: 'success',
        sourceContext: 'Dataset Ingestion Service',
        details: `Skipped identical re-import of "${validated.safeFileName}" (${datasetId}); matches prior import ${existingBatch.importId} (sha256=${validated.fileSha256.slice(0, 12)}).`,
      });

      return {
        importRecord: {
          ...existingBatch,
          status: 'duplicate_skipped',
          importedEventsCount: 0,
          duplicateEventsSkipped: existingBatch.parsedEventsCount,
          warnings: [
            ...existingBatch.warnings,
            `Identical file already imported under ${existingBatch.importId}; no duplicate events were created.`,
          ],
        },
        importedEvents: [],
        idempotentDuplicate: true,
      };
    }

    const importId = await this.store.ids.nextId('dataset_import', 'DS-IMP-');
    const hasStableSourceLineNumbers = Boolean(req.hasStableSourceLineNumbers);

    let parsed;
    try {
      parsed = adapter.parseBatch({
        importId,
        importedAt: nowIso,
        datasetId,
        datasetName,
        sourceIdentifier,
        sourceFileName: validated.safeFileName,
        attribution,
        normalizedText: validated.normalizedText,
        hasStableSourceLineNumbers,
        sourceLineOffset: validated.sourceLineOffset,
        referenceYear: validated.referenceYear,
      });
    } catch (err) {
      const reason = err instanceof Error ? err.message : 'Dataset parsing failed.';
      await this.store.auditLogs.create({
        id: await this.store.ids.nextId('audit', 'DS-AUD-'),
        timestamp: nowIso,
        actorAnalystId: analyst.id,
        actorName: analyst.name,
        action: 'dataset.import.rejected',
        resourceType: 'dataset_import',
        resourceId: importId,
        origin: adapter.targetOrigin,
        isSimulated: false,
        outcome: 'denied',
        sourceContext: 'Dataset Ingestion Service',
        details: `Rejected dataset import ${importId} (${validated.safeFileName}): ${reason}`,
      });
      throw err;
    }

    // Persistence phase runs inside a storage Unit-of-Work boundary so event batch,
    // import metadata, and audit entry stay logically grouped for future SQL transactions.
    let capacityError: DatasetIngestionError | null = null;
    const outcome = await this.store.runInTransaction(async (tx): Promise<DatasetImportResult | null> => {
      // Re-check file-hash idempotency inside the transaction boundary
      const txExistingBatch = await tx.datasetImports.findByFileHash(
        adapter.adapterId,
        datasetId,
        validated.fileSha256,
      );
      if (txExistingBatch) {
        await tx.auditLogs.create({
          id: await tx.ids.nextId('audit', 'DS-AUD-'),
          timestamp: nowIso,
          actorAnalystId: analyst.id,
          actorName: analyst.name,
          action: 'dataset.import.duplicate_skipped',
          resourceType: 'dataset_import',
          resourceId: txExistingBatch.importId,
          origin: adapter.targetOrigin,
          isSimulated: false,
          outcome: 'success',
          sourceContext: 'Dataset Ingestion Service',
          details: `Skipped identical re-import of "${validated.safeFileName}" (${datasetId}); matches prior import ${txExistingBatch.importId} (sha256=${validated.fileSha256.slice(0, 12)}).`,
        });
        return {
          importRecord: {
            ...txExistingBatch,
            status: 'duplicate_skipped',
            importedEventsCount: 0,
            duplicateEventsSkipped: txExistingBatch.parsedEventsCount,
            warnings: [
              ...txExistingBatch.warnings,
              `Identical file already imported under ${txExistingBatch.importId}; no duplicate events were created.`,
            ],
          },
          importedEvents: [],
          idempotentDuplicate: true,
        };
      }

      // Check global storage capacity before inserting new events
      const currentCount = await tx.events.count();
      let candidateNewCount = 0;
      for (const evt of parsed.events) {
        const activeFp = evt.datasetMeta?.contentFingerprint;
        const seen = activeFp ? await tx.events.hasFingerprint(activeFp) : false;
        if (!seen) {
          candidateNewCount += 1;
        }
      }

      if (currentCount + candidateNewCount > INGESTION_LIMITS.maxTotalStoredEvents) {
        capacityError = new DatasetIngestionError(
          `Importing ${candidateNewCount} new event(s) would exceed the global in-memory safety ceiling of ${INGESTION_LIMITS.maxTotalStoredEvents} stored events.`,
          'STORAGE_LIMIT_EXCEEDED',
          400,
        );
        return null;
      }

      // Layer 2: Per-event deterministic fingerprint deduplication
      const batchResult = await tx.events.createBatch(parsed.events);

      const status: DatasetImportStatus =
        parsed.parsedEventsCount > 0 && batchResult.inserted.length === 0
          ? 'duplicate_skipped'
          : parsed.malformedLinesSkipped > 0 || parsed.warnings.length > 0
            ? 'completed_with_warnings'
            : 'completed';

      const importRecord: DatasetImportRecord = {
        importId,
        datasetId,
        datasetName,
        adapterId: adapter.adapterId,
        origin: adapter.targetOrigin,
        isSimulated: false,
        isHistorical: adapter.isHistoricalSource,
        sourceIdentifier,
        sourceFileName: validated.safeFileName,
        attribution,
        licenseNotice,
        fileSha256: validated.fileSha256,
        importedAt: nowIso,
        importedByAnalystId: analyst.id,
        importedByAnalystName: analyst.name,
        hasStableSourceLineNumbers,
        sourceLineOffset: validated.sourceLineOffset,
        referenceYearUsed: parsed.referenceYearUsed,
        timestampYearInferredCount: parsed.timestampYearInferredCount,
        totalLinesRead: parsed.totalLinesRead,
        parsedEventsCount: parsed.parsedEventsCount,
        importedEventsCount: batchResult.inserted.length,
        duplicateEventsSkipped: batchResult.duplicateCount,
        malformedLinesSkipped: parsed.malformedLinesSkipped,
        ignoredNoiseLines: parsed.ignoredNoiseLines,
        warnings: parsed.warnings,
        timeSpanStart: parsed.timeSpanStart,
        timeSpanEnd: parsed.timeSpanEnd,
        status,
      };

      await tx.datasetImports.create(importRecord);

      await tx.auditLogs.create({
        id: await tx.ids.nextId('audit', 'DS-AUD-'),
        timestamp: nowIso,
        actorAnalystId: analyst.id,
        actorName: analyst.name,
        action:
          status === 'duplicate_skipped'
            ? 'dataset.import.duplicate_skipped'
            : 'dataset.imported',
        resourceType: 'dataset_import',
        resourceId: importId,
        origin: adapter.targetOrigin,
        isSimulated: false,
        outcome: 'success',
        sourceContext: 'Dataset Ingestion Service',
        details: `Imported historical dataset "${datasetName}" (${validated.safeFileName}): ${batchResult.inserted.length} new event(s), ${batchResult.duplicateCount} duplicate(s) skipped, ${parsed.malformedLinesSkipped} malformed line(s) skipped, ${parsed.ignoredNoiseLines} noise line(s) ignored.`,
      });

      return {
        importRecord,
        importedEvents: batchResult.inserted,
        idempotentDuplicate: status === 'duplicate_skipped',
      };
    });

    if (capacityError) {
      await this.store.auditLogs.create({
        id: await this.store.ids.nextId('audit', 'DS-AUD-'),
        timestamp: nowIso,
        actorAnalystId: analyst.id,
        actorName: analyst.name,
        action: 'dataset.import.rejected',
        resourceType: 'dataset_import',
        resourceId: importId,
        origin: adapter.targetOrigin,
        isSimulated: false,
        outcome: 'denied',
        sourceContext: 'Dataset Ingestion Service',
        details: (capacityError as DatasetIngestionError).message,
      });
      throw capacityError;
    }

    return outcome!;
  }
}
