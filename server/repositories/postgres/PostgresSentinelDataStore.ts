import type {
  SqlConnectionPool,
  SqlQueryExecutor,
  SqlTransactionClient,
} from '../../db/client.ts';
import type {
  IAnalystRepository,
  IAuditLogRepository,
  IAuthRepository,
  IDatasetImportRepository,
  IDetectionConfigRepository,
  IIdGenerator,
  IIncidentRepository,
  IInvestigationRepository,
  INotificationRepository,
  IReportHistoryRepository,
  IRiskAssessmentRepository,
  ISandboxInvestigationRepository,
  ISandboxScanRepository,
  ISecurityEventRepository,
  ISentinelDataStore,
  IThreatIndicatorRepository,
  TransactionExecutionMetadata,
} from '../interfaces.ts';
import { PostgresAnalystRepository } from './PostgresAnalystRepository.ts';
import { PostgresAuditLogRepository } from './PostgresAuditLogRepository.ts';
import { PostgresAuthRepository } from './PostgresAuthRepository.ts';
import { PostgresDatasetImportRepository } from './PostgresDatasetImportRepository.ts';
import { PostgresDetectionConfigRepository } from './PostgresDetectionConfigRepository.ts';
import { PostgresIdGenerator } from './PostgresIdGenerator.ts';
import { PostgresIncidentRepository } from './PostgresIncidentRepository.ts';
import { PostgresInvestigationRepository } from './PostgresInvestigationRepository.ts';
import { PostgresNotificationRepository } from './PostgresNotificationRepository.ts';
import { PostgresReportHistoryRepository } from './PostgresReportHistoryRepository.ts';
import { PostgresRiskAssessmentRepository } from './PostgresRiskAssessmentRepository.ts';
import { PostgresSandboxInvestigationRepository } from './PostgresSandboxInvestigationRepository.ts';
import { PostgresSandboxScanRepository } from './PostgresSandboxScanRepository.ts';
import { PostgresSecurityEventRepository } from './PostgresSecurityEventRepository.ts';
import { PostgresThreatIndicatorRepository } from './PostgresThreatIndicatorRepository.ts';

/**
 * Stage 7.3 + Stage 7.4B–7.4E PostgreSQL Data Store.
 *
 * Persists 100% of operational and catalog entities in PostgreSQL with real
 * database transactions (BEGIN / COMMIT / ROLLBACK + nested SAVEPOINT) and
 * sequence-backed collision-safe IDs:
 *   - Stage 7.3: events (security_events), datasetImports (dataset_imports),
 *     auditLogs (audit_logs, strictly append-only), ids (PostgreSQL sequences)
 *   - Stage 7.4B: analysts (analysts), riskAssessments (risk_assessments),
 *     detectionConfig (detection_rule_configs, detection_alert_overrides),
 *     notifications (notifications), reports (report_history, append-only)
 *   - Stage 7.4C: incidents (incidents), investigations (investigations,
 *     investigation_notes, investigation_tasks, investigation_timeline_entries,
 *     investigation_workflow_steps)
 *   - Stage 7.4D: indicators (threat_indicators, indicator_source_evidence,
 *     indicator_comments, indicator_history), sandboxInvestigations
 *     (sandbox_investigations)
 *   - Stage 7.4E: sandboxScans (sandbox_scans, read-only catalog) — zero
 *     in-memory fallback remains in PostgreSQL mode.
 */
export class PostgresSentinelDataStore implements ISentinelDataStore {
  public readonly events: ISecurityEventRepository;
  public readonly datasetImports: IDatasetImportRepository;
  public readonly auditLogs: IAuditLogRepository;
  public readonly ids: IIdGenerator;

  // Stage 7.4B PostgreSQL-backed repositories
  public readonly analysts: IAnalystRepository;
  public readonly riskAssessments: IRiskAssessmentRepository;
  public readonly notifications: INotificationRepository;
  public readonly reports: IReportHistoryRepository;
  public readonly detectionConfig: IDetectionConfigRepository;

  // Stage 7.4C PostgreSQL-backed repositories
  public readonly incidents: IIncidentRepository;
  public readonly investigations: IInvestigationRepository;

  // Stage 7.4D PostgreSQL-backed repositories
  public readonly indicators: IThreatIndicatorRepository;
  public readonly sandboxInvestigations: ISandboxInvestigationRepository;

  // Stage 7.4E PostgreSQL-backed read-only catalog
  public readonly sandboxScans: ISandboxScanRepository;

  // Stage 7.5A PostgreSQL-backed authentication foundation
  public readonly auth: IAuthRepository;

  public readonly transactionCapabilities: TransactionExecutionMetadata = Object.freeze({
    supportsRollback: true,
    isolationMode: 'database_transaction',
  });

  private readonly pool: SqlConnectionPool;
  private readonly activeTxClient: SqlTransactionClient | null;
  private readonly savepointDepth: number;

  constructor(
    pool: SqlConnectionPool,
    options?: {
      activeTxClient?: SqlTransactionClient | null;
      savepointDepth?: number;
    },
  ) {
    this.pool = pool;
    this.activeTxClient = options?.activeTxClient ?? null;
    this.savepointDepth = options?.savepointDepth ?? 0;

    const inTransaction = Boolean(this.activeTxClient);
    const executor: SqlQueryExecutor = this.activeTxClient ?? this.pool;
    this.events = new PostgresSecurityEventRepository(executor);
    this.datasetImports = new PostgresDatasetImportRepository(executor);
    this.auditLogs = new PostgresAuditLogRepository(executor);
    this.ids = new PostgresIdGenerator(executor);

    this.analysts = new PostgresAnalystRepository(executor);
    this.riskAssessments = new PostgresRiskAssessmentRepository(executor);
    this.notifications = new PostgresNotificationRepository(executor);
    this.reports = new PostgresReportHistoryRepository(executor);
    this.detectionConfig = new PostgresDetectionConfigRepository(executor);

    this.incidents = new PostgresIncidentRepository(executor, inTransaction);
    this.investigations = new PostgresInvestigationRepository(executor, inTransaction);

    this.indicators = new PostgresThreatIndicatorRepository(executor, inTransaction);
    this.sandboxInvestigations = new PostgresSandboxInvestigationRepository(
      executor,
      inTransaction,
    );

    this.sandboxScans = new PostgresSandboxScanRepository(executor);
    this.auth = new PostgresAuthRepository(executor);
  }

  /**
   * Executes a multi-repository Unit-of-Work inside a real PostgreSQL
   * transaction. Nested calls on a transaction-scoped store reuse the active
   * PoolClient with SQL SAVEPOINTs to avoid pool deadlocks and preserve atomic
   * partial rollback semantics.
   */
  public async runInTransaction<T>(work: (tx: ISentinelDataStore) => Promise<T>): Promise<T> {
    if (this.activeTxClient) {
      const nextDepth = this.savepointDepth + 1;
      // Savepoint identifier is derived strictly from a positive integer depth.
      const savepointName = `sp_sentinel_${nextDepth}`;
      await this.activeTxClient.query(`SAVEPOINT ${savepointName}`);
      const nestedStore = new PostgresSentinelDataStore(this.pool, {
        activeTxClient: this.activeTxClient,
        savepointDepth: nextDepth,
      });

      try {
        const result = await work(nestedStore);
        await this.activeTxClient.query(`RELEASE SAVEPOINT ${savepointName}`);
        return result;
      } catch (err) {
        try {
          await this.activeTxClient.query(`ROLLBACK TO SAVEPOINT ${savepointName}`);
        } catch {
          // Preserve original error rather than masking it with savepoint rollback failure.
        }
        throw err;
      }
    }

    const client = await this.pool.connect();
    try {
      await client.query('BEGIN');
      const txStore = new PostgresSentinelDataStore(this.pool, {
        activeTxClient: client,
        savepointDepth: 1,
      });

      const result = await work(txStore);
      await client.query('COMMIT');
      return result;
    } catch (err) {
      try {
        await client.query('ROLLBACK');
      } catch {
        // Preserve original error rather than masking it with rollback failure.
      }
      throw err;
    } finally {
      client.release();
    }
  }

  public async close(): Promise<void> {
    if (!this.activeTxClient) {
      await this.pool.end();
    }
  }
}
