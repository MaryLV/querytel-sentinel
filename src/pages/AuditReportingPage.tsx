import { BarChart3 } from 'lucide-react';
import { useCallback, useMemo, useState } from 'react';
import { AuditExplorerPanel } from '../components/audit/AuditExplorerPanel';
import { ReportGeneratorWorkspace } from '../components/audit/ReportGeneratorWorkspace';
import { ReportHistoryTable } from '../components/audit/ReportHistoryTable';
import { PermissionGateBanner } from '../components/auth/PermissionGateBanner';
import { PageHeader } from '../components/ui/PageHeader';
import { useAuth } from '../context/AuthContext';
import { useSentinelQuery } from '../hooks/useSentinelQuery';
import { sentinelApi } from '../services/apiClient';
import type {
  AuditExplorerQueryParams,
  GeneratedReportPayload,
  ModuleId,
  ReportExportFormat,
  ReportGenerationRequest,
} from '../shared/types/security';

interface AuditReportingPageProps {
  onNavigate?: (
    moduleId: ModuleId,
    options?: { incidentId?: string; detectionId?: string; indicatorId?: string },
  ) => void;
}

const DEFAULT_AUDIT_FILTERS: AuditExplorerQueryParams = {
  timeRange: 'all',
  sortBy: 'timestamp',
  sortOrder: 'desc',
};

const DEFAULT_REPORT_REQUEST: ReportGenerationRequest = {
  reportType: 'executive_security_summary',
  reportingPeriod: 'all',
  origin: 'SIMULATED',
};

export function AuditReportingPage({ onNavigate }: AuditReportingPageProps) {
  const { hasPermission, handleAuthError, openLoginModal, authenticated } = useAuth();
  const canReadAudit = hasPermission('audit:read');
  const canExportReports = hasPermission('reports:export');

  const [auditFilters, setAuditFilters] =
    useState<AuditExplorerQueryParams>(DEFAULT_AUDIT_FILTERS);
  const [reportRequest, setReportRequest] =
    useState<ReportGenerationRequest>(DEFAULT_REPORT_REQUEST);
  const [reportPreview, setReportPreview] = useState<GeneratedReportPayload | null>(null);
  const [previewLoading, setPreviewLoading] = useState(false);
  const [exportLoadingFormat, setExportLoadingFormat] = useState<ReportExportFormat | null>(
    null,
  );
  const [reportStatusMessage, setReportStatusMessage] = useState<string | null>(null);
  const [reportErrorMessage, setReportErrorMessage] = useState<string | null>(null);

  const auditQuery = useSentinelQuery(
    (signal) => sentinelApi.getAuditExplorer(auditFilters, signal),
    [
      auditFilters.outcome,
      auditFilters.origin,
      auditFilters.resourceType,
      auditFilters.action,
      auditFilters.actor,
      auditFilters.timeRange,
      auditFilters.from,
      auditFilters.to,
      auditFilters.search,
      auditFilters.sortBy,
      auditFilters.sortOrder,
    ],
    { enabled: canReadAudit },
  );

  const historyQuery = useSentinelQuery(
    (signal) => sentinelApi.getReportHistory(signal),
    [],
  );

  // Non-blocking provenance reference lookups for dataset_import audit rows (degrades gracefully if empty/unavailable)
  const datasetCatalogQuery = useSentinelQuery(
    (signal) => sentinelApi.getDatasetCatalog(signal),
    [],
  );

  const datasetImportsQuery = useSentinelQuery(
    (signal) => sentinelApi.listDatasetImports({ limit: 100, offset: 0 }, signal),
    [],
  );

  // Visitor-only sample preview source: strictly scoped to public SIMULATED aggregate analytics.
  const sampleAnalyticsQuery = useSentinelQuery(
    (signal) =>
      sentinelApi.getSecurityAnalytics(
        { timeRange: 'all', origin: 'SIMULATED' },
        signal,
      ),
    [],
    { enabled: !authenticated },
  );

  const samplePreview = useMemo<GeneratedReportPayload | null>(() => {
    if (authenticated) return null;
    const data = sampleAnalyticsQuery.data;
    if (!data || data.origin !== 'SIMULATED' || data.isSimulated !== true) {
      return null;
    }

    const totalEvents = data.operationalOverview.totalEventsInScope;
    const blockedEvents = data.operationalOverview.blockedEventsCount;
    const det = data.detectionSummary;
    const inc = data.incidentSummary;
    const ti = data.threatIntelligenceSummary;

    return {
      reportType: 'executive_security_summary',
      title: 'Sample Executive Security Summary (Simulated Demo Data)',
      subtitle:
        'Read-only portfolio illustration computed strictly from aggregate SIMULATED metrics. No operational audit logs or live exports are included.',
      generatedAt: data.anchorTimestamp,
      generatedByAnalystId: 'sample-demo',
      generatedByAnalystName: 'Simulated Demo Preview',
      reportingPeriod: 'all',
      appliedFilters: { origin: 'SIMULATED' },
      origin: 'SIMULATED',
      isSimulated: true,
      provenanceStatement:
        'SAMPLE PREVIEW — SIMULATED ONLY: Built strictly from public SIMULATED aggregate counts. Excludes LOCAL_TELEMETRY, EXTERNAL_THREAT_INTEL, real audit logs, analyst identities, and protected report snapshots.',
      executiveSummary: `Simulated corpus snapshot covering ${totalEvents} security event(s) (${blockedEvents} blocked), ${det.totalDetections} triggered detection(s), ${inc.totalIncidents} incident record(s) (${inc.activeIncidentsCount} active), and ${ti.totalIndicators} simulated threat indicator(s). Live report generation and PDF/CSV exports require an authenticated analyst session.`,
      keyMetrics: [
        { label: 'Simulated Events', value: String(totalEvents), tone: 'info' },
        { label: 'Blocked Events', value: String(blockedEvents), tone: 'healthy' },
        { label: 'Detections', value: String(det.totalDetections), tone: 'neutral' },
        { label: 'Active Incidents', value: String(inc.activeIncidentsCount), tone: 'high' },
        { label: 'Crit/High Incidents', value: String(inc.criticalAndHighCount), tone: 'critical' },
        { label: 'Malicious IOCs (Sim)', value: String(ti.maliciousCount), tone: 'critical' },
      ],
      findings: [
        `${det.criticalAndHighCount} critical or high-severity simulated detection(s) recorded across ${det.activeRulesCount} active rule(s).`,
        `${inc.resolvedAndClosedCount} of ${inc.totalIncidents} simulated incident(s) are resolved or closed.`,
        `${ti.maliciousCount} malicious and ${ti.suspiciousCount} suspicious indicator(s) tracked within the simulated corpus.`,
        'Audit trail records, archived report snapshots, and PDF/CSV export pipelines remain protected behind analyst authentication and RBAC.',
      ],
      tables: [
        {
          title: 'Simulated Detections by Severity',
          description: 'Aggregate detection counts strictly within origin=SIMULATED.',
          columns: ['Severity', 'Count'],
          rows: det.bySeverity.map((row) => [row.severity.toUpperCase(), String(row.count)]),
        },
        {
          title: 'Simulated Incidents by Status',
          description: 'Aggregate incident counts strictly within origin=SIMULATED.',
          columns: ['Status', 'Count'],
          rows: inc.byStatus.map((row) => [row.status, String(row.count)]),
        },
        {
          title: 'Simulated IOCs by Reputation',
          description: 'Aggregate indicator reputation counts strictly within origin=SIMULATED.',
          columns: ['Reputation', 'Count'],
          rows: ti.byReputation.map((row) => [row.reputation.toUpperCase(), String(row.count)]),
        },
      ],
      limitations: [
        'This read-only sample preview does not invoke the protected report-generation or export APIs.',
        'Real audit logs, operational telemetry, external threat-intelligence evidence, and analyst identities are intentionally excluded.',
        'Sign in as an authorized Tier 2 Responder, Threat Hunter, or SOC Lead to preview custom reports or export PDF/CSV artifacts.',
      ],
      recordCount: totalEvents + det.totalDetections + inc.totalIncidents + ti.totalIndicators,
    };
  }, [authenticated, sampleAnalyticsQuery.data]);

  const handlePreviewReport = useCallback(async () => {
    if (!canExportReports) {
      const msg = authenticated
        ? 'Your role does not include report generation permission (reports:export).'
        : 'Sign in as an authorized analyst to generate report previews.';
      setReportErrorMessage(msg);
      if (!authenticated) openLoginModal(msg);
      return;
    }
    setPreviewLoading(true);
    setReportErrorMessage(null);
    setReportStatusMessage(null);
    const scopedRequest: ReportGenerationRequest = {
      ...reportRequest,
      origin: reportRequest.origin ?? 'SIMULATED',
    };
    try {
      const response = await sentinelApi.previewReport(scopedRequest);
      setReportPreview(response.data);
      setReportStatusMessage(
        `Preview built (${response.data.recordCount} record(s) across ${response.data.tables.length} table(s)).`,
      );
    } catch (err) {
      setReportErrorMessage(handleAuthError(err, 'Unable to generate report preview.'));
    } finally {
      setPreviewLoading(false);
    }
  }, [canExportReports, authenticated, openLoginModal, reportRequest, handleAuthError]);

  const handleExportReport = useCallback(
    async (format: ReportExportFormat) => {
      if (!canExportReports) {
        const msg = authenticated
          ? 'Your role does not include report export permission (reports:export).'
          : 'Sign in as an authorized analyst to export reports.';
        setReportErrorMessage(msg);
        if (!authenticated) openLoginModal(msg);
        return;
      }
      setExportLoadingFormat(format);
      setReportErrorMessage(null);
      setReportStatusMessage(null);
      const scopedRequest: ReportGenerationRequest = {
        ...reportRequest,
        origin: reportRequest.origin ?? 'SIMULATED',
      };
      try {
        const result = await sentinelApi.exportReportFile(scopedRequest, format);
        setReportStatusMessage(`Downloaded ${result.filename}`);
        const previewRes = await sentinelApi.previewReport(scopedRequest);
        setReportPreview(previewRes.data);
        historyQuery.refetch();
        if (canReadAudit) auditQuery.refetch();
      } catch (err) {
        setReportErrorMessage(
          handleAuthError(err, `Unable to export ${format.toUpperCase()} report.`),
        );
      } finally {
        setExportLoadingFormat(null);
      }
    },
    [canExportReports, authenticated, openLoginModal, reportRequest, historyQuery, canReadAudit, auditQuery, handleAuthError],
  );

  const handleInspectSnapshot = useCallback(
    async (reportId: string) => {
      if (!canExportReports) {
        const msg = authenticated
          ? 'Your role does not include report preview permission (reports:export).'
          : 'Sign in as an authorized analyst to view archived report snapshots.';
        setReportErrorMessage(msg);
        if (!authenticated) openLoginModal(msg);
        return;
      }
      setPreviewLoading(true);
      setReportErrorMessage(null);
      setReportStatusMessage(null);
      try {
        const response = await sentinelApi.getStoredReportPreview(reportId);
        setReportPreview(response.data);
        setReportStatusMessage(`Loaded archived snapshot ${reportId}.`);
      } catch (err) {
        setReportErrorMessage(handleAuthError(err, 'Unable to load archived report snapshot.'));
      } finally {
        setPreviewLoading(false);
      }
    },
    [canExportReports, authenticated, openLoginModal, handleAuthError],
  );

  const handleRedownload = useCallback(
    async (reportId: string, format: ReportExportFormat) => {
      if (!canExportReports) {
        const msg = authenticated
          ? 'Your role does not include report download permission (reports:export).'
          : 'Sign in as an authorized analyst to download archived reports.';
        setReportErrorMessage(msg);
        if (!authenticated) openLoginModal(msg);
        return;
      }
      setExportLoadingFormat(format);
      setReportErrorMessage(null);
      setReportStatusMessage(null);
      try {
        const result = await sentinelApi.redownloadReportFile(reportId, format);
        setReportStatusMessage(`Re-downloaded ${result.filename}`);
        if (canReadAudit) auditQuery.refetch();
      } catch (err) {
        setReportErrorMessage(handleAuthError(err, 'Unable to re-download report artifact.'));
      } finally {
        setExportLoadingFormat(null);
      }
    },
    [canExportReports, authenticated, openLoginModal, canReadAudit, auditQuery, handleAuthError],
  );

  return (
    <div className="space-y-6">
      <div className="flex flex-col sm:flex-row sm:items-start justify-between gap-4">
        <div className="flex-1">
          <PageHeader
            title="Audit & Reporting"
            subtitle="Immutable SOC governance audit explorer, multi-domain security report generator, and verified PDF/CSV export pipelines."
            origin="SIMULATED"
            contextLabel="Governance, Audit Trail & Exports"
          />
        </div>
        {onNavigate && (
          <button
            type="button"
            onClick={() => onNavigate('security-analytics')}
            className="inline-flex items-center gap-2 px-3.5 py-2 rounded-md text-xs font-medium bg-[#111C2E] hover:bg-[#19263D] border border-[#263449] text-[#E6EDF7] cursor-pointer shrink-0 self-start sm:mt-1"
          >
            <BarChart3 className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
            <span>Open Security Analytics</span>
          </button>
        )}
      </div>

      {!canExportReports && (
        <PermissionGateBanner
          compact
          permission="reports:export"
          description={
            authenticated
              ? 'Report preview generation, archived snapshots, and PDF/CSV downloads are restricted to Tier 2 Responders, Threat Hunters, and SOC Leads.'
              : 'Read-only visitor view: you can browse archived report history metadata. Sign in to view report snapshots or export PDF/CSV reports.'
          }
        />
      )}

      <ReportGeneratorWorkspace
        request={reportRequest}
        preview={reportPreview ?? samplePreview}
        isSamplePreview={Boolean(!reportPreview && samplePreview)}
        requiresSignIn={!canExportReports}
        actionGateLabel={authenticated ? 'Role Restricted' : 'Sign In Required'}
        actionGateNotice={
          !canExportReports
            ? authenticated
              ? 'Custom report previews and PDF/CSV exports require reports:export permission.'
              : 'Preview generation and PDF/CSV exports require analyst sign-in.'
            : undefined
        }
        previewLoading={previewLoading}
        exportLoadingFormat={exportLoadingFormat}
        statusMessage={reportStatusMessage}
        errorMessage={reportErrorMessage}
        onChangeRequest={setReportRequest}
        onPreview={handlePreviewReport}
        onExport={handleExportReport}
      />

      <ReportHistoryTable
        history={historyQuery.data ?? []}
        loading={historyQuery.loading}
        requiresSignIn={!canExportReports}
        gateTitle={
          authenticated
            ? 'Requires reports:export permission'
            : 'Analyst sign-in required'
        }
        onInspectSnapshot={handleInspectSnapshot}
        onRedownload={handleRedownload}
      />

      {canReadAudit ? (
        <AuditExplorerPanel
          filters={auditFilters}
          data={auditQuery.data}
          datasetImports={datasetImportsQuery.data?.imports ?? []}
          catalogDatasets={datasetCatalogQuery.data?.datasets ?? []}
          loading={auditQuery.loading}
          error={auditQuery.error}
          onChangeFilters={setAuditFilters}
          onResetFilters={() => setAuditFilters(DEFAULT_AUDIT_FILTERS)}
          onRetry={auditQuery.refetch}
          onNavigate={onNavigate ? (mod) => onNavigate(mod) : undefined}
        />
      ) : (
        <PermissionGateBanner
          permission="audit:read"
          title={authenticated ? 'Audit Log Access Restricted' : 'Sign In to View Governance Audit Logs'}
          description={
            authenticated
              ? 'Your assigned analyst role does not include read access to the SOC governance audit trail.'
              : 'Security audit logs contain operational activity records and require an authenticated Tier 2 Responder, Threat Hunter, or SOC Lead session.'
          }
        />
      )}
    </div>
  );
}
