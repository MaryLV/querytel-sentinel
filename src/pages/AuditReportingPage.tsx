import { BarChart3 } from 'lucide-react';
import { useCallback, useState } from 'react';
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
        preview={reportPreview}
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
