import { useState } from 'react';
import {
  Activity,
  AlertCircle,
  ArrowUpRight,
  BarChart3,
  CheckCircle2,
  Download,
  FileSpreadsheet,
  FileText,
  History,
  Link2,
  Radar,
  ShieldAlert,
} from 'lucide-react';
import { useAuth } from '../../context/AuthContext';
import { PermissionGateBanner } from '../auth/PermissionGateBanner';
import { OriginLabel, OutcomeIndicator, SeverityIndicator } from '../ui/StatusIndicators';
import {
  DETECTION_STATUS_CLASSES,
  INCIDENT_PRIORITY_CLASSES,
  INCIDENT_PRIORITY_LABELS,
  INCIDENT_STATUS_LABELS,
  INCIDENT_STATUS_TEXT_CLASSES,
  REPUTATION_TEXT_CLASSES,
  SANDBOX_INVESTIGATION_VERDICT_LABELS,
  SANDBOX_INVESTIGATION_VERDICT_TEXT_CLASSES,
} from '../../config/theme';
import { sentinelApi } from '../../services/apiClient';
import type {
  ModuleId,
  ReportExportFormat,
  SandboxInvestigationDetailPayload,
  SandboxReportPreviewPayload,
} from '../../shared/types/security';

export interface SandboxNavigationOptions {
  incidentId?: string;
  detectionId?: string;
  indicatorId?: string;
  sandboxInvestigationId?: string;
}

interface SandboxIncidentLinksPanelProps {
  detail: SandboxInvestigationDetailPayload;
  linking: boolean;
  onLinkIncident: (incidentId: string, note?: string) => Promise<boolean>;
  onNavigate?: (id: ModuleId, options?: SandboxNavigationOptions) => void;
}

export function SandboxIncidentLinksPanel({
  detail,
  linking,
  onLinkIncident,
  onNavigate,
}: SandboxIncidentLinksPanelProps) {
  const { hasPermission } = useAuth();
  const canReadAudit = hasPermission('audit:read');
  const [selectedIncidentId, setSelectedIncidentId] = useState<string>('');
  const [linkNote, setLinkNote] = useState<string>('');
  const [linkFeedback, setLinkFeedback] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  const selectedCandidate =
    detail.availableIncidents.find((inc) => inc.id === selectedIncidentId) ?? null;

  const handleConfirmLink = async () => {
    if (!selectedCandidate) return;
    setLinkFeedback(null);
    const ok = await onLinkIncident(
      selectedCandidate.id,
      linkNote.trim() || undefined,
    );
    if (ok) {
      setLinkFeedback({
        type: 'success',
        message: `Linked investigation ${detail.investigation.id} to incident ${selectedCandidate.id}. Related IOCs, events, and timeline note were synced without creating duplicate incidents.`,
      });
      setSelectedIncidentId('');
      setLinkNote('');
    } else {
      setLinkFeedback({
        type: 'error',
        message: 'Failed to link investigation to the selected incident.',
      });
    }
  };

  return (
    <div className="space-y-5 text-xs">
      {/* Linked Incident or Link Workflow */}
      <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-semibold text-[#E6EDF7]">
            <Link2 className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
            <span>SOC Incident Integration</span>
          </div>
          {onNavigate && (
            <button
              type="button"
              onClick={() =>
                onNavigate(
                  'incident-investigation',
                  detail.linkedIncident
                    ? { incidentId: detail.linkedIncident.id }
                    : undefined,
                )
              }
              className="inline-flex items-center gap-1 text-[#38BDF8] hover:underline cursor-pointer"
            >
              <span>Open Incident Module</span>
              <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          )}
        </div>

        {linkFeedback && (
          <div
            role="status"
            className={`p-3 rounded border flex items-start gap-2 ${
              linkFeedback.type === 'success'
                ? 'bg-[#22C55E]/10 border-[#22C55E]/35 text-[#22C55E]'
                : 'bg-[#EF4444]/10 border-[#EF4444]/35 text-[#EF4444]'
            }`}
          >
            {linkFeedback.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            ) : (
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" aria-hidden="true" />
            )}
            <span>{linkFeedback.message}</span>
          </div>
        )}

        {detail.linkedIncident ? (
          <div className="p-3.5 rounded bg-[#111C2E] border border-[#263449] space-y-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex flex-wrap items-center gap-2.5">
                <span className="font-mono font-semibold text-[#E6EDF7]">
                  {detail.linkedIncident.id}
                </span>
                <SeverityIndicator severity={detail.linkedIncident.severity} />
                <span
                  className={`font-mono font-semibold ${
                    INCIDENT_PRIORITY_CLASSES[detail.linkedIncident.priority]
                  }`}
                >
                  {INCIDENT_PRIORITY_LABELS[detail.linkedIncident.priority]}
                </span>
                <span
                  className={`font-mono ${
                    INCIDENT_STATUS_TEXT_CLASSES[detail.linkedIncident.status]
                  }`}
                >
                  {INCIDENT_STATUS_LABELS[detail.linkedIncident.status]}
                </span>
              </div>
              {onNavigate && (
                <button
                  type="button"
                  onClick={() =>
                    onNavigate('incident-investigation', {
                      incidentId: detail.linkedIncident!.id,
                    })
                  }
                  className="inline-flex items-center gap-1.5 px-3 py-1 bg-[#38BDF8]/15 hover:bg-[#38BDF8]/25 border border-[#38BDF8]/40 rounded text-[#E6EDF7] font-medium cursor-pointer"
                >
                  <span>View Incident Dossier</span>
                  <ArrowUpRight className="w-3.5 h-3.5 text-[#38BDF8]" />
                </button>
              )}
            </div>
            <p className="text-[#E6EDF7] font-medium">{detail.linkedIncident.title}</p>
            <p className="text-[#94A3B8]">{detail.linkedIncident.description}</p>
            <div className="flex flex-wrap items-center gap-3 font-mono text-[11px] text-[#94A3B8] pt-1">
              <span>Assigned Analyst: {detail.linkedIncident.assignedAnalystId}</span>
              <span aria-hidden="true">·</span>
              <span>
                Affected Assets: {detail.linkedIncident.affectedAssets.join(', ')}
              </span>
            </div>
          </div>
        ) : (
          <p className="text-[#94A3B8]">
            This sandbox investigation is not linked to an incident yet. Select an existing SOC incident below to review details before confirming the link.
          </p>
        )}

        {/* Select & Review Incident Before Confirming Link */}
        <div className="space-y-3 pt-2 border-t border-[#263449]">
          <label
            htmlFor="sandbox-link-incident-select"
            className="block text-[11px] font-mono uppercase tracking-wider text-[#94A3B8]"
          >
            {detail.linkedIncident
              ? 'Re-link to Another Existing Incident'
              : 'Link to Existing SOC Incident'}
          </label>
          <select
            id="sandbox-link-incident-select"
            value={selectedIncidentId}
            onChange={(e) => setSelectedIncidentId(e.target.value)}
            className="w-full px-3 py-2 bg-[#111C2E] border border-[#263449] rounded text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
          >
            <option value="">Select an existing incident to review...</option>
            {detail.availableIncidents.map((inc) => (
              <option key={inc.id} value={inc.id}>
                {inc.id} — [{inc.severity.toUpperCase()} / {inc.status}] {inc.title}
              </option>
            ))}
          </select>

          {/* Pre-link Review Box */}
          {selectedCandidate && (
            <div className="p-3.5 rounded bg-[#111C2E] border border-[#38BDF8]/40 space-y-3">
              <div className="flex flex-wrap items-center justify-between gap-2">
                <span className="font-mono text-[11px] uppercase tracking-wider text-[#38BDF8] font-semibold">
                  Review Target Incident Before Confirming
                </span>
                <OriginLabel origin={selectedCandidate.origin} />
              </div>

              <div className="space-y-1">
                <div className="flex flex-wrap items-center gap-2">
                  <span className="font-mono font-semibold text-[#E6EDF7]">
                    {selectedCandidate.id}
                  </span>
                  <SeverityIndicator severity={selectedCandidate.severity} />
                  <span
                    className={`font-mono ${
                      INCIDENT_STATUS_TEXT_CLASSES[selectedCandidate.status]
                    }`}
                  >
                    {INCIDENT_STATUS_LABELS[selectedCandidate.status]}
                  </span>
                </div>
                <p className="text-[#E6EDF7] font-medium">{selectedCandidate.title}</p>
                <p className="text-[#94A3B8]">{selectedCandidate.description}</p>
                <p className="font-mono text-[11px] text-[#94A3B8]">
                  Assets: {selectedCandidate.affectedAssets.join(', ')} · Analyst:{' '}
                  {selectedCandidate.assignedAnalystId}
                </p>
              </div>

              <div>
                <label
                  htmlFor="sandbox-link-note"
                  className="block text-[11px] text-[#94A3B8] mb-1"
                >
                  Optional Analyst Linking Note (appended to incident timeline)
                </label>
                <input
                  id="sandbox-link-note"
                  type="text"
                  value={linkNote}
                  onChange={(e) => setLinkNote(e.target.value)}
                  placeholder="e.g. Correlated phishing URL with active credential compromise"
                  className="w-full px-3 py-1.5 bg-[#0B1220] border border-[#263449] rounded text-xs text-[#E6EDF7] placeholder:text-[#94A3B8] focus:outline-none focus:border-[#38BDF8]"
                />
              </div>

              <div className="flex flex-wrap items-center justify-end gap-2">
                <button
                  type="button"
                  onClick={() => {
                    setSelectedIncidentId('');
                    setLinkNote('');
                  }}
                  className="px-3 py-1.5 bg-[#0B1220] border border-[#263449] hover:border-[#94A3B8] rounded text-xs text-[#94A3B8] cursor-pointer"
                >
                  Cancel
                </button>
                <button
                  type="button"
                  disabled={linking}
                  onClick={handleConfirmLink}
                  className="inline-flex items-center gap-1.5 px-3.5 py-1.5 bg-[#38BDF8]/15 hover:bg-[#38BDF8]/25 disabled:opacity-50 border border-[#38BDF8]/50 rounded text-xs font-medium text-[#E6EDF7] cursor-pointer"
                >
                  <Link2 className="w-3.5 h-3.5 text-[#38BDF8]" />
                  <span>{linking ? 'Linking...' : 'Confirm Link to Incident'}</span>
                </button>
              </div>
            </div>
          )}
        </div>
      </div>

      {/* Related IOCs & Related Detections */}
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
        {/* Related Threat Indicators */}
        <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-[#E6EDF7]">
              <Radar className="w-4 h-4 text-[#D946EF]" aria-hidden="true" />
              <span>Related IOCs ({detail.relatedIndicators.length})</span>
            </div>
            {onNavigate && (
              <button
                type="button"
                onClick={() => onNavigate('threat-intelligence')}
                className="inline-flex items-center gap-1 text-[#06B6D4] hover:underline cursor-pointer"
              >
                <span>Threat Intel</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          {detail.relatedIndicators.length === 0 ? (
            <p className="text-[#94A3B8]">
              No correlated IOCs found in the Sentinel repository for this target.
            </p>
          ) : (
            <div className="space-y-2">
              {detail.relatedIndicators.map((ind) => (
                <div
                  key={ind.id}
                  className="p-2.5 rounded bg-[#111C2E] border border-[#263449] flex flex-wrap items-center justify-between gap-2"
                >
                  <div className="min-w-0">
                    <div className="font-mono text-[#E6EDF7] break-all">
                      {ind.value}
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-[#94A3B8] mt-0.5">
                      <span>{ind.id}</span>
                      <span>·</span>
                      <span className={REPUTATION_TEXT_CLASSES[ind.reputation]}>
                        {ind.reputation}
                      </span>
                      <span>·</span>
                      <OriginLabel origin={ind.origin} />
                    </div>
                  </div>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() =>
                        onNavigate('threat-intelligence', { indicatorId: ind.id })
                      }
                      className="inline-flex items-center gap-1 px-2.5 py-1 bg-[#0B1220] border border-[#263449] hover:border-[#D946EF]/60 rounded text-[11px] text-[#E6EDF7] cursor-pointer whitespace-nowrap"
                    >
                      <span>View IOC</span>
                      <ArrowUpRight className="w-3 h-3 text-[#D946EF]" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>

        {/* Related Detections */}
        <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-3">
          <div className="flex items-center justify-between gap-2">
            <div className="flex items-center gap-2 font-semibold text-[#E6EDF7]">
              <ShieldAlert className="w-4 h-4 text-[#F97316]" aria-hidden="true" />
              <span>Related Detections ({detail.relatedDetections.length})</span>
            </div>
            {onNavigate && (
              <button
                type="button"
                onClick={() => onNavigate('threat-detection')}
                className="inline-flex items-center gap-1 text-[#06B6D4] hover:underline cursor-pointer"
              >
                <span>Threat Detection</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </button>
            )}
          </div>

          {detail.relatedDetections.length === 0 ? (
            <p className="text-[#94A3B8]">
              No linked detection alerts matched this investigation yet.
            </p>
          ) : (
            <div className="space-y-2">
              {detail.relatedDetections.map((det) => (
                <div
                  key={det.id}
                  className="p-2.5 rounded bg-[#111C2E] border border-[#263449] flex flex-wrap items-center justify-between gap-2"
                >
                  <div className="min-w-0">
                    <div className="text-[#E6EDF7] font-medium truncate">
                      {det.title}
                    </div>
                    <div className="flex flex-wrap items-center gap-2 text-[11px] font-mono text-[#94A3B8] mt-0.5">
                      <span>{det.id}</span>
                      <span>·</span>
                      <SeverityIndicator severity={det.severity} />
                      <span>·</span>
                      <span className={DETECTION_STATUS_CLASSES[det.status]}>
                        {det.status}
                      </span>
                    </div>
                  </div>
                  {onNavigate && (
                    <button
                      type="button"
                      onClick={() =>
                        onNavigate('threat-detection', { detectionId: det.id })
                      }
                      className="inline-flex items-center gap-1 px-2.5 py-1 bg-[#0B1220] border border-[#263449] hover:border-[#F97316]/60 rounded text-[11px] text-[#E6EDF7] cursor-pointer whitespace-nowrap"
                    >
                      <span>View Detection</span>
                      <ArrowUpRight className="w-3 h-3 text-[#F97316]" />
                    </button>
                  )}
                </div>
              ))}
            </div>
          )}
        </div>
      </div>

      {/* Related Events */}
      {detail.relatedEvents.length > 0 && (
        <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-2.5">
          <div className="flex items-center gap-2 font-semibold text-[#E6EDF7]">
            <Activity className="w-4 h-4 text-[#06B6D4]" aria-hidden="true" />
            <span>Correlated Security Events ({detail.relatedEvents.length})</span>
          </div>
          <div className="space-y-2">
            {detail.relatedEvents.map((evt) => (
              <div
                key={evt.id}
                className="p-2.5 rounded bg-[#111C2E] border border-[#263449] space-y-1"
              >
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <div className="flex items-center gap-2">
                    <span className="font-mono text-[#E6EDF7]">{evt.id}</span>
                    <SeverityIndicator severity={evt.severity} />
                    <span className="text-[#E6EDF7]">{evt.eventType}</span>
                  </div>
                  <span className="font-mono text-[11px] tabular-nums text-[#94A3B8]">
                    {new Date(evt.timestamp).toLocaleString()}
                  </span>
                </div>
                <p className="text-[#94A3B8]">{evt.summary}</p>
              </div>
            ))}
          </div>
        </div>
      )}

      {/* Investigation History / Audit Trail */}
      <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2 font-semibold text-[#E6EDF7]">
            <History className="w-4 h-4 text-[#38BDF8]" aria-hidden="true" />
            <span>
              Investigation Audit History ({detail.relatedAuditLogs.length})
            </span>
          </div>
          {onNavigate && (
            <div className="flex items-center gap-3">
              <button
                type="button"
                onClick={() => onNavigate('security-analytics')}
                className="inline-flex items-center gap-1 text-[#06B6D4] hover:underline cursor-pointer"
              >
                <BarChart3 className="w-3.5 h-3.5" />
                <span>Security Analytics</span>
              </button>
              <button
                type="button"
                onClick={() => onNavigate('audit-reporting')}
                className="inline-flex items-center gap-1 text-[#38BDF8] hover:underline cursor-pointer"
              >
                <span>Audit &amp; Reporting</span>
                <ArrowUpRight className="w-3.5 h-3.5" />
              </button>
            </div>
          )}
        </div>

        {!canReadAudit ? (
          <p className="text-[#94A3B8]">
            Investigation audit history requires Tier 2 Responder, Threat Hunter, or SOC Lead permissions (audit:read).
          </p>
        ) : detail.relatedAuditLogs.length === 0 ? (
          <p className="text-[#94A3B8]">No audit entries recorded yet for this ID.</p>
        ) : (
          <div className="divide-y divide-[#263449] border border-[#263449] rounded bg-[#111C2E]">
            {detail.relatedAuditLogs.map((log) => (
              <div
                key={log.id}
                className="px-3 py-2.5 flex flex-wrap items-start justify-between gap-2"
              >
                <div className="space-y-0.5 min-w-0">
                  <div className="flex flex-wrap items-center gap-2">
                    <span className="font-mono font-semibold text-[#E6EDF7]">
                      {log.action}
                    </span>
                    <OutcomeIndicator outcome={log.outcome} />
                    <OriginLabel origin={log.origin} />
                  </div>
                  <p className="text-[#94A3B8]">{log.details}</p>
                </div>
                <div className="text-right font-mono text-[11px] text-[#94A3B8] shrink-0">
                  <div>{log.actorName}</div>
                  <div className="tabular-nums">
                    {new Date(log.timestamp).toLocaleString()}
                  </div>
                </div>
              </div>
            ))}
          </div>
        )}
      </div>
    </div>
  );
}

interface SandboxReportWorkspacePanelProps {
  investigationId: string;
  onReportActivity?: () => Promise<void> | void;
  onNavigate?: (id: ModuleId, options?: SandboxNavigationOptions) => void;
}

export function SandboxReportWorkspacePanel({
  investigationId,
  onReportActivity,
  onNavigate,
}: SandboxReportWorkspacePanelProps) {
  const { hasPermission, authenticated, openLoginModal, handleAuthError } = useAuth();
  const canExportReports = hasPermission('reports:export');
  const [preview, setPreview] = useState<SandboxReportPreviewPayload | null>(null);
  const [loadingPreview, setLoadingPreview] = useState(false);
  const [exportingFormat, setExportingFormat] = useState<ReportExportFormat | null>(null);
  const [feedback, setFeedback] = useState<{
    type: 'success' | 'error';
    message: string;
  } | null>(null);

  const handleGeneratePreview = async () => {
    if (!canExportReports) {
      const msg = authenticated
        ? 'Your role does not include sandbox report preview permission (reports:export).'
        : 'Sign in as an authorized analyst to view sandbox investigation reports.';
      setFeedback({ type: 'error', message: msg });
      if (!authenticated) openLoginModal(msg);
      return;
    }
    setLoadingPreview(true);
    setFeedback(null);
    try {
      const response = await sentinelApi.getSandboxInvestigationReport(investigationId);
      const payload = response.data;
      setPreview(payload);
      setFeedback({
        type: 'success',
        message: `Structured sandbox investigation report loaded (${payload.exportReport.recordCount} records).`,
      });
      await onReportActivity?.();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: handleAuthError(err, 'Unable to generate sandbox investigation report.'),
      });
    } finally {
      setLoadingPreview(false);
    }
  };

  const handleExport = async (format: ReportExportFormat) => {
    if (!canExportReports) {
      const msg = authenticated
        ? 'Your role does not include report export permission (reports:export).'
        : 'Sign in as an authorized analyst to export sandbox reports.';
      setFeedback({ type: 'error', message: msg });
      if (!authenticated) openLoginModal(msg);
      return;
    }
    setExportingFormat(format);
    setFeedback(null);
    try {
      const filename = await sentinelApi.exportSandboxInvestigationReport(
        investigationId,
        format,
      );
      setFeedback({
        type: 'success',
        message: `Exported ${format.toUpperCase()} report (${filename}) and recorded sandbox.report.exported in Audit & Reporting.`,
      });
      await onReportActivity?.();
    } catch (err) {
      setFeedback({
        type: 'error',
        message: handleAuthError(err, `Failed to export ${format.toUpperCase()} report.`),
      });
    } finally {
      setExportingFormat(null);
    }
  };

  return (
    <div className="space-y-4 text-xs">
      {!canExportReports && (
        <PermissionGateBanner
          compact
          permission="reports:export"
          description={
            authenticated
              ? 'Sandbox report previews and PDF/CSV exports require Tier 2 Responder, Threat Hunter, or SOC Lead permissions (reports:export).'
              : 'Sign in as an authorized analyst (Tier 2 Responder, Threat Hunter, or SOC Lead) to view sandbox report previews or export PDF/CSV files.'
          }
        />
      )}
      {/* Action Bar */}
      <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-1">
          <div className="flex items-center gap-2 font-semibold text-[#E6EDF7]">
            <FileText className="w-4 h-4 text-[#06B6D4]" aria-hidden="true" />
            <span>Sandbox Investigation Report &amp; Export</span>
          </div>
          <p className="text-[#94A3B8]">
            Includes target URL, verdict, risk breakdown, 6 module summaries, evidence, AI assessment (explicitly labeled), limitations, and timestamps.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={loadingPreview}
            onClick={handleGeneratePreview}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-[#06B6D4]/15 hover:bg-[#06B6D4]/25 disabled:opacity-50 border border-[#06B6D4]/45 rounded text-[#E6EDF7] font-medium cursor-pointer"
          >
            <FileText className="w-3.5 h-3.5 text-[#06B6D4]" />
            <span>
              {loadingPreview
                ? 'Generating...'
                : preview
                  ? 'Refresh Preview'
                  : 'Generate Report Preview'}
            </span>
          </button>

          <button
            type="button"
            disabled={exportingFormat !== null}
            onClick={() => handleExport('pdf')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-[#38BDF8]/15 hover:bg-[#38BDF8]/25 disabled:opacity-50 border border-[#38BDF8]/45 rounded text-[#E6EDF7] font-medium cursor-pointer"
          >
            <Download className="w-3.5 h-3.5 text-[#38BDF8]" />
            <span>
              {exportingFormat === 'pdf' ? 'Exporting PDF...' : 'Export PDF'}
            </span>
          </button>

          <button
            type="button"
            disabled={exportingFormat !== null}
            onClick={() => handleExport('csv')}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-[#22C55E]/15 hover:bg-[#22C55E]/25 disabled:opacity-50 border border-[#22C55E]/45 rounded text-[#E6EDF7] font-medium cursor-pointer"
          >
            <FileSpreadsheet className="w-3.5 h-3.5 text-[#22C55E]" />
            <span>
              {exportingFormat === 'csv' ? 'Exporting CSV...' : 'Export CSV'}
            </span>
          </button>
        </div>
      </div>

      {feedback && (
        <div
          role="status"
          className={`p-3 rounded border flex items-start justify-between gap-3 ${
            feedback.type === 'success'
              ? 'bg-[#22C55E]/10 border-[#22C55E]/35 text-[#22C55E]'
              : 'bg-[#EF4444]/10 border-[#EF4444]/35 text-[#EF4444]'
          }`}
        >
          <div className="flex items-start gap-2">
            {feedback.type === 'success' ? (
              <CheckCircle2 className="w-4 h-4 shrink-0 mt-0.5" />
            ) : (
              <AlertCircle className="w-4 h-4 shrink-0 mt-0.5" />
            )}
            <span>{feedback.message}</span>
          </div>
          {onNavigate && feedback.type === 'success' && (
            <button
              type="button"
              onClick={() => onNavigate('audit-reporting')}
              className="inline-flex items-center gap-1 underline whitespace-nowrap cursor-pointer"
            >
              <span>View Audit Log</span>
              <ArrowUpRight className="w-3.5 h-3.5" />
            </button>
          )}
        </div>
      )}

      {!preview ? (
        <div className="p-5 rounded-md bg-[#0B1220] border border-[#263449] text-[#94A3B8]">
          Click <strong className="text-[#E6EDF7]">Generate Report Preview</strong> to inspect the full structured report, or export directly to PDF or CSV. Every report generation and export event is permanently recorded in the SOC Audit Trail.
        </div>
      ) : (
        <div className="space-y-4 p-4 rounded-md bg-[#0B1220] border border-[#263449]">
          <div className="flex flex-wrap items-start justify-between gap-2 pb-3 border-b border-[#263449]">
            <div>
              <h4 className="text-sm font-semibold text-[#E6EDF7]">
                {preview.exportReport.title}
              </h4>
              <p className="text-[#94A3B8] mt-0.5">{preview.exportReport.subtitle}</p>
            </div>
            <div className="flex flex-wrap items-center gap-2 font-mono text-[11px]">
              <OriginLabel origin={preview.exportReport.origin} />
              <span className="text-[#263449]">|</span>
              <span
                className={`font-semibold uppercase ${
                  SANDBOX_INVESTIGATION_VERDICT_TEXT_CLASSES[preview.verdict]
                }`}
              >
                {SANDBOX_INVESTIGATION_VERDICT_LABELS[preview.verdict]}
              </span>
            </div>
          </div>

          {/* Provenance & Executive Summary */}
          <div className="space-y-2">
            <p className="text-[#E6EDF7] leading-relaxed">
              {preview.exportReport.executiveSummary}
            </p>
            <p className="text-[11px] font-mono text-[#94A3B8]">
              {preview.exportReport.provenanceStatement}
            </p>
          </div>

          {/* Key Metrics Grid */}
          <div className="grid grid-cols-2 sm:grid-cols-4 gap-2.5">
            {preview.exportReport.keyMetrics.map((km) => (
              <div
                key={km.label}
                className="p-2.5 rounded bg-[#111C2E] border border-[#263449]"
              >
                <span className="block text-[10px] font-mono uppercase text-[#94A3B8]">
                  {km.label}
                </span>
                <span className="block font-mono text-xs font-semibold text-[#E6EDF7] mt-0.5 break-all">
                  {km.value}
                </span>
              </div>
            ))}
          </div>

          {/* Structured Tables */}
          {preview.exportReport.tables.map((tbl) => (
            <div key={tbl.title} className="space-y-1.5">
              <div className="font-semibold text-[#E6EDF7]">{tbl.title}</div>
              <p className="text-[11px] text-[#94A3B8]">{tbl.description}</p>
              <div className="overflow-x-auto rounded border border-[#263449] bg-[#111C2E]">
                <table className="w-full text-left border-collapse text-[11px]">
                  <thead>
                    <tr className="border-b border-[#263449] font-mono uppercase text-[#94A3B8]">
                      {tbl.columns.map((col) => (
                        <th key={col} className="py-2 px-2.5 whitespace-nowrap">
                          {col}
                        </th>
                      ))}
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#263449]">
                    {tbl.rows.map((row, rIdx) => (
                      <tr key={rIdx} className="align-top">
                        {row.map((cell, cIdx) => (
                          <td
                            key={cIdx}
                            className="py-2 px-2.5 text-[#E6EDF7] break-words max-w-xs"
                          >
                            {cell}
                          </td>
                        ))}
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>
          ))}

          {/* Limitations */}
          {preview.exportReport.limitations.length > 0 && (
            <div className="pt-2 border-t border-[#263449] space-y-1">
              <span className="font-mono text-[11px] uppercase tracking-wider text-[#EAB308] font-semibold">
                Analysis Limitations
              </span>
              <ul className="list-disc pl-4 text-[#94A3B8] space-y-1">
                {preview.exportReport.limitations.map((lim, idx) => (
                  <li key={idx}>{lim}</li>
                ))}
              </ul>
            </div>
          )}
        </div>
      )}
    </div>
  );
}
