import {
  AlertTriangle,
  CheckCircle2,
  Eye,
  FileSpreadsheet,
  FileText,
  Loader2,
  Lock,
} from 'lucide-react';
import { useState } from 'react';
import type {
  AnalyticsTimeRange,
  AuditLog,
  DataOrigin,
  GeneratedReportPayload,
  IncidentStatus,
  ReportExportFormat,
  ReportGenerationRequest,
  ReportType,
  SeverityLevel,
} from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { OriginLabel } from '../ui/StatusIndicators';
import { INCIDENT_STATUS_LABELS } from '../../config/theme';

const REPORT_DEFINITIONS: Array<{
  type: ReportType;
  label: string;
  description: string;
  accentClass: string;
}> = [
  {
    type: 'executive_security_summary',
    label: 'Executive Security Summary',
    description: 'Cross-module telemetry counts, top rules, active incidents, and operational notes.',
    accentClass: 'text-[#38BDF8]',
  },
  {
    type: 'security_events',
    label: 'Security Events Report',
    description: 'Event telemetry inventory, severity breakdown, source/target assets, and dispositions.',
    accentClass: 'text-[#06B6D4]',
  },
  {
    type: 'threat_detection',
    label: 'Threat Detection Report',
    description: 'Triggered rule detections, matched events, conversion rates, and rule coverage.',
    accentClass: 'text-[#A78BFA]',
  },
  {
    type: 'incident_investigation',
    label: 'Incident Investigation Report',
    description: 'Incident lifecycle queues, analyst workload, SLA status, and resolution metrics.',
    accentClass: 'text-[#F97316]',
  },
  {
    type: 'threat_intelligence',
    label: 'Threat Intelligence Report',
    description: 'IOC reputation distribution, source coverage, and telemetry correlation records.',
    accentClass: 'text-[#D946EF]',
  },
  {
    type: 'security_audit',
    label: 'Security Audit Report',
    description: 'Immutable operator activity log, policy denials, and export governance trail.',
    accentClass: 'text-[#22C55E]',
  },
];

const KEY_METRIC_TONE_CLASSES: Record<
  NonNullable<GeneratedReportPayload['keyMetrics'][number]['tone']>,
  string
> = {
  critical: 'text-[#EF4444]',
  high: 'text-[#F97316]',
  medium: 'text-[#EAB308]',
  low: 'text-[#3B82F6]',
  healthy: 'text-[#22C55E]',
  info: 'text-[#06B6D4]',
  neutral: 'text-[#E6EDF7]',
};

interface ReportGeneratorWorkspaceProps {
  request: ReportGenerationRequest;
  preview: GeneratedReportPayload | null;
  isSamplePreview?: boolean;
  requiresSignIn?: boolean;
  actionGateLabel?: string;
  actionGateNotice?: string;
  previewLoading: boolean;
  exportLoadingFormat: ReportExportFormat | null;
  statusMessage: string | null;
  errorMessage: string | null;
  onChangeRequest: (next: ReportGenerationRequest) => void;
  onPreview: () => void;
  onExport: (format: ReportExportFormat) => void;
}

export function ReportGeneratorWorkspace({
  request,
  preview,
  isSamplePreview = false,
  requiresSignIn = false,
  actionGateLabel = 'Sign In Required',
  actionGateNotice,
  previewLoading,
  exportLoadingFormat,
  statusMessage,
  errorMessage,
  onChangeRequest,
  onPreview,
  onExport,
}: ReportGeneratorWorkspaceProps) {
  const [expandedTableIndex, setExpandedTableIndex] = useState<number>(0);

  return (
    <div className="space-y-6">
      <ContentPanel
        title="Security Report Generator & Export Studio"
        description="Generate exact point-in-time previews and download verifiable PDF or CSV exports (CSV cells include formula-injection neutralization)."
      >
        <div className="space-y-5">
          <div className="grid grid-cols-1 md:grid-cols-2 lg:grid-cols-3 gap-3">
            {REPORT_DEFINITIONS.map((def) => {
              const selected = request.reportType === def.type;
              return (
                <button
                  key={def.type}
                  type="button"
                  onClick={() => onChangeRequest({ ...request, reportType: def.type })}
                  className={`text-left p-4 rounded-md border transition-colors cursor-pointer ${
                    selected
                      ? 'bg-[#19263D] border-[#38BDF8]'
                      : 'bg-[#0B1220] hover:bg-[#19263D]/40 border-[#263449]'
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className={`text-xs font-semibold ${def.accentClass}`}>{def.label}</span>
                    {selected && (
                      <span className="font-mono text-[10px] text-[#38BDF8]">SELECTED</span>
                    )}
                  </div>
                  <p className="text-xs text-[#94A3B8] mt-1.5 leading-relaxed">
                    {def.description}
                  </p>
                </button>
              );
            })}
          </div>

          <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-5 gap-3 pt-2 border-t border-[#263449] text-xs">
            <label className="block">
              <span className="text-[#94A3B8] block mb-1">Reporting Period</span>
              <select
                value={request.reportingPeriod ?? 'all'}
                onChange={(e) =>
                  onChangeRequest({
                    ...request,
                    reportingPeriod: e.target.value as AnalyticsTimeRange,
                  })
                }
                className="w-full px-3 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
              >
                <option value="all">All Available Data</option>
                <option value="6h">Last 6 Hours</option>
                <option value="24h">Last 24 Hours</option>
                <option value="7d">Last 7 Days</option>
                <option value="30d">Last 30 Days</option>
              </select>
            </label>

            <label className="block">
              <span className="text-[#94A3B8] block mb-1">Provenance Origin</span>
              <select
                value={request.origin ?? 'SIMULATED'}
                onChange={(e) =>
                  onChangeRequest({
                    ...request,
                    origin: (e.target.value || 'SIMULATED') as DataOrigin,
                  })
                }
                className="w-full px-3 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
              >
                <option value="SIMULATED">Default (Simulated Corpus)</option>
                <option value="EXTERNAL_THREAT_INTEL">EXTERNAL_THREAT_INTEL</option>
                <option value="LOCAL_TELEMETRY">LOCAL_TELEMETRY</option>
              </select>
            </label>

            <label className="block">
              <span className="text-[#94A3B8] block mb-1">Severity Filter</span>
              <select
                value={request.severity ?? ''}
                onChange={(e) =>
                  onChangeRequest({
                    ...request,
                    severity: (e.target.value || undefined) as SeverityLevel | undefined,
                  })
                }
                className="w-full px-3 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
              >
                <option value="">All Severities</option>
                <option value="critical">Critical</option>
                <option value="high">High</option>
                <option value="medium">Medium</option>
                <option value="low">Low</option>
                <option value="info">Info</option>
              </select>
            </label>

            {request.reportType === 'security_audit' ? (
              <label className="block">
                <span className="text-[#94A3B8] block mb-1">Audit Outcome</span>
                <select
                  value={request.outcome ?? ''}
                  onChange={(e) =>
                    onChangeRequest({
                      ...request,
                      outcome: (e.target.value || undefined) as
                        | AuditLog['outcome']
                        | undefined,
                    })
                  }
                  className="w-full px-3 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
                >
                  <option value="">All Outcomes</option>
                  <option value="success">Success</option>
                  <option value="denied">Denied</option>
                  <option value="error">Error</option>
                </select>
              </label>
            ) : request.reportType === 'incident_investigation' ? (
              <label className="block">
                <span className="text-[#94A3B8] block mb-1">Incident Status</span>
                <select
                  value={request.incidentStatus ?? ''}
                  onChange={(e) =>
                    onChangeRequest({
                      ...request,
                      incidentStatus: (e.target.value || undefined) as
                        | IncidentStatus
                        | undefined,
                    })
                  }
                  className="w-full px-3 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] focus:outline-none focus:border-[#38BDF8]"
                >
                  <option value="">All Statuses</option>
                  {(Object.keys(INCIDENT_STATUS_LABELS) as IncidentStatus[]).map((st) => (
                    <option key={st} value={st}>
                      {INCIDENT_STATUS_LABELS[st]}
                    </option>
                  ))}
                </select>
              </label>
            ) : (
              <div className="hidden lg:block" />
            )}

            <label className="block">
              <span className="text-[#94A3B8] block mb-1">Search Term</span>
              <input
                type="text"
                value={request.search ?? ''}
                onChange={(e) =>
                  onChangeRequest({ ...request, search: e.target.value || undefined })
                }
                placeholder="Optional ID, host, IOC..."
                className="w-full px-3 py-1.5 bg-[#0B1220] border border-[#263449] rounded-md text-xs text-[#E6EDF7] placeholder:text-[#94A3B8] focus:outline-none focus:border-[#38BDF8]"
              />
            </label>
          </div>

          <div className="flex flex-wrap items-center justify-between gap-3 pt-2">
            <div className="flex flex-wrap items-center gap-2.5">
              <button
                type="button"
                disabled={previewLoading}
                onClick={onPreview}
                title={requiresSignIn ? actionGateLabel : undefined}
                aria-label={requiresSignIn ? `Preview Report (${actionGateLabel})` : 'Preview Report'}
                className={`inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-medium bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] text-[#E6EDF7] cursor-pointer disabled:opacity-50 ${
                  requiresSignIn ? 'opacity-80' : ''
                }`}
              >
                {previewLoading ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-[#38BDF8]" aria-hidden="true" />
                ) : requiresSignIn ? (
                  <Lock className="w-3.5 h-3.5 text-[#94A3B8]" aria-hidden="true" />
                ) : (
                  <Eye className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
                )}
                <span>Preview Report</span>
                {requiresSignIn && (
                  <span className="text-[10px] font-mono text-[#94A3B8]">({actionGateLabel})</span>
                )}
              </button>

              <button
                type="button"
                disabled={exportLoadingFormat !== null}
                onClick={() => onExport('pdf')}
                title={requiresSignIn ? actionGateLabel : undefined}
                aria-label={requiresSignIn ? `Export PDF (${actionGateLabel})` : 'Export PDF'}
                className={`inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-medium bg-[#EF4444]/15 hover:bg-[#EF4444]/25 border border-[#EF4444]/40 text-[#E6EDF7] cursor-pointer disabled:opacity-50 ${
                  requiresSignIn ? 'opacity-80' : ''
                }`}
              >
                {exportLoadingFormat === 'pdf' ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-[#EF4444]" aria-hidden="true" />
                ) : requiresSignIn ? (
                  <Lock className="w-3.5 h-3.5 text-[#94A3B8]" aria-hidden="true" />
                ) : (
                  <FileText className="w-3.5 h-3.5 text-[#EF4444]" aria-hidden="true" />
                )}
                <span>Export PDF</span>
                {requiresSignIn && (
                  <span className="text-[10px] font-mono text-[#94A3B8]">({actionGateLabel})</span>
                )}
              </button>

              <button
                type="button"
                disabled={exportLoadingFormat !== null}
                onClick={() => onExport('csv')}
                title={requiresSignIn ? actionGateLabel : undefined}
                aria-label={requiresSignIn ? `Export CSV (${actionGateLabel})` : 'Export CSV'}
                className={`inline-flex items-center gap-2 px-4 py-2 rounded-md text-xs font-medium bg-[#22C55E]/15 hover:bg-[#22C55E]/25 border border-[#22C55E]/40 text-[#E6EDF7] cursor-pointer disabled:opacity-50 ${
                  requiresSignIn ? 'opacity-80' : ''
                }`}
              >
                {exportLoadingFormat === 'csv' ? (
                  <Loader2 className="w-3.5 h-3.5 animate-spin text-[#22C55E]" aria-hidden="true" />
                ) : requiresSignIn ? (
                  <Lock className="w-3.5 h-3.5 text-[#94A3B8]" aria-hidden="true" />
                ) : (
                  <FileSpreadsheet className="w-3.5 h-3.5 text-[#22C55E]" aria-hidden="true" />
                )}
                <span>Export CSV</span>
                {requiresSignIn && (
                  <span className="text-[10px] font-mono text-[#94A3B8]">({actionGateLabel})</span>
                )}
              </button>
            </div>

            {actionGateNotice && !errorMessage && !statusMessage && (
              <div className="flex items-center gap-1.5 text-xs text-[#94A3B8]">
                <Lock className="w-3.5 h-3.5 text-[#38BDF8] shrink-0" aria-hidden="true" />
                <span>{actionGateNotice}</span>
              </div>
            )}

            {statusMessage && (
              <div className="flex items-center gap-2 text-xs text-[#22C55E] font-mono">
                <CheckCircle2 className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>{statusMessage}</span>
              </div>
            )}
            {errorMessage && (
              <div className="flex items-center gap-2 text-xs text-[#EF4444] font-mono">
                <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>{errorMessage}</span>
              </div>
            )}
          </div>
        </div>
      </ContentPanel>

      {preview && (
        <ContentPanel
          title={
            isSamplePreview
              ? `Sample Preview: ${preview.title}`
              : `Report Preview: ${preview.title}`
          }
          description={preview.subtitle}
          actions={
            <div className="flex flex-wrap items-center gap-3 text-xs font-mono">
              {isSamplePreview && (
                <span className="text-[#06B6D4]">READ-ONLY DEMO SAMPLE</span>
              )}
              <OriginLabel origin={preview.origin} />
              <span className="text-[#94A3B8]">
                {new Date(preview.generatedAt).toLocaleString()}
              </span>
            </div>
          }
        >
          <div className="space-y-5">
            <div className="p-3.5 rounded-md bg-[#0B1220] border border-[#263449] text-xs text-[#06B6D4]">
              {preview.provenanceStatement}
            </div>

            <div className="grid grid-cols-2 sm:grid-cols-3 lg:grid-cols-6 gap-3">
              {preview.keyMetrics.map((metric) => (
                <div
                  key={metric.label}
                  className="p-3 rounded-md bg-[#0B1220] border border-[#263449]"
                >
                  <span className="text-[11px] text-[#94A3B8] block">{metric.label}</span>
                  <span
                    className={`font-mono text-lg font-semibold tabular-nums mt-1 block ${
                      KEY_METRIC_TONE_CLASSES[metric.tone ?? 'neutral']
                    }`}
                  >
                    {metric.value}
                  </span>
                </div>
              ))}
            </div>

            <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 text-xs">
              <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-2">
                <h4 className="font-semibold text-[#E6EDF7]">Executive Summary</h4>
                <p className="text-[#94A3B8] leading-relaxed">{preview.executiveSummary}</p>
              </div>
              <div className="p-4 rounded-md bg-[#0B1220] border border-[#263449] space-y-2">
                <h4 className="font-semibold text-[#E6EDF7]">Key Findings</h4>
                <ul className="space-y-1 text-[#94A3B8]">
                  {preview.findings.map((finding, idx) => (
                    <li key={idx}>· {finding}</li>
                  ))}
                </ul>
              </div>
            </div>

            {preview.tables.length > 0 && (
              <div className="space-y-3">
                {preview.tables.length > 1 && (
                  <div className="flex flex-wrap items-center gap-2">
                    {preview.tables.map((tbl, idx) => (
                      <button
                        key={tbl.title}
                        type="button"
                        onClick={() => setExpandedTableIndex(idx)}
                        className={`px-3 py-1.5 rounded-md text-xs border cursor-pointer ${
                          expandedTableIndex === idx
                            ? 'bg-[#19263D] border-[#38BDF8] text-[#E6EDF7]'
                            : 'bg-[#0B1220] border-[#263449] text-[#94A3B8] hover:text-[#E6EDF7]'
                        }`}
                      >
                        {tbl.title} ({tbl.rows.length})
                      </button>
                    ))}
                  </div>
                )}

                {(() => {
                  const activeTable = preview.tables[expandedTableIndex] ?? preview.tables[0];
                  if (!activeTable) return null;
                  return (
                    <div className="border border-[#263449] rounded-md overflow-hidden">
                      <div className="px-4 py-2.5 bg-[#0B1220] border-b border-[#263449] flex items-center justify-between text-xs">
                        <span className="font-semibold text-[#E6EDF7]">{activeTable.title}</span>
                        <span className="font-mono text-[#94A3B8]">
                          {activeTable.rows.length} row(s)
                        </span>
                      </div>
                      <div className="overflow-x-auto">
                        <table className="w-full text-left border-collapse text-xs">
                          <thead>
                            <tr className="border-b border-[#263449] bg-[#0B1220]/70 text-[11px] text-[#94A3B8]">
                              {activeTable.columns.map((col) => (
                                <th key={col} className="py-2.5 px-3 whitespace-nowrap">
                                  {col}
                                </th>
                              ))}
                            </tr>
                          </thead>
                          <tbody className="divide-y divide-[#263449]">
                            {activeTable.rows.length === 0 ? (
                              <tr>
                                <td
                                  colSpan={activeTable.columns.length}
                                  className="py-4 px-3 text-center text-[#94A3B8]"
                                >
                                  No rows matched the current filter selection.
                                </td>
                              </tr>
                            ) : (
                              activeTable.rows.map((row, rowIdx) => (
                                <tr key={rowIdx} className="hover:bg-[#19263D]/30">
                                  {row.map((cell, cellIdx) => (
                                    <td
                                      key={cellIdx}
                                      className="py-2 px-3 text-[#E6EDF7] font-mono whitespace-nowrap"
                                    >
                                      {cell}
                                    </td>
                                  ))}
                                </tr>
                              ))
                            )}
                          </tbody>
                        </table>
                      </div>
                    </div>
                  );
                })()}
              </div>
            )}

            <div className="p-3.5 rounded-md bg-[#0B1220] border border-[#263449] text-xs space-y-1">
              <span className="font-semibold text-[#E6EDF7] block">
                Known Limitations &amp; Methodology Disclosures
              </span>
              <ul className="space-y-1 text-[#94A3B8]">
                {preview.limitations.map((item, idx) => (
                  <li key={idx}>· {item}</li>
                ))}
              </ul>
            </div>
          </div>
        </ContentPanel>
      )}
    </div>
  );
}
