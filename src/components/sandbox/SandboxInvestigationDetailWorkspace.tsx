import { useState } from 'react';
import {
  FileText,
  FlaskConical,
  Layers,
  Link2,
  RefreshCw,
  Scale,
  ScanSearch,
  Sparkles,
} from 'lucide-react';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState, ErrorState, LoadingState } from '../ui/StateViews';
import { OriginLabel } from '../ui/StatusIndicators';
import { SandboxModulesPanel } from './SandboxModulesPanel';
import { SandboxEvidenceExplorer } from './SandboxEvidenceExplorer';
import {
  SandboxAiAnalystPanel,
  SandboxRiskAssessmentSection,
} from './SandboxRiskAndAiPanel';
import {
  SandboxIncidentLinksPanel,
  SandboxReportWorkspacePanel,
  type SandboxNavigationOptions,
} from './SandboxIncidentAndReportPanel';
import {
  SANDBOX_INVESTIGATION_STATUS_TEXT_CLASSES,
  SANDBOX_INVESTIGATION_VERDICT_LABELS,
  SANDBOX_INVESTIGATION_VERDICT_TEXT_CLASSES,
  SANDBOX_RISK_CLASS_TEXT_CLASSES,
  SANDBOX_VERDICT_TEXT_CLASSES,
} from '../../config/theme';
import type {
  ModuleId,
  SandboxInvestigationDetailPayload,
  SandboxScan,
} from '../../shared/types/security';

type DetailTab = 'risk' | 'modules' | 'evidence' | 'ai' | 'links' | 'report';

interface SandboxInvestigationDetailWorkspaceProps {
  mode: 'url_investigation' | 'legacy_scan' | 'none';
  detail: SandboxInvestigationDetailPayload | null;
  legacyScan: SandboxScan | null;
  loading: boolean;
  error: string | null;
  reanalyzing: boolean;
  linking: boolean;
  onRefresh: () => Promise<void> | void;
  onReanalyze: (options?: { allowAiAnalysis?: boolean }) => Promise<void>;
  onLinkIncident: (incidentId: string, note?: string) => Promise<boolean>;
  onReportActivity?: () => Promise<void> | void;
  onNavigate?: (id: ModuleId, options?: SandboxNavigationOptions) => void;
}

const TABS: Array<{ id: DetailTab; label: string; Icon: typeof Scale }> = [
  { id: 'risk', label: 'Risk & Verdict', Icon: Scale },
  { id: 'modules', label: '6 Modules', Icon: ScanSearch },
  { id: 'evidence', label: 'Evidence', Icon: Layers },
  { id: 'ai', label: 'AI Analyst', Icon: Sparkles },
  { id: 'links', label: 'Incident & History', Icon: Link2 },
  { id: 'report', label: 'Report & Export', Icon: FileText },
];

export function SandboxInvestigationDetailWorkspace({
  mode,
  detail,
  legacyScan,
  loading,
  error,
  reanalyzing,
  linking,
  onRefresh,
  onReanalyze,
  onLinkIncident,
  onReportActivity,
  onNavigate,
}: SandboxInvestigationDetailWorkspaceProps) {
  const [activeTab, setActiveTab] = useState<DetailTab>('risk');

  if (mode === 'none') {
    return (
      <ContentPanel title="Investigation Workspace">
        <EmptyState
          title="No Sandbox Record Selected"
          description="Select a URL investigation or historical simulated artifact scan from the queue on the left, or submit a new URL above."
        />
      </ContentPanel>
    );
  }

  /* Preserved Legacy Simulated Artifact Scan View */
  if (mode === 'legacy_scan') {
    if (!legacyScan) {
      return (
        <ContentPanel title="Historical Simulated Artifact Report">
          <EmptyState
            title="Legacy Artifact Scan Not Found"
            description="Choose another item from the queue."
          />
        </ContentPanel>
      );
    }

    return (
      <ContentPanel
        title={`Artifact Inspection Report · ${legacyScan.id}`}
        description="Preserved historical simulated artifact scan from /api/v1/sandbox. Read-only behavioral reference."
      >
        <div className="space-y-5 text-xs">
          {/* Header Grid */}
          <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4 pb-4 border-b border-[#263449]">
            <div className="sm:col-span-2">
              <span className="text-[#94A3B8] block mb-1">Submitted Artifact</span>
              <span className="font-mono text-[#E6EDF7] break-all">
                {legacyScan.targetLabel}
              </span>
            </div>
            <div>
              <span className="text-[#94A3B8] block mb-1">Verdict / Score</span>
              <span
                className={`font-mono font-semibold uppercase ${
                  SANDBOX_VERDICT_TEXT_CLASSES[legacyScan.verdict]
                }`}
              >
                {legacyScan.verdict} ({legacyScan.riskScore}/100)
              </span>
            </div>
            <div>
              <span className="text-[#94A3B8] block mb-1">Data Provenance</span>
              <OriginLabel origin={legacyScan.origin} />
            </div>
            <div>
              <span className="text-[#94A3B8] block mb-1">Artifact Type</span>
              <span className="font-mono uppercase text-[#E6EDF7]">
                {legacyScan.targetType}
              </span>
            </div>
            <div>
              <span className="text-[#94A3B8] block mb-1">Environment Profile</span>
              <span className="text-[#E6EDF7]">{legacyScan.environmentProfile}</span>
            </div>
            <div>
              <span className="text-[#94A3B8] block mb-1">Status</span>
              <span className="font-mono uppercase text-[#22C55E]">
                {legacyScan.status}
              </span>
            </div>
            <div>
              <span className="text-[#94A3B8] block mb-1">Submitted</span>
              <span className="font-mono tabular-nums text-[#E6EDF7]">
                {new Date(legacyScan.submittedAt).toLocaleString()}
              </span>
            </div>
          </div>

          <div className="p-3 rounded bg-[#0B1220] border border-[#263449] flex items-center gap-2 text-[#94A3B8]">
            <FlaskConical className="w-4 h-4 text-[#06B6D4] shrink-0" aria-hidden="true" />
            <span>
              Legacy simulated artifact scan record (preserved read-only). Use the URL Investigation input above for live-policy safe HTTP inspection, 6-module breakdown, incident linking, and PDF/CSV reporting.
            </span>
          </div>

          <div>
            <h4 className="text-xs font-semibold text-[#E6EDF7] mb-2">
              Static Notes
            </h4>
            <p className="text-[#94A3B8] leading-relaxed">{legacyScan.staticNotes}</p>
          </div>

          <div>
            <h4 className="text-xs font-semibold text-[#E6EDF7] mb-2">
              Simulated Behavioral Observations ({legacyScan.behavioralObservations.length})
            </h4>
            <ul className="space-y-1.5 text-[#94A3B8] list-disc pl-4">
              {legacyScan.behavioralObservations.map((obs, idx) => (
                <li key={idx}>{obs}</li>
              ))}
            </ul>
          </div>

          <div>
            <h4 className="text-xs font-semibold text-[#E6EDF7] mb-2">
              Network Artifacts ({legacyScan.networkArtifacts.length})
            </h4>
            {legacyScan.networkArtifacts.length === 0 ? (
              <p className="text-[#94A3B8]">No network artifacts observed.</p>
            ) : (
              <div className="flex flex-wrap gap-2 font-mono">
                {legacyScan.networkArtifacts.map((art) => (
                  <span
                    key={art}
                    className="px-2.5 py-1 rounded bg-[#0B1220] border border-[#263449] text-[#E6EDF7]"
                  >
                    {art}
                  </span>
                ))}
              </div>
            )}
          </div>
        </div>
      </ContentPanel>
    );
  }

  /* URL Investigation Detail Workspace */
  if (loading && !detail) {
    return (
      <ContentPanel title="URL Investigation Detail">
        <LoadingState label="Loading sandbox investigation detail..." />
      </ContentPanel>
    );
  }

  if (error) {
    return (
      <ContentPanel title="URL Investigation Detail">
        <ErrorState message={error} onRetry={onRefresh} />
      </ContentPanel>
    );
  }

  if (!detail) {
    return (
      <ContentPanel title="URL Investigation Detail">
        <EmptyState
          title="Investigation Unavailable"
          description="Select an investigation from the queue or refresh."
        />
      </ContentPanel>
    );
  }

  const inv = detail.investigation;
  const risk = inv.riskAssessment;

  return (
    <ContentPanel
      title={`URL Investigation · ${inv.id}`}
      description={inv.target.normalizedUrl}
      actions={
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={reanalyzing}
            onClick={() => onReanalyze({ allowAiAnalysis: true })}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 bg-[#38BDF8]/15 hover:bg-[#38BDF8]/25 disabled:opacity-50 border border-[#38BDF8]/45 rounded-md text-xs font-medium text-[#E6EDF7] cursor-pointer whitespace-nowrap"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 text-[#38BDF8] ${reanalyzing ? 'animate-spin' : ''}`}
              aria-hidden="true"
            />
            <span>{reanalyzing ? 'Re-analyzing...' : 'Re-analyze'}</span>
          </button>

          <button
            type="button"
            onClick={onRefresh}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md text-xs text-[#E6EDF7] cursor-pointer whitespace-nowrap"
          >
            <span>Refresh</span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab('links')}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md text-xs text-[#E6EDF7] cursor-pointer whitespace-nowrap"
          >
            <Link2 className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
            <span>{inv.linkedIncidentId ? inv.linkedIncidentId : 'Link Incident'}</span>
          </button>

          <button
            type="button"
            onClick={() => setActiveTab('report')}
            className="inline-flex items-center gap-1.5 px-2.5 py-1.5 bg-[#0B1220] hover:bg-[#19263D] border border-[#263449] rounded-md text-xs text-[#E6EDF7] cursor-pointer whitespace-nowrap"
          >
            <FileText className="w-3.5 h-3.5 text-[#06B6D4]" aria-hidden="true" />
            <span>Report</span>
          </button>
        </div>
      }
    >
      <div className="space-y-5">
        {/* 8-Field Structured Detail Header */}
        <div className="grid grid-cols-2 sm:grid-cols-4 gap-3.5 p-4 rounded-md bg-[#0B1220] border border-[#263449] text-xs">
          <div className="col-span-2">
            <span className="block text-[10px] font-mono uppercase text-[#94A3B8]">
              Target URL &amp; Normalized Domain
            </span>
            <span className="block font-mono text-[#E6EDF7] break-all mt-0.5">
              {inv.target.normalizedUrl}
            </span>
            <span className="block font-mono text-[11px] text-[#38BDF8] mt-0.5">
              Host: {inv.target.hostname}:{inv.target.port} ({inv.target.scheme.toUpperCase()})
            </span>
          </div>

          <div>
            <span className="block text-[10px] font-mono uppercase text-[#94A3B8]">
              Investigation ID &amp; Status
            </span>
            <span className="block font-mono font-semibold text-[#E6EDF7] mt-0.5">
              {inv.id}
            </span>
            <span
              className={`block font-mono uppercase text-[11px] mt-0.5 ${
                SANDBOX_INVESTIGATION_STATUS_TEXT_CLASSES[inv.status]
              }`}
            >
              {inv.status}
            </span>
          </div>

          <div>
            <span className="block text-[10px] font-mono uppercase text-[#94A3B8]">
              Verdict &amp; Risk Class
            </span>
            <span
              className={`block font-mono font-bold uppercase mt-0.5 ${
                SANDBOX_INVESTIGATION_VERDICT_TEXT_CLASSES[inv.verdict]
              }`}
            >
              {SANDBOX_INVESTIGATION_VERDICT_LABELS[inv.verdict]}
            </span>
            <span
              className={`block font-mono text-[11px] mt-0.5 ${
                risk
                  ? SANDBOX_RISK_CLASS_TEXT_CLASSES[risk.classification]
                  : 'text-[#94A3B8]'
              }`}
            >
              {risk ? `${risk.classification} Risk` : 'Not yet scored'}
            </span>
          </div>

          <div>
            <span className="block text-[10px] font-mono uppercase text-[#94A3B8]">
              Risk Score (0–100)
            </span>
            <span
              className={`block font-mono text-sm font-bold tabular-nums mt-0.5 ${
                risk
                  ? SANDBOX_RISK_CLASS_TEXT_CLASSES[risk.classification]
                  : 'text-[#94A3B8]'
              }`}
            >
              {risk ? `${risk.score} / 100` : '—'}
            </span>
          </div>

          <div>
            <span className="block text-[10px] font-mono uppercase text-[#94A3B8]">
              Confidence
            </span>
            <span className="block font-mono text-sm font-semibold tabular-nums text-[#E6EDF7] mt-0.5">
              {risk ? `${risk.confidence}%` : '—'}
            </span>
          </div>

          <div>
            <span className="block text-[10px] font-mono uppercase text-[#94A3B8]">
              Timestamp
            </span>
            <span className="block font-mono text-[11px] tabular-nums text-[#E6EDF7] mt-0.5">
              {new Date(inv.completedAt ?? inv.createdAt).toLocaleString()}
            </span>
          </div>

          <div>
            <span className="block text-[10px] font-mono uppercase text-[#94A3B8]">
              Data Provenance
            </span>
            <div className="mt-1">
              <OriginLabel origin={inv.origin} />
            </div>
          </div>
        </div>

        {/* Workspace Sub-Navigation Tabs */}
        <div
          role="tablist"
          aria-label="Investigation detail sections"
          className="flex flex-wrap items-center gap-1 border-b border-[#263449] pb-2"
        >
          {TABS.map(({ id, label, Icon }) => {
            const active = activeTab === id;
            const badgeCount =
              id === 'modules'
                ? inv.modules.filter((m) => m.moduleId !== 'ai_explanation').length
                : id === 'evidence'
                  ? inv.evidence.length
                  : id === 'links'
                    ? detail.relatedIndicators.length + detail.relatedDetections.length
                    : null;

            return (
              <button
                key={id}
                type="button"
                role="tab"
                aria-selected={active}
                onClick={() => setActiveTab(id)}
                className={`inline-flex items-center gap-1.5 px-3 py-1.5 rounded text-xs font-medium transition-colors cursor-pointer whitespace-nowrap ${
                  active
                    ? 'bg-[#38BDF8]/15 text-[#38BDF8]'
                    : 'text-[#94A3B8] hover:text-[#E6EDF7] hover:bg-[#19263D]/40'
                }`}
              >
                <Icon className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                <span>{label}</span>
                {badgeCount !== null && (
                  <span className="font-mono text-[11px] tabular-nums opacity-80">
                    ({badgeCount})
                  </span>
                )}
              </button>
            );
          })}
        </div>

        {/* Active Tab Panel */}
        <div role="tabpanel">
          {activeTab === 'risk' && (
            <SandboxRiskAssessmentSection riskAssessment={inv.riskAssessment} />
          )}

          {activeTab === 'modules' && (
            <SandboxModulesPanel modules={inv.modules} />
          )}

          {activeTab === 'evidence' && (
            <SandboxEvidenceExplorer
              evidence={inv.evidence}
              findings={inv.findings}
              providerResults={inv.providerResults}
            />
          )}

          {activeTab === 'ai' && (
            <SandboxAiAnalystPanel
              aiAnalysis={inv.aiAnalysis}
              aiConfigured={detail.policy.aiConfigured}
              reanalyzing={reanalyzing}
              onRequestAiReanalysis={() => onReanalyze({ allowAiAnalysis: true })}
            />
          )}

          {activeTab === 'links' && (
            <SandboxIncidentLinksPanel
              detail={detail}
              linking={linking}
              onLinkIncident={onLinkIncident}
              onNavigate={onNavigate}
            />
          )}

          {activeTab === 'report' && (
            <SandboxReportWorkspacePanel
              investigationId={inv.id}
              onReportActivity={onReportActivity}
              onNavigate={onNavigate}
            />
          )}
        </div>
      </div>
    </ContentPanel>
  );
}
