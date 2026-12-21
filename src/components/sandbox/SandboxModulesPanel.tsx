import { useState } from 'react';
import {
  AlertTriangle,
  ChevronDown,
  ChevronRight,
  Globe,
  Link2,
  Lock,
  Network,
  Radar,
  ScanSearch,
  ShieldAlert,
} from 'lucide-react';
import { OriginLabel, SeverityIndicator } from '../ui/StatusIndicators';
import { SANDBOX_MODULE_STATUS_TEXT_CLASSES } from '../../config/theme';
import type {
  SandboxAnalysisModule,
  SandboxModuleId,
  SandboxModuleStatus,
} from '../../shared/types/security';

interface SandboxModulesPanelProps {
  modules: SandboxAnalysisModule[];
}

const MODULE_ICONS: Record<SandboxModuleId, typeof Globe> = {
  url_scanner: Link2,
  domain_intelligence: Globe,
  ssl_tls_analysis: Lock,
  ip_reputation: Network,
  website_inspection: ScanSearch,
  threat_intel_correlation: Radar,
  ai_explanation: ShieldAlert,
};

const MODULE_STATUS_LABELS: Record<SandboxModuleStatus, string> = {
  pending: 'Pending',
  completed: 'Completed',
  partial: 'Partial',
  unavailable: 'Unavailable',
  not_configured: 'Not Configured',
  blocked: 'Policy Blocked',
  simulated: 'Simulated Corpus',
  error: 'Error',
};

function formatTimestamp(iso: string): string {
  const ms = Date.parse(iso);
  if (!Number.isFinite(ms)) return iso;
  return new Date(ms).toLocaleString();
}

export function SandboxModulesPanel({ modules }: SandboxModulesPanelProps) {
  const sixModules = modules.filter((m) => m.moduleId !== 'ai_explanation');

  const [expandedIds, setExpandedIds] = useState<Record<string, boolean>>(() => {
    const initial: Record<string, boolean> = {};
    for (const mod of sixModules) {
      initial[mod.moduleId] = mod.findings.length > 0 || mod.status === 'blocked' || mod.status === 'error';
    }
    return initial;
  });

  const toggleModule = (id: string) => {
    setExpandedIds((prev) => ({ ...prev, [id]: !prev[id] }));
  };

  const expandAll = () => {
    const next: Record<string, boolean> = {};
    for (const mod of sixModules) next[mod.moduleId] = true;
    setExpandedIds(next);
  };

  const collapseAll = () => {
    const next: Record<string, boolean> = {};
    for (const mod of sixModules) next[mod.moduleId] = false;
    setExpandedIds(next);
  };

  if (sixModules.length === 0) {
    return (
      <div className="p-5 rounded-md bg-[#0B1220] border border-[#263449] text-xs text-[#94A3B8]">
        No analysis modules have executed yet for this investigation. Trigger analysis to run all six safe inspection modules.
      </div>
    );
  }

  return (
    <div className="space-y-3">
      <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
        <p className="text-[#94A3B8]">
          Six isolated server-side inspection modules. Unavailable or policy-disabled modules report explicit limitations and never fabricate findings.
        </p>
        <div className="flex items-center gap-2">
          <button
            type="button"
            onClick={expandAll}
            className="px-2.5 py-1 bg-[#0B1220] border border-[#263449] hover:border-[#38BDF8]/60 rounded text-xs text-[#E6EDF7] cursor-pointer"
          >
            Expand All
          </button>
          <button
            type="button"
            onClick={collapseAll}
            className="px-2.5 py-1 bg-[#0B1220] border border-[#263449] hover:border-[#38BDF8]/60 rounded text-xs text-[#E6EDF7] cursor-pointer"
          >
            Collapse All
          </button>
        </div>
      </div>

      <div className="space-y-2.5">
        {sixModules.map((mod) => {
          const isOpen = Boolean(expandedIds[mod.moduleId]);
          const Icon = MODULE_ICONS[mod.moduleId] ?? Globe;
          const statusLabel = MODULE_STATUS_LABELS[mod.status] ?? mod.status;
          const statusClass =
            SANDBOX_MODULE_STATUS_TEXT_CLASSES[mod.status] ?? 'text-[#94A3B8]';

          return (
            <div
              key={mod.moduleId}
              className="rounded-md bg-[#0B1220] border border-[#263449] overflow-hidden"
            >
              <button
                type="button"
                onClick={() => toggleModule(mod.moduleId)}
                aria-expanded={isOpen}
                className="w-full px-4 py-3 flex flex-wrap items-center justify-between gap-3 text-left hover:bg-[#19263D]/40 transition-colors cursor-pointer"
              >
                <div className="flex items-center gap-2.5 min-w-0">
                  {isOpen ? (
                    <ChevronDown
                      className="w-4 h-4 text-[#94A3B8] shrink-0"
                      aria-hidden="true"
                    />
                  ) : (
                    <ChevronRight
                      className="w-4 h-4 text-[#94A3B8] shrink-0"
                      aria-hidden="true"
                    />
                  )}
                  <Icon
                    className="w-4 h-4 text-[#38BDF8] shrink-0"
                    aria-hidden="true"
                  />
                  <span className="text-xs font-semibold text-[#E6EDF7]">
                    {mod.name}
                  </span>
                  <span className="text-[11px] font-mono tabular-nums text-[#94A3B8]">
                    ({mod.findings.length}{' '}
                    {mod.findings.length === 1 ? 'finding' : 'findings'})
                  </span>
                </div>

                <div className="flex flex-wrap items-center gap-3 text-xs">
                  <OriginLabel origin={mod.provenance} />
                  <span className="text-[#263449]" aria-hidden="true">
                    |
                  </span>
                  <span className={`font-mono font-semibold uppercase text-[11px] ${statusClass}`}>
                    {statusLabel}
                  </span>
                </div>
              </button>

              {isOpen && (
                <div className="px-4 py-3.5 border-t border-[#263449] space-y-3 text-xs">
                  <div className="flex flex-wrap items-center justify-between gap-2">
                    <p className="text-[#E6EDF7] leading-relaxed">{mod.summary}</p>
                    <span className="font-mono text-[11px] text-[#94A3B8] tabular-nums whitespace-nowrap">
                      Completed: {formatTimestamp(mod.completedAt)}
                    </span>
                  </div>

                  {/* Limitations / Unavailable Reason */}
                  {mod.limitations.length > 0 && (
                    <div className="p-3 rounded bg-[#111C2E] border border-[#263449] space-y-1.5">
                      <div className="flex items-center gap-1.5 text-[11px] font-semibold uppercase tracking-wide text-[#EAB308]">
                        <AlertTriangle className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
                        <span>Module Limitations &amp; Unavailable Coverage</span>
                      </div>
                      <ul className="space-y-1 text-[#94A3B8] list-disc pl-4">
                        {mod.limitations.map((lim, idx) => (
                          <li key={idx}>{lim}</li>
                        ))}
                      </ul>
                    </div>
                  )}

                  {/* Module Metadata if present */}
                  {mod.metadata && Object.keys(mod.metadata).length > 0 && (
                    <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-3 gap-2 p-3 rounded bg-[#111C2E] border border-[#263449]">
                      {Object.entries(mod.metadata).map(([k, v]) => (
                        <div key={k} className="min-w-0">
                          <span className="block text-[10px] font-mono uppercase tracking-wider text-[#94A3B8]">
                            {k.replace(/([A-Z])/g, ' $1').trim()}
                          </span>
                          <span className="block font-mono text-[11px] text-[#E6EDF7] break-all">
                            {Array.isArray(v)
                              ? v.length > 0
                                ? v.join(', ')
                                : 'None'
                              : v === null || v === undefined || v === ''
                                ? 'Not available'
                                : String(v)}
                          </span>
                        </div>
                      ))}
                    </div>
                  )}

                  {/* Findings List */}
                  {mod.findings.length === 0 ? (
                    <p className="text-[#94A3B8] italic">
                      No risk findings emitted by this module.
                    </p>
                  ) : (
                    <div className="space-y-2.5">
                      {mod.findings.map((finding) => (
                        <div
                          key={finding.id}
                          className="p-3 rounded bg-[#111C2E] border border-[#263449] space-y-2"
                        >
                          <div className="flex flex-wrap items-center justify-between gap-2">
                            <div className="flex flex-wrap items-center gap-2.5">
                              <SeverityIndicator severity={finding.severity} />
                              <span className="font-semibold text-[#E6EDF7]">
                                {finding.title}
                              </span>
                            </div>
                            <div className="flex flex-wrap items-center gap-2.5 font-mono text-[11px] tabular-nums text-[#94A3B8]">
                              <span>Confidence: {finding.confidence}%</span>
                              <span aria-hidden="true">·</span>
                              <OriginLabel origin={finding.provenance} />
                            </div>
                          </div>

                          <p className="text-[#94A3B8] leading-relaxed">
                            {finding.description}
                          </p>

                          <div className="flex flex-wrap items-center gap-x-3 gap-y-1 text-[11px] font-mono text-[#94A3B8]">
                            <span>Finding ID: {finding.id}</span>
                            <span aria-hidden="true">·</span>
                            <span>Source: {finding.source}</span>
                            <span aria-hidden="true">·</span>
                            <span className="tabular-nums">
                              {formatTimestamp(finding.timestamp)}
                            </span>
                          </div>

                          {finding.evidence.length > 0 && (
                            <div className="pt-2 border-t border-[#263449]/80 space-y-1.5">
                              <span className="block text-[10px] font-mono uppercase tracking-wider text-[#94A3B8]">
                                Supporting Evidence ({finding.evidence.length})
                              </span>
                              <div className="space-y-1.5">
                                {finding.evidence.map((ev) => (
                                  <div
                                    key={ev.id}
                                    className="px-2.5 py-1.5 rounded bg-[#0B1220] border border-[#263449] flex flex-wrap items-baseline justify-between gap-2 text-[11px]"
                                  >
                                    <div className="min-w-0">
                                      <span className="font-semibold text-[#E6EDF7]">
                                        {ev.label}:{' '}
                                      </span>
                                      <span className="font-mono text-[#38BDF8] break-all">
                                        {ev.value}
                                      </span>
                                      {ev.detail && (
                                        <span className="block text-[#94A3B8] mt-0.5">
                                          {ev.detail}
                                        </span>
                                      )}
                                    </div>
                                    <span className="font-mono text-[10px] uppercase text-[#94A3B8] shrink-0">
                                      {ev.reliability} reliability
                                    </span>
                                  </div>
                                ))}
                              </div>
                            </div>
                          )}
                        </div>
                      ))}
                    </div>
                  )}
                </div>
              )}
            </div>
          );
        })}
      </div>
    </div>
  );
}
