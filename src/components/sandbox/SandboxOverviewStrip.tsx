import { GlobeLock, Sparkles } from 'lucide-react';
import { ContentPanel } from '../ui/ContentPanel';
import type {
  SandboxInvestigationListPayload,
  SandboxScan,
} from '../../shared/types/security';

interface SandboxOverviewStripProps {
  investigationsPayload: SandboxInvestigationListPayload | null;
  legacyScans: SandboxScan[];
  authenticated?: boolean;
}

export function SandboxOverviewStrip({
  investigationsPayload,
  legacyScans,
  authenticated = false,
}: SandboxOverviewStripProps) {
  const urlSummary = investigationsPayload?.summary;
  const policy = investigationsPayload?.policy;

  const legacyMalicious = legacyScans.filter((s) => s.verdict === 'malicious').length;
  const legacySuspicious = legacyScans.filter((s) => s.verdict === 'suspicious').length;
  const legacyBenign = legacyScans.filter((s) => s.verdict === 'benign').length;
  const legacyPending = legacyScans.filter(
    (s) => s.status === 'queued' || s.status === 'analyzing' || s.verdict === 'pending',
  ).length;
  const legacyCompleted = legacyScans.filter((s) => s.status === 'completed').length;

  return (
    <ContentPanel
      title="Sandbox Operations Overview"
      description="Counts are strictly partitioned between URL investigations (/api/sandbox/investigations) and historical simulated artifact scans (/api/v1/sandbox)."
      actions={
        policy ? (
          <div className="flex flex-wrap items-center gap-4 text-xs font-mono">
            <span
              className={`inline-flex items-center gap-1.5 ${
                policy.liveInspectionEnabled ? 'text-[#38BDF8]' : 'text-[#06B6D4]'
              }`}
            >
              <GlobeLock className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>
                {policy.liveInspectionEnabled
                  ? 'Controlled Live Fetch Active'
                  : 'Static + Corpus Inspection Mode'}
              </span>
            </span>
            <span
              className={`inline-flex items-center gap-1.5 ${
                policy.aiConfigured ? 'text-[#A78BFA]' : 'text-[#94A3B8]'
              }`}
            >
              <Sparkles className="w-3.5 h-3.5 shrink-0" aria-hidden="true" />
              <span>
                {policy.aiConfigured
                  ? authenticated
                    ? 'AI Analysis Configured'
                    : 'AI Analysis (Sign-In Required)'
                  : 'AI Analysis Not Configured'}
              </span>
            </span>
          </div>
        ) : undefined
      }
    >
      <div className="space-y-4">
        {/* Row 1: URL Investigations (Stage 5A/5B) */}
        <div>
          <div className="flex items-center justify-between gap-2 mb-2.5">
            <span className="text-xs font-semibold text-[#E6EDF7]">
              URL Investigations
            </span>
            <span className="text-[11px] font-mono text-[#94A3B8]">
              SSRF-protected 6-module pipeline · Missing evidence classified Inconclusive
            </span>
          </div>
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-3">
            <div className="bg-[#0B1220] border border-[#263449] rounded-md px-3.5 py-2.5">
              <span className="text-[11px] text-[#94A3B8] block">Total</span>
              <span className="mt-1 block font-mono text-lg font-semibold text-[#E6EDF7] tabular-nums">
                {urlSummary?.total ?? 0}
              </span>
            </div>
            <div className="bg-[#0B1220] border border-[#263449] rounded-md px-3.5 py-2.5">
              <span className="text-[11px] text-[#94A3B8] block">Malicious</span>
              <span className="mt-1 block font-mono text-lg font-semibold text-[#EF4444] tabular-nums">
                {urlSummary?.malicious ?? 0}
              </span>
            </div>
            <div className="bg-[#0B1220] border border-[#263449] rounded-md px-3.5 py-2.5">
              <span className="text-[11px] text-[#94A3B8] block">Suspicious</span>
              <span className="mt-1 block font-mono text-lg font-semibold text-[#F97316] tabular-nums">
                {urlSummary?.suspicious ?? 0}
              </span>
            </div>
            <div className="bg-[#0B1220] border border-[#263449] rounded-md px-3.5 py-2.5">
              <span className="text-[11px] text-[#94A3B8] block">Benign</span>
              <span className="mt-1 block font-mono text-lg font-semibold text-[#22C55E] tabular-nums">
                {urlSummary?.benign ?? 0}
              </span>
            </div>
            <div className="bg-[#0B1220] border border-[#263449] rounded-md px-3.5 py-2.5">
              <span className="text-[11px] text-[#94A3B8] block">Inconclusive</span>
              <span className="mt-1 block font-mono text-lg font-semibold text-[#EAB308] tabular-nums">
                {urlSummary?.inconclusive ?? 0}
              </span>
            </div>
            <div className="bg-[#0B1220] border border-[#263449] rounded-md px-3.5 py-2.5">
              <span className="text-[11px] text-[#94A3B8] block">Pending</span>
              <span className="mt-1 block font-mono text-lg font-semibold text-[#38BDF8] tabular-nums">
                {urlSummary?.pending ?? 0}
              </span>
            </div>
            <div className="bg-[#0B1220] border border-[#263449] rounded-md px-3.5 py-2.5">
              <span className="text-[11px] text-[#94A3B8] block">Completed</span>
              <span className="mt-1 block font-mono text-lg font-semibold text-[#22C55E] tabular-nums">
                {urlSummary?.completed ?? 0}
              </span>
            </div>
          </div>
        </div>

        {/* Row 2: Historical Simulated Artifact Scans (Preserved Stage 1 Dataset) */}
        <div className="pt-4 border-t border-[#263449]">
          <div className="flex flex-wrap items-center justify-between gap-2 text-xs">
            <div className="flex items-center gap-2">
              <span className="font-semibold text-[#E6EDF7]">
                Historical Simulated Artifact Scans
              </span>
              <span className="font-mono text-[11px] text-[#06B6D4]">SIMULATED</span>
            </div>
            <div className="flex flex-wrap items-center gap-4 font-mono text-xs tabular-nums">
              <span className="text-[#E6EDF7]">Total: {legacyScans.length}</span>
              <span aria-hidden="true" className="text-[#263449]">·</span>
              <span className="text-[#EF4444]">Malicious: {legacyMalicious}</span>
              <span aria-hidden="true" className="text-[#263449]">·</span>
              <span className="text-[#F97316]">Suspicious: {legacySuspicious}</span>
              <span aria-hidden="true" className="text-[#263449]">·</span>
              <span className="text-[#22C55E]">Benign: {legacyBenign}</span>
              <span aria-hidden="true" className="text-[#263449]">·</span>
              <span className="text-[#38BDF8]">Pending: {legacyPending}</span>
              <span aria-hidden="true" className="text-[#263449]">·</span>
              <span className="text-[#94A3B8]">Completed: {legacyCompleted}</span>
            </div>
          </div>
        </div>
      </div>
    </ContentPanel>
  );
}
