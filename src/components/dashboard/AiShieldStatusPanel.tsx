import { ArrowRight, ShieldCheck } from 'lucide-react';
import type { DetectionRule, SandboxScan, SecurityEvent } from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { OriginLabel } from '../ui/StatusIndicators';

interface AiShieldStatusPanelProps {
  rules: DetectionRule[];
  events: SecurityEvent[];
  sandboxScans: SandboxScan[];
  onOpenThreatDetection: () => void;
}

export function AiShieldStatusPanel({
  rules,
  events,
  sandboxScans,
  onOpenThreatDetection,
}: AiShieldStatusPanelProps) {
  const enabledRules = rules.filter((rule) => rule.enabled).length;
  const totalRuleMatches = rules.reduce((sum, rule) => sum + rule.matchedEventCount, 0);
  const blockedEventsCount = events.filter((event) => event.disposition === 'blocked').length;
  const quarantinedMalicious = sandboxScans.filter((scan) => scan.verdict === 'malicious').length;

  return (
    <ContentPanel
      title="AI Shield & Detection Engine"
      description="Rule-based detection engine operating on simulated telemetry. AI-assisted triage is reserved for a later stage."
      actions={
        <button
          type="button"
          onClick={onOpenThreatDetection}
          className="inline-flex items-center gap-1 text-xs font-medium text-[#A78BFA] hover:text-[#E6EDF7] cursor-pointer whitespace-nowrap"
        >
          <span>Rule Catalog</span>
          <ArrowRight className="w-3.5 h-3.5" aria-hidden="true" />
        </button>
      }
      noPadding
    >
      <div className="divide-y divide-[#263449] text-xs">
        <div className="px-5 py-3.5 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2 text-[#E6EDF7] font-medium">
            <ShieldCheck className="w-4 h-4 text-[#A78BFA] shrink-0" aria-hidden="true" />
            <span>Detection Engine Status</span>
          </div>
          <span className="font-mono text-[#22C55E] font-medium">
            ACTIVE (Rule-Based)
          </span>
        </div>

        <div className="px-5 py-3 flex items-center justify-between">
          <span className="text-[#94A3B8]">Active Detection Rules</span>
          <span className="font-mono tabular-nums text-[#38BDF8] font-semibold">
            {enabledRules} / {rules.length} enabled
          </span>
        </div>

        <div className="px-5 py-3 flex items-center justify-between">
          <span className="text-[#94A3B8]">Simulated Threats Identified (Rule Matches)</span>
          <span className="font-mono tabular-nums text-[#F97316] font-semibold">
            {totalRuleMatches}
          </span>
        </div>

        <div className="px-5 py-3 flex items-center justify-between">
          <span className="text-[#94A3B8]">Simulated Blocked / Quarantined</span>
          <span className="font-mono tabular-nums text-[#F43F5E] font-semibold">
            {blockedEventsCount + quarantinedMalicious} ({blockedEventsCount} net + {quarantinedMalicious} sandbox)
          </span>
        </div>

        <div className="px-5 py-3.5 space-y-1.5 bg-[#0B1220]/60">
          <div className="flex items-center justify-between gap-2">
            <span className="text-[#A78BFA] font-medium">Protection Mode: Rule-Based Simulation</span>
            <OriginLabel origin="SIMULATED" />
          </div>
          <p className="text-[11px] text-[#94A3B8] leading-relaxed">
            Evaluated by <span className="font-mono text-[#E6EDF7]">SecurityDetectionEngine</span>{' '}
            using deterministic rules. Gemini AI is not inspecting live traffic or blocking real
            network attacks.
          </p>
        </div>
      </div>
    </ContentPanel>
  );
}
