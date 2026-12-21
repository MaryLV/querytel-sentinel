import { Filter, Power } from 'lucide-react';
import { DETECTION_CATEGORY_LABELS } from '../../config/theme';
import type { DetectionRule } from '../../shared/types/security';
import { ContentPanel } from '../ui/ContentPanel';
import { OriginLabel, SeverityIndicator } from '../ui/StatusIndicators';
import { formatFullUtcTimestamp } from './detectionFormatters';

interface DetectionRulesPanelProps {
  rules: DetectionRule[];
  togglingRuleId: string | null;
  onToggleRule: (ruleId: string, enabled: boolean) => Promise<void>;
  onFilterAlertsByRule: (ruleName: string) => void;
}

export function DetectionRulesPanel({
  rules,
  togglingRuleId,
  onToggleRule,
  onFilterAlertsByRule,
}: DetectionRulesPanelProps) {
  return (
    <ContentPanel
      title="Detection Engine Rule Management"
      description="Explainable deterministic rules evaluated server-side against simulated security telemetry and imported historical public dataset records. Disable or enable rules to test detection coverage."
      noPadding
    >
      <div className="divide-y divide-[#263449]">
        {rules.map((rule) => {
          const isToggling = togglingRuleId === rule.id;
          const isPublicDatasetRule = rule.origin === 'PUBLIC_DATASET';
          return (
            <div
              key={rule.id}
              className="p-5 flex flex-col lg:flex-row lg:items-start justify-between gap-4"
            >
              <div className="min-w-0 space-y-2 flex-1">
                <div className="flex flex-wrap items-center gap-2.5 text-xs">
                  <span className="font-mono text-[#E6EDF7] font-semibold">{rule.id}</span>
                  <span className="text-[#263449]" aria-hidden="true">·</span>
                  <SeverityIndicator severity={rule.severity} />
                  <span className="text-[#263449]" aria-hidden="true">·</span>
                  <span className="text-[#38BDF8]">
                    {DETECTION_CATEGORY_LABELS[rule.detectionCategory]}
                  </span>
                  <span className="text-[#263449]" aria-hidden="true">·</span>
                  <span className="font-mono text-[#A78BFA]">MITRE {rule.mitreTechnique}</span>
                  <span className="text-[#263449]" aria-hidden="true">·</span>
                  <OriginLabel origin={rule.origin} />
                  {isPublicDatasetRule && (
                    <>
                      <span className="text-[#263449]" aria-hidden="true">·</span>
                      <span className="text-[11px] font-medium text-[#F59E0B]">
                        Historical Dataset Rule (Not Live)
                      </span>
                    </>
                  )}
                </div>

                <h3 className="text-sm font-semibold text-[#E6EDF7]">{rule.name}</h3>
                <p className="text-xs text-[#94A3B8] leading-relaxed">{rule.description}</p>

                <div className="bg-[#0B1220] border border-[#263449] rounded-md p-3 space-y-1.5 text-xs">
                  <div className="text-[11px] font-semibold uppercase tracking-wider text-[#94A3B8]">
                    Detection Conditions
                  </div>
                  <ul className="space-y-1 font-mono text-[11px] text-[#E6EDF7]">
                    {rule.conditions.map((cond, idx) => (
                      <li key={idx}>· {cond}</li>
                    ))}
                  </ul>
                  <p className="text-[11px] text-[#94A3B8] pt-1 border-t border-[#263449]">
                    <span className="text-[#E6EDF7] font-medium">Recommended Response:</span>{' '}
                    {rule.recommendedAction}
                  </p>
                </div>
              </div>

              <div className="lg:w-72 shrink-0 flex flex-col justify-between gap-3 bg-[#0B1220]/55 border border-[#263449] rounded-md p-3.5 text-xs">
                <div className="space-y-1.5 font-mono tabular-nums">
                  <div className="flex items-center justify-between">
                    <span className="text-[#94A3B8]">State</span>
                    <span
                      className={`font-semibold ${
                        rule.enabled ? 'text-[#22C55E]' : 'text-[#94A3B8]'
                      }`}
                    >
                      {rule.enabled ? 'ENABLED' : 'DISABLED'}
                    </span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-[#94A3B8]">Matched Events</span>
                    <span className="text-[#E6EDF7] font-semibold">
                      {rule.matchedEventCount}
                    </span>
                  </div>
                  <div className="flex items-center justify-between">
                    <span className="text-[#94A3B8]">Base Confidence</span>
                    <span className="text-[#E6EDF7]">{rule.defaultConfidence}%</span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[#94A3B8] shrink-0">Last Triggered</span>
                    <span className="text-[#E6EDF7] text-[11px] text-right">
                      {rule.lastTriggeredAt
                        ? formatFullUtcTimestamp(rule.lastTriggeredAt)
                        : '—'}
                    </span>
                  </div>
                </div>

                <div className="flex items-center gap-2 pt-2 border-t border-[#263449]">
                  <button
                    type="button"
                    disabled={isToggling}
                    onClick={() => onToggleRule(rule.id, !rule.enabled)}
                    className={`flex-1 inline-flex items-center justify-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md border transition-colors cursor-pointer disabled:opacity-60 ${
                      rule.enabled
                        ? 'bg-[#EF4444]/10 border-[#EF4444]/35 text-[#EF4444] hover:bg-[#EF4444]/20'
                        : 'bg-[#22C55E]/10 border-[#22C55E]/35 text-[#22C55E] hover:bg-[#22C55E]/20'
                    }`}
                  >
                    <Power className="w-3.5 h-3.5" aria-hidden="true" />
                    <span>
                      {isToggling ? 'Updating...' : rule.enabled ? 'Disable' : 'Enable'}
                    </span>
                  </button>

                  <button
                    type="button"
                    disabled={!rule.enabled || rule.matchedEventCount === 0}
                    onClick={() => onFilterAlertsByRule(rule.name)}
                    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium text-[#E6EDF7] bg-[#111C2E] hover:bg-[#19263D] border border-[#263449] rounded-md transition-colors cursor-pointer disabled:opacity-40"
                  >
                    <Filter className="w-3.5 h-3.5 text-[#38BDF8]" aria-hidden="true" />
                    <span>Alerts</span>
                  </button>
                </div>
              </div>
            </div>
          );
        })}
      </div>
    </ContentPanel>
  );
}
