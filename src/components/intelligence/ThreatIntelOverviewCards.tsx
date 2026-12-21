import {
  AlertTriangle,
  CheckCircle2,
  Clock,
  HelpCircle,
  Link2,
  Radar,
  ShieldAlert,
} from 'lucide-react';
import type { ThreatIntelligenceWorkspaceSummary } from '../../shared/types/security';
import { KpiMetricCard } from '../dashboard/KpiMetricCard';

interface ThreatIntelOverviewCardsProps {
  summary: ThreatIntelligenceWorkspaceSummary;
  activeReputation: string;
  onFilterReputation: (reputation: string) => void;
  onResetFilters: () => void;
}

export function ThreatIntelOverviewCards({
  summary,
  activeReputation,
  onFilterReputation,
  onResetFilters,
}: ThreatIntelOverviewCardsProps) {
  return (
    <div className="space-y-3">
      <div className="grid grid-cols-1 sm:grid-cols-2 xl:grid-cols-4 gap-4">
        <KpiMetricCard
          title="Total Threat Indicators"
          value={summary.totalIndicators}
          description={`${summary.recentlyDiscoveredCount} recently discovered · ${summary.reviewedCount} analyst-reviewed.`}
          originNote="SIMULATED · IOC Corpus"
          tone="externalIntel"
          icon={Radar}
          onClick={onResetFilters}
          actionLabel="Show All"
        />

        <KpiMetricCard
          title="Malicious Indicators"
          value={summary.maliciousCount}
          description="Confirmed harmful IPs, domains, URLs, or file hashes requiring containment."
          originNote="SIMULATED · High-Confidence Threat"
          tone={summary.maliciousCount > 0 ? 'critical' : 'healthy'}
          icon={ShieldAlert}
          onClick={() => onFilterReputation('malicious')}
          actionLabel="Filter Malicious"
        />

        <KpiMetricCard
          title="Suspicious Indicators"
          value={summary.suspiciousCount}
          description="Anomalous or mixed-reputation indicators awaiting corroboration or monitoring."
          originNote="SIMULATED · Analyst Review"
          tone="high"
          icon={AlertTriangle}
          onClick={() => onFilterReputation('suspicious')}
          actionLabel="Filter Suspicious"
        />

        <KpiMetricCard
          title="Linked to Active Incidents"
          value={summary.linkedToActiveIncidentsCount}
          description="Indicators actively correlated to unresolved SOC investigation dossiers."
          originNote="SIMULATED · Incident Correlation"
          tone="active"
          icon={Link2}
          onClick={onResetFilters}
          actionLabel="View Corpus"
        />
      </div>

      {/* Secondary Classification Strip: Clean, Unknown, Recently Discovered */}
      <div className="grid grid-cols-1 sm:grid-cols-3 gap-3 text-xs">
        <button
          type="button"
          onClick={() => onFilterReputation('clean')}
          className={`p-3 rounded-lg border text-left transition-colors cursor-pointer flex items-center justify-between gap-3 ${
            activeReputation === 'clean'
              ? 'bg-[#22C55E]/10 border-[#22C55E]/50'
              : 'bg-[#111C2E] border-[#263449] hover:border-[#22C55E]/40'
          }`}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <CheckCircle2 className="w-4 h-4 text-[#22C55E] shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <span className="text-[#E6EDF7] font-medium block">Clean / Benign</span>
              <span className="text-[11px] text-[#94A3B8] truncate block">
                Verified trusted infrastructure
              </span>
            </div>
          </div>
          <span className="font-mono text-lg font-semibold text-[#22C55E] tabular-nums">
            {summary.cleanCount}
          </span>
        </button>

        <button
          type="button"
          onClick={() => onFilterReputation('unknown')}
          className={`p-3 rounded-lg border text-left transition-colors cursor-pointer flex items-center justify-between gap-3 ${
            activeReputation === 'unknown'
              ? 'bg-[#94A3B8]/15 border-[#94A3B8]/50'
              : 'bg-[#111C2E] border-[#263449] hover:border-[#94A3B8]/40'
          }`}
        >
          <div className="flex items-center gap-2.5 min-w-0">
            <HelpCircle className="w-4 h-4 text-[#94A3B8] shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <span className="text-[#E6EDF7] font-medium block">Unknown (Unscored)</span>
              <span className="text-[11px] text-[#94A3B8] truncate block">
                Insufficient evidence — never treated as clean
              </span>
            </div>
          </div>
          <span className="font-mono text-lg font-semibold text-[#E6EDF7] tabular-nums">
            {summary.unknownCount}
          </span>
        </button>

        <div className="p-3 rounded-lg bg-[#111C2E] border border-[#263449] flex items-center justify-between gap-3">
          <div className="flex items-center gap-2.5 min-w-0">
            <Clock className="w-4 h-4 text-[#A78BFA] shrink-0" aria-hidden="true" />
            <div className="min-w-0">
              <span className="text-[#E6EDF7] font-medium block">Recently Discovered</span>
              <span className="text-[11px] text-[#94A3B8] truncate block">
                First seen within 7-day dataset window
              </span>
            </div>
          </div>
          <span className="font-mono text-lg font-semibold text-[#A78BFA] tabular-nums">
            {summary.recentlyDiscoveredCount}
          </span>
        </div>
      </div>
    </div>
  );
}
