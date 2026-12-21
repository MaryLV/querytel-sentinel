import { ArrowUpRight } from 'lucide-react';
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type {
  ModuleId,
  RiskAssessment,
  ThreatIntelAnalyticsDetail,
} from '../../shared/types/security';
import {
  IOC_TYPE_COLORS,
  IOC_TYPE_LABELS,
  REPUTATION_LABELS,
  REPUTATION_TEXT_CLASSES,
  RISK_TIER_TEXT_CLASSES,
} from '../../config/theme';
import { ContentPanel } from '../ui/ContentPanel';
import { OriginLabel } from '../ui/StatusIndicators';
import { EmptyState } from '../ui/StateViews';

interface TooltipPayloadItem {
  name?: string;
  value?: number;
}

function IntelTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: TooltipPayloadItem[];
  label?: string;
}) {
  if (!active || !payload || payload.length === 0) return null;
  return (
    <div className="bg-[#0B1220] border border-[#263449] rounded-md px-3 py-2 text-xs shadow-lg">
      <p className="font-mono text-[#E6EDF7] mb-1">{label}</p>
      {payload.map((entry, idx) => (
        <div key={idx} className="flex items-center justify-between gap-4 font-mono tabular-nums">
          <span className="text-[#94A3B8]">{entry.name}</span>
          <span className="text-[#E6EDF7] font-medium">{entry.value}</span>
        </div>
      ))}
    </div>
  );
}

interface ThreatIntelAnalyticsPanelProps {
  analytics: ThreatIntelAnalyticsDetail;
  riskAssessments: RiskAssessment[];
  onNavigate?: (moduleId: ModuleId) => void;
}

export function ThreatIntelAnalyticsPanel({
  analytics,
  riskAssessments,
  onNavigate,
}: ThreatIntelAnalyticsPanelProps) {
  const typeChartData = analytics.byType.map((entry) => ({
    type: entry.type,
    label: IOC_TYPE_LABELS[entry.type] ?? entry.type,
    count: entry.count,
  }));

  return (
    <div className="space-y-6">
      <ContentPanel
        title="Threat Intelligence & IOC Coverage Analytics"
        description="Reputation breakdown, indicator formats, feed source distribution, and incident/detection correlations."
        actions={
          <button
            type="button"
            onClick={() => onNavigate?.('threat-intelligence')}
            className="inline-flex items-center gap-1 text-xs font-mono text-[#D946EF] hover:underline cursor-pointer"
          >
            <span>Open Threat Intelligence</span>
            <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
          </button>
        }
      >
        <div className="space-y-6">
          <div className="grid grid-cols-2 sm:grid-cols-4 lg:grid-cols-7 gap-4 pb-5 border-b border-[#263449] text-xs">
            <div>
              <span className="text-[#94A3B8] block">Total Indicators</span>
              <span className="font-mono text-xl font-semibold text-[#D946EF] tabular-nums mt-1 block">
                {analytics.totalIndicators}
              </span>
            </div>
            <div>
              <span className="text-[#94A3B8] block">Malicious</span>
              <span className="font-mono text-xl font-semibold text-[#EF4444] tabular-nums mt-1 block">
                {analytics.maliciousCount}
              </span>
            </div>
            <div>
              <span className="text-[#94A3B8] block">Suspicious</span>
              <span className="font-mono text-xl font-semibold text-[#F97316] tabular-nums mt-1 block">
                {analytics.suspiciousCount}
              </span>
            </div>
            <div>
              <span className="text-[#94A3B8] block">Clean</span>
              <span className="font-mono text-xl font-semibold text-[#22C55E] tabular-nums mt-1 block">
                {analytics.cleanCount}
              </span>
            </div>
            <div>
              <span className="text-[#94A3B8] block">Unknown</span>
              <span className="font-mono text-xl font-semibold text-[#94A3B8] tabular-nums mt-1 block">
                {analytics.unknownCount}
              </span>
            </div>
            <div>
              <span className="text-[#94A3B8] block">Incident Links</span>
              <span className="font-mono text-xl font-semibold text-[#38BDF8] tabular-nums mt-1 block">
                {analytics.linkedToIncidentsCount}
              </span>
            </div>
            <div>
              <span className="text-[#94A3B8] block">Detection Links</span>
              <span className="font-mono text-xl font-semibold text-[#A78BFA] tabular-nums mt-1 block">
                {analytics.linkedToDetectionsCount}
              </span>
            </div>
          </div>

          <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
            <div>
              <h3 className="text-xs font-medium text-[#94A3B8] mb-3">
                Indicators by Type
              </h3>
              {typeChartData.length === 0 ? (
                <EmptyState
                  title="No indicators in scope"
                  description="No threat indicators match the current analytics filter criteria."
                />
              ) : (
                <div className="h-52 w-full">
                  <ResponsiveContainer width="100%" height="100%">
                    <BarChart
                      data={typeChartData}
                      margin={{ top: 4, right: 12, left: -16, bottom: 0 }}
                    >
                      <CartesianGrid stroke="#263449" strokeDasharray="3 3" vertical={false} />
                      <XAxis
                        dataKey="label"
                        stroke="#263449"
                        tick={{ fill: '#94A3B8', fontSize: 10 }}
                        axisLine={false}
                        tickLine={false}
                      />
                      <YAxis
                        stroke="#263449"
                        tick={{ fill: '#94A3B8', fontSize: 11 }}
                        axisLine={false}
                        tickLine={false}
                        allowDecimals={false}
                      />
                      <Tooltip content={<IntelTooltip />} />
                      <Bar dataKey="count" name="Indicators" radius={[4, 4, 0, 0]}>
                        {typeChartData.map((entry) => (
                          <Cell
                            key={entry.type}
                            fill={IOC_TYPE_COLORS[entry.type]}
                          />
                        ))}
                      </Bar>
                    </BarChart>
                  </ResponsiveContainer>
                </div>
              )}
            </div>

            <div className="space-y-4">
              <div>
                <h3 className="text-xs font-medium text-[#94A3B8] mb-2">
                  Reputation &amp; Provenance Coverage
                </h3>
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 text-xs mb-3">
                  {analytics.byReputation.map((item) => (
                    <div
                      key={item.reputation}
                      className="p-2.5 rounded-md bg-[#0B1220] border border-[#263449] flex items-center justify-between"
                    >
                      <span className="text-[#E6EDF7]">{REPUTATION_LABELS[item.reputation]}</span>
                      <span
                        className={`font-mono font-semibold tabular-nums ${
                          REPUTATION_TEXT_CLASSES[item.reputation]
                        }`}
                      >
                        {item.count}
                      </span>
                    </div>
                  ))}
                </div>
                <div className="grid grid-cols-3 gap-2 text-xs">
                  {analytics.coverageByOrigin.map((item) => (
                    <div
                      key={item.origin}
                      className="p-2.5 rounded-md bg-[#0B1220] border border-[#263449]"
                    >
                      <OriginLabel origin={item.origin} />
                      <div className="font-mono text-base font-semibold text-[#E6EDF7] tabular-nums mt-1">
                        {item.count}
                      </div>
                    </div>
                  ))}
                </div>
              </div>

              <div>
                <h3 className="text-xs font-medium text-[#94A3B8] mb-2">
                  Intelligence Feed Sources ({analytics.recentlyDiscoveredCount} recent 48h)
                </h3>
                <div className="space-y-1.5 text-xs">
                  {analytics.bySource.map((src) => (
                    <div
                      key={src.source}
                      className="px-3 py-2 rounded-md bg-[#0B1220] border border-[#263449] flex items-center justify-between gap-2"
                    >
                      <span className="text-[#E6EDF7] truncate">{src.source}</span>
                      <span className="font-mono font-semibold text-[#D946EF] tabular-nums">
                        {src.count}
                      </span>
                    </div>
                  ))}
                </div>
              </div>
            </div>
          </div>
        </div>
      </ContentPanel>

      <ContentPanel
        title="Simulated Risk Assessments"
        description="Domain-level RiskAssessment models documenting simulated exposure vectors and remediation priorities."
        noPadding
      >
        <div className="divide-y divide-[#263449]">
          {riskAssessments.map((risk) => {
            const trendClass =
              risk.trendDirection === 'increasing'
                ? 'text-[#EF4444]'
                : risk.trendDirection === 'decreasing'
                  ? 'text-[#22C55E]'
                  : 'text-[#38BDF8]';
            return (
              <div key={risk.id} className="p-5 space-y-3">
                <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-2">
                  <div>
                    <div className="flex items-center gap-2 text-xs text-[#94A3B8]">
                      <span className="font-mono">{risk.id}</span>
                      <span aria-hidden="true">·</span>
                      <span>{risk.assetGroup}</span>
                      <span aria-hidden="true">·</span>
                      <OriginLabel origin={risk.origin} />
                    </div>
                    <h3 className="text-sm font-semibold text-[#E6EDF7] mt-1">
                      {risk.scopeName}
                    </h3>
                  </div>
                  <div className="flex items-center gap-4 font-mono tabular-nums text-xs shrink-0">
                    <span
                      className={`font-semibold uppercase ${
                        RISK_TIER_TEXT_CLASSES[risk.riskTier] ?? 'text-[#E6EDF7]'
                      }`}
                    >
                      {risk.riskTier}
                    </span>
                    <span className="text-[#E6EDF7] font-semibold">
                      Score: {risk.overallScore}/100
                    </span>
                    <span className={`capitalize ${trendClass}`}>
                      Trend: {risk.trendDirection}
                    </span>
                  </div>
                </div>

                <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-xs pt-1">
                  <div>
                    <span className="text-[#94A3B8] block mb-1">Primary Vectors</span>
                    <ul className="space-y-1 text-[#E6EDF7]/90">
                      {risk.topVectors.map((vector, idx) => (
                        <li key={idx}>· {vector}</li>
                      ))}
                    </ul>
                  </div>
                  <div>
                    <span className="text-[#94A3B8] block mb-1">Recommended Controls</span>
                    <ul className="space-y-1 text-[#E6EDF7]/90">
                      {risk.recommendations.map((rec, idx) => (
                        <li key={idx}>· {rec}</li>
                      ))}
                    </ul>
                  </div>
                </div>
              </div>
            );
          })}
        </div>
      </ContentPanel>
    </div>
  );
}
