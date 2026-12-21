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
import type { DetectionAnalyticsDetail, ModuleId } from '../../shared/types/security';
import {
  DETECTION_CATEGORY_COLORS,
  DETECTION_CATEGORY_LABELS,
  SEVERITY_TEXT_CLASSES,
  SOC_COLORS,
} from '../../config/theme';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';

interface TooltipPayloadItem {
  name?: string;
  value?: number;
}

function DetectionTooltip({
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

interface DetectionAnalyticsSectionProps {
  analytics: DetectionAnalyticsDetail;
  originScope?: 'ALL' | 'SIMULATED' | 'PUBLIC_DATASET' | 'OTHER';
  suppressMixedEraTrends?: boolean;
  onSelectOrigin?: (origin: 'SIMULATED' | 'PUBLIC_DATASET') => void;
  onNavigate?: (moduleId: ModuleId) => void;
}

export function DetectionAnalyticsSection({
  analytics,
  originScope = 'SIMULATED',
  suppressMixedEraTrends = false,
  onSelectOrigin,
  onNavigate,
}: DetectionAnalyticsSectionProps) {
  const isHistorical = originScope === 'PUBLIC_DATASET';
  const categoryChartData = analytics.byCategory
    .filter((entry) => entry.count > 0)
    .map((entry) => ({
      category: entry.category,
      label: DETECTION_CATEGORY_LABELS[entry.category],
      count: entry.count,
    }));

  return (
    <ContentPanel
      title={
        isHistorical
          ? 'Historical Dataset Detection Analytics (Not Live Threats)'
          : 'Threat Detection Analytics & Rule Effectiveness'
      }
      description={
        isHistorical
          ? 'Rule-based detection metrics evaluated against imported historical public dataset records — for research and benchmarking, not live monitoring.'
          : 'Metrics computed from rule-based SecurityDetectionEngine output, matched telemetry, and incident conversions.'
      }
      actions={
        <button
          type="button"
          onClick={() => onNavigate?.('threat-detection')}
          className="inline-flex items-center gap-1 text-xs font-mono text-[#38BDF8] hover:underline cursor-pointer"
        >
          <span>Open Threat Detection</span>
          <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
        </button>
      }
    >
      <div className="space-y-6">
        <div className="grid grid-cols-2 md:grid-cols-5 gap-4 pb-5 border-b border-[#263449] text-xs">
          <div>
            <span className="text-[#94A3B8] block">Total Detections</span>
            <span className="font-mono text-xl font-semibold text-[#38BDF8] tabular-nums mt-1 block">
              {analytics.totalDetections}
            </span>
          </div>
          <div>
            <span className="text-[#94A3B8] block">Active vs Resolved</span>
            <span className="font-mono text-xl font-semibold tabular-nums mt-1 block">
              <span className="text-[#F97316]">{analytics.activeDetections}</span>
              <span className="text-[#94A3B8] text-sm"> / </span>
              <span className="text-[#22C55E]">{analytics.resolvedDetections}</span>
            </span>
          </div>
          <div>
            <span className="text-[#94A3B8] block">Linked to Incidents</span>
            <span className="font-mono text-xl font-semibold text-[#D946EF] tabular-nums mt-1 block">
              {analytics.linkedDetectionsCount}
            </span>
          </div>
          <div>
            <span className="text-[#94A3B8] block">Escalation Conversion</span>
            <span className="font-mono text-xl font-semibold text-[#A78BFA] tabular-nums mt-1 block">
              {analytics.conversionRatePct !== null ? `${analytics.conversionRatePct}%` : 'N/A'}
            </span>
          </div>
          <div>
            <span className="text-[#94A3B8] block">False Positives</span>
            <span className="font-mono text-xl font-semibold text-[#94A3B8] tabular-nums mt-1 block">
              {analytics.falsePositiveCount}
            </span>
            <span className="text-[10px] text-[#94A3B8] block mt-0.5 leading-snug">
              {analytics.falsePositiveNote}
            </span>
          </div>
        </div>

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
          <div>
            <h3 className="text-xs font-medium text-[#94A3B8] mb-3">
              Detections by Rule Category
            </h3>
            {categoryChartData.length === 0 ? (
              <EmptyState
                title="No triggered detections"
                description="No detection alerts matched the active analytics filters."
              />
            ) : (
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={categoryChartData}
                    layout="vertical"
                    margin={{ top: 4, right: 16, left: 8, bottom: 0 }}
                  >
                    <CartesianGrid stroke="#263449" strokeDasharray="3 3" horizontal={false} />
                    <XAxis
                      type="number"
                      stroke="#263449"
                      tick={{ fill: '#94A3B8', fontSize: 11 }}
                      axisLine={false}
                      tickLine={false}
                      allowDecimals={false}
                    />
                    <YAxis
                      type="category"
                      dataKey="label"
                      width={150}
                      stroke="#263449"
                      tick={{ fill: '#E6EDF7', fontSize: 10 }}
                      axisLine={false}
                      tickLine={false}
                    />
                    <Tooltip content={<DetectionTooltip />} />
                    <Bar dataKey="count" name="Detections" radius={[0, 4, 4, 0]}>
                      {categoryChartData.map((entry) => (
                        <Cell
                          key={entry.category}
                          fill={DETECTION_CATEGORY_COLORS[entry.category]}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>

          <div>
            <h3 className="text-xs font-medium text-[#94A3B8] mb-3">
              {isHistorical
                ? 'Historical Detection Trend Over Time'
                : 'Detection Trend Over Time'}
            </h3>
            {suppressMixedEraTrends ? (
              <EmptyState
                title="Mixed-era detection trend paused"
                description="Historical public dataset detections and simulated detections belong to different time eras and cannot be merged on an MM-DD axis. Scope to SIMULATED or PUBLIC_DATASET to view era-separated trends."
                action={
                  onSelectOrigin && (
                    <div className="flex flex-wrap items-center justify-center gap-2">
                      <button
                        type="button"
                        onClick={() => onSelectOrigin('SIMULATED')}
                        className="px-3 py-1.5 text-xs font-mono font-medium rounded-md bg-[#0B1220] hover:bg-[#19263D] border border-[#38BDF8]/40 text-[#38BDF8] cursor-pointer"
                      >
                        SIMULATED
                      </button>
                      <button
                        type="button"
                        onClick={() => onSelectOrigin('PUBLIC_DATASET')}
                        className="px-3 py-1.5 text-xs font-mono font-medium rounded-md bg-[#0B1220] hover:bg-[#19263D] border border-[#F59E0B]/40 text-[#F59E0B] cursor-pointer"
                      >
                        PUBLIC_DATASET
                      </button>
                    </div>
                  )
                }
              />
            ) : analytics.trendOverTime.length === 0 ? (
              <EmptyState
                title="No trend windows available"
                description="No detection trigger timestamps fall inside the selected scope."
              />
            ) : (
              <div className="h-56 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={analytics.trendOverTime}
                    margin={{ top: 4, right: 12, left: -16, bottom: 0 }}
                  >
                    <CartesianGrid stroke="#263449" strokeDasharray="3 3" vertical={false} />
                    <XAxis
                      dataKey="window"
                      stroke="#263449"
                      tick={{ fill: '#94A3B8', fontSize: 11 }}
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
                    <Tooltip content={<DetectionTooltip />} />
                    <Bar dataKey="critical" name="Critical" stackId="a" fill={SOC_COLORS.critical} />
                    <Bar dataKey="high" name="High" stackId="a" fill={SOC_COLORS.high} />
                    <Bar dataKey="medium" name="Medium" stackId="a" fill={SOC_COLORS.medium} />
                    <Bar dataKey="low" name="Low" stackId="a" fill={SOC_COLORS.low} />
                  </BarChart>
                </ResponsiveContainer>
              </div>
            )}
          </div>
        </div>

        {analytics.ruleEffectiveness.length === 0 && isHistorical ? (
          <div className="p-4 rounded-md bg-[#0B1220] border border-[#F59E0B]/30 text-xs text-[#94A3B8]">
            <span className="font-mono text-[#F59E0B] font-medium">API Scope Note:</span>{' '}
            Detection rules are stored with origin <span className="font-mono">SIMULATED</span>, so{' '}
            <span className="font-mono">GET /api/v1/analytics?origin=PUBLIC_DATASET</span> returns
            no per-rule effectiveness rows even when historical detections are present above.
            Inspect per-rule historical matches in the Threat Detection module.
          </div>
        ) : (
          <div className="overflow-x-auto border border-[#263449] rounded-md">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-[#263449] bg-[#0B1220] text-[11px] font-medium text-[#94A3B8]">
                  <th className="py-2.5 px-3">Rule</th>
                  <th className="py-2.5 px-3">Severity</th>
                  <th className="py-2.5 px-3">State</th>
                  <th className="py-2.5 px-3 text-right">Alerts</th>
                  <th className="py-2.5 px-3 text-right">Matched Events</th>
                  <th className="py-2.5 px-3 text-right">Linked Incidents</th>
                  <th className="py-2.5 px-3 text-right">IOC Matches</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-[#263449]">
                {analytics.ruleEffectiveness.map((rule) => (
                  <tr key={rule.ruleId} className="hover:bg-[#19263D]/30">
                    <td className="py-2.5 px-3">
                      <div className="font-mono text-[#E6EDF7]">{rule.ruleId}</div>
                      <div className="text-[#94A3B8]">{rule.ruleName}</div>
                    </td>
                    <td className="py-2.5 px-3 font-mono uppercase">
                      <span className={SEVERITY_TEXT_CLASSES[rule.severity]}>{rule.severity}</span>
                    </td>
                    <td className="py-2.5 px-3 font-mono">
                      <span className={rule.enabled ? 'text-[#22C55E]' : 'text-[#94A3B8]'}>
                        {rule.enabled ? 'Enabled' : 'Disabled'}
                      </span>
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-[#38BDF8]">
                      {rule.triggeredAlertsCount}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-[#E6EDF7]">
                      {rule.matchedEventCount}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-[#D946EF]">
                      {rule.linkedIncidentsCount}
                    </td>
                    <td className="py-2.5 px-3 text-right font-mono tabular-nums text-[#A78BFA]">
                      {rule.iocMatchedCount}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </div>
    </ContentPanel>
  );
}
