import { ArrowUpRight } from 'lucide-react';
import {
  Area,
  AreaChart,
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import type { EventAnalyticsDetail, ModuleId } from '../../shared/types/security';
import {
  DISPOSITION_TEXT_CLASSES,
  getAnalyticsCategoryColor,
  SEVERITY_COLORS,
  SEVERITY_TEXT_CLASSES,
} from '../../config/theme';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';

interface TooltipPayloadItem {
  name?: string;
  value?: number;
}

function ChartTooltip({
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
      <div className="space-y-0.5">
        {payload.map((entry, idx) => (
          <div key={idx} className="flex items-center justify-between gap-4 font-mono tabular-nums">
            <span className="text-[#94A3B8] capitalize">{entry.name}</span>
            <span className="text-[#E6EDF7] font-medium">{entry.value}</span>
          </div>
        ))}
      </div>
    </div>
  );
}

interface EventAnalyticsSectionProps {
  analytics: EventAnalyticsDetail;
  originScope?: 'ALL' | 'SIMULATED' | 'PUBLIC_DATASET' | 'OTHER';
  suppressMixedEraTrends?: boolean;
  onSelectOrigin?: (origin: 'SIMULATED' | 'PUBLIC_DATASET') => void;
  onNavigate?: (moduleId: ModuleId) => void;
}

export function EventAnalyticsSection({
  analytics,
  originScope = 'SIMULATED',
  suppressMixedEraTrends = false,
  onSelectOrigin,
  onNavigate,
}: EventAnalyticsSectionProps) {
  const isHistorical = originScope === 'PUBLIC_DATASET';
  const categoryChartData = analytics.byCategory.map((item) => ({
    category: item.category.replace(/_/g, ' '),
    count: item.count,
  }));

  return (
    <div className="space-y-6">
      <div className="grid grid-cols-1 lg:grid-cols-2 gap-6">
        <ContentPanel
          title={
            isHistorical
              ? 'Historical Dataset Events Over Time (Not Current Threats)'
              : 'Security Events Over Time'
          }
          description={
            isHistorical
              ? 'Historical public dataset event volume stacked by severity. Timestamps reflect archived log dates, not live monitoring.'
              : 'Chronological event volume stacked by severity across the filtered window.'
          }
          actions={
            <button
              type="button"
              onClick={() => onNavigate?.(isHistorical ? 'threat-detection' : 'dashboard')}
              className="inline-flex items-center gap-1 text-xs font-mono text-[#38BDF8] hover:underline cursor-pointer"
            >
              <span>{isHistorical ? 'Inspect Events' : 'Inspect Feed'}</span>
              <ArrowUpRight className="w-3.5 h-3.5" aria-hidden="true" />
            </button>
          }
        >
          {suppressMixedEraTrends ? (
            <EmptyState
              title="Mixed-era date trend paused"
              description="Imported historical public dataset events and simulated operational events span different eras and cannot be combined on a single MM-DD timeline. Select SIMULATED or PUBLIC_DATASET to view era-accurate event trends."
              action={
                onSelectOrigin && (
                  <div className="flex flex-wrap items-center justify-center gap-2">
                    <button
                      type="button"
                      onClick={() => onSelectOrigin('SIMULATED')}
                      className="px-3 py-1.5 text-xs font-mono font-medium rounded-md bg-[#0B1220] hover:bg-[#19263D] border border-[#38BDF8]/40 text-[#38BDF8] cursor-pointer"
                    >
                      View SIMULATED Trend
                    </button>
                    <button
                      type="button"
                      onClick={() => onSelectOrigin('PUBLIC_DATASET')}
                      className="px-3 py-1.5 text-xs font-mono font-medium rounded-md bg-[#0B1220] hover:bg-[#19263D] border border-[#F59E0B]/40 text-[#F59E0B] cursor-pointer"
                    >
                      View PUBLIC_DATASET Trend
                    </button>
                  </div>
                )
              }
            />
          ) : analytics.eventsOverTime.length === 0 ? (
            <EmptyState
              title="No events in selected window"
              description={
                isHistorical
                  ? 'No historical public dataset events match the active scope or time window.'
                  : 'Adjust your time window, severity, or category filter to inspect telemetry trends.'
              }
            />
          ) : (
            <div className="h-64 w-full">
              <ResponsiveContainer width="100%" height="100%">
                <AreaChart
                  data={analytics.eventsOverTime}
                  margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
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
                  <Tooltip content={<ChartTooltip />} />
                  <Area
                    type="monotone"
                    dataKey="critical"
                    name="Critical"
                    stackId="1"
                    stroke={SEVERITY_COLORS.critical}
                    fill={SEVERITY_COLORS.critical}
                    fillOpacity={0.28}
                  />
                  <Area
                    type="monotone"
                    dataKey="high"
                    name="High"
                    stackId="1"
                    stroke={SEVERITY_COLORS.high}
                    fill={SEVERITY_COLORS.high}
                    fillOpacity={0.24}
                  />
                  <Area
                    type="monotone"
                    dataKey="medium"
                    name="Medium"
                    stackId="1"
                    stroke={SEVERITY_COLORS.medium}
                    fill={SEVERITY_COLORS.medium}
                    fillOpacity={0.22}
                  />
                  <Area
                    type="monotone"
                    dataKey="low"
                    name="Low"
                    stackId="1"
                    stroke={SEVERITY_COLORS.low}
                    fill={SEVERITY_COLORS.low}
                    fillOpacity={0.2}
                  />
                  <Area
                    type="monotone"
                    dataKey="info"
                    name="Info"
                    stackId="1"
                    stroke={SEVERITY_COLORS.info}
                    fill={SEVERITY_COLORS.info}
                    fillOpacity={0.18}
                  />
                </AreaChart>
              </ResponsiveContainer>
            </div>
          )}
        </ContentPanel>

        <ContentPanel
          title="Security Events by Category & Disposition"
          description="Category volume alongside allowed, blocked, and flagged policy dispositions."
        >
          {analytics.totalEvents === 0 ? (
            <EmptyState
              title="No matching event categories"
              description={
                isHistorical
                  ? 'No historical public dataset events match the active filters.'
                  : 'No security events match the active filters.'
              }
            />
          ) : (
            <div className="space-y-4">
              <div className="h-48 w-full">
                <ResponsiveContainer width="100%" height="100%">
                  <BarChart
                    data={categoryChartData}
                    margin={{ top: 8, right: 12, left: -16, bottom: 0 }}
                  >
                    <CartesianGrid stroke="#263449" strokeDasharray="3 3" vertical={false} />
                    <XAxis
                      dataKey="category"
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
                    <Tooltip content={<ChartTooltip />} />
                    <Bar dataKey="count" name="Events" radius={[4, 4, 0, 0]}>
                      {categoryChartData.map((entry) => (
                        <Cell
                          key={entry.category}
                          fill={getAnalyticsCategoryColor(entry.category)}
                        />
                      ))}
                    </Bar>
                  </BarChart>
                </ResponsiveContainer>
              </div>

              <div className="grid grid-cols-3 gap-3 pt-2 border-t border-[#263449] text-xs">
                {analytics.dispositionBreakdown.map((item) => (
                  <div
                    key={item.disposition}
                    className="p-2.5 rounded-md bg-[#0B1220] border border-[#263449] flex items-center justify-between"
                  >
                    <span className="capitalize text-[#94A3B8]">{item.disposition}</span>
                    <span
                      className={`font-mono font-semibold tabular-nums ${
                        DISPOSITION_TEXT_CLASSES[item.disposition]
                      }`}
                    >
                      {item.count}
                    </span>
                  </div>
                ))}
              </div>
            </div>
          )}
        </ContentPanel>
      </div>

      <div className="grid grid-cols-1 lg:grid-cols-3 gap-6">
        <ContentPanel
          title="Most Active Source IPs"
          description="Top source IP addresses ranked by event volume and critical/high count."
          noPadding
        >
          <div className="divide-y divide-[#263449] text-xs">
            {analytics.topSourceIps.length === 0 ? (
              <div className="p-4 text-[#94A3B8]">No source IP records in scope.</div>
            ) : (
              analytics.topSourceIps.map((row) => (
                <div
                  key={row.ip}
                  className="px-4 py-2.5 flex items-center justify-between font-mono tabular-nums"
                >
                  <span className="text-[#E6EDF7]">{row.ip}</span>
                  <div className="flex items-center gap-3">
                    <span className="text-[#EF4444]">{row.criticalAndHigh} C/H</span>
                    <span className="text-[#38BDF8] font-semibold">{row.count} evt</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </ContentPanel>

        <ContentPanel
          title="Most Frequently Targeted Assets"
          description="Internal hosts and endpoints sorted by event exposure and blocked hits."
          noPadding
        >
          <div className="divide-y divide-[#263449] text-xs">
            {analytics.topTargetedAssets.length === 0 ? (
              <div className="p-4 text-[#94A3B8]">No targeted asset records in scope.</div>
            ) : (
              analytics.topTargetedAssets.map((row) => (
                <div
                  key={row.asset}
                  className="px-4 py-2.5 flex items-center justify-between gap-2 font-mono tabular-nums"
                >
                  <span className="text-[#E6EDF7] truncate">{row.asset}</span>
                  <div className="flex items-center gap-3 shrink-0">
                    <span className="text-[#F43F5E]">{row.blockedCount} blk</span>
                    <span className="text-[#F97316] font-semibold">{row.count} evt</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </ContentPanel>

        <ContentPanel
          title="Top Source / Destination Pairs"
          description="Highest-frequency network communication pairs across active telemetry."
          noPadding
        >
          <div className="divide-y divide-[#263449] text-xs">
            {analytics.topSourceDestinationPairs.length === 0 ? (
              <div className="p-4 text-[#94A3B8]">No network flow pairs in scope.</div>
            ) : (
              analytics.topSourceDestinationPairs.map((pair) => (
                <div
                  key={`${pair.sourceIp}-${pair.destinationIp}-${pair.protocol}`}
                  className="px-4 py-2.5 flex items-center justify-between gap-2 font-mono tabular-nums"
                >
                  <span className="text-[#E6EDF7] truncate">
                    {pair.sourceIp} → {pair.destinationIp}
                  </span>
                  <div className="flex items-center gap-2 shrink-0">
                    <span className={SEVERITY_TEXT_CLASSES[pair.maxSeverity]}>
                      {pair.protocol}
                    </span>
                    <span className="text-[#06B6D4] font-semibold">{pair.count}</span>
                  </div>
                </div>
              ))
            )}
          </div>
        </ContentPanel>
      </div>
    </div>
  );
}
