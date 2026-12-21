import {
  Area,
  AreaChart,
  CartesianGrid,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis,
} from 'recharts';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';
import type { ThreatTrendPoint, TimeRangeKey } from '../../utils/dashboardMetrics';

interface ThreatTrendChartProps {
  data: ThreatTrendPoint[];
  timeRange: TimeRangeKey;
  eventCount: number;
}

interface TooltipEntry {
  name?: string;
  value?: number;
  color?: string;
}

function TrendTooltip({
  active,
  payload,
  label,
}: {
  active?: boolean;
  payload?: TooltipEntry[];
  label?: string;
}) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }
  return (
    <div className="bg-[#0B1220] border border-[#263449] rounded-md px-3 py-2 text-xs shadow-lg">
      <p className="font-mono text-[#E6EDF7] mb-1.5">{label}</p>
      <div className="space-y-1">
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

const RANGE_DESCRIPTIONS: Record<TimeRangeKey, string> = {
  '6h': 'Hourly aggregation over the last 6 hours of simulated events',
  '24h': 'Hourly aggregation over the last 24 hours of simulated events',
  '7d': 'Daily aggregation over the last 7 days of simulated events',
  all: 'Daily aggregation across the full simulated SecurityEvent corpus',
};

export function ThreatTrendChart({ data, timeRange, eventCount }: ThreatTrendChartProps) {
  return (
    <ContentPanel
      title="Threat Trend Analysis"
      description={`${RANGE_DESCRIPTIONS[timeRange]} (n = ${eventCount} · SIMULATED).`}
      actions={
        <div className="flex items-center gap-3 text-[11px] font-mono">
          <span className="text-[#EF4444]">Critical</span>
          <span className="text-[#F97316]">High</span>
          <span className="text-[#EAB308]">Medium</span>
          <span className="text-[#3B82F6]">Low</span>
        </div>
      }
    >
      {data.length === 0 ? (
        <EmptyState
          title="No events in selected window"
          description="Select a wider time range such as 24H, 7D, or All to view simulated event volume."
        />
      ) : (
        <div className="h-64 w-full">
          <ResponsiveContainer width="100%" height="100%">
            <AreaChart data={data} margin={{ top: 8, right: 12, left: -18, bottom: 0 }}>
              <CartesianGrid stroke="#263449" strokeDasharray="3 3" vertical={false} />
              <XAxis
                dataKey="label"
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
              <Tooltip content={<TrendTooltip />} />
              <Area
                type="monotone"
                dataKey="critical"
                name="Critical"
                stackId="1"
                stroke="#EF4444"
                fill="#EF4444"
                fillOpacity={0.28}
              />
              <Area
                type="monotone"
                dataKey="high"
                name="High"
                stackId="1"
                stroke="#F97316"
                fill="#F97316"
                fillOpacity={0.24}
              />
              <Area
                type="monotone"
                dataKey="medium"
                name="Medium"
                stackId="1"
                stroke="#EAB308"
                fill="#EAB308"
                fillOpacity={0.22}
              />
              <Area
                type="monotone"
                dataKey="low"
                name="Low"
                stackId="1"
                stroke="#3B82F6"
                fill="#3B82F6"
                fillOpacity={0.2}
              />
            </AreaChart>
          </ResponsiveContainer>
        </div>
      )}
    </ContentPanel>
  );
}
