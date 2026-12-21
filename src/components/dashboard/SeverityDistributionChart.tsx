import { Cell, Pie, PieChart, ResponsiveContainer, Tooltip } from 'recharts';
import { SEVERITY_SWATCH_CLASSES } from '../../config/theme';
import type { SeveritySlice } from '../../utils/dashboardMetrics';
import { ContentPanel } from '../ui/ContentPanel';
import { EmptyState } from '../ui/StateViews';

interface SeverityDistributionChartProps {
  slices: SeveritySlice[];
  countedTotal: number;
  infoCount: number;
}

function DonutTooltip({
  active,
  payload,
}: {
  active?: boolean;
  payload?: Array<{ name?: string; value?: number }>;
}) {
  if (!active || !payload || payload.length === 0) {
    return null;
  }
  const item = payload[0];
  return (
    <div className="bg-[#0B1220] border border-[#263449] rounded-md px-3 py-1.5 text-xs shadow-lg font-mono tabular-nums">
      <span className="text-[#94A3B8]">{item.name}: </span>
      <span className="text-[#E6EDF7] font-semibold">{item.value}</span>
    </div>
  );
}

export function SeverityDistributionChart({
  slices,
  countedTotal,
  infoCount,
}: SeverityDistributionChartProps) {
  const nonZeroSlices = slices.filter((slice) => slice.count > 0);

  return (
    <ContentPanel
      title="Threat Severity Distribution"
      description={`Calculated from Simulated SecurityEvent records (n = ${countedTotal}${
        infoCount > 0 ? ` + ${infoCount} info` : ''
      }).`}
    >
      {countedTotal === 0 ? (
        <EmptyState
          title="No threat severity records in window"
          description="Expand the time range to inspect severity distribution across simulated events."
        />
      ) : (
        <div className="grid grid-cols-1 sm:grid-cols-12 gap-4 items-center">
          <div className="sm:col-span-6 h-52 relative">
            <ResponsiveContainer width="100%" height="100%">
              <PieChart>
                <Pie
                  data={nonZeroSlices}
                  dataKey="count"
                  nameKey="label"
                  cx="50%"
                  cy="50%"
                  innerRadius={52}
                  outerRadius={78}
                  paddingAngle={2}
                  stroke="#111C2E"
                  strokeWidth={2}
                >
                  {nonZeroSlices.map((slice) => (
                    <Cell key={slice.severity} fill={slice.color} />
                  ))}
                </Pie>
                <Tooltip content={<DonutTooltip />} />
              </PieChart>
            </ResponsiveContainer>
          </div>

          <div className="sm:col-span-6 divide-y divide-[#263449]">
            {slices.map((slice) => {
              const pct =
                countedTotal > 0 ? Math.round((slice.count / countedTotal) * 100) : 0;
              return (
                <div
                  key={slice.severity}
                  className="py-2.5 flex items-center justify-between text-xs"
                >
                  <div className="flex items-center gap-2">
                    <span
                      className={`w-2.5 h-2.5 rounded-sm shrink-0 ${SEVERITY_SWATCH_CLASSES[slice.severity]}`}
                      aria-hidden="true"
                    />
                    <span className="text-[#E6EDF7] font-medium">{slice.label}</span>
                  </div>
                  <div className="font-mono tabular-nums text-[#94A3B8]">
                    <span className="text-[#E6EDF7] font-semibold">{slice.count}</span>
                    <span className="text-[#94A3B8] ml-2">({pct}%)</span>
                  </div>
                </div>
              );
            })}
          </div>
        </div>
      )}
    </ContentPanel>
  );
}
